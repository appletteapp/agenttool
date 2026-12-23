//! The AI pass as a job (docs/MILESTONES.md M4): queued when a report is
//! saved, templates when no model is configured, and the Ollama browser bridge.

use ai::config::ServerAi;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{ai_pass, q};

async fn finished_guest_scan(pool: &PgPool) -> (i64, Uuid) {
    let mut c = pool.acquire().await.unwrap();
    let g = db::guests::create(&mut c, b"ai-test", "10.0.0.0/24")
        .await
        .unwrap();
    let scan = db::scans::create(
        &mut c,
        db::scans::NewScan {
            owner: db::scans::Owner::Guest(g.id),
            ip_prefix: "10.0.0.0/24",
            target_url: "https://app.example/",
            target_host: "app.example",
            preset_id: "quick-check",
            verified: false,
            expires_at: time::OffsetDateTime::now_utc() + time::Duration::hours(24),
        },
    )
    .await
    .unwrap();
    let Some(q::Claimed::Scan(claimed)) = q::claim(pool, "t", true).await.unwrap() else {
        panic!("expected the scan job")
    };
    let f = |check: &'static str, sev: &'static str| q::FindingRow {
        check_id: check,
        family: "web",
        title: "No Content-Security-Policy header",
        severity: sev,
        confidence: "confirmed",
        cwe: None,
        owasp: None,
        location: "https://app.example/",
        evidence: "GET / returned no Content-Security-Policy header.",
        secret_fingerprint: Some("sha256:abc sk-p…9xQa"),
        impact: "Injected script would run.",
        fix: "Send a Content-Security-Policy header.",
        dedupe_key: check,
    };
    let done = q::Done {
        score: 70,
        grade: "C",
        summary: "s",
        requests: 3,
        stack: None,
    };
    q::finish(
        pool,
        claimed.job_id,
        scan,
        &[f("web.headers.csp", "medium"), f("web.hsts", "medium")],
        done,
    )
    .await
    .unwrap();
    // Saving the report queued the AI pass.
    let Some(q::Claimed::Ai { job_id, scan_id }) = q::claim(pool, "t", true).await.unwrap() else {
        panic!("expected the AI job")
    };
    assert_eq!(scan_id, scan);
    (job_id, scan)
}

fn no_ai() -> ai_pass::AiConfig {
    ai_pass::AiConfig {
        server: ServerAi::default(),
        kek: None,
    }
}

async fn status(pool: &PgPool, scan: Uuid) -> String {
    sqlx::query_scalar("select ai_status from scans where id = $1")
        .bind(scan)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn guest_scans_get_rule_based_text_and_fix_prompts(pool: PgPool) {
    let (job, scan) = finished_guest_scan(&pool).await;
    ai_pass::run(&pool, &no_ai(), job, scan).await;
    assert_eq!(status(&pool, scan).await, "done");
    let rows: Vec<(String, String, String, Value)> =
        sqlx::query_as("select task, subject, source, output from ai_outputs where scan_id = $1")
            .bind(scan)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(rows.iter().all(|r| r.2 == "rules"));
    let prompts = rows
        .iter()
        .find(|r| r.0 == "fix_prompts" && r.1 == "web.headers.csp")
        .unwrap();
    assert!(prompts.3["lovable"].as_str().unwrap().contains("app.example"));
    assert!(rows.iter().any(|r| r.0 == "summary"));
    let calls: i64 = sqlx::query_scalar("select count(*) from ai_usage")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(calls, 0, "no model was called");
}

/// A valid Ollama reply for whichever task the request is for.
fn ollama_reply(body: &Value) -> Value {
    let schema_task = body["format"]["required"][0].as_str().unwrap_or_default();
    let content = match schema_task {
        "builder" => {
            json!({"builder": {"what": "w", "why": "y", "who": "o"}, "engineer": {"what": "w", "why": "y", "who": "o"}})
        }
        "steps" => json!({"steps": ["Add the header"], "changes": []}),
        "lovable" => {
            json!({"lovable": "l", "bolt": "b", "v0": "v", "cursor": "c", "claude_code": "cc", "replit": "r"})
        }
        "duplicates" => json!({"duplicates": [], "weak": []}),
        "headline" => json!({"headline": "Add the CSP header first.", "body": "b"}),
        "paths" => json!({"paths": []}),
        other => panic!("unexpected schema {other}"),
    };
    json!({"message": {"role": "assistant", "content": content.to_string()}, "done": true, "done_reason": "stop",
           "prompt_eval_count": 50, "eval_count": 10})
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn the_browser_bridge_round_trip(pool: PgPool) {
    let (job, scan) = finished_guest_scan(&pool).await;
    let mut c = pool.acquire().await.unwrap();
    let me = Uuid::now_v7();
    let someone_else = Uuid::now_v7();
    sqlx::query("update scans set ai_bridge_model = 'qwen3:14b', ai_bridge_by = $2 where id = $1")
        .bind(scan)
        .bind(me)
        .execute(&mut *c)
        .await
        .unwrap();
    let pass = tokio::spawn({
        let pool = pool.clone();
        async move { ai_pass::run(&pool, &no_ai(), job, scan).await }
    });
    // The "tab": answer pending requests until the pass finishes.
    let mut answered = 0;
    while !pass.is_finished() {
        assert!(
            db::ai::pending_bridge(&mut c, scan, someone_else)
                .await
                .unwrap()
                .is_empty()
        );
        let pending = db::ai::pending_bridge(&mut c, scan, me).await.unwrap();
        assert!(pending.len() <= 1, "one request at a time per scan");
        for p in pending {
            assert_eq!(p.body["model"], "qwen3:14b");
            assert_eq!(p.body["stream"], false);
            assert!(
                !db::ai::answer_bridge(&mut c, scan, p.id, someone_else, &ollama_reply(&p.body))
                    .await
                    .unwrap(),
                "only the person who asked can answer"
            );
            assert!(
                db::ai::answer_bridge(&mut c, scan, p.id, me, &ollama_reply(&p.body))
                    .await
                    .unwrap()
            );
            assert!(
                !db::ai::answer_bridge(&mut c, scan, p.id, me, &json!({}))
                    .await
                    .unwrap(),
                "a request can be answered once"
            );
            answered += 1;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    pass.await.unwrap();
    assert!(answered >= 6, "{answered}");
    assert_eq!(status(&pool, scan).await, "done");
    let sources: Vec<String> =
        sqlx::query_scalar("select distinct source from ai_outputs where scan_id = $1 and task = 'summary'")
            .bind(scan)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(sources, vec!["bridge".to_owned()]);
    let local_cost: Option<i64> = sqlx::query_scalar("select ai_cost_micros from scans where id = $1")
        .bind(scan)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(local_cost, Some(0), "local models cost nothing");
}
