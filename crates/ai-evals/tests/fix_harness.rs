#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

//! The fix harness itself (docs/AI.md: "a fix only counts if the check stops
//! firing"): a reference fixer that writes known-good changes fixes all ten,
//! and a model that changes nothing fixes none. Real models run through the
//! same harness in `cargo run -p ai-evals --bin evals`.

mod common;

use std::sync::Arc;

use ai::{Engine, Routes, Task, engine::NoHooks};
use ai_evals::{FIX_CHECKS, apply, fresh_project, input, project_files, scan_static};
use serde_json::{Value, json};
use vuln_lab::LabCerts;

const HEADERS: &str = "/*\n  X-Powered-By: Netlify\n";

fn reference_changes(check: &str) -> Value {
    let header = |line: &str| {
        json!([{"path": "_headers", "action": "write",
        "content": format!("/*\n  Access-Control-Allow-Origin: null\n  X-Powered-By: Netlify\n  {line}\n")}])
    };
    match check {
        "web.headers.csp" => {
            header("Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        }
        "web.headers.frame_ancestors" => header("X-Frame-Options: DENY"),
        "web.headers.x_content_type_options" => header("X-Content-Type-Options: nosniff"),
        "web.headers.referrer_policy" => header("Referrer-Policy: strict-origin-when-cross-origin"),
        "web.headers.permissions_policy" => {
            header("Permissions-Policy: camera=(), microphone=(), geolocation=()")
        }
        "web.hsts" => header("Strict-Transport-Security: max-age=31536000; includeSubDomains"),
        "web.cors" => json!([{"path": "_headers", "action": "write", "content": HEADERS}]),
        "secrets.exposed_files" => json!([{"path": ".env", "action": "delete", "content": null}]),
        "secrets.source_maps" => json!([
            {"path": "assets/app.js.map", "action": "delete", "content": null},
            {"path": "assets/app.js", "action": "write", "content": "console.log(\"notes\");\n"}
        ]),
        "infra.security_txt" => json!([{"path": ".well-known/security.txt", "action": "write",
            "content": "Contact: mailto:security@notes.example\nExpires: 2027-12-31T00:00:00.000Z\n"}]),
        other => panic!("no reference fix for {other}"),
    }
}

/// The check named in the fix prompt's fenced finding block.
fn check_in(user: &str) -> String {
    user.split("| check ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned()
}

async fn fix_one(fixer: ai::Route, certs: Arc<LabCerts>, check: &'static str) -> (&'static str, bool) {
    let dir = fresh_project(&check.replace('.', "-")).unwrap();
    let before = scan_static(&dir, &certs, Some(check)).await.unwrap();
    let mine: Vec<_> = before.iter().filter(|f| f.check_id == check).cloned().collect();
    assert!(!mine.is_empty(), "{check} doesn't fire on the starting project");
    let mut scan_input = input("static.vuln-lab.test", &mine);
    scan_input.files = project_files(&dir);
    let out = Engine::new(Routes::all(vec![fixer]), Arc::new(NoHooks))
        .run(&scan_input)
        .await;
    let fix = out.get(Task::Fix, check).unwrap();
    apply(&dir, &fix.value).unwrap();
    let after = scan_static(&dir, &certs, Some(check)).await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (check, !after.iter().any(|f| f.check_id == check))
}

/// Each check in its own project copy, all at once.
async fn fixes(fixer: ai::Route) -> Vec<(&'static str, bool)> {
    let certs = Arc::new(LabCerts::generate().unwrap());
    let mut set = tokio::task::JoinSet::new();
    for check in FIX_CHECKS {
        let (fixer, certs) = (fixer.clone(), certs.clone());
        set.spawn(fix_one(fixer, certs, check));
    }
    set.join_all().await
}

#[tokio::test(flavor = "multi_thread")]
async fn reference_fixes_stop_all_ten_checks_and_no_op_fixes_stop_none() {
    let reference = common::route(|task, user| match task {
        Task::Fix => {
            json!({"steps": ["Change the host config."], "changes": reference_changes(&check_in(user))})
                .to_string()
        }
        t => common::good(t, ""),
    });
    let results = fixes(reference).await;
    let failed: Vec<_> = results.iter().filter(|(_, ok)| !ok).collect();
    assert!(failed.is_empty(), "reference fixes that didn't work: {failed:?}");

    let nothing = common::route(|t, _| common::good(t, ""));
    let results = fixes(nothing).await;
    assert!(
        results.iter().all(|(_, ok)| !ok),
        "a fix that changes nothing must not count: {results:?}"
    );
}
