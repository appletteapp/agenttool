//! The AI pass for a finished scan (docs/AI.md). Runs as its own job after
//! the report is saved, so a scan never waits on, or fails because of, a model.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use ai::{
    AiError, Completion, CompletionRequest, Engine, FindingInput, LlmProvider, ModelInfo, Ollama, ProviderId,
    Route, Routes, ScanInput, Source,
    config::{KeyMaterial, ServerAi},
};
use async_trait::async_trait;
use crypto::{Envelope, Sealer};
use db::PgPool;
use serde_json::Value;
use uuid::Uuid;

/// How long the AI pass waits for a user's local Ollama, in total.
const BRIDGE_WAIT: Duration = Duration::from_secs(8 * 60);
/// Longest one AI pass may run, kept under the job queue's stale-lock
/// threshold (12 minutes) so a slow pass is never claimed twice.
const PASS_LIMIT: Duration = Duration::from_secs(10 * 60);
/// How often a running pass refreshes its job lock.
const HEARTBEAT: Duration = Duration::from_secs(60);

pub struct AiConfig {
    pub server: ServerAi,
    /// Opens workspace AI keys (SEALANT_AI_KEK). Not the account master key:
    /// the worker parses hostile sites and never holds that one.
    pub kek: Option<Sealer>,
}

/// The workspace's keys, decrypted for this pass only.
async fn keys(pool: &PgPool, kek: Option<&Sealer>, ws: Uuid) -> Vec<KeyMaterial> {
    let Some(master) = kek else {
        return vec![];
    };
    let Ok(mut c) = pool.acquire().await else {
        return vec![];
    };
    let (Ok(Some(wrapped)), Ok(rows)) = (db::ai::dek(&mut c, ws).await, db::ai::keys(&mut c, ws).await)
    else {
        return vec![];
    };
    let ws_s = ws.to_string();
    rows.into_iter()
        .filter_map(|k| {
            let provider = ProviderId::parse(&k.provider)?;
            let secret = Envelope::open(master, &ws_s, &wrapped, &k.id.to_string(), &k.sealed)
                .map_err(|e| tracing::warn!(key = %k.id, error = %e, "could not open an AI key"))
                .ok()?;
            Some(KeyMaterial {
                id: k.id.to_string(),
                provider,
                base_url: k.base_url,
                secret: String::from_utf8(secret).ok()?,
            })
        })
        .collect()
}

/// The user's Ollama, reached through their open report tab: each request
/// is written to `ai_requests`, the tab runs it against localhost:11434 and
/// posts the reply, and we read it back. Replies are validated like any
/// provider's (the engine checks the schema).
pub struct Bridge {
    pool: PgPool,
    scan_id: Uuid,
    deadline: Instant,
    /// One request at a time per scan: the tab runs them one by one anyway.
    one_at_a_time: tokio::sync::Mutex<()>,
}

#[async_trait]
impl LlmProvider for Bridge {
    fn id(&self) -> ProviderId {
        ProviderId::OllamaBridge
    }

    async fn list_models(&self) -> Result<Vec<ModelInfo>, AiError> {
        Ok(vec![])
    }

    async fn complete(&self, req: CompletionRequest) -> Result<Completion, AiError> {
        let _turn = self.one_at_a_time.lock().await;
        let db_err = |e: db::SqlxError| AiError::Config(e.to_string());
        let id = {
            let mut c = self.pool.acquire().await.map_err(db_err)?;
            let id = db::ai::bridge_request(&mut c, self.scan_id, &req.schema_name, &Ollama::body(&req))
                .await
                .map_err(db_err)?;
            db::ai::set_status(&mut c, self.scan_id, "waiting_local")
                .await
                .map_err(db_err)?;
            id
        };
        loop {
            if Instant::now() >= self.deadline {
                return Err(AiError::Waiting);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            // A connection per poll, never held while waiting.
            let mut c = self.pool.acquire().await.map_err(db_err)?;
            if let Some(reply) = db::ai::bridge_reply(&mut c, id).await.map_err(db_err)? {
                db::ai::set_status(&mut c, self.scan_id, "running")
                    .await
                    .map_err(db_err)?;
                return Ollama::parse(&reply);
            }
        }
    }
}

fn stack_names(stack: Option<&Value>) -> Vec<String> {
    stack
        .and_then(|s| s.get("items"))
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|i| i.get("name").and_then(Value::as_str).map(str::to_owned))
                .take(15)
                .collect()
        })
        .unwrap_or_default()
}

/// Keeps the job's lock fresh until dropped.
async fn heartbeat(pool: &PgPool, job_id: i64) {
    loop {
        tokio::time::sleep(HEARTBEAT).await;
        if let Err(e) = db::worker::touch(pool, job_id).await {
            tracing::warn!(error = %e, "could not refresh the AI job lock");
        }
    }
}

pub async fn run(pool: &PgPool, cfg: &AiConfig, job_id: i64, scan_id: Uuid) {
    let result = tokio::select! {
        r = tokio::time::timeout(PASS_LIMIT, pass(pool, cfg, scan_id)) => r,
        () = heartbeat(pool, job_id) => unreachable_heartbeat(),
    };
    let (status, tokens, cost) = match result {
        Ok(Ok((tokens, cost))) => ("done", tokens, cost),
        Ok(Err(e)) => {
            tracing::warn!(scan = %scan_id, error = %e, "AI pass failed");
            ("failed", 0, None)
        }
        Err(_) => {
            tracing::warn!(scan = %scan_id, "AI pass hit its time limit");
            ("failed", 0, None)
        }
    };
    if let Ok(mut c) = pool.acquire().await {
        let _ = db::ai::expire_bridge(&mut c, scan_id).await;
        if let Err(e) = db::ai::finish(&mut c, job_id, scan_id, status, tokens, cost).await {
            tracing::warn!(scan = %scan_id, error = %e, "could not finish AI job");
        }
    }
}

/// `heartbeat` loops forever; this only satisfies the select's types.
fn unreachable_heartbeat() -> Result<Result<(i64, Option<i64>), db::SqlxError>, tokio::time::error::Elapsed> {
    Ok(Ok((0, None)))
}

async fn pass(pool: &PgPool, cfg: &AiConfig, scan_id: Uuid) -> Result<(i64, Option<i64>), db::SqlxError> {
    let mut c = pool.acquire().await?;
    let Some(scan) = db::ai::scan_for_ai(&mut c, scan_id).await? else {
        return Ok((0, Some(0)));
    };
    let findings = db::ai::findings_for_ai(&mut c, scan_id).await?;
    drop(c);
    let input = ScanInput {
        host: scan.target_host.clone(),
        stack: stack_names(scan.stack.as_ref()),
        grade: scan.grade.clone().unwrap_or_default(),
        score: scan.score.and_then(|s| u8::try_from(s).ok()).unwrap_or(0),
        findings: findings
            .into_iter()
            .map(|f| FindingInput {
                id: f.dedupe_key,
                check_id: f.check_id,
                title: f.title,
                severity: f.severity,
                confidence: f.confidence,
                location: f.location,
                evidence: f.evidence,
                impact: f.impact,
                fix: f.fix,
            })
            .collect(),
        files: vec![],
    };
    let routes = if let Some(model) = scan.bridge_model.as_deref() {
        // The holder asked to use their own Ollama for this scan.
        Routes::all(vec![Route {
            provider: Arc::new(Bridge {
                pool: pool.clone(),
                scan_id,
                deadline: Instant::now() + BRIDGE_WAIT,
                one_at_a_time: tokio::sync::Mutex::new(()),
            }),
            model: model.to_owned(),
            source: Source::Bridge,
            key_id: None,
        }])
    } else if let Some(ws) = scan.workspace_id {
        let mut c = pool.acquire().await?;
        let settings = db::ai::settings(&mut c, ws).await?;
        drop(c);
        let keys = keys(pool, cfg.kek.as_ref(), ws).await;
        ai::config::routes(&settings.routes, settings.off_cloud, &keys, &cfg.server)
    } else {
        // Guests: rules only, unless they run their own Ollama (above).
        Routes::default()
    };
    let hooks = Arc::new(db::ai::UsageHooks::new(
        pool.clone(),
        scan.workspace_id,
        Some(scan_id),
        cfg.server.platform_monthly_tokens,
    ));
    let outputs = Engine::new(routes, hooks.clone()).run(&input).await;
    let mut c = pool.acquire().await?;
    for o in &outputs.items {
        db::ai::store_output(
            &mut c,
            scan_id,
            &db::ai::OutputRow {
                task: o.task.as_str().to_owned(),
                subject: o.subject.clone(),
                output: o.value.clone(),
                prompt_version: o.prompt_version.clone(),
                provider: o.provider.map(|p| p.as_str().to_owned()),
                model: o.model.clone(),
                source: o.source.as_str().to_owned(),
            },
        )
        .await?;
    }
    Ok(hooks.totals())
}

/// What the server offers, from the environment.
pub fn config_from_env(dns: Arc<dyn safe_http::Dns>, ua: &str) -> anyhow::Result<AiConfig> {
    let kek = match std::env::var("SEALANT_AI_KEK").ok().filter(|v| !v.is_empty()) {
        Some(k) => Some(Sealer::from_base64(&k)?),
        None => {
            tracing::warn!("SEALANT_AI_KEK is not set: workspace AI keys can't be used");
            None
        }
    };
    Ok(AiConfig {
        server: ServerAi::from_env(dns, ua)?,
        kek,
    })
}
