//! The AI pass for a finished scan (docs/AI.md). Runs as its own job after
//! the report is saved, so a scan never waits on, or fails because of, a model.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use ai::{
    AiError, Completion, CompletionRequest, Engine, FindingInput, LlmProvider, ModelInfo, Ollama, ProviderId,
    Route, Routes, ScanInput, Source,
    config::{KeyMaterial, ServerAi},
    engine::{CallRecord, Hooks},
};
use async_trait::async_trait;
use crypto::{Envelope, Sealer};
use db::PgPool;
use serde_json::Value;
use uuid::Uuid;

/// How long the AI pass waits for a user's local Ollama, in total.
const BRIDGE_WAIT: Duration = Duration::from_secs(8 * 60);

pub struct AiConfig {
    pub server: ServerAi,
    pub master: Option<Sealer>,
}

/// The workspace's keys, decrypted for this pass only.
async fn keys(pool: &PgPool, master: Option<&Sealer>, ws: Uuid) -> Vec<KeyMaterial> {
    let Some(master) = master else {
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

/// Spending caps and usage records.
struct DbHooks {
    pool: PgPool,
    scan_id: Uuid,
    workspace_id: Option<Uuid>,
    totals: Mutex<(i64, Option<i64>)>,
}

#[async_trait]
impl Hooks for DbHooks {
    async fn before_call(&self, route: &Route) -> Result<(), String> {
        let Some(key_id) = route.key_id.as_deref().and_then(|k| Uuid::parse_str(k).ok()) else {
            return Ok(());
        };
        let (Some(ws), Ok(mut c)) = (self.workspace_id, self.pool.acquire().await) else {
            return Ok(());
        };
        let cap = db::ai::key(&mut c, ws, key_id)
            .await
            .ok()
            .flatten()
            .and_then(|k| k.monthly_cap_micros);
        if let Some(cap) = cap {
            let spent = db::ai::month_spend(&mut c, key_id).await.unwrap_or(i64::MAX);
            if spent >= cap {
                return Err("this key reached its monthly spending cap".into());
            }
        }
        Ok(())
    }

    async fn record(&self, call: CallRecord) {
        let cost = ai::prices::cost_micros(call.provider, &call.model, call.usage);
        let tokens = i64::try_from(call.usage.input_tokens + call.usage.output_tokens).unwrap_or(i64::MAX);
        if let Ok(mut t) = self.totals.lock() {
            t.0 = t.0.saturating_add(tokens);
            // Unknown cost for any call makes the total unknown.
            t.1 = match (t.1, cost) {
                (Some(a), Some(b)) => Some(a + b),
                _ => None,
            };
        }
        let Ok(mut c) = self.pool.acquire().await else {
            return;
        };
        let key_id = call.key_id.as_deref().and_then(|k| Uuid::parse_str(k).ok());
        let r = db::ai::record_usage(
            &mut c,
            db::ai::UsageRow {
                workspace_id: self.workspace_id,
                scan_id: Some(self.scan_id),
                key_id,
                task: call.task.as_str(),
                provider: call.provider.as_str(),
                model: &call.model,
                source: call.source.as_str(),
                input_tokens: i64::try_from(call.usage.input_tokens).unwrap_or(i64::MAX),
                output_tokens: i64::try_from(call.usage.output_tokens).unwrap_or(i64::MAX),
                cost_micros: cost,
                ok: call.ok,
            },
        )
        .await;
        if let Err(e) = r {
            tracing::warn!(error = %e, "could not record AI usage");
        }
    }
}

/// The user's Ollama, reached through their open report tab: each request
/// is written to `ai_requests`, the tab runs it against localhost:11434 and
/// posts the reply, and we read it back. Replies are validated like any
/// provider's (the engine checks the schema).
pub struct Bridge {
    pool: PgPool,
    scan_id: Uuid,
    deadline: Instant,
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
        let db_err = |e: db::SqlxError| AiError::Config(e.to_string());
        let mut c = self.pool.acquire().await.map_err(db_err)?;
        let id = db::ai::bridge_request(&mut c, self.scan_id, &req.schema_name, &Ollama::body(&req))
            .await
            .map_err(db_err)?;
        db::ai::set_status(&mut c, self.scan_id, "waiting_local")
            .await
            .map_err(db_err)?;
        loop {
            if let Some(reply) = db::ai::bridge_reply(&mut c, id).await.map_err(db_err)? {
                db::ai::set_status(&mut c, self.scan_id, "running")
                    .await
                    .map_err(db_err)?;
                return Ollama::parse(&reply);
            }
            if Instant::now() >= self.deadline {
                return Err(AiError::Waiting);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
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

pub async fn run(pool: &PgPool, cfg: &AiConfig, job_id: i64, scan_id: Uuid) {
    let result = pass(pool, cfg, scan_id).await;
    let (status, tokens, cost) = match result {
        Ok((tokens, cost)) => ("done", tokens, cost),
        Err(e) => {
            tracing::warn!(scan = %scan_id, error = %e, "AI pass failed");
            ("failed", 0, Some(0))
        }
    };
    if let Ok(mut c) = pool.acquire().await {
        let _ = db::ai::expire_bridge(&mut c, scan_id).await;
        if let Err(e) = db::ai::finish(&mut c, job_id, scan_id, status, tokens, cost).await {
            tracing::warn!(scan = %scan_id, error = %e, "could not finish AI job");
        }
    }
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
            }),
            model: model.to_owned(),
            source: Source::Bridge,
            key_id: None,
        }])
    } else if let Some(ws) = scan.workspace_id {
        let mut c = pool.acquire().await?;
        let settings = db::ai::settings(&mut c, ws).await?;
        drop(c);
        let keys = keys(pool, cfg.master.as_ref(), ws).await;
        ai::config::routes(&settings.routes, settings.off_cloud, &keys, &cfg.server)
    } else {
        // Guests: rules only, unless they run their own Ollama (above).
        Routes::default()
    };
    let hooks = Arc::new(DbHooks {
        pool: pool.clone(),
        scan_id,
        workspace_id: scan.workspace_id,
        totals: Mutex::new((0, Some(0))),
    });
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
    let totals = hooks.totals.lock().map(|t| *t).unwrap_or((0, None));
    Ok(totals)
}

/// What the server offers, from the environment.
pub fn config_from_env(dns: Arc<dyn safe_http::Dns>, ua: &str) -> anyhow::Result<AiConfig> {
    let master = match std::env::var("SEALANT_MASTER_KEY").ok().filter(|v| !v.is_empty()) {
        Some(k) => Some(Sealer::from_base64(&k)?),
        None => {
            tracing::warn!("SEALANT_MASTER_KEY is not set: workspace AI keys can't be used");
            None
        }
    };
    Ok(AiConfig {
        server: ServerAi::from_env(dns, ua)?,
        master,
    })
}
