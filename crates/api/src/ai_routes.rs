//! AI routes (docs/AI.md): a report's AI text, re-running it on the user's
//! own Ollama, the browser bridge, "Ask about this report", and workspace AI
//! settings and keys. Keys are sealed with envelope encryption and only their
//! last four characters are ever returned.

use std::sync::Arc;

use ai::{
    Engine, FindingInput, ProviderId, ScanInput, Task,
    config::{KeyMaterial, RouteSpec},
    providers::{check_base_url, valid_model},
};
use axum::{
    Json,
    body::Bytes,
    extract::{Path, State},
    http::StatusCode,
};
use crypto::Envelope;
use db::{scans::Holder, workspaces::Role};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    AppStateRef,
    auth::{Caller, Signed},
    error::ApiError,
    limits, scans,
    workspaces::{self, WsCtx},
};

/// Largest reply the browser bridge may post for one request.
const BRIDGE_REPLY_CAP: usize = 256 * 1024;

fn output_json(o: &db::ai::OutputRow) -> Value {
    json!({
        "task": o.task, "subject": o.subject, "output": o.output, "prompt_version": o.prompt_version,
        "provider": o.provider, "model": o.model, "source": o.source,
    })
}

/// A report's AI text and status. Anyone who can read the report can read it.
pub async fn get(
    State(s): State<AppStateRef>,
    caller: Caller,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let (holder, scope, _) = scans::authorise(&s, &caller, id, Role::Viewer).await?;
    let mut tx = db::tenant(&s.pools.app, &scope).await?;
    let scan = db::scans::get(&mut tx, id, holder)
        .await?
        .ok_or(ApiError::NotFound)?;
    let outputs = db::ai::outputs(&mut tx, id).await?;
    tx.commit().await?;
    Ok(Json(json!({
        "status": scan.ai_status,
        "tokens": scan.ai_tokens,
        "cost_micros": scan.ai_cost_micros,
        "bridge_model": scan.ai_bridge_model,
        "outputs": outputs.iter().map(output_json).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
pub struct Rerun {
    /// Run on the caller's own Ollama through their browser, with this model.
    bridge_model: Option<String>,
}

/// Queues the AI pass again, optionally on the caller's local Ollama.
pub async fn rerun(
    State(s): State<AppStateRef>,
    caller: Caller,
    Path(id): Path<Uuid>,
    Json(body): Json<Rerun>,
) -> Result<StatusCode, ApiError> {
    let (holder, scope, _) = scans::authorise(&s, &caller, id, Role::Member).await?;
    if let Some(m) = &body.bridge_model
        && !valid_model(m)
    {
        return Err(ApiError::BadRequest("That model name isn't valid.".into()));
    }
    {
        let mut tx = db::tenant(&s.pools.app, &scope).await?;
        let scan = db::scans::get(&mut tx, id, holder)
            .await?
            .ok_or(ApiError::NotFound)?;
        tx.commit().await?;
        if scan.status != "done" {
            return Err(ApiError::BadRequest("The scan hasn't finished yet.".into()));
        }
    }
    // The app role can't write jobs: queue on the system pool, for the scan
    // authorised above.
    let mut c = s.pools.system.acquire().await?;
    if db::ai::enqueue(&mut c, id, body.bridge_model.as_deref()).await? {
        Ok(StatusCode::ACCEPTED)
    } else {
        Err(ApiError::TooMany(
            "AI text for this report is already being written.".into(),
        ))
    }
}

/// Requests waiting for the caller's local Ollama (the report tab polls this).
pub async fn bridge_pending(
    State(s): State<AppStateRef>,
    caller: Caller,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let (_, scope, _) = scans::authorise(&s, &caller, id, Role::Member).await?;
    let mut tx = db::tenant(&s.pools.app, &scope).await?;
    let pending = db::ai::pending_bridge(&mut tx, id).await?;
    tx.commit().await?;
    Ok(Json(json!(
        pending
            .iter()
            .map(|p| json!({"id": p.id, "task": p.task, "body": p.body}))
            .collect::<Vec<_>>()
    )))
}

/// The tab posts Ollama's raw reply. The worker validates it like any
/// provider's answer; here we only cap its size and accept it once.
pub async fn bridge_answer(
    State(s): State<AppStateRef>,
    caller: Caller,
    Path((id, rid)): Path<(Uuid, Uuid)>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let (_, scope, _) = scans::authorise(&s, &caller, id, Role::Member).await?;
    if body.len() > BRIDGE_REPLY_CAP {
        return Err(ApiError::BadRequest("That reply is too large.".into()));
    }
    let reply: Value =
        serde_json::from_slice(&body).map_err(|_| ApiError::BadRequest("The reply isn't JSON.".into()))?;
    let mut tx = db::tenant(&s.pools.app, &scope).await?;
    let ok = db::ai::answer_bridge(&mut tx, id, rid, &reply).await?;
    tx.commit().await?;
    if ok {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound)
    }
}

/// Decrypts the workspace's keys for one request.
async fn key_material(s: &AppStateRef, w: &WsCtx) -> Result<Vec<KeyMaterial>, ApiError> {
    let mut tx = db::tenant(&s.pools.app, &w.scope()).await?;
    let wrapped = db::ai::dek(&mut tx, w.workspace_id).await?;
    let rows = db::ai::keys(&mut tx, w.workspace_id).await?;
    tx.commit().await?;
    let Some(wrapped) = wrapped else {
        return Ok(vec![]);
    };
    let ws = w.workspace_id.to_string();
    Ok(rows
        .into_iter()
        .filter_map(|k| {
            let secret = Envelope::open(&s.sealer, &ws, &wrapped, &k.id.to_string(), &k.sealed).ok()?;
            Some(KeyMaterial {
                id: k.id.to_string(),
                provider: ProviderId::parse(&k.provider)?,
                base_url: k.base_url,
                secret: String::from_utf8(secret).ok()?,
            })
        })
        .collect())
}

#[derive(Deserialize)]
pub struct Ask {
    question: String,
}

/// "Ask about this report": answers only from the report, with the
/// workspace's models. Usage is recorded like the AI pass.
pub async fn ask(
    State(s): State<AppStateRef>,
    signed: Signed,
    Path(id): Path<Uuid>,
    Json(body): Json<Ask>,
) -> Result<Json<Value>, ApiError> {
    let question = body.question.trim();
    if question.is_empty() || question.len() > 1000 {
        return Err(ApiError::BadRequest(
            "Ask a question of up to 1,000 characters.".into(),
        ));
    }
    if !s.limits.ask.allow(&signed.user_id().to_string()) {
        return Err(ApiError::TooMany(limits::SLOW_DOWN.into()));
    }
    let holder = {
        let mut c = s.pools.system.acquire().await?;
        db::scans::holder(&mut c, id).await?.ok_or(ApiError::NotFound)?
    };
    let Holder::Workspace(ws) = holder else {
        return Err(ApiError::NotFound);
    };
    let w = workspaces::access(&s, &signed, ws, Role::Viewer)
        .await
        .map_err(|_| ApiError::NotFound)?;
    let mut tx = db::tenant(&s.pools.app, &w.scope()).await?;
    let scan = db::scans::get(&mut tx, id, holder)
        .await?
        .ok_or(ApiError::NotFound)?;
    let findings = db::ai::findings_for_ai(&mut tx, id).await?;
    let settings = db::ai::settings(&mut tx, ws).await?;
    tx.commit().await?;
    let keys = key_material(&s, &w).await?;
    let routes = ai::config::routes(&settings.routes, settings.off_cloud, &keys, &s.ai);
    let input = ScanInput {
        host: scan.target_host.clone(),
        stack: vec![],
        grade: scan.grade.clone().unwrap_or_default(),
        score: scan.score.and_then(|v| u8::try_from(v).ok()).unwrap_or(0),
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
    let hooks = Arc::new(UsageHooks {
        s: s.clone(),
        ws,
        scan: id,
    });
    let out = Engine::new(routes, hooks).ask(&input, question).await;
    Ok(Json(json!({
        "answer": out.value, "source": out.source.as_str(), "model": out.model,
    })))
}

/// Records Ask usage and enforces key caps, on the system pool.
struct UsageHooks {
    s: AppStateRef,
    ws: Uuid,
    scan: Uuid,
}

#[async_trait::async_trait]
impl ai::engine::Hooks for UsageHooks {
    async fn before_call(&self, route: &ai::Route) -> Result<(), String> {
        let Some(key_id) = route.key_id.as_deref().and_then(|k| Uuid::parse_str(k).ok()) else {
            return Ok(());
        };
        let mut c = self.s.pools.system.acquire().await.map_err(|e| e.to_string())?;
        let cap = db::ai::key(&mut c, self.ws, key_id)
            .await
            .map_err(|e| e.to_string())?
            .and_then(|k| k.monthly_cap_micros);
        if let Some(cap) = cap
            && db::ai::month_spend(&mut c, key_id)
                .await
                .map_err(|e| e.to_string())?
                >= cap
        {
            return Err("this key reached its monthly spending cap".into());
        }
        Ok(())
    }

    async fn record(&self, call: ai::engine::CallRecord) {
        let Ok(mut c) = self.s.pools.system.acquire().await else {
            return;
        };
        let _ = db::ai::record_usage(
            &mut c,
            db::ai::UsageRow {
                workspace_id: Some(self.ws),
                scan_id: Some(self.scan),
                key_id: call.key_id.as_deref().and_then(|k| Uuid::parse_str(k).ok()),
                task: call.task.as_str(),
                provider: call.provider.as_str(),
                model: &call.model,
                source: call.source.as_str(),
                input_tokens: i64::try_from(call.usage.input_tokens).unwrap_or(i64::MAX),
                output_tokens: i64::try_from(call.usage.output_tokens).unwrap_or(i64::MAX),
                cost_micros: ai::prices::cost_micros(call.provider, &call.model, call.usage),
                ok: call.ok,
            },
        )
        .await;
    }
}

// Workspace settings ------------------------------------------------------------

fn key_json(k: &db::ai::Key, spent: i64) -> Value {
    json!({
        "id": k.id, "provider": k.provider, "label": k.label, "base_url": k.base_url,
        "last4": k.last4, "monthly_cap_micros": k.monthly_cap_micros, "month_spend_micros": spent,
        "created_at": k.created_at,
    })
}

/// Settings, keys (last four characters only), what the server offers, and
/// this month's usage. Members and up: viewers have no use for keys.
pub async fn settings(
    State(s): State<AppStateRef>,
    signed: Signed,
    Path(ws): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let w = workspaces::access(&s, &signed, ws, Role::Member).await?;
    let mut tx = db::tenant(&s.pools.app, &w.scope()).await?;
    let settings = db::ai::settings(&mut tx, ws).await?;
    let keys = db::ai::keys(&mut tx, ws).await?;
    let mut key_list = Vec::new();
    for k in &keys {
        let spent = db::ai::month_spend(&mut tx, k.id).await?;
        key_list.push(key_json(k, spent));
    }
    let usage = db::ai::month_usage(&mut tx, ws).await?;
    tx.commit().await?;
    let defaults: Value = Task::ALL
        .iter()
        .map(|t| (t.as_str().to_owned(), json!(ai::config::anthropic_defaults(*t))))
        .collect::<serde_json::Map<_, _>>()
        .into();
    Ok(Json(json!({
        "off_cloud": settings.off_cloud,
        "routes": settings.routes,
        "keys": key_list,
        "server": {
            "ollama_model": s.ai.ollama.as_ref().map(|(_, m)| m),
            "platform": s.ai.platform_anthropic.is_some(),
        },
        "anthropic_defaults": defaults,
        "usage": usage.iter().map(|u| json!({
            "source": u.source, "provider": u.provider, "model": u.model, "calls": u.calls,
            "input_tokens": u.input_tokens, "output_tokens": u.output_tokens, "cost_micros": u.cost_micros,
        })).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
pub struct PutSettings {
    off_cloud: bool,
    routes: std::collections::BTreeMap<String, Vec<RouteSpec>>,
}

pub async fn put_settings(
    State(s): State<AppStateRef>,
    signed: Signed,
    Path(ws): Path<Uuid>,
    Json(body): Json<PutSettings>,
) -> Result<StatusCode, ApiError> {
    let w = workspaces::access(&s, &signed, ws, Role::Admin).await?;
    let mut tx = db::tenant(&s.pools.app, &w.scope()).await?;
    let keys: Vec<String> = db::ai::keys(&mut tx, ws)
        .await?
        .iter()
        .map(|k| k.id.to_string())
        .collect();
    let mut routes = serde_json::Map::new();
    for (task, specs) in body.routes {
        let t = Task::parse(&task).ok_or_else(|| ApiError::BadRequest(format!("Unknown task {task}.")))?;
        if specs.len() > 2 {
            return Err(ApiError::BadRequest(
                "Pick a primary and at most one fallback model.".into(),
            ));
        }
        for spec in &specs {
            let known = keys.contains(&spec.key)
                || (spec.key == "ollama" && s.ai.ollama.is_some())
                || (spec.key == "platform" && s.ai.platform_anthropic.is_some());
            if !known {
                return Err(ApiError::BadRequest("That key isn't in this workspace.".into()));
            }
            if !valid_model(&spec.model) {
                return Err(ApiError::BadRequest("That model name isn't valid.".into()));
            }
        }
        routes.insert(t.as_str().to_owned(), json!(specs));
    }
    let settings = db::ai::Settings {
        off_cloud: body.off_cloud,
        routes: Value::Object(routes),
    };
    db::ai::put_settings(&mut tx, ws, &settings).await?;
    tx.commit().await?;
    workspaces::audit(
        &s,
        &w,
        "ai.settings_changed",
        "",
        json!({"off_cloud": body.off_cloud}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct NewKey {
    provider: String,
    #[serde(default)]
    label: String,
    base_url: Option<String>,
    key: String,
    /// Optional monthly spending cap, in US dollars.
    monthly_cap_usd: Option<f64>,
}

impl std::fmt::Debug for NewKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NewKey({}, [hidden])", self.provider)
    }
}

/// Most keys one workspace may hold.
const MAX_KEYS: usize = 20;

pub async fn add_key(
    State(s): State<AppStateRef>,
    signed: Signed,
    Path(ws): Path<Uuid>,
    Json(body): Json<NewKey>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let w = workspaces::access(&s, &signed, ws, Role::Admin).await?;
    let provider = ProviderId::parse(&body.provider)
        .filter(|p| !p.is_local())
        .ok_or_else(|| ApiError::BadRequest("Pick a provider.".into()))?;
    let secret = body.key.trim();
    if secret.len() < 8 || secret.len() > 400 || !secret.chars().all(|c| c.is_ascii_graphic()) {
        return Err(ApiError::BadRequest("That doesn't look like an API key.".into()));
    }
    let label: String = body.label.trim().chars().take(60).collect();
    let base_url = match (provider, body.base_url.as_deref().map(str::trim)) {
        (ProviderId::OpenaiCompatible, Some(u)) if !u.is_empty() => {
            let client = s.ai.client.as_ref().ok_or(ApiError::Internal)?;
            Some(
                check_base_url(client, u)
                    .map_err(ApiError::BadRequest)?
                    .to_string(),
            )
        }
        (ProviderId::OpenaiCompatible, _) => {
            return Err(ApiError::BadRequest("Add the provider's base URL.".into()));
        }
        _ => None,
    };
    let cap = match body.monthly_cap_usd {
        Some(usd) if usd.is_finite() && (0.0..=1_000_000.0).contains(&usd) => {
            Some((usd * 1_000_000.0).round() as i64)
        }
        Some(_) => {
            return Err(ApiError::BadRequest(
                "Set a cap between $0 and $1,000,000.".into(),
            ));
        }
        None => None,
    };
    let id = Uuid::now_v7();
    let ws_s = ws.to_string();
    let last4: String = secret
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let mut tx = db::tenant(&s.pools.app, &w.scope()).await?;
    if db::ai::keys(&mut tx, ws).await?.len() >= MAX_KEYS {
        return Err(ApiError::BadRequest(
            "This workspace has the most keys it can hold.".into(),
        ));
    }
    let wrapped = match db::ai::dek(&mut tx, ws).await? {
        Some(w) => w,
        None => {
            let fresh = Envelope::new_data_key(&s.sealer, &ws_s).map_err(|_| ApiError::Internal)?;
            db::ai::insert_dek(&mut tx, ws, &fresh).await?
        }
    };
    let sealed = Envelope::seal(&s.sealer, &ws_s, &wrapped, &id.to_string(), secret.as_bytes())
        .map_err(|_| ApiError::Internal)?;
    db::ai::insert_key(
        &mut tx,
        db::ai::NewKey {
            id,
            workspace_id: ws,
            provider: provider.as_str(),
            label: &label,
            base_url: base_url.as_deref(),
            sealed: &sealed,
            last4: &last4,
            monthly_cap_micros: cap,
            created_by: w.user_id,
        },
    )
    .await?;
    let key = db::ai::key(&mut tx, ws, id).await?.ok_or(ApiError::Internal)?;
    tx.commit().await?;
    workspaces::audit(
        &s,
        &w,
        "ai.key_added",
        provider.as_str(),
        json!({"key_id": id, "last4": last4}),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(key_json(&key, 0))))
}

pub async fn delete_key(
    State(s): State<AppStateRef>,
    signed: Signed,
    Path((ws, id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let w = workspaces::access(&s, &signed, ws, Role::Admin).await?;
    let mut tx = db::tenant(&s.pools.app, &w.scope()).await?;
    let gone = db::ai::delete_key(&mut tx, ws, id).await?;
    tx.commit().await?;
    if !gone {
        return Err(ApiError::NotFound);
    }
    workspaces::audit(&s, &w, "ai.key_removed", "", json!({"key_id": id})).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// "Test connection": lists the key's models.
pub async fn test_key(
    State(s): State<AppStateRef>,
    signed: Signed,
    Path((ws, id)): Path<(Uuid, Uuid)>,
) -> Result<Json<Value>, ApiError> {
    let w = workspaces::access(&s, &signed, ws, Role::Admin).await?;
    if !s.limits.ask.allow(&format!("test:{}", signed.user_id())) {
        return Err(ApiError::TooMany(limits::SLOW_DOWN.into()));
    }
    let id_s = id.to_string();
    let key = key_material(&s, &w)
        .await?
        .into_iter()
        .find(|k| k.id == id_s)
        .ok_or(ApiError::NotFound)?;
    let provider = s.ai.provider(&key).ok_or(ApiError::Internal)?;
    match provider.list_models().await {
        Ok(models) => Ok(Json(json!({
            "ok": true,
            "models": models.iter().take(500).map(|m| json!({"id": m.id, "name": m.name})).collect::<Vec<_>>(),
        }))),
        Err(e) => Ok(Json(json!({"ok": false, "error": e.to_string()}))),
    }
}
