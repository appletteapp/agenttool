//! AI keys, settings, outputs, usage and bridge requests (docs/AI.md).
//! Functions take a connection: the API calls them inside `tenant`
//! (row-level security applies), the worker on the system pool.

use serde_json::Value;
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

// Keys ------------------------------------------------------------------------

/// The workspace's sealed data key, if it has one.
pub async fn dek(c: &mut PgConnection, ws: Uuid) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar!("select wrapped from workspace_keys where workspace_id = $1", ws)
        .fetch_optional(c)
        .await
}

/// Stores `wrapped` unless another request got there first; returns the one stored.
pub async fn insert_dek(c: &mut PgConnection, ws: Uuid, wrapped: &[u8]) -> Result<Vec<u8>, sqlx::Error> {
    sqlx::query!(
        "insert into workspace_keys (workspace_id, wrapped) values ($1, $2) on conflict (workspace_id) do nothing",
        ws,
        wrapped
    )
    .execute(&mut *c)
    .await?;
    sqlx::query_scalar!("select wrapped from workspace_keys where workspace_id = $1", ws)
        .fetch_one(c)
        .await
}

pub struct Key {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub provider: String,
    pub label: String,
    pub base_url: Option<String>,
    pub sealed: Vec<u8>,
    pub last4: String,
    pub monthly_cap_micros: Option<i64>,
    pub created_at: OffsetDateTime,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Key({}, {}, …{})", self.id, self.provider, self.last4)
    }
}

pub struct NewKey<'a> {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub provider: &'a str,
    pub label: &'a str,
    pub base_url: Option<&'a str>,
    pub sealed: &'a [u8],
    pub last4: &'a str,
    pub monthly_cap_micros: Option<i64>,
    pub created_by: Uuid,
}

pub async fn insert_key(c: &mut PgConnection, k: NewKey<'_>) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "insert into ai_keys (id, workspace_id, provider, label, base_url, sealed, last4, monthly_cap_micros, created_by)
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        k.id,
        k.workspace_id,
        k.provider,
        k.label,
        k.base_url,
        k.sealed,
        k.last4,
        k.monthly_cap_micros,
        k.created_by
    )
    .execute(c)
    .await?;
    Ok(())
}

pub async fn keys(c: &mut PgConnection, ws: Uuid) -> Result<Vec<Key>, sqlx::Error> {
    sqlx::query_as!(
        Key,
        "select id, workspace_id, provider, label, base_url, sealed, last4, monthly_cap_micros, created_at
         from ai_keys where workspace_id = $1 order by created_at",
        ws
    )
    .fetch_all(c)
    .await
}

pub async fn key(c: &mut PgConnection, ws: Uuid, id: Uuid) -> Result<Option<Key>, sqlx::Error> {
    sqlx::query_as!(
        Key,
        "select id, workspace_id, provider, label, base_url, sealed, last4, monthly_cap_micros, created_at
         from ai_keys where workspace_id = $1 and id = $2",
        ws,
        id
    )
    .fetch_optional(c)
    .await
}

pub async fn set_cap(
    c: &mut PgConnection,
    ws: Uuid,
    id: Uuid,
    cap: Option<i64>,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query!(
        "update ai_keys set monthly_cap_micros = $3 where workspace_id = $1 and id = $2",
        ws,
        id,
        cap
    )
    .execute(c)
    .await?
    .rows_affected()
        == 1)
}

pub async fn delete_key(c: &mut PgConnection, ws: Uuid, id: Uuid) -> Result<bool, sqlx::Error> {
    Ok(
        sqlx::query!("delete from ai_keys where workspace_id = $1 and id = $2", ws, id)
            .execute(c)
            .await?
            .rows_affected()
            == 1,
    )
}

/// Estimated spend on one key this calendar month (UTC), in micro-dollars.
pub async fn month_spend(c: &mut PgConnection, key_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar!(
        r#"select coalesce(sum(cost_micros), 0)::bigint as "spent!" from ai_usage
           where key_id = $1 and created_at >= date_trunc('month', now() at time zone 'utc') at time zone 'utc'"#,
        key_id
    )
    .fetch_one(c)
    .await
}

// Settings --------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Settings {
    pub off_cloud: bool,
    pub routes: Value,
}

pub async fn settings(c: &mut PgConnection, ws: Uuid) -> Result<Settings, sqlx::Error> {
    let row = sqlx::query!(
        "select off_cloud, routes from ai_settings where workspace_id = $1",
        ws
    )
    .fetch_optional(c)
    .await?;
    Ok(match row {
        Some(r) => Settings {
            off_cloud: r.off_cloud,
            routes: r.routes,
        },
        None => Settings {
            off_cloud: false,
            routes: Value::Object(Default::default()),
        },
    })
}

pub async fn put_settings(c: &mut PgConnection, ws: Uuid, s: &Settings) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "insert into ai_settings (workspace_id, off_cloud, routes) values ($1, $2, $3)
         on conflict (workspace_id) do update set off_cloud = $2, routes = $3, updated_at = now()",
        ws,
        s.off_cloud,
        s.routes
    )
    .execute(c)
    .await?;
    Ok(())
}

// The AI pass -----------------------------------------------------------------

pub struct ScanForAi {
    pub workspace_id: Option<Uuid>,
    pub target_host: String,
    pub grade: Option<String>,
    pub score: Option<i16>,
    pub stack: Option<Value>,
    pub bridge_model: Option<String>,
}

pub async fn scan_for_ai(c: &mut PgConnection, scan_id: Uuid) -> Result<Option<ScanForAi>, sqlx::Error> {
    sqlx::query_as!(
        ScanForAi,
        "select workspace_id, target_host, grade, score, stack, ai_bridge_model as bridge_model
         from scans where id = $1 and status = 'done'",
        scan_id
    )
    .fetch_optional(c)
    .await
}

pub struct FindingForAi {
    pub dedupe_key: String,
    pub check_id: String,
    pub title: String,
    pub severity: String,
    pub confidence: String,
    pub location: String,
    pub evidence: String,
    pub impact: String,
    pub fix: String,
}

pub async fn findings_for_ai(c: &mut PgConnection, scan_id: Uuid) -> Result<Vec<FindingForAi>, sqlx::Error> {
    // Never the secret fingerprint: an unsalted hash is a guessing oracle.
    sqlx::query_as!(
        FindingForAi,
        "select dedupe_key, check_id, title, severity, confidence, location, evidence, impact, fix
         from findings where scan_id = $1 order by check_id, location",
        scan_id
    )
    .fetch_all(c)
    .await
}

pub struct OutputRow {
    pub task: String,
    pub subject: String,
    pub output: Value,
    pub prompt_version: String,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub source: String,
}

pub async fn store_output(c: &mut PgConnection, scan_id: Uuid, o: &OutputRow) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "insert into ai_outputs (id, scan_id, task, subject, output, prompt_version, provider, model, source)
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         on conflict (scan_id, task, subject) do update
           set output = $5, prompt_version = $6, provider = $7, model = $8, source = $9, created_at = now()",
        Uuid::now_v7(),
        scan_id,
        o.task,
        o.subject,
        o.output,
        o.prompt_version,
        o.provider,
        o.model,
        o.source
    )
    .execute(c)
    .await?;
    Ok(())
}

pub async fn outputs(c: &mut PgConnection, scan_id: Uuid) -> Result<Vec<OutputRow>, sqlx::Error> {
    sqlx::query_as!(
        OutputRow,
        "select task, subject, output, prompt_version, provider, model, source
         from ai_outputs where scan_id = $1 order by task, subject",
        scan_id
    )
    .fetch_all(c)
    .await
}

pub struct UsageRow<'a> {
    pub workspace_id: Option<Uuid>,
    pub scan_id: Option<Uuid>,
    pub key_id: Option<Uuid>,
    pub task: &'a str,
    pub provider: &'a str,
    pub model: &'a str,
    pub source: &'a str,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cost_micros: Option<i64>,
    pub ok: bool,
}

pub async fn record_usage(c: &mut PgConnection, u: UsageRow<'_>) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "insert into ai_usage (workspace_id, scan_id, key_id, task, provider, model, source, input_tokens,
                               output_tokens, cost_micros, ok)
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        u.workspace_id,
        u.scan_id,
        u.key_id,
        u.task,
        u.provider,
        u.model,
        u.source,
        u.input_tokens,
        u.output_tokens,
        u.cost_micros,
        u.ok
    )
    .execute(c)
    .await?;
    Ok(())
}

pub struct UsageSummary {
    pub source: String,
    pub provider: String,
    pub model: String,
    pub calls: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    /// None when any call's cost is unknown.
    pub cost_micros: Option<i64>,
}

/// This month's AI use for a workspace, by model.
pub async fn month_usage(c: &mut PgConnection, ws: Uuid) -> Result<Vec<UsageSummary>, sqlx::Error> {
    sqlx::query_as!(
        UsageSummary,
        r#"select source, provider, model, count(*) as "calls!",
                  sum(input_tokens)::bigint as "input_tokens!", sum(output_tokens)::bigint as "output_tokens!",
                  case when bool_and(cost_micros is not null) then sum(cost_micros)::bigint end as cost_micros
           from ai_usage
           where workspace_id = $1 and created_at >= date_trunc('month', now() at time zone 'utc') at time zone 'utc'
           group by source, provider, model order by source, provider, model"#,
        ws
    )
    .fetch_all(c)
    .await
}

/// Ends the AI job and records the scan's AI totals.
pub async fn finish(
    c: &mut PgConnection,
    job_id: i64,
    scan_id: Uuid,
    status: &str,
    tokens: i64,
    cost_micros: Option<i64>,
) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "update scans set ai_status = $2, ai_tokens = ai_tokens + $3,
                ai_cost_micros = case when $4::bigint is null then ai_cost_micros
                                      else coalesce(ai_cost_micros, 0) + $4 end
         where id = $1",
        scan_id,
        status,
        tokens,
        cost_micros
    )
    .execute(&mut *c)
    .await?;
    sqlx::query!(
        "update jobs set status = case when $2 = 'failed' then 'failed' else 'done' end where id = $1",
        job_id,
        status
    )
    .execute(c)
    .await?;
    Ok(())
}

pub async fn set_status(c: &mut PgConnection, scan_id: Uuid, status: &str) -> Result<(), sqlx::Error> {
    sqlx::query!("update scans set ai_status = $2 where id = $1", scan_id, status)
        .execute(c)
        .await?;
    Ok(())
}

/// Queues the AI pass again (system pool: the app role can't write jobs).
/// `bridge_model` routes it to the local Ollama of `requester` (a user or
/// guest session id), who alone may answer its requests. False when one is
/// already queued or running.
pub async fn enqueue(
    c: &mut PgConnection,
    scan_id: Uuid,
    bridge_model: Option<&str>,
    requester: Uuid,
) -> Result<bool, sqlx::Error> {
    let queued = sqlx::query!(
        "insert into jobs (kind, scan_id) values ('ai', $1)
         on conflict (scan_id) where kind = 'ai' and status in ('queued', 'running') do nothing",
        scan_id
    )
    .execute(&mut *c)
    .await?
    .rows_affected()
        == 1;
    if queued {
        sqlx::query!(
            "update scans set ai_status = 'queued', ai_bridge_model = $2, ai_bridge_by = $3 where id = $1",
            scan_id,
            bridge_model,
            requester
        )
        .execute(c)
        .await?;
    }
    Ok(queued)
}

// Ollama browser bridge -----------------------------------------------------------

pub async fn bridge_request(
    c: &mut PgConnection,
    scan_id: Uuid,
    task: &str,
    body: &Value,
) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::now_v7();
    sqlx::query!(
        "insert into ai_requests (id, scan_id, task, body) values ($1, $2, $3, $4)",
        id,
        scan_id,
        task,
        body
    )
    .execute(c)
    .await?;
    Ok(id)
}

/// The tab's reply, once it has answered.
pub async fn bridge_reply(c: &mut PgConnection, id: Uuid) -> Result<Option<Value>, sqlx::Error> {
    Ok(sqlx::query_scalar!(
        "select reply from ai_requests where id = $1 and status = 'done'",
        id
    )
    .fetch_optional(c)
    .await?
    .flatten())
}

pub async fn expire_bridge(c: &mut PgConnection, scan_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "update ai_requests set status = 'expired' where scan_id = $1 and status = 'pending'",
        scan_id
    )
    .execute(c)
    .await?;
    Ok(())
}

pub struct Pending {
    pub id: Uuid,
    pub task: String,
    pub body: Value,
}

/// Requests waiting for `requester`'s local model; empty for anyone else.
pub async fn pending_bridge(
    c: &mut PgConnection,
    scan_id: Uuid,
    requester: Uuid,
) -> Result<Vec<Pending>, sqlx::Error> {
    sqlx::query_as!(
        Pending,
        "select r.id, r.task, r.body from ai_requests r join scans s on s.id = r.scan_id
         where r.scan_id = $1 and r.status = 'pending' and s.ai_bridge_by = $2
         order by r.created_at limit 20",
        scan_id,
        requester
    )
    .fetch_all(c)
    .await
}

/// Stores the tab's reply. Single use, and only from the person who asked
/// for the local run: false otherwise.
pub async fn answer_bridge(
    c: &mut PgConnection,
    scan_id: Uuid,
    id: Uuid,
    requester: Uuid,
    reply: &Value,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query!(
        "update ai_requests r set status = 'done', reply = $3, answered_at = now()
         from scans s
         where r.id = $2 and r.scan_id = $1 and r.status = 'pending'
           and s.id = r.scan_id and s.ai_bridge_by = $4",
        scan_id,
        id,
        reply,
        requester
    )
    .execute(c)
    .await?
    .rows_affected()
        == 1)
}

// Usage, caps and budgets -----------------------------------------------------------

/// Records every call and enforces spending limits, on the system pool, for
/// the worker's AI pass and the API's Ask.
///
/// Before each call it reserves the call's worst-case cost in `ai_usage`
/// under a per-key (or per-workspace, for platform AI) advisory lock, so
/// parallel calls can't all pass the same check; afterwards the reservation
/// becomes the real numbers. A call whose future is dropped leaves its
/// reservation, which still counts. Database errors refuse the call.
pub struct UsageHooks {
    pool: sqlx::PgPool,
    workspace_id: Option<Uuid>,
    scan_id: Option<Uuid>,
    /// Platform AI tokens a workspace may use per calendar month.
    platform_monthly_tokens: i64,
    reservations: std::sync::Mutex<std::collections::HashMap<String, Vec<i64>>>,
    totals: std::sync::Mutex<(i64, Option<i64>)>,
}

impl UsageHooks {
    pub fn new(
        pool: sqlx::PgPool,
        workspace_id: Option<Uuid>,
        scan_id: Option<Uuid>,
        platform_monthly_tokens: i64,
    ) -> Self {
        Self {
            pool,
            workspace_id,
            scan_id,
            platform_monthly_tokens,
            reservations: Default::default(),
            totals: std::sync::Mutex::new((0, Some(0))),
        }
    }

    /// Tokens used and estimated cost (None when any call's price is unknown).
    pub fn totals(&self) -> (i64, Option<i64>) {
        self.totals.lock().map(|t| *t).unwrap_or((0, None))
    }

    fn slot(route: &ai::Route) -> Option<String> {
        match (route.source, &route.key_id) {
            (ai::Source::Byok, Some(k)) => Some(format!("key:{k}")),
            (ai::Source::Platform, _) => Some("platform".into()),
            _ => None,
        }
    }

    async fn reserve(&self, route: &ai::Route, req: &ai::CompletionRequest) -> Result<Option<i64>, String> {
        let db = |e: sqlx::Error| format!("usage check failed: {e}");
        let Some(slot) = Self::slot(route) else {
            return Ok(None); // local models: nothing to cap
        };
        let mut tx = self.pool.begin().await.map_err(db)?;
        sqlx::query!(
            "select pg_advisory_xact_lock(hashtext($1)::bigint)",
            format!(
                "ai-usage:{slot}:{}",
                self.workspace_id.map(|w| w.to_string()).unwrap_or_default()
            )
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        let provider = route.provider.id();
        let estimate = ai::prices::estimate_micros(provider, req);
        let est_tokens = i64::try_from(ai::engine::estimate_tokens(req)).unwrap_or(i64::MAX);
        let mut key_id = None;
        match route.source {
            ai::Source::Byok => {
                let id = route
                    .key_id
                    .as_deref()
                    .and_then(|k| Uuid::parse_str(k).ok())
                    .ok_or("unknown key")?;
                let ws = self.workspace_id.ok_or("no workspace")?;
                let k = key(&mut tx, ws, id)
                    .await
                    .map_err(db)?
                    .ok_or("the key was removed")?;
                if let Some(cap) = k.monthly_cap_micros {
                    // A cap can only hold if we know what the model costs.
                    let est =
                        estimate.ok_or("this key has a spending cap and this model's price isn't known")?;
                    let spent = month_spend(&mut tx, id).await.map_err(db)?;
                    if spent.saturating_add(est) > cap {
                        return Err("this key reached its monthly spending cap".into());
                    }
                }
                key_id = Some(id);
            }
            ai::Source::Platform => {
                let ws = self.workspace_id.ok_or("platform AI is for workspaces")?;
                let used = sqlx::query_scalar!(
                    r#"select coalesce(sum(input_tokens + output_tokens), 0)::bigint as "used!" from ai_usage
                       where workspace_id = $1 and source = 'platform'
                         and created_at >= date_trunc('month', now() at time zone 'utc') at time zone 'utc'"#,
                    ws
                )
                .fetch_one(&mut *tx)
                .await
                .map_err(db)?;
                if used.saturating_add(est_tokens) > self.platform_monthly_tokens {
                    return Err("this workspace used its AI allowance for the month".into());
                }
            }
            _ => {}
        }
        let id = sqlx::query_scalar!(
            "insert into ai_usage (workspace_id, scan_id, key_id, task, provider, model, source, input_tokens,
                                   output_tokens, cost_micros, ok, pending)
             values ($1, $2, $3, $4, $5, $6, $7, $8, 0, $9, false, true) returning id",
            self.workspace_id,
            self.scan_id,
            key_id,
            req.schema_name,
            provider.as_str(),
            req.model,
            route.source.as_str(),
            est_tokens,
            estimate
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        if let Ok(mut r) = self.reservations.lock() {
            r.entry(slot).or_default().push(id);
        }
        Ok(Some(id))
    }
}

#[async_trait::async_trait]
impl ai::engine::Hooks for UsageHooks {
    async fn before_call(&self, route: &ai::Route, req: &ai::CompletionRequest) -> Result<(), String> {
        self.reserve(route, req).await.map(|_| ())
    }

    async fn record(&self, call: ai::engine::CallRecord) {
        let cost = ai::prices::cost_micros(call.provider, &call.model, call.usage);
        let input = i64::try_from(call.usage.input_tokens).unwrap_or(i64::MAX);
        let output = i64::try_from(call.usage.output_tokens).unwrap_or(i64::MAX);
        if let Ok(mut t) = self.totals.lock() {
            t.0 = t.0.saturating_add(input).saturating_add(output);
            t.1 = match (t.1, cost) {
                (Some(a), Some(b)) => Some(a.saturating_add(b)),
                _ => None,
            };
        }
        let route_slot = match (call.source, &call.key_id) {
            (ai::Source::Byok, Some(k)) => Some(format!("key:{k}")),
            (ai::Source::Platform, _) => Some("platform".into()),
            _ => None,
        };
        let reserved = route_slot.and_then(|s| self.reservations.lock().ok()?.get_mut(&s)?.pop());
        let Ok(mut c) = self.pool.acquire().await else {
            return;
        };
        let r = match reserved {
            Some(id) => sqlx::query!(
                "update ai_usage set input_tokens = $2, output_tokens = $3, cost_micros = $4, ok = $5, pending = false
                 where id = $1",
                id,
                input,
                output,
                cost,
                call.ok
            )
            .execute(&mut *c)
            .await
            .map(|_| ()),
            None => record_usage(
                &mut c,
                UsageRow {
                    workspace_id: self.workspace_id,
                    scan_id: self.scan_id,
                    key_id: call.key_id.as_deref().and_then(|k| Uuid::parse_str(k).ok()),
                    task: call.task.as_str(),
                    provider: call.provider.as_str(),
                    model: &call.model,
                    source: call.source.as_str(),
                    input_tokens: input,
                    output_tokens: output,
                    cost_micros: cost,
                    ok: call.ok,
                },
            )
            .await,
        };
        if let Err(e) = r {
            tracing::warn!(error = %e, "could not record AI usage");
        }
    }
}
