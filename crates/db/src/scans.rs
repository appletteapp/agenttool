//! Scans as the API sees them.
//!
//! Intake runs on the system pool: the shared per-host and per-IP limits must
//! count every scan, whoever owns it (docs/PLAN.md section 10 revisions).
//! Everything else runs in a tenant transaction (`crate::tenant`) and still
//! names the scan's owner in SQL; row-level security is the second layer.

use serde::Serialize;
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

/// Limits from docs/SPEC.md "Guest mode", docs/THREAT_MODEL.md and docs/PLANS.md.
pub const GUEST_SCANS_PER_DAY: i64 = 3;
pub const UNVERIFIED_SCANS_PER_HOST_PER_DAY: i64 = 20;
pub const CONCURRENT_SCANS_PER_HOST: i64 = 3;
pub const FREE_SCANS_PER_MONTH: i64 = 15;
/// History kept on Free (docs/PLANS.md).
pub const FREE_HISTORY_DAYS: i64 = 30;

#[derive(Debug, Clone, Copy)]
pub enum Owner {
    Guest(Uuid),
    Workspace { id: Uuid, user: Uuid },
}

pub struct NewScan<'a> {
    pub owner: Owner,
    pub ip_prefix: &'a str,
    pub target_url: &'a str,
    pub target_host: &'a str,
    pub preset_id: &'a str,
    /// The workspace has verified this host (checked again by the worker).
    pub verified: bool,
    pub expires_at: OffsetDateTime,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("You've used today's 3 free scans. Create a free account for more, or come back tomorrow.")]
    GuestDaily,
    #[error(
        "This network has used today's 3 free guest scans. Create a free account for more, or come back tomorrow."
    )]
    IpDaily,
    #[error("This workspace has used this month's 15 scans on the Free plan.")]
    WorkspaceMonthly,
    #[error(
        "This site has been scanned too often today by unverified users. Verify ownership to scan it again."
    )]
    HostDaily,
    #[error("This site already has 3 scans running. Try again in a few minutes.")]
    HostBusy,
}

#[derive(Debug, thiserror::Error)]
pub enum CreateError {
    #[error(transparent)]
    Refused(#[from] Refused),
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

/// Checks every quota and enqueues the scan. Call inside a transaction on the
/// system pool. Advisory locks on the owner, the IP prefix and the host, in a
/// fixed order, make the counts race-free without deadlocks.
pub async fn create(c: &mut PgConnection, s: NewScan<'_>) -> Result<Uuid, CreateError> {
    let owner_key = match s.owner {
        Owner::Guest(g) => format!("guest:{g}"),
        Owner::Workspace { id, .. } => format!("ws:{id}"),
    };
    for key in [
        owner_key,
        format!("ip:{}", s.ip_prefix),
        format!("host:{}", s.target_host),
    ] {
        sqlx::query!("select pg_advisory_xact_lock(hashtextextended($1, 0))", key)
            .execute(&mut *c)
            .await?;
    }
    let (guest, ws) = match s.owner {
        Owner::Guest(g) => (Some(g), None),
        Owner::Workspace { id, .. } => (None, Some(id)),
    };
    let n = sqlx::query!(
        r#"select
            count(*) filter (where guest_session_id = $1 and created_at > now() - interval '24 hours') as "guest!",
            count(*) filter (where ip_prefix = $2 and guest_session_id is not null
                             and created_at > now() - interval '24 hours') as "ip!",
            count(*) filter (where workspace_id = $4 and created_at >= date_trunc('month', now())) as "ws_month!",
            count(*) filter (where target_host = $3 and not verified
                             and created_at > now() - interval '24 hours') as "host_day!",
            count(*) filter (where target_host = $3 and status in ('queued', 'running')) as "host_running!"
           from scans
           where guest_session_id = $1 or ip_prefix = $2 or target_host = $3 or workspace_id = $4"#,
        guest,
        s.ip_prefix,
        s.target_host,
        ws
    )
    .fetch_one(&mut *c)
    .await?;
    if guest.is_some() {
        if n.guest >= GUEST_SCANS_PER_DAY {
            return Err(Refused::GuestDaily.into());
        }
        if n.ip >= GUEST_SCANS_PER_DAY {
            return Err(Refused::IpDaily.into());
        }
    }
    if ws.is_some() && n.ws_month >= FREE_SCANS_PER_MONTH {
        return Err(Refused::WorkspaceMonthly.into());
    }
    if !s.verified && n.host_day >= UNVERIFIED_SCANS_PER_HOST_PER_DAY {
        return Err(Refused::HostDaily.into());
    }
    if n.host_running >= CONCURRENT_SCANS_PER_HOST {
        return Err(Refused::HostBusy.into());
    }

    let id = Uuid::now_v7();
    let created_by = match s.owner {
        Owner::Workspace { user, .. } => Some(user),
        Owner::Guest(_) => None,
    };
    sqlx::query!(
        "insert into scans (id, guest_session_id, workspace_id, created_by, ip_prefix, target_url, target_host,
                            preset_id, verified, expires_at)
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        id,
        guest,
        ws,
        created_by,
        s.ip_prefix,
        s.target_url,
        s.target_host,
        s.preset_id,
        s.verified,
        s.expires_at
    )
    .execute(&mut *c)
    .await?;
    sqlx::query!("insert into jobs (scan_id) values ($1)", id)
        .execute(&mut *c)
        .await?;
    sqlx::query!(
        r#"insert into scan_events (scan_id, kind, data) values ($1, 'stage', '{"stage":"intake","state":"done"}')"#,
        id
    )
    .execute(&mut *c)
    .await?;
    Ok(id)
}

/// Who holds an existing scan: a guest session or a workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder {
    Guest(Uuid),
    Workspace(Uuid),
}

/// Who holds a scan. System pool: used only to decide how to authorise.
pub async fn holder(c: &mut PgConnection, id: Uuid) -> Result<Option<Holder>, sqlx::Error> {
    let row = sqlx::query!(
        "select workspace_id, guest_session_id from scans where id = $1 and expires_at > now()",
        id
    )
    .fetch_optional(c)
    .await?;
    Ok(row.and_then(|r| match (r.workspace_id, r.guest_session_id) {
        (Some(ws), _) => Some(Holder::Workspace(ws)),
        (None, Some(g)) => Some(Holder::Guest(g)),
        _ => None,
    }))
}

#[derive(Debug, Serialize)]
pub struct Scan {
    pub id: Uuid,
    pub workspace_id: Option<Uuid>,
    pub target_url: String,
    pub target_host: String,
    pub preset_id: String,
    pub verified: bool,
    pub status: String,
    pub error: Option<String>,
    pub downgraded_reason: Option<String>,
    pub ai_status: String,
    pub ai_tokens: i64,
    pub ai_cost_micros: Option<i64>,
    pub ai_bridge_model: Option<String>,
    pub score: Option<i16>,
    pub grade: Option<String>,
    pub summary: Option<String>,
    pub requests_made: i32,
    pub stack: Option<serde_json::Value>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// Tenant transaction. `holder` must be the one the caller was authorised for.
pub async fn get(c: &mut PgConnection, id: Uuid, holder: Holder) -> Result<Option<Scan>, sqlx::Error> {
    let (guest, ws) = holder_ids(holder);
    sqlx::query_as!(
        Scan,
        "select id, workspace_id, target_url, target_host, preset_id, verified, status, error, downgraded_reason,
                ai_status, ai_tokens, ai_cost_micros, ai_bridge_model, score, grade,
                summary, requests_made, stack, created_at, started_at, finished_at, expires_at
         from scans where id = $1 and expires_at > now()
           and (guest_session_id = $2 or workspace_id = $3)",
        id,
        guest,
        ws
    )
    .fetch_optional(c)
    .await
}

fn holder_ids(h: Holder) -> (Option<Uuid>, Option<Uuid>) {
    match h {
        Holder::Guest(g) => (Some(g), None),
        Holder::Workspace(w) => (None, Some(w)),
    }
}

#[derive(Debug, Serialize)]
pub struct ScanRow {
    pub id: Uuid,
    pub target_url: String,
    pub preset_id: String,
    pub verified: bool,
    pub status: String,
    pub grade: Option<String>,
    pub score: Option<i16>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Tenant transaction scoped to `workspace_id`.
pub async fn list(c: &mut PgConnection, workspace_id: Uuid, limit: i64) -> Result<Vec<ScanRow>, sqlx::Error> {
    sqlx::query_as!(
        ScanRow,
        "select id, target_url, preset_id, verified, status, grade, score, created_at from scans
         where workspace_id = $1 and expires_at > now() order by created_at desc limit $2",
        workspace_id,
        limit
    )
    .fetch_all(c)
    .await
}

#[derive(Debug, Serialize)]
pub struct Finding {
    pub id: Uuid,
    pub check_id: String,
    pub family: String,
    pub title: String,
    pub severity: String,
    pub confidence: String,
    pub cwe: Option<i32>,
    pub owasp: Option<String>,
    pub location: String,
    pub evidence: String,
    pub impact: String,
    pub fix: String,
    pub status: String,
    /// Stable id the AI outputs refer to (triage, attack paths, Ask).
    pub dedupe_key: String,
}

/// Tenant transaction; the caller has already loaded the scan through `get`.
pub async fn findings(c: &mut PgConnection, scan_id: Uuid) -> Result<Vec<Finding>, sqlx::Error> {
    sqlx::query_as!(
        Finding,
        "select id, check_id, family, title, severity, confidence, cwe, owasp, location, evidence, impact, fix, status,
                dedupe_key
         from findings where scan_id = $1
         order by array_position(array['critical','high','medium','low','info'], severity), created_at",
        scan_id
    )
    .fetch_all(c)
    .await
}

/// Tenant transaction. False when the scan isn't the holder's or has finished.
pub async fn cancel(c: &mut PgConnection, id: Uuid, holder: Holder) -> Result<bool, sqlx::Error> {
    let (guest, ws) = holder_ids(holder);
    let done = sqlx::query!(
        "update scans set status = 'cancelled', finished_at = now()
         where id = $1 and (guest_session_id = $2 or workspace_id = $3) and status in ('queued', 'running')",
        id,
        guest,
        ws
    )
    .execute(&mut *c)
    .await?
    .rows_affected()
        == 1;
    if done {
        sqlx::query!(
            r#"insert into scan_events (scan_id, kind, data) values ($1, 'cancelled', '{"kind":"cancelled"}')"#,
            id
        )
        .execute(&mut *c)
        .await?;
    }
    Ok(done)
}

pub struct Event {
    pub id: i64,
    pub data: serde_json::Value,
}

/// Tenant transaction; the caller has already loaded the scan through `get`.
pub async fn events_after(
    c: &mut PgConnection,
    scan_id: Uuid,
    after: i64,
) -> Result<Vec<Event>, sqlx::Error> {
    sqlx::query_as!(
        Event,
        "select id, data from scan_events where scan_id = $1 and id > $2 order by id limit 200",
        scan_id,
        after
    )
    .fetch_all(c)
    .await
}

pub async fn status(c: &mut PgConnection, scan_id: Uuid) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar!("select status from scans where id = $1", scan_id)
        .fetch_optional(c)
        .await
}

/// Moves a guest session's scans into a workspace and closes the session, in
/// the caller's system-pool transaction. Returns how many scans moved.
pub async fn claim_guest(
    c: &mut PgConnection,
    guest_id: Uuid,
    workspace_id: Uuid,
    user_id: Uuid,
) -> Result<u64, sqlx::Error> {
    let n = sqlx::query!(
        "update scans set workspace_id = $2, guest_session_id = null, created_by = $3,
                          expires_at = greatest(expires_at, now() + make_interval(days => $4))
         where guest_session_id = $1",
        guest_id,
        workspace_id,
        user_id,
        FREE_HISTORY_DAYS as i32
    )
    .execute(&mut *c)
    .await?
    .rows_affected();
    sqlx::query!("delete from guest_sessions where id = $1", guest_id)
        .execute(&mut *c)
        .await?;
    Ok(n)
}
