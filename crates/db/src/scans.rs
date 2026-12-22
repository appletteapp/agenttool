//! Scans as the API sees them. Every read is scoped to its owner in SQL.

use serde::Serialize;
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

/// Limits from docs/SPEC.md "Guest mode" and docs/THREAT_MODEL.md.
pub const GUEST_SCANS_PER_DAY: i64 = 3;
pub const UNVERIFIED_SCANS_PER_HOST_PER_DAY: i64 = 20;
pub const CONCURRENT_SCANS_PER_HOST: i64 = 3;

pub struct NewScan<'a> {
    pub guest_id: Uuid,
    pub ip_prefix: &'a str,
    pub target_url: &'a str,
    pub target_host: &'a str,
    pub preset_id: &'a str,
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

/// Checks every quota and enqueues the scan in one transaction. Advisory locks
/// on the guest, the IP prefix and the host make the counts race-free.
pub async fn create_guest_scan(pool: &PgPool, s: NewScan<'_>) -> Result<Uuid, CreateError> {
    let mut tx = pool.begin().await?;
    // Fixed order (guest, ip, host) so concurrent intakes can't deadlock.
    for key in [
        format!("guest:{}", s.guest_id),
        format!("ip:{}", s.ip_prefix),
        format!("host:{}", s.target_host),
    ] {
        sqlx::query!("select pg_advisory_xact_lock(hashtextextended($1, 0))", key)
            .execute(&mut *tx)
            .await?;
    }
    let c = sqlx::query!(
        r#"select
            count(*) filter (where guest_session_id = $1 and created_at > now() - interval '24 hours') as "guest!",
            count(*) filter (where ip_prefix = $2 and guest_session_id is not null
                             and created_at > now() - interval '24 hours') as "ip!",
            count(*) filter (where target_host = $3 and not verified
                             and created_at > now() - interval '24 hours') as "host_day!",
            count(*) filter (where target_host = $3 and status in ('queued', 'running')) as "host_running!"
           from scans
           where guest_session_id = $1 or ip_prefix = $2 or target_host = $3"#,
        s.guest_id,
        s.ip_prefix,
        s.target_host
    )
    .fetch_one(&mut *tx)
    .await?;
    if c.guest >= GUEST_SCANS_PER_DAY {
        return Err(Refused::GuestDaily.into());
    }
    if c.ip >= GUEST_SCANS_PER_DAY {
        return Err(Refused::IpDaily.into());
    }
    if c.host_day >= UNVERIFIED_SCANS_PER_HOST_PER_DAY {
        return Err(Refused::HostDaily.into());
    }
    if c.host_running >= CONCURRENT_SCANS_PER_HOST {
        return Err(Refused::HostBusy.into());
    }

    let id = Uuid::now_v7();
    sqlx::query!(
        "insert into scans (id, guest_session_id, ip_prefix, target_url, target_host, preset_id, expires_at)
         values ($1, $2, $3, $4, $5, $6, $7)",
        id,
        s.guest_id,
        s.ip_prefix,
        s.target_url,
        s.target_host,
        s.preset_id,
        s.expires_at
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query!("insert into jobs (scan_id) values ($1)", id)
        .execute(&mut *tx)
        .await?;
    sqlx::query!(
        r#"insert into scan_events (scan_id, kind, data) values ($1, 'stage', '{"stage":"intake","state":"done"}')"#,
        id
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(id)
}

#[derive(Debug, Serialize)]
pub struct Scan {
    pub id: Uuid,
    pub target_url: String,
    pub preset_id: String,
    pub verified: bool,
    pub status: String,
    pub error: Option<String>,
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

pub async fn get_for_guest(pool: &PgPool, id: Uuid, guest_id: Uuid) -> Result<Option<Scan>, sqlx::Error> {
    sqlx::query_as!(
        Scan,
        "select id, target_url, preset_id, verified, status, error, score, grade, summary, requests_made, stack,
                created_at, started_at, finished_at, expires_at
         from scans where id = $1 and guest_session_id = $2 and expires_at > now()",
        id,
        guest_id
    )
    .fetch_optional(pool)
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
}

/// Caller must already have authorised access to `scan_id`.
pub async fn findings(pool: &PgPool, scan_id: Uuid) -> Result<Vec<Finding>, sqlx::Error> {
    sqlx::query_as!(
        Finding,
        "select id, check_id, family, title, severity, confidence, cwe, owasp, location, evidence, impact, fix, status
         from findings where scan_id = $1
         order by array_position(array['critical','high','medium','low','info'], severity), created_at",
        scan_id
    )
    .fetch_all(pool)
    .await
}

/// Returns false when the scan isn't this guest's or has already finished.
pub async fn cancel_for_guest(pool: &PgPool, id: Uuid, guest_id: Uuid) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let done = sqlx::query!(
        "update scans set status = 'cancelled', finished_at = now()
         where id = $1 and guest_session_id = $2 and status in ('queued', 'running')",
        id,
        guest_id
    )
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    if done {
        sqlx::query!(
            r#"insert into scan_events (scan_id, kind, data) values ($1, 'cancelled', '{"kind":"cancelled"}')"#,
            id
        )
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(done)
}

pub struct Event {
    pub id: i64,
    pub data: serde_json::Value,
}

/// Caller must already have authorised access to `scan_id`.
pub async fn events_after(pool: &PgPool, scan_id: Uuid, after: i64) -> Result<Vec<Event>, sqlx::Error> {
    sqlx::query_as!(
        Event,
        "select id, data from scan_events where scan_id = $1 and id > $2 order by id limit 200",
        scan_id,
        after
    )
    .fetch_all(pool)
    .await
}

pub async fn status(pool: &PgPool, scan_id: Uuid) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar!("select status from scans where id = $1", scan_id)
        .fetch_optional(pool)
        .await
}
