//! Domains a workspace has added and verified (docs/SPEC.md "Domain verification").

use serde::Serialize;
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

/// Verified domains per workspace on Free (docs/PLANS.md).
pub const FREE_VERIFIED_DOMAINS: i64 = 1;

#[derive(Debug, Clone, Serialize)]
pub struct Domain {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub host: String,
    pub method: String,
    /// Public by design: the owner publishes it on their site.
    pub token: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub verified_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_checked_at: Option<OffsetDateTime>,
    pub last_error: Option<String>,
}

/// Tenant transaction scoped to `workspace_id`.
pub async fn add(
    c: &mut PgConnection,
    workspace_id: Uuid,
    host: &str,
    method: &str,
    token: &str,
) -> Result<Option<Domain>, sqlx::Error> {
    let id = Uuid::now_v7();
    let inserted = sqlx::query!(
        "insert into domains (id, workspace_id, host, method, token) values ($1, $2, $3, $4, $5)
         on conflict (workspace_id, host) do nothing",
        id,
        workspace_id,
        host,
        method,
        token
    )
    .execute(&mut *c)
    .await?
    .rows_affected();
    if inserted == 0 {
        return Ok(None);
    }
    get(c, workspace_id, id).await
}

/// Tenant transaction scoped to `workspace_id`.
pub async fn get(c: &mut PgConnection, workspace_id: Uuid, id: Uuid) -> Result<Option<Domain>, sqlx::Error> {
    sqlx::query_as!(
        Domain,
        "select id, workspace_id, host, method, token, verified_at, last_checked_at, last_error
         from domains where id = $1 and workspace_id = $2",
        id,
        workspace_id
    )
    .fetch_optional(c)
    .await
}

/// Tenant transaction scoped to `workspace_id`.
pub async fn list(c: &mut PgConnection, workspace_id: Uuid) -> Result<Vec<Domain>, sqlx::Error> {
    sqlx::query_as!(
        Domain,
        "select id, workspace_id, host, method, token, verified_at, last_checked_at, last_error
         from domains where workspace_id = $1 order by created_at",
        workspace_id
    )
    .fetch_all(c)
    .await
}

/// Tenant transaction scoped to `workspace_id`.
pub async fn delete(c: &mut PgConnection, workspace_id: Uuid, id: Uuid) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query!(
        "delete from domains where id = $1 and workspace_id = $2",
        id,
        workspace_id
    )
    .execute(c)
    .await?
    .rows_affected()
        == 1)
}

/// Tenant transaction scoped to `workspace_id`.
pub async fn verified_count(c: &mut PgConnection, workspace_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar!(
        r#"select count(*) as "n!" from domains where workspace_id = $1 and verified_at is not null"#,
        workspace_id
    )
    .fetch_one(c)
    .await
}

/// Queues a check by the worker unless one is already waiting or running
/// (a unique index enforces that) or one ran in the last minute. Tenant
/// transactions can't see jobs, so: system pool, with the workspace named in
/// SQL. Returns false when refused.
pub async fn enqueue_check(c: &mut PgConnection, workspace_id: Uuid, id: Uuid) -> Result<bool, sqlx::Error> {
    let n = sqlx::query!(
        "insert into jobs (kind, domain_id)
         select 'verify', d.id from domains d
         where d.id = $1 and d.workspace_id = $2
           and not exists (select 1 from jobs j where j.domain_id = d.id and j.run_after > now() - interval '1 minute')
         on conflict (domain_id) where status in ('queued', 'running') do nothing",
        id,
        workspace_id
    )
    .execute(c)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// The verified domain of `workspace_id` that covers `host`: the exact host,
/// or a parent verified by DNS TXT (only TXT covers subdomains). System pool,
/// at intake and in the worker, with the workspace named in SQL.
pub async fn covering(
    c: &mut PgConnection,
    workspace_id: Uuid,
    host: &str,
) -> Result<Option<Domain>, sqlx::Error> {
    sqlx::query_as!(
        Domain,
        "select id, workspace_id, host, method, token, verified_at, last_checked_at, last_error
         from domains
         where workspace_id = $1 and verified_at is not null
           and (host = $2 or (method = 'dns' and right($2, length(host) + 1) = '.' || host))
         order by length(host) desc limit 1",
        workspace_id,
        host
    )
    .fetch_optional(c)
    .await
}

/// Worker, system pool.
pub async fn by_id(c: &mut PgConnection, id: Uuid) -> Result<Option<Domain>, sqlx::Error> {
    sqlx::query_as!(
        Domain,
        "select id, workspace_id, host, method, token, verified_at, last_checked_at, last_error
         from domains where id = $1",
        id
    )
    .fetch_optional(c)
    .await
}

/// Worker, system pool: records a check. `error` None means the token was
/// found. A newly verified domain still has to fit the plan's limit, checked
/// under a per-workspace lock (security review M3, finding 6). Returns the
/// error actually recorded.
pub async fn record_check(
    c: &mut PgConnection,
    id: Uuid,
    error: Option<&str>,
) -> Result<Option<String>, sqlx::Error> {
    let mut tx = sqlx::Connection::begin(&mut *c).await?;
    let Some(d) = sqlx::query!(
        "select workspace_id, verified_at from domains where id = $1 for update",
        id
    )
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(error.map(str::to_owned));
    };
    let mut error = error.map(str::to_owned);
    if error.is_none() && d.verified_at.is_none() {
        let key = format!("domains:{}", d.workspace_id);
        sqlx::query!("select pg_advisory_xact_lock(hashtextextended($1, 0))", key)
            .execute(&mut *tx)
            .await?;
        let verified = sqlx::query_scalar!(
            r#"select count(*) as "n!" from domains where workspace_id = $1 and verified_at is not null"#,
            d.workspace_id
        )
        .fetch_one(&mut *tx)
        .await?;
        if verified >= FREE_VERIFIED_DOMAINS {
            error = Some("The Free plan includes 1 verified domain. Remove the other one first.".into());
        }
    }
    sqlx::query!(
        "update domains set last_checked_at = now(), last_error = $2,
                verified_at = case when $2::text is null then coalesce(verified_at, now()) else null end
         where id = $1",
        id,
        error
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(error)
}
