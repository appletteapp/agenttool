//! Audit log (docs/THREAT_MODEL.md): who did what, from which network.
//! Metadata never holds secrets. Written on the system pool.

use serde::Serialize;
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

pub struct Entry<'a> {
    pub workspace_id: Option<Uuid>,
    pub user_id: Option<Uuid>,
    pub action: &'a str,
    pub target: &'a str,
    pub ip_prefix: &'a str,
    pub meta: serde_json::Value,
}

pub async fn record(c: &mut PgConnection, e: Entry<'_>) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "insert into audit_log (workspace_id, user_id, action, target, ip_prefix, meta) values ($1, $2, $3, $4, $5, $6)",
        e.workspace_id,
        e.user_id,
        e.action,
        e.target,
        e.ip_prefix,
        e.meta
    )
    .execute(c)
    .await?;
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct Row {
    pub id: i64,
    pub action: String,
    pub target: String,
    pub actor: Option<String>,
    pub ip_prefix: String,
    pub meta: serde_json::Value,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
}

/// System pool, after the caller was checked as admin of `workspace_id`.
/// Joins actor emails, which the app role can't read.
pub async fn for_workspace(
    c: &mut PgConnection,
    workspace_id: Uuid,
    limit: i64,
) -> Result<Vec<Row>, sqlx::Error> {
    sqlx::query_as!(
        Row,
        r#"select a.id, a.action, a.target, u.email as "actor?", a.ip_prefix, a.meta, a.at
         from audit_log a left join users u on u.id = a.user_id
         where a.workspace_id = $1 order by a.at desc limit $2"#,
        workspace_id,
        limit
    )
    .fetch_all(c)
    .await
}

/// System pool: the user's own account events (sign-ins, password, 2FA).
pub async fn for_user(c: &mut PgConnection, user_id: Uuid, limit: i64) -> Result<Vec<Row>, sqlx::Error> {
    sqlx::query_as!(
        Row,
        r#"select a.id, a.action, a.target, u.email as "actor?", a.ip_prefix, a.meta, a.at
         from audit_log a left join users u on u.id = a.user_id
         where a.user_id = $1 and a.workspace_id is null order by a.at desc limit $2"#,
        user_id,
        limit
    )
    .fetch_all(c)
    .await
}
