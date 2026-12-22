//! Guest sessions. System pool.

use sqlx::PgConnection;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

pub const GUEST_HOURS: i64 = 24;

pub struct Guest {
    pub id: Uuid,
    pub expires_at: OffsetDateTime,
}

/// `token_hash` is the SHA-256 of the cookie value; the token itself is never stored.
pub async fn create(c: &mut PgConnection, token_hash: &[u8], ip_prefix: &str) -> Result<Guest, sqlx::Error> {
    let id = Uuid::now_v7();
    let expires_at = OffsetDateTime::now_utc() + Duration::hours(GUEST_HOURS);
    sqlx::query!(
        "insert into guest_sessions (id, token_hash, ip_prefix, expires_at) values ($1, $2, $3, $4)",
        id,
        token_hash,
        ip_prefix,
        expires_at
    )
    .execute(c)
    .await?;
    Ok(Guest { id, expires_at })
}

pub async fn find(c: &mut PgConnection, token_hash: &[u8]) -> Result<Option<Guest>, sqlx::Error> {
    sqlx::query_as!(
        Guest,
        "select id, expires_at from guest_sessions where token_hash = $1 and expires_at > now()",
        token_hash
    )
    .fetch_optional(c)
    .await
}
