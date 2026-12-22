//! Users, sessions, one-time email tokens, OAuth identities, recovery codes
//! and the dev outbox. System pool only: these aren't tenant data. Every
//! query names its user or token hash in SQL.

use serde::Serialize;
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

pub const SESSION_DAYS: i64 = 30;
pub const SESSION_IDLE_DAYS: i64 = 14;
/// TOTP and recovery-code attempts allowed per pending session.
pub const MFA_ATTEMPTS: i32 = 5;

#[derive(Clone)]
pub struct User {
    pub id: Uuid,
    pub email: String,
    pub email_verified_at: Option<OffsetDateTime>,
    pub password_hash: Option<String>,
    pub totp_secret_enc: Option<Vec<u8>>,
    pub totp_enabled_at: Option<OffsetDateTime>,
    pub totp_last_step: Option<i64>,
}

impl std::fmt::Debug for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("User")
            .field("id", &self.id)
            .field(
                "password_hash",
                &self.password_hash.as_ref().map(|_| "[redacted]"),
            )
            .field("totp", &self.totp_enabled_at.is_some())
            .finish_non_exhaustive()
    }
}

impl User {
    pub fn verified(&self) -> bool {
        self.email_verified_at.is_some()
    }

    pub fn has_totp(&self) -> bool {
        self.totp_enabled_at.is_some()
    }
}

pub async fn user_by_email(c: &mut PgConnection, email: &str) -> Result<Option<User>, sqlx::Error> {
    sqlx::query_as!(
        User,
        "select id, email, email_verified_at, password_hash, totp_secret_enc, totp_enabled_at, totp_last_step
         from users where email = $1",
        email
    )
    .fetch_optional(c)
    .await
}

pub async fn user(c: &mut PgConnection, id: Uuid) -> Result<Option<User>, sqlx::Error> {
    sqlx::query_as!(
        User,
        "select id, email, email_verified_at, password_hash, totp_secret_enc, totp_enabled_at, totp_last_step
         from users where id = $1",
        id
    )
    .fetch_optional(c)
    .await
}

/// A new user with a personal workspace where they're the owner.
pub async fn create_user(
    c: &mut PgConnection,
    email: &str,
    password_hash: Option<&str>,
    verified: bool,
) -> Result<User, sqlx::Error> {
    let id = Uuid::now_v7();
    let now = OffsetDateTime::now_utc();
    sqlx::query!(
        "insert into users (id, email, password_hash, email_verified_at) values ($1, $2, $3, $4)",
        id,
        email,
        password_hash,
        verified.then_some(now)
    )
    .execute(&mut *c)
    .await?;
    let ws = Uuid::now_v7();
    sqlx::query!(
        "insert into workspaces (id, name, kind) values ($1, 'Personal', 'personal')",
        ws
    )
    .execute(&mut *c)
    .await?;
    sqlx::query!(
        "insert into memberships (workspace_id, user_id, role) values ($1, $2, 'owner')",
        ws,
        id
    )
    .execute(&mut *c)
    .await?;
    user(c, id).await?.ok_or(sqlx::Error::RowNotFound)
}

pub async fn set_password(
    c: &mut PgConnection,
    user_id: Uuid,
    hash: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query!("update users set password_hash = $2 where id = $1", user_id, hash)
        .execute(c)
        .await?;
    Ok(())
}

pub async fn mark_verified(c: &mut PgConnection, user_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "update users set email_verified_at = coalesce(email_verified_at, now()) where id = $1",
        user_id
    )
    .execute(c)
    .await?;
    Ok(())
}

/// Starts TOTP setup: stores the (encrypted) secret, not yet enabled.
pub async fn set_totp_secret(
    c: &mut PgConnection,
    user_id: Uuid,
    enc: Option<&[u8]>,
) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "update users set totp_secret_enc = $2, totp_enabled_at = null, totp_last_step = null where id = $1",
        user_id,
        enc
    )
    .execute(c)
    .await?;
    Ok(())
}

pub async fn enable_totp(c: &mut PgConnection, user_id: Uuid, step: i64) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "update users set totp_enabled_at = now(), totp_last_step = $2 where id = $1",
        user_id,
        step
    )
    .execute(c)
    .await?;
    Ok(())
}

/// Records an accepted time step, only if it's newer than the last one, so a
/// code can't be used twice. Returns false if the step was already used.
pub async fn use_totp_step(c: &mut PgConnection, user_id: Uuid, step: i64) -> Result<bool, sqlx::Error> {
    let n = sqlx::query!(
        "update users set totp_last_step = $2
         where id = $1 and (totp_last_step is null or totp_last_step < $2)",
        user_id,
        step
    )
    .execute(c)
    .await?
    .rows_affected();
    Ok(n == 1)
}

// Sessions ---------------------------------------------------------------------

#[derive(Clone)]
pub struct Session {
    pub id: Uuid,
    pub user_id: Uuid,
    pub csrf_token: String,
    pub mfa_pending: bool,
    pub mfa_attempts: i32,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("mfa_pending", &self.mfa_pending)
            .finish_non_exhaustive()
    }
}

/// A session waiting for its second factor lives this long.
pub const PENDING_MINUTES: i32 = 10;

pub struct NewSession<'a> {
    pub user_id: Uuid,
    pub token_hash: &'a [u8],
    pub csrf_token: &'a str,
    pub mfa_pending: bool,
    pub ip_prefix: &'a str,
    pub user_agent: &'a str,
}

pub async fn create_session(c: &mut PgConnection, s: NewSession<'_>) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::now_v7();
    let ua: String = s.user_agent.chars().take(256).collect();
    sqlx::query!(
        "insert into sessions (id, user_id, token_hash, csrf_token, mfa_pending, ip_prefix, user_agent, expires_at)
         values ($1, $2, $3, $4, $5, $6, $7,
                 case when $5 then now() + make_interval(mins => $9) else now() + make_interval(days => $8) end)",
        id,
        s.user_id,
        s.token_hash,
        s.csrf_token,
        s.mfa_pending,
        s.ip_prefix,
        ua,
        SESSION_DAYS as i32,
        PENDING_MINUTES
    )
    .execute(c)
    .await?;
    Ok(id)
}

/// The live session for a cookie, refreshing its idle timer.
pub async fn session_by_token(
    c: &mut PgConnection,
    token_hash: &[u8],
) -> Result<Option<Session>, sqlx::Error> {
    sqlx::query_as!(
        Session,
        "update sessions set last_seen_at = now()
         where token_hash = $1 and expires_at > now()
           and last_seen_at > now() - make_interval(days => $2)
         returning id, user_id, csrf_token, mfa_pending, mfa_attempts",
        token_hash,
        SESSION_IDLE_DAYS as i32
    )
    .fetch_optional(c)
    .await
}

/// Counts one second-factor attempt. False once the session has used them all.
pub async fn count_mfa_attempt(c: &mut PgConnection, session_id: Uuid) -> Result<bool, sqlx::Error> {
    let n = sqlx::query!(
        "update sessions set mfa_attempts = mfa_attempts + 1 where id = $1 and mfa_attempts < $2",
        session_id,
        MFA_ATTEMPTS
    )
    .execute(c)
    .await?
    .rows_affected();
    Ok(n == 1)
}

pub async fn delete_session(c: &mut PgConnection, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query!("delete from sessions where id = $1", id)
        .execute(c)
        .await?;
    Ok(())
}

/// Revokes one of the user's sessions. False if it isn't theirs.
pub async fn revoke_session(c: &mut PgConnection, user_id: Uuid, id: Uuid) -> Result<bool, sqlx::Error> {
    let n = sqlx::query!("delete from sessions where id = $1 and user_id = $2", id, user_id)
        .execute(c)
        .await?
        .rows_affected();
    Ok(n == 1)
}

/// Every session of a user, optionally keeping one.
pub async fn revoke_all_sessions(
    c: &mut PgConnection,
    user_id: Uuid,
    keep: Option<Uuid>,
) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "delete from sessions where user_id = $1 and ($2::uuid is null or id <> $2)",
        user_id,
        keep
    )
    .execute(c)
    .await?;
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct SessionInfo {
    pub id: Uuid,
    pub ip_prefix: String,
    pub user_agent: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen_at: OffsetDateTime,
}

pub async fn list_sessions(c: &mut PgConnection, user_id: Uuid) -> Result<Vec<SessionInfo>, sqlx::Error> {
    sqlx::query_as!(
        SessionInfo,
        "select id, ip_prefix, user_agent, created_at, last_seen_at from sessions
         where user_id = $1 and expires_at > now() and not mfa_pending order by last_seen_at desc",
        user_id
    )
    .fetch_all(c)
    .await
}

// One-time email tokens --------------------------------------------------------

pub struct NewEmailToken<'a> {
    pub purpose: &'a str,
    pub token_hash: &'a [u8],
    pub email: &'a str,
    pub password_hash: Option<&'a str>,
    /// SHA-256 of the cookie in the browser that asked for the link.
    pub browser_hash: &'a [u8],
    pub ttl_minutes: i32,
}

pub async fn create_email_token(c: &mut PgConnection, t: NewEmailToken<'_>) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "insert into email_tokens (id, purpose, token_hash, email, password_hash, browser_hash, expires_at)
         values ($1, $2, $3, $4, $5, $6, now() + make_interval(mins => $7))",
        Uuid::now_v7(),
        t.purpose,
        t.token_hash,
        t.email,
        t.password_hash,
        t.browser_hash,
        t.ttl_minutes
    )
    .execute(c)
    .await?;
    Ok(())
}

pub struct EmailToken {
    pub email: String,
    pub password_hash: Option<String>,
    pub browser_hash: Vec<u8>,
}

/// Reads a live token without using it (to ask for confirmation first).
pub async fn peek_email_token(
    c: &mut PgConnection,
    purpose: &str,
    token_hash: &[u8],
) -> Result<Option<EmailToken>, sqlx::Error> {
    sqlx::query_as!(
        EmailToken,
        "select email, password_hash, browser_hash from email_tokens
         where token_hash = $1 and purpose = $2 and used_at is null and expires_at > now()",
        token_hash,
        purpose
    )
    .fetch_optional(c)
    .await
}

/// Uses a token once. None if unknown, expired, already used or for another
/// purpose. Using a sign-up link cancels every other sign-up link for that
/// address, so a second, rival sign-up can't be completed later.
pub async fn consume_email_token(
    c: &mut PgConnection,
    purpose: &str,
    token_hash: &[u8],
) -> Result<Option<EmailToken>, sqlx::Error> {
    let t = sqlx::query_as!(
        EmailToken,
        "update email_tokens set used_at = now()
         where token_hash = $1 and purpose = $2 and used_at is null and expires_at > now()
         returning email, password_hash, browser_hash",
        token_hash,
        purpose
    )
    .fetch_optional(&mut *c)
    .await?;
    if let Some(t) = &t {
        sqlx::query!(
            "update email_tokens set used_at = now() where email = $1 and purpose = 'signup' and used_at is null",
            t.email
        )
        .execute(c)
        .await?;
    }
    Ok(t)
}

// OAuth ------------------------------------------------------------------------

pub async fn user_by_identity(
    c: &mut PgConnection,
    provider: &str,
    subject: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar!(
        "select user_id from oauth_identities where provider = $1 and subject = $2",
        provider,
        subject
    )
    .fetch_optional(c)
    .await
}

pub async fn link_identity(
    c: &mut PgConnection,
    provider: &str,
    subject: &str,
    user_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "insert into oauth_identities (provider, subject, user_id) values ($1, $2, $3)
         on conflict (provider, subject) do nothing",
        provider,
        subject,
        user_id
    )
    .execute(c)
    .await?;
    Ok(())
}

// Recovery codes -----------------------------------------------------------------

pub async fn replace_recovery_codes(
    c: &mut PgConnection,
    user_id: Uuid,
    hashes: &[String],
) -> Result<(), sqlx::Error> {
    sqlx::query!("delete from recovery_codes where user_id = $1", user_id)
        .execute(&mut *c)
        .await?;
    for h in hashes {
        sqlx::query!(
            "insert into recovery_codes (id, user_id, code_hash) values ($1, $2, $3)",
            Uuid::now_v7(),
            user_id,
            h
        )
        .execute(&mut *c)
        .await?;
    }
    Ok(())
}

pub struct RecoveryCode {
    pub id: Uuid,
    pub code_hash: String,
}

pub async fn unused_recovery_codes(
    c: &mut PgConnection,
    user_id: Uuid,
) -> Result<Vec<RecoveryCode>, sqlx::Error> {
    sqlx::query_as!(
        RecoveryCode,
        "select id, code_hash from recovery_codes where user_id = $1 and used_at is null",
        user_id
    )
    .fetch_all(c)
    .await
}

pub async fn use_recovery_code(c: &mut PgConnection, id: Uuid) -> Result<bool, sqlx::Error> {
    let n = sqlx::query!(
        "update recovery_codes set used_at = now() where id = $1 and used_at is null",
        id
    )
    .execute(c)
    .await?
    .rows_affected();
    Ok(n == 1)
}

// Outbox (dev and tests) ------------------------------------------------------------

pub async fn outbox_push(
    c: &mut PgConnection,
    to: &str,
    subject: &str,
    body: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "insert into outbox (to_email, subject, text_body) values ($1, $2, $3)",
        to,
        subject,
        body
    )
    .execute(c)
    .await?;
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct OutboxMail {
    pub to_email: String,
    pub subject: String,
    pub text_body: String,
}

/// Latest mail to an address. Read only by the vuln-lab test route and tests.
pub async fn outbox_latest(c: &mut PgConnection, to: &str) -> Result<Option<OutboxMail>, sqlx::Error> {
    sqlx::query_as!(
        OutboxMail,
        "select to_email, subject, text_body from outbox where to_email = $1 order by id desc limit 1",
        to
    )
    .fetch_optional(c)
    .await
}

/// Removes expired sessions, tokens and old outbox mail.
pub async fn delete_expired(c: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "delete from sessions where expires_at < now() or last_seen_at < now() - interval '14 days'"
    )
    .execute(&mut *c)
    .await?;
    sqlx::query!("delete from email_tokens where expires_at < now() - interval '1 day'")
        .execute(&mut *c)
        .await?;
    sqlx::query!("delete from outbox where created_at < now() - interval '1 day'")
        .execute(&mut *c)
        .await?;
    Ok(())
}
