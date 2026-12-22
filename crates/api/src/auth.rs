//! Sessions, CSRF and the caller extractors (docs/PLAN.md section 10).
//!
//! A session is an opaque 256-bit token in `__Host-sealant_session`
//! (HttpOnly, Secure, SameSite=Lax); the database keeps its SHA-256. Every
//! signed-in state change also needs `X-CSRF-Token` equal to the session's
//! token, on top of the Origin check in `main.rs`.
//!
//! One 2FA gate for every way of signing in: `issue_session` decides whether
//! the new session starts `mfa_pending`, and [`Signed`] refuses pending
//! sessions everywhere. Only [`Pending`] (TOTP verify) and logout accept them.

use std::net::SocketAddr;

use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::{HeaderMap, HeaderValue, Method, header, request::Parts},
    response::Response,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{AppStateRef, error::ApiError, guest, net};

pub const SESSION_COOKIE: &str = "__Host-sealant_session";

pub fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix(name).and_then(|r| r.strip_prefix('=')))
}

pub fn set_cookie(res: &mut Response, value: &str) -> Result<(), ApiError> {
    res.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(value).map_err(|_| ApiError::Internal)?,
    );
    Ok(())
}

pub fn session_cookie(token: &str) -> String {
    format!(
        "{SESSION_COOKIE}={token}; Path=/; Max-Age={}; HttpOnly; Secure; SameSite=Lax",
        db::auth::SESSION_DAYS * 86_400
    )
}

pub fn clear_cookie(name: &str) -> String {
    format!("{name}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax")
}

/// The session behind the cookie, pending or not.
#[derive(Debug, Clone)]
pub struct SessionCtx {
    pub session: db::auth::Session,
    pub ip_prefix: String,
}

async fn load_session(parts: &Parts, s: &AppStateRef) -> Result<Option<SessionCtx>, ApiError> {
    let Some(token) = cookie_value(&parts.headers, SESSION_COOKIE).filter(|t| t.len() == 64) else {
        return Ok(None);
    };
    let mut c = s.pools.system.acquire().await?;
    let Some(session) = db::auth::session_by_token(&mut c, &Sha256::digest(token)).await? else {
        return Ok(None);
    };
    // Signed-in writes need the CSRF token too (the Origin check runs first).
    if parts.method != Method::GET && parts.method != Method::HEAD {
        let sent = parts
            .headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !crypto::same(sent.as_bytes(), session.csrf_token.as_bytes()) {
            return Err(ApiError::Forbidden(
                "Your session token is missing or out of date. Reload the page.",
            ));
        }
    }
    let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let ip_prefix = peer.map_or_else(String::new, |p| {
        net::prefix(net::client_ip(p, &parts.headers, s.trusted_proxy))
    });
    Ok(Some(SessionCtx { session, ip_prefix }))
}

const SIGN_IN: ApiError = ApiError::Unauthorized("Sign in to continue.");

/// A fully signed-in user (2FA done if they use it).
pub struct Signed(pub SessionCtx);

impl FromRequestParts<AppStateRef> for Signed {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, s: &AppStateRef) -> Result<Self, Self::Rejection> {
        let ctx = load_session(parts, s).await?.ok_or(SIGN_IN)?;
        if ctx.session.mfa_pending {
            return Err(ApiError::Unauthorized(
                "Enter your two-factor code to finish signing in.",
            ));
        }
        Ok(Signed(ctx))
    }
}

impl Signed {
    pub fn user_id(&self) -> Uuid {
        self.0.session.user_id
    }
}

/// A session waiting for its second factor (also accepts finished ones).
pub struct Pending(pub SessionCtx);

impl FromRequestParts<AppStateRef> for Pending {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, s: &AppStateRef) -> Result<Self, Self::Rejection> {
        Ok(Pending(load_session(parts, s).await?.ok_or(SIGN_IN)?))
    }
}

/// Whoever is calling: a signed-in user, a guest, both, or neither.
pub struct Caller {
    pub user: Option<SessionCtx>,
    pub guest: Option<Uuid>,
}

impl FromRequestParts<AppStateRef> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, s: &AppStateRef) -> Result<Self, Self::Rejection> {
        let user = load_session(parts, s).await?.filter(|c| !c.session.mfa_pending);
        let guest = guest::from_cookie(&parts.headers, s).await?;
        Ok(Caller { user, guest })
    }
}

/// Where and how a request came in, for sessions and the audit log.
pub struct Origin {
    pub ip_prefix: String,
    pub user_agent: String,
}

impl Origin {
    pub fn from(peer: SocketAddr, headers: &HeaderMap, s: &AppStateRef) -> Self {
        Self {
            ip_prefix: net::prefix(net::client_ip(peer, headers, s.trusted_proxy)),
            user_agent: headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .chars()
                .take(256)
                .collect(),
        }
    }
}

pub struct Issued {
    pub cookie: String,
    pub mfa_pending: bool,
}

/// Starts a session for `user` after any first factor (password, email link,
/// OAuth, invite). Users with TOTP get a pending session. Fully signed-in
/// sessions also claim the browser's guest scans.
pub async fn issue_session(
    s: &AppStateRef,
    user: &db::auth::User,
    origin: &Origin,
    guest: Option<Uuid>,
    how: &str,
) -> Result<Issued, ApiError> {
    let token = crypto::random_hex(32).map_err(|_| ApiError::Internal)?;
    let csrf = crypto::random_hex(32).map_err(|_| ApiError::Internal)?;
    let pending = user.has_totp();
    let mut tx = s.pools.system.begin().await?;
    db::auth::create_session(
        &mut tx,
        db::auth::NewSession {
            user_id: user.id,
            token_hash: &Sha256::digest(&token),
            csrf_token: &csrf,
            mfa_pending: pending,
            ip_prefix: &origin.ip_prefix,
            user_agent: &origin.user_agent,
        },
    )
    .await?;
    audit_user(
        &mut tx,
        user.id,
        if pending { "signin.first_factor" } else { "signin" },
        how,
        &origin.ip_prefix,
    )
    .await?;
    if !pending && let Some(g) = guest {
        claim_guest(&mut tx, user.id, g).await?;
    }
    tx.commit().await?;
    Ok(Issued {
        cookie: session_cookie(&token),
        mfa_pending: pending,
    })
}

/// Moves a guest session's scans into the user's personal workspace.
pub async fn claim_guest(c: &mut db::PgConnection, user_id: Uuid, guest: Uuid) -> Result<u64, ApiError> {
    let Some(ws) = db::workspaces::personal(c, user_id).await? else {
        return Ok(0);
    };
    let n = db::scans::claim_guest(c, guest, ws, user_id).await?;
    if n > 0 {
        db::audit::record(
            c,
            db::audit::Entry {
                workspace_id: Some(ws),
                user_id: Some(user_id),
                action: "guest.claimed",
                target: "",
                ip_prefix: "",
                meta: serde_json::json!({ "scans": n }),
            },
        )
        .await?;
    }
    Ok(n)
}

pub async fn audit_user(
    c: &mut db::PgConnection,
    user_id: Uuid,
    action: &str,
    target: &str,
    ip_prefix: &str,
) -> Result<(), ApiError> {
    db::audit::record(
        c,
        db::audit::Entry {
            workspace_id: None,
            user_id: Some(user_id),
            action,
            target,
            ip_prefix,
            meta: serde_json::json!({}),
        },
    )
    .await?;
    Ok(())
}

pub fn hash_token(token: &str) -> Vec<u8> {
    Sha256::digest(token).to_vec()
}
