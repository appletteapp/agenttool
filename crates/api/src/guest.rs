//! Guest sessions: Turnstile first, then an anonymous 24-hour cookie
//! (HttpOnly, Secure, SameSite=Lax). Only the token's SHA-256 is stored.

use std::net::SocketAddr;

use axum::{
    Json,
    extract::{ConnectInfo, FromRequestParts, State},
    http::{HeaderMap, HeaderValue, header, request::Parts},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{AppStateRef, error::ApiError, net};

/// `__Host-`: Secure, Path=/ and no Domain, so a sibling subdomain can't set or overwrite it.
pub const COOKIE: &str = "__Host-sealant_guest";

#[derive(Deserialize)]
pub struct NewSession {
    turnstile_token: String,
}

pub async fn create_session(
    State(s): State<AppStateRef>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<NewSession>,
) -> Result<Response, ApiError> {
    let ip = net::client_ip(peer, &headers, s.trusted_proxy);
    let ok = s.turnstile.verify(&body.turnstile_token, ip).await.map_err(|e| {
        tracing::warn!(error = %e, "turnstile verification failed");
        ApiError::Internal
    })?;
    if !ok {
        return Err(ApiError::Forbidden(
            "The browser check didn't pass. Reload the page and try again.",
        ));
    }
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|_| ApiError::Internal)?;
    let token = hex::encode(raw);
    let guest = db::guests::create(&s.pool, &Sha256::digest(&token), &net::prefix(ip)).await?;
    let cookie = format!(
        "{COOKIE}={token}; Path=/; Max-Age={}; HttpOnly; Secure; SameSite=Lax",
        db::guests::GUEST_HOURS * 3600
    );
    let expires = guest
        .expires_at
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|_| ApiError::Internal)?;
    let mut res = Json(serde_json::json!({ "expires_at": expires })).into_response();
    res.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| ApiError::Internal)?,
    );
    Ok(res)
}

/// The caller's guest session, from the cookie. Rejects with 401 if missing or expired.
pub struct Guest {
    pub id: Uuid,
}

impl FromRequestParts<AppStateRef> for Guest {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, s: &AppStateRef) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .find_map(|c| c.trim().strip_prefix(COOKIE).and_then(|r| r.strip_prefix('=')))
            .filter(|t| t.len() == 64)
            .ok_or(ApiError::Unauthorized(
                "Your guest session has ended. Reload the page to start a new one.",
            ))?;
        let guest = db::guests::find(&s.pool, &Sha256::digest(token)).await?;
        let guest = guest.ok_or(ApiError::Unauthorized(
            "Your guest session has ended. Reload the page to start a new one.",
        ))?;
        Ok(Guest { id: guest.id })
    }
}
