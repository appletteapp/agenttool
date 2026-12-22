//! Guest sessions: Turnstile first, then an anonymous 24-hour cookie
//! (HttpOnly, Secure, SameSite=Lax). Only the token's SHA-256 is stored.

use std::net::SocketAddr;

use axum::{
    Json,
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderValue, header},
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
    let mut c = s.pools.system.acquire().await?;
    let guest = db::guests::create(&mut c, &Sha256::digest(&token), &net::prefix(ip)).await?;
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

/// The browser's guest session, if its cookie is present and live.
pub async fn from_cookie(headers: &HeaderMap, s: &AppStateRef) -> Result<Option<Uuid>, ApiError> {
    let Some(token) = crate::auth::cookie_value(headers, COOKIE).filter(|t| t.len() == 64) else {
        return Ok(None);
    };
    let mut c = s.pools.system.acquire().await?;
    Ok(db::guests::find(&mut c, &Sha256::digest(token))
        .await?
        .map(|g| g.id))
}
