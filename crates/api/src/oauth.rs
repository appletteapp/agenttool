//! Sign in with GitHub or Google: authorization code flow with `state` and
//! S256 PKCE, plus a `nonce` for Google. The state, verifier and nonce live
//! in a sealed `__Host-` cookie, bound to the browser that started sign-in,
//! so a callback from another browser (login CSRF) fails.
//!
//! GitHub: https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps
//!   (authorize, access_token with `Accept: application/json`; PKCE S256 only),
//!   https://docs.github.com/en/rest/users/users#get-the-authenticated-user (`id`),
//!   https://docs.github.com/en/rest/users/emails (`email`, `primary`, `verified`; scope user:email).
//! Google: https://developers.google.com/identity/openid-connect/openid-connect and
//!   https://accounts.google.com/.well-known/openid-configuration. The ID token
//!   comes straight from Google's token endpoint over TLS with our client
//!   secret, which that guide treats as trustworthy; we still check `iss`,
//!   `aud`, `exp` and our `nonce`.

use std::net::SocketAddr;

use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use safe_http::{Client, Method, Request, Url};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    AppStateRef,
    account::sign_in_cookies,
    auth::{self, Origin},
    error::ApiError,
};

pub const COOKIE: &str = "__Host-sealant_oauth";
const FLOW_MINUTES: i64 = 10;
const GITHUB_API_VERSION: &str = "2026-03-10";

#[derive(Clone)]
pub struct Provider {
    pub name: &'static str,
    pub client_id: String,
    pub client_secret: String,
    pub authorize_url: Url,
    pub token_url: Url,
    /// GitHub: `GET /user` and `GET /user/emails` under this base.
    pub api_base: Url,
}

impl Provider {
    pub fn github(client_id: String, client_secret: String) -> Option<Self> {
        Some(Self {
            name: "github",
            client_id,
            client_secret,
            authorize_url: Url::parse("https://github.com/login/oauth/authorize").ok()?,
            token_url: Url::parse("https://github.com/login/oauth/access_token").ok()?,
            api_base: Url::parse("https://api.github.com/").ok()?,
        })
    }

    pub fn google(client_id: String, client_secret: String) -> Option<Self> {
        Some(Self {
            name: "google",
            client_id,
            client_secret,
            authorize_url: Url::parse("https://accounts.google.com/o/oauth2/v2/auth").ok()?,
            token_url: Url::parse("https://oauth2.googleapis.com/token").ok()?,
            api_base: Url::parse("https://openidconnect.googleapis.com/").ok()?,
        })
    }
}

#[derive(Clone, Default)]
pub struct Providers {
    pub github: Option<Provider>,
    pub google: Option<Provider>,
    /// Certificate-checking client: these calls carry our client secret.
    pub client: Option<Client>,
}

impl Providers {
    fn get(&self, name: &str) -> Option<&Provider> {
        match name {
            "github" => self.github.as_ref(),
            "google" => self.google.as_ref(),
            _ => None,
        }
    }

    pub fn enabled(&self) -> Vec<&'static str> {
        [&self.github, &self.google]
            .iter()
            .filter_map(|p| p.as_ref().map(|p| p.name))
            .collect()
    }
}

#[derive(Serialize, Deserialize)]
struct Flow {
    provider: String,
    state: String,
    verifier: String,
    nonce: String,
    exp: i64,
}

fn redirect_uri(s: &AppStateRef, provider: &str) -> String {
    format!("{}/api/auth/oauth/{provider}/callback", s.app_origin)
}

fn redirect(to: &str) -> Response {
    let mut res = StatusCode::SEE_OTHER.into_response();
    if let Ok(v) = HeaderValue::from_str(to) {
        res.headers_mut().insert(header::LOCATION, v);
    }
    res
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

pub async fn start(State(s): State<AppStateRef>, Path(name): Path<String>) -> Result<Response, ApiError> {
    let p = s.oauth.get(&name).ok_or(ApiError::NotFound)?;
    let flow = Flow {
        provider: p.name.into(),
        state: crypto::random_hex(32).map_err(|_| ApiError::Internal)?,
        verifier: crypto::random_hex(32).map_err(|_| ApiError::Internal)?,
        nonce: crypto::random_hex(16).map_err(|_| ApiError::Internal)?,
        exp: now() + FLOW_MINUTES * 60,
    };
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(flow.verifier.as_bytes()));
    let mut url = p.authorize_url.clone();
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("client_id", &p.client_id)
            .append_pair("redirect_uri", &redirect_uri(&s, p.name))
            .append_pair("state", &flow.state)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        if p.name == "google" {
            q.append_pair("response_type", "code")
                .append_pair("scope", "openid email")
                .append_pair("nonce", &flow.nonce);
        } else {
            q.append_pair("scope", "read:user user:email");
        }
    }
    let json = serde_json::to_vec(&flow).map_err(|_| ApiError::Internal)?;
    let sealed = s
        .sealer
        .seal(&json, b"oauth-flow")
        .map_err(|_| ApiError::Internal)?;
    let cookie = format!(
        "{COOKIE}={}; Path=/; Max-Age={}; HttpOnly; Secure; SameSite=Lax",
        URL_SAFE_NO_PAD.encode(sealed),
        FLOW_MINUTES * 60
    );
    let mut res = redirect(url.as_str());
    auth::set_cookie(&mut res, &cookie)?;
    Ok(res)
}

#[derive(Deserialize)]
pub struct Callback {
    code: Option<String>,
    state: Option<String>,
}

/// What a provider says about who signed in.
struct Identity {
    subject: String,
    email: Option<String>,
    email_verified: bool,
}

pub async fn callback(
    State(s): State<AppStateRef>,
    Path(name): Path<String>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<Callback>,
) -> Response {
    let origin = Origin::from(peer, &headers, &s);
    let outcome = finish(&s, &name, &origin, &headers, q).await;
    let mut res = match outcome {
        Ok(r) => r,
        Err(e) => {
            tracing::info!(provider = %name, reason = %e, "oauth sign-in refused");
            redirect(&format!("/signin?error={}", e.code()))
        }
    };
    let _ = auth::set_cookie(&mut res, &auth::clear_cookie(COOKIE));
    res
}

#[derive(Debug)]
enum Refusal {
    Flow,
    Provider,
    Unverified,
    Internal,
}

impl Refusal {
    fn code(&self) -> &'static str {
        match self {
            Refusal::Flow => "expired",
            Refusal::Provider => "provider",
            Refusal::Unverified => "unverified_email",
            Refusal::Internal => "internal",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl From<ApiError> for Refusal {
    fn from(_: ApiError) -> Self {
        Refusal::Internal
    }
}

impl From<db::SqlxError> for Refusal {
    fn from(_: db::SqlxError) -> Self {
        Refusal::Internal
    }
}

async fn finish(
    s: &AppStateRef,
    name: &str,
    origin: &Origin,
    headers: &HeaderMap,
    q: Callback,
) -> Result<Response, Refusal> {
    let p = s.oauth.get(name).ok_or(Refusal::Provider)?;
    let client = s.oauth.client.as_ref().ok_or(Refusal::Provider)?;
    let raw = auth::cookie_value(headers, COOKIE).ok_or(Refusal::Flow)?;
    let sealed = URL_SAFE_NO_PAD.decode(raw).map_err(|_| Refusal::Flow)?;
    let json = s.sealer.open(&sealed, b"oauth-flow").map_err(|_| Refusal::Flow)?;
    let flow: Flow = serde_json::from_slice(&json).map_err(|_| Refusal::Flow)?;
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return Err(Refusal::Provider);
    };
    if flow.provider != p.name || flow.exp < now() || !crypto::same(flow.state.as_bytes(), state.as_bytes()) {
        return Err(Refusal::Flow);
    }
    let token = exchange(client, s, p, &code, &flow.verifier).await?;
    let id = match p.name {
        "github" => github_identity(client, p, &token.access_token).await?,
        _ => google_identity(p, &token, &flow.nonce)?,
    };
    let mut tx = s.pools.system.begin().await?;
    let user = match db::auth::user_by_identity(&mut tx, p.name, &id.subject).await? {
        Some(uid) => db::auth::user(&mut tx, uid).await?.ok_or(Refusal::Internal)?,
        None => {
            // Linking or creating needs an address the provider has verified.
            let email = id
                .email
                .filter(|_| id.email_verified)
                .ok_or(Refusal::Unverified)?;
            let email = email.trim().to_lowercase();
            let user = match db::auth::user_by_email(&mut tx, &email).await? {
                Some(u) => u,
                None => db::auth::create_user(&mut tx, &email, None, true).await?,
            };
            db::auth::link_identity(&mut tx, p.name, &id.subject, user.id).await?;
            auth::audit_user(&mut tx, user.id, "oauth.linked", p.name, &origin.ip_prefix).await?;
            user
        }
    };
    tx.commit().await?;
    // The flow cookie proved this browser started sign-in, so it may claim guest scans.
    let (cookies, pending) = sign_in_cookies(s, &user, origin, headers, p.name, true).await?;
    let mut out = redirect(if pending { "/auth/2fa" } else { "/app" });
    for c in cookies {
        auth::set_cookie(&mut out, &c)?;
    }
    Ok(out)
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    id_token: Option<String>,
}

async fn exchange(
    client: &Client,
    s: &AppStateRef,
    p: &Provider,
    code: &str,
    verifier: &str,
) -> Result<TokenResponse, Refusal> {
    // Built in a block: the serializer isn't Send and mustn't live across an await.
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", &p.client_id)
        .append_pair("client_secret", &p.client_secret)
        .append_pair("code", code)
        .append_pair("redirect_uri", &redirect_uri(s, p.name))
        .append_pair("code_verifier", verifier)
        .append_pair("grant_type", "authorization_code")
        .finish();
    let mut req = Request::get(p.token_url.clone());
    req.method = Method::POST;
    req.follow_redirects = false;
    req.max_body = 64 * 1024;
    req.body = Some(Bytes::from(form));
    req.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    req.headers
        .insert(header::ACCEPT, HeaderValue::from_static("application/json"));
    let res = client.send(req).await.map_err(|_| Refusal::Provider)?;
    if !res.status.is_success() {
        return Err(Refusal::Provider);
    }
    serde_json::from_slice(&res.body).map_err(|_| Refusal::Provider)
}

async fn github_get(
    client: &Client,
    p: &Provider,
    path: &str,
    token: &str,
) -> Result<serde_json::Value, Refusal> {
    let url = p.api_base.join(path).map_err(|_| Refusal::Provider)?;
    let mut req = Request::get(url);
    req.follow_redirects = false;
    req.max_body = 256 * 1024;
    let h = &mut req.headers;
    h.insert(
        header::ACCEPT,
        HeaderValue::from_static("application/vnd.github+json"),
    );
    h.insert(
        "x-github-api-version",
        HeaderValue::from_static(GITHUB_API_VERSION),
    );
    h.insert(header::USER_AGENT, HeaderValue::from_static("Sealant"));
    h.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| Refusal::Provider)?,
    );
    let res = client.send(req).await.map_err(|_| Refusal::Provider)?;
    if !res.status.is_success() {
        return Err(Refusal::Provider);
    }
    serde_json::from_slice(&res.body).map_err(|_| Refusal::Provider)
}

async fn github_identity(client: &Client, p: &Provider, token: &str) -> Result<Identity, Refusal> {
    let user = github_get(client, p, "user", token).await?;
    let subject = user["id"].as_i64().ok_or(Refusal::Provider)?.to_string();
    let emails = github_get(client, p, "user/emails", token).await?;
    let primary = emails
        .as_array()
        .into_iter()
        .flatten()
        .find(|e| e["primary"].as_bool() == Some(true) && e["verified"].as_bool() == Some(true));
    Ok(Identity {
        subject,
        email: primary.and_then(|e| e["email"].as_str()).map(str::to_owned),
        email_verified: primary.is_some(),
    })
}

fn google_identity(p: &Provider, token: &TokenResponse, nonce: &str) -> Result<Identity, Refusal> {
    let jwt = token.id_token.as_deref().ok_or(Refusal::Provider)?;
    let payload = jwt.split('.').nth(1).ok_or(Refusal::Provider)?;
    let claims: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(payload.trim_end_matches('='))
            .map_err(|_| Refusal::Provider)?,
    )
    .map_err(|_| Refusal::Provider)?;
    let iss_ok = matches!(
        claims["iss"].as_str(),
        Some("https://accounts.google.com" | "accounts.google.com")
    );
    let aud_ok = claims["aud"].as_str() == Some(p.client_id.as_str());
    let exp_ok = claims["exp"].as_i64().is_some_and(|e| e > now());
    let nonce_ok = claims["nonce"].as_str() == Some(nonce);
    if !(iss_ok && aud_ok && exp_ok && nonce_ok) {
        return Err(Refusal::Provider);
    }
    // email_verified is a boolean in practice; Google's sample shows "true".
    let verified =
        claims["email_verified"].as_bool() == Some(true) || claims["email_verified"].as_str() == Some("true");
    Ok(Identity {
        subject: claims["sub"].as_str().ok_or(Refusal::Provider)?.to_owned(),
        email: claims["email"].as_str().map(str::to_owned),
        email_verified: verified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id_token(claims: serde_json::Value) -> TokenResponse {
        TokenResponse {
            access_token: "x".into(),
            id_token: Some(format!("e30.{}.sig", URL_SAFE_NO_PAD.encode(claims.to_string()))),
        }
    }

    #[test]
    fn google_id_token_checks() {
        let p = Provider::google("cid".into(), "secret".into()).unwrap();
        let good = serde_json::json!({"iss": "https://accounts.google.com", "aud": "cid", "exp": now() + 60,
            "nonce": "n1", "sub": "123", "email": "a@b.co", "email_verified": true});
        let id = google_identity(&p, &id_token(good.clone()), "n1").unwrap();
        assert_eq!(id.subject, "123");
        assert!(id.email_verified);
        for (k, v) in [
            ("iss", serde_json::json!("https://evil.example")),
            ("aud", serde_json::json!("other")),
            ("exp", serde_json::json!(now() - 1)),
            ("nonce", serde_json::json!("n2")),
        ] {
            let mut bad = good.clone();
            bad[k] = v;
            assert!(google_identity(&p, &id_token(bad), "n1").is_err(), "{k}");
        }
        let mut unverified = good;
        unverified["email_verified"] = serde_json::json!("false");
        assert!(
            !google_identity(&p, &id_token(unverified), "n1")
                .unwrap()
                .email_verified
        );
    }
}
