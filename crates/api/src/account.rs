//! Sign-up, sign-in, email links, two-factor auth, sessions and password
//! changes (docs/SPEC.md "Accounts", docs/PLAN.md section 10).
//!
//! Answers never reveal whether an address has an account: sign-up and magic
//! links always say "check your email", and a sign-in for an unknown address
//! still runs Argon2 against a dummy hash.

use std::net::SocketAddr;

use axum::{
    Json,
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;
use totp_rs::{Algorithm, Builder, Secret, Totp};
use uuid::Uuid;

use crate::{
    AppStateRef,
    auth::{self, Caller, Origin, Pending, Signed, audit_user, hash_token},
    error::ApiError,
    guest, limits, mail, password,
};

const SIGNUP_MINUTES: i32 = 24 * 60;
const MAGIC_MINUTES: i32 = 15;
const RECOVERY_CODES: usize = 10;

pub fn normalise_email(raw: &str) -> Result<String, ApiError> {
    let e = raw.trim().to_lowercase();
    let ok = e.len() <= 254
        && e.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
        })
        && !e.contains(char::is_whitespace);
    if ok {
        Ok(e)
    } else {
        Err(ApiError::BadRequest("Enter a valid email address.".into()))
    }
}

fn slow_down() -> ApiError {
    ApiError::TooMany(limits::SLOW_DOWN.into())
}

fn limited(s: &AppStateRef, origin: &Origin) -> Result<(), ApiError> {
    if s.limits.per_ip.allow(&origin.ip_prefix) {
        Ok(())
    } else {
        Err(slow_down())
    }
}

/// Before sending mail to `email`: per network and address, and per address
/// overall. Keyed on the network too, so nobody can block another person's
/// sign-in mail from elsewhere (security review M3, finding 9).
fn send_allowed(s: &AppStateRef, origin: &Origin, email: &str) -> Result<(), ApiError> {
    let local = s.limits.sends.allow(&format!("{email}|{}", origin.ip_prefix));
    let global = s.limits.sends_per_address.allow(email);
    if local && global { Ok(()) } else { Err(slow_down()) }
}

/// The cookie that binds an emailed link to the browser that asked for it.
pub const LINK_COOKIE: &str = "__Host-sealant_link";
const LINK_DAYS: i64 = 1;

/// This browser's link nonce, created if missing. Returns it and, when new,
/// the cookie to set.
fn link_nonce(headers: &HeaderMap) -> Result<(String, Option<String>), ApiError> {
    if let Some(n) = auth::cookie_value(headers, LINK_COOKIE).filter(|n| n.len() == 64) {
        return Ok((n.to_owned(), None));
    }
    let n = crypto::random_hex(32).map_err(|_| ApiError::Internal)?;
    let cookie = format!(
        "{LINK_COOKIE}={n}; Path=/; Max-Age={}; HttpOnly; Secure; SameSite=Lax",
        LINK_DAYS * 86_400
    );
    Ok((n, Some(cookie)))
}

/// Argon2 off the async threads.
pub async fn hash_password(pw: String) -> Result<String, ApiError> {
    tokio::task::spawn_blocking(move || password::hash(&pw))
        .await
        .map_err(|_| ApiError::Internal)?
        .map_err(|_| ApiError::Internal)
}

/// `{app}/auth/link#purpose=...&token=...`: the token rides in the fragment,
/// so it never reaches server logs or a Referer header. The page POSTs it.
fn link(s: &AppStateRef, path: &str, query: &str) -> String {
    format!("{}{path}#{query}", s.app_origin)
}

async fn email_token(
    s: &AppStateRef,
    purpose: &str,
    email: &str,
    pw: Option<&str>,
    nonce: &str,
    minutes: i32,
) -> Result<String, ApiError> {
    let token = crypto::random_hex(32).map_err(|_| ApiError::Internal)?;
    let mut c = s.pools.system.acquire().await?;
    db::auth::create_email_token(
        &mut c,
        db::auth::NewEmailToken {
            purpose,
            token_hash: &hash_token(&token),
            email,
            password_hash: pw,
            browser_hash: &hash_token(nonce),
            ttl_minutes: minutes,
        },
    )
    .await?;
    Ok(token)
}

fn accepted(cookie: Option<String>) -> Result<Response, ApiError> {
    let mut res = (
        StatusCode::ACCEPTED,
        Json(json!({ "message": "Check your email for a link to continue." })),
    )
        .into_response();
    if let Some(c) = cookie {
        auth::set_cookie(&mut res, &c)?;
    }
    Ok(res)
}

#[derive(Deserialize)]
pub struct Credentials {
    email: String,
    password: String,
}

/// Sign-up. The account is created only when the address owner clicks the
/// link, so the answer is the same whether or not the address has an account.
pub async fn signup(
    State(s): State<AppStateRef>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(b): Json<Credentials>,
) -> Result<Response, ApiError> {
    let origin = Origin::from(peer, &headers, &s);
    let email = normalise_email(&b.email)?;
    limited(&s, &origin)?;
    password::check_new(&b.password, s.breached.as_ref())
        .await
        .map_err(|m| ApiError::BadRequest(m.into()))?;
    send_allowed(&s, &origin, &email)?;
    let (nonce, cookie) = link_nonce(&headers)?;
    // Hash in both branches, off the async threads, so timing doesn't tell
    // whether the address has an account (security review M3, finding 8).
    let hash = hash_password(b.password.clone()).await?;
    let exists = {
        let mut c = s.pools.system.acquire().await?;
        db::auth::user_by_email(&mut c, &email).await?.is_some()
    };
    if exists {
        let token = email_token(&s, "magic", &email, None, &nonce, MAGIC_MINUTES).await?;
        let body = format!(
            "Someone tried to create a Sealant account with this address, but you already have one.\n\n\
             Sign in with this link (valid 15 minutes):\n{}\n\nIf this wasn't you, you can ignore this email.",
            link(&s, "/auth/link", &format!("purpose=magic&token={token}"))
        );
        mail::send(s.mailer.as_ref(), &email, "Your Sealant account", &body).await;
    } else {
        let token = email_token(&s, "signup", &email, Some(&hash), &nonce, SIGNUP_MINUTES).await?;
        let body = format!(
            "Confirm your email to finish creating your Sealant account:\n{}\n\n\
             The link works for 24 hours. If you didn't sign up, ignore this email and no account is created.",
            link(&s, "/auth/link", &format!("purpose=signup&token={token}"))
        );
        mail::send(s.mailer.as_ref(), &email, "Confirm your email for Sealant", &body).await;
    }
    accepted(cookie)
}

#[derive(Deserialize)]
pub struct EmailOnly {
    email: String,
}

pub async fn magic_link(
    State(s): State<AppStateRef>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(b): Json<EmailOnly>,
) -> Result<Response, ApiError> {
    let origin = Origin::from(peer, &headers, &s);
    let email = normalise_email(&b.email)?;
    limited(&s, &origin)?;
    send_allowed(&s, &origin, &email)?;
    let (nonce, cookie) = link_nonce(&headers)?;
    let token = email_token(&s, "magic", &email, None, &nonce, MAGIC_MINUTES).await?;
    let body = format!(
        "Sign in to Sealant with this link (valid 15 minutes):\n{}\n\nIf you didn't ask for it, ignore this email.",
        link(&s, "/auth/link", &format!("purpose=magic&token={token}"))
    );
    mail::send(s.mailer.as_ref(), &email, "Your Sealant sign-in link", &body).await;
    accepted(cookie)
}

#[derive(Deserialize)]
pub struct Consume {
    purpose: String,
    token: String,
    /// The user confirmed signing in after being asked (the link was opened
    /// in a browser other than the one that requested it).
    #[serde(default)]
    confirm: bool,
}

/// Uses a sign-up or magic link. Creates the account if there isn't one yet.
///
/// Links are bound to the browser that asked for them (security review M3,
/// findings 1 and 2). Opened in that browser, the link signs in directly,
/// uses the password chosen at sign-up and claims the browser's guest scans.
/// Opened anywhere else (another device, or a link someone sent you), it
/// answers 409 with the address and waits for an explicit confirmation; then
/// it never sets a password and never claims guest scans.
pub async fn consume(
    State(s): State<AppStateRef>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(b): Json<Consume>,
) -> Result<Response, ApiError> {
    let origin = Origin::from(peer, &headers, &s);
    limited(&s, &origin)?;
    if !matches!(b.purpose.as_str(), "signup" | "magic") || b.token.len() != 64 {
        return Err(ApiError::BadRequest("This link isn't valid.".into()));
    }
    let invalid =
        || ApiError::BadRequest("This link has expired or was already used. Ask for a new one.".into());
    let token_hash = hash_token(&b.token);
    let mut tx = s.pools.system.begin().await?;
    let peek = db::auth::peek_email_token(&mut tx, &b.purpose, &token_hash)
        .await?
        .ok_or_else(invalid)?;
    let same_browser = auth::cookie_value(&headers, LINK_COOKIE)
        .is_some_and(|n| crypto::same(&hash_token(n), &peek.browser_hash));
    if !same_browser && !b.confirm {
        tx.rollback().await?;
        return Ok((StatusCode::CONFLICT, Json(json!({ "confirm_email": peek.email }))).into_response());
    }
    let t = db::auth::consume_email_token(&mut tx, &b.purpose, &token_hash)
        .await?
        .ok_or_else(invalid)?;
    let user = match db::auth::user_by_email(&mut tx, &t.email).await? {
        Some(u) => u,
        None => {
            // A password typed in another browser isn't trusted: the account
            // starts without one, and the owner can set it in Settings.
            let pw = if same_browser {
                t.password_hash.as_deref()
            } else {
                None
            };
            let u = db::auth::create_user(&mut tx, &t.email, pw, true).await?;
            audit_user(&mut tx, u.id, "account.created", &b.purpose, &origin.ip_prefix).await?;
            u
        }
    };
    tx.commit().await?;
    let (cookies, pending) = sign_in_cookies(&s, &user, &origin, &headers, &b.purpose, same_browser).await?;
    let mut res = Json(json!({ "mfa_required": pending })).into_response();
    for c in cookies {
        auth::set_cookie(&mut res, &c)?;
    }
    auth::set_cookie(&mut res, &auth::clear_cookie(LINK_COOKIE))?;
    Ok(res)
}

/// Cookies to set after a first factor, and whether 2FA is still needed.
/// `claim_guest` only when this browser is the one that started sign-in;
/// clears the guest cookie when its scans were claimed.
pub async fn sign_in_cookies(
    s: &AppStateRef,
    user: &db::auth::User,
    origin: &Origin,
    headers: &HeaderMap,
    how: &str,
    claim_guest: bool,
) -> Result<(Vec<String>, bool), ApiError> {
    let guest = if claim_guest {
        guest::from_cookie(headers, s).await?
    } else {
        None
    };
    let issued = auth::issue_session(s, user, origin, guest, how).await?;
    let mut cookies = vec![issued.cookie];
    if guest.is_some() && !issued.mfa_pending {
        cookies.push(auth::clear_cookie(guest::COOKIE));
    }
    Ok((cookies, issued.mfa_pending))
}

pub async fn login(
    State(s): State<AppStateRef>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(b): Json<Credentials>,
) -> Result<Response, ApiError> {
    let origin = Origin::from(peer, &headers, &s);
    let email = normalise_email(&b.email)?;
    limited(&s, &origin)?;
    let fail_key = format!("{email}|{}", origin.ip_prefix);
    if s.limits.failed_logins.blocked(&fail_key) {
        return Err(slow_down());
    }
    let user = {
        let mut c = s.pools.system.acquire().await?;
        db::auth::user_by_email(&mut c, &email).await?
    };
    let hash = user
        .as_ref()
        .and_then(|u| u.password_hash.clone())
        .unwrap_or_else(|| s.dummy_hash.clone());
    let pw = b.password.clone();
    let ok = tokio::task::spawn_blocking(move || password::verify(&pw, &hash))
        .await
        .unwrap_or(false);
    let Some(user) = user.filter(|u| ok && u.password_hash.is_some()) else {
        s.limits.failed_logins.hit(&fail_key);
        if let Some(u) = user_for_audit(&s, &email).await {
            let mut c = s.pools.system.acquire().await?;
            audit_user(&mut c, u, "signin.failed", "password", &origin.ip_prefix).await?;
        }
        return Err(ApiError::Unauthorized("Email or password is wrong."));
    };
    let (cookies, pending) = sign_in_cookies(&s, &user, &origin, &headers, "password", true).await?;
    let mut res = Json(json!({ "mfa_required": pending })).into_response();
    for c in cookies {
        auth::set_cookie(&mut res, &c)?;
    }
    Ok(res)
}

async fn user_for_audit(s: &AppStateRef, email: &str) -> Option<Uuid> {
    let mut c = s.pools.system.acquire().await.ok()?;
    db::auth::user_by_email(&mut c, email)
        .await
        .ok()
        .flatten()
        .map(|u| u.id)
}

pub async fn logout(State(s): State<AppStateRef>, Pending(ctx): Pending) -> Result<Response, ApiError> {
    let mut c = s.pools.system.acquire().await?;
    db::auth::delete_session(&mut c, ctx.session.id).await?;
    audit_user(&mut c, ctx.session.user_id, "signout", "", &ctx.ip_prefix).await?;
    let mut res = StatusCode::NO_CONTENT.into_response();
    auth::set_cookie(&mut res, &auth::clear_cookie(auth::SESSION_COOKIE))?;
    Ok(res)
}

/// The signed-in user, their workspaces and the CSRF token, or 401.
/// A pending session sees only that it must finish 2FA.
pub async fn me(
    State(s): State<AppStateRef>,
    Pending(ctx): Pending,
) -> Result<Json<serde_json::Value>, ApiError> {
    if ctx.session.mfa_pending {
        return Ok(Json(
            json!({ "mfa_required": true, "csrf_token": ctx.session.csrf_token }),
        ));
    }
    let mut c = s.pools.system.acquire().await?;
    let user = db::auth::user(&mut c, ctx.session.user_id)
        .await?
        .ok_or(ApiError::Unauthorized("Sign in to continue."))?;
    let workspaces = db::workspaces::memberships(&mut c, user.id).await?;
    Ok(Json(json!({
        "mfa_required": false,
        "csrf_token": ctx.session.csrf_token,
        "user": {
            "id": user.id,
            "email": user.email,
            "has_password": user.password_hash.is_some(),
            "two_factor": user.has_totp(),
        },
        "workspaces": workspaces,
    })))
}

#[derive(Deserialize)]
pub struct PasswordChange {
    current: Option<String>,
    new: String,
}

/// Sets or changes the password. Other sessions are signed out.
pub async fn change_password(
    State(s): State<AppStateRef>,
    signed: Signed,
    Json(b): Json<PasswordChange>,
) -> Result<StatusCode, ApiError> {
    let ctx = &signed.0;
    if !s.limits.per_ip.allow(&ctx.ip_prefix) {
        return Err(ApiError::TooMany(limits::SLOW_DOWN.into()));
    }
    let mut c = s.pools.system.acquire().await?;
    let user = db::auth::user(&mut c, ctx.session.user_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if let Some(h) = &user.password_hash {
        let current = b.current.unwrap_or_default();
        let h = h.clone();
        let ok = tokio::task::spawn_blocking(move || password::verify(&current, &h))
            .await
            .unwrap_or(false);
        if !ok {
            return Err(ApiError::BadRequest("Your current password is wrong.".into()));
        }
    }
    password::check_new(&b.new, s.breached.as_ref())
        .await
        .map_err(|m| ApiError::BadRequest(m.into()))?;
    let hash = hash_password(b.new.clone()).await?;
    db::auth::set_password(&mut c, user.id, Some(&hash)).await?;
    db::auth::revoke_all_sessions(&mut c, user.id, Some(ctx.session.id)).await?;
    audit_user(&mut c, user.id, "password.changed", "", &ctx.ip_prefix).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn sessions(
    State(s): State<AppStateRef>,
    signed: Signed,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut c = s.pools.system.acquire().await?;
    let list = db::auth::list_sessions(&mut c, signed.user_id()).await?;
    Ok(Json(json!({ "current": signed.0.session.id, "sessions": list })))
}

pub async fn revoke_session(
    State(s): State<AppStateRef>,
    signed: Signed,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let mut c = s.pools.system.acquire().await?;
    if !db::auth::revoke_session(&mut c, signed.user_id(), id).await? {
        return Err(ApiError::NotFound);
    }
    audit_user(
        &mut c,
        signed.user_id(),
        "session.revoked",
        &id.to_string(),
        &signed.0.ip_prefix,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn my_audit(
    State(s): State<AppStateRef>,
    signed: Signed,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut c = s.pools.system.acquire().await?;
    let rows = db::audit::for_user(&mut c, signed.user_id(), 100).await?;
    Ok(Json(json!(rows)))
}

// Two-factor -------------------------------------------------------------------

/// RFC 6238: SHA-1, 6 digits, 30-second steps, one step of skew either way.
fn totp(secret: &[u8], email: &str) -> Result<Totp, ApiError> {
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(Secret::from(secret.to_vec()))
        .with_issuer(Some("Sealant"))
        .with_account_name(email)
        .build()
        .map_err(|_| ApiError::Internal)
}

fn open_secret(s: &AppStateRef, user: &db::auth::User) -> Result<Vec<u8>, ApiError> {
    let enc = user.totp_secret_enc.as_deref().ok_or(ApiError::NotFound)?;
    s.sealer
        .open(enc, user.id.as_bytes())
        .map_err(|_| ApiError::Internal)
}

/// Starts setup: a new secret, shown once as a setup key and otpauth URI.
pub async fn totp_setup(
    State(s): State<AppStateRef>,
    signed: Signed,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut c = s.pools.system.acquire().await?;
    let user = db::auth::user(&mut c, signed.user_id())
        .await?
        .ok_or(ApiError::NotFound)?;
    if user.has_totp() {
        return Err(ApiError::BadRequest(
            "Two-factor authentication is already on.".into(),
        ));
    }
    let mut secret = [0u8; 20];
    getrandom::fill(&mut secret).map_err(|_| ApiError::Internal)?;
    let t = totp(&secret, &user.email)?;
    let sealed = s
        .sealer
        .seal(&secret, user.id.as_bytes())
        .map_err(|_| ApiError::Internal)?;
    db::auth::set_totp_secret(&mut c, user.id, Some(&sealed)).await?;
    Ok(Json(json!({
        "setup_key": Secret::from(secret.to_vec()).to_base32(),
        "otpauth_uri": t.to_url().map_err(|_| ApiError::Internal)?,
    })))
}

#[derive(Deserialize)]
pub struct Code {
    code: String,
}

fn recovery_code() -> Result<String, ApiError> {
    const A: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut raw = [0u8; 10];
    getrandom::fill(&mut raw).map_err(|_| ApiError::Internal)?;
    let s: String = raw.iter().map(|b| A[usize::from(*b) % A.len()] as char).collect();
    Ok(format!("{}-{}", &s[..5], &s[5..]))
}

async fn new_recovery_codes(c: &mut db::PgConnection, user_id: Uuid) -> Result<Vec<String>, ApiError> {
    let codes: Vec<String> = (0..RECOVERY_CODES)
        .map(|_| recovery_code())
        .collect::<Result<_, _>>()?;
    let for_hash = codes.clone();
    let hashes = tokio::task::spawn_blocking(move || {
        for_hash
            .iter()
            .map(|c| password::hash(c))
            .collect::<Result<Vec<_>, _>>()
    })
    .await
    .map_err(|_| ApiError::Internal)?
    .map_err(|_| ApiError::Internal)?;
    db::auth::replace_recovery_codes(c, user_id, &hashes).await?;
    Ok(codes)
}

/// Finishes setup with a first code. Returns recovery codes, shown once.
pub async fn totp_enable(
    State(s): State<AppStateRef>,
    signed: Signed,
    Json(b): Json<Code>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !s.limits.per_ip.allow(&signed.0.ip_prefix) {
        return Err(ApiError::TooMany(limits::SLOW_DOWN.into()));
    }
    let mut tx = s.pools.system.begin().await?;
    let user = db::auth::user(&mut tx, signed.user_id())
        .await?
        .ok_or(ApiError::NotFound)?;
    if user.has_totp() {
        return Err(ApiError::BadRequest(
            "Two-factor authentication is already on.".into(),
        ));
    }
    let secret = open_secret(&s, &user)?;
    let step = totp(&secret, &user.email)?
        .check_current(b.code.trim())
        .ok_or_else(|| {
            ApiError::BadRequest("That code isn't right. Check your authenticator app's clock.".into())
        })?;
    db::auth::enable_totp(
        &mut tx,
        user.id,
        i64::try_from(step).map_err(|_| ApiError::Internal)?,
    )
    .await?;
    let codes = new_recovery_codes(&mut tx, user.id).await?;
    db::auth::revoke_all_sessions(&mut tx, user.id, Some(signed.0.session.id)).await?;
    audit_user(&mut tx, user.id, "2fa.enabled", "totp", &signed.0.ip_prefix).await?;
    tx.commit().await?;
    Ok(Json(json!({ "recovery_codes": codes })))
}

#[derive(Deserialize)]
pub struct SecondFactor {
    code: Option<String>,
    recovery_code: Option<String>,
}

/// Finishes sign-in for a pending session with a TOTP or recovery code. The
/// session is replaced by a new one (new token, not pending).
pub async fn totp_verify(
    State(s): State<AppStateRef>,
    headers: HeaderMap,
    Pending(ctx): Pending,
    Json(b): Json<SecondFactor>,
) -> Result<Response, ApiError> {
    if !ctx.session.mfa_pending {
        return Err(ApiError::BadRequest("You're already signed in.".into()));
    }
    let mut tx = s.pools.system.begin().await?;
    if !db::auth::count_mfa_attempt(&mut tx, ctx.session.id).await? {
        db::auth::delete_session(&mut tx, ctx.session.id).await?;
        tx.commit().await?;
        return Err(ApiError::Unauthorized("Too many wrong codes. Sign in again."));
    }
    let user = db::auth::user(&mut tx, ctx.session.user_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let ok = match (&b.code, &b.recovery_code) {
        (Some(code), _) => {
            let secret = open_secret(&s, &user)?;
            match totp(&secret, &user.email)?.check_current(code.trim()) {
                Some(step) => {
                    db::auth::use_totp_step(
                        &mut tx,
                        user.id,
                        i64::try_from(step).map_err(|_| ApiError::Internal)?,
                    )
                    .await?
                }
                None => false,
            }
        }
        (None, Some(rc)) => use_recovery_code(&mut tx, user.id, rc.trim()).await?,
        (None, None) => false,
    };
    if !ok {
        tx.commit().await?; // keep the attempt count
        return Err(ApiError::BadRequest("That code isn't right.".into()));
    }
    db::auth::delete_session(&mut tx, ctx.session.id).await?;
    audit_user(
        &mut tx,
        user.id,
        "2fa.passed",
        if b.code.is_some() { "totp" } else { "recovery_code" },
        &ctx.ip_prefix,
    )
    .await?;
    tx.commit().await?;
    let origin = Origin {
        ip_prefix: ctx.ip_prefix.clone(),
        user_agent: headers
            .get(axum::http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned(),
    };
    // A fresh, fully signed-in session. TOTP is on, so build it directly.
    let token = crypto::random_hex(32).map_err(|_| ApiError::Internal)?;
    let csrf = crypto::random_hex(32).map_err(|_| ApiError::Internal)?;
    let guest = guest::from_cookie(&headers, &s).await?;
    let mut tx = s.pools.system.begin().await?;
    db::auth::create_session(
        &mut tx,
        db::auth::NewSession {
            user_id: user.id,
            token_hash: &hash_token(&token),
            csrf_token: &csrf,
            mfa_pending: false,
            ip_prefix: &origin.ip_prefix,
            user_agent: &origin.user_agent,
        },
    )
    .await?;
    if let Some(g) = guest {
        auth::claim_guest(&mut tx, user.id, g).await?;
    }
    tx.commit().await?;
    let mut res = Json(json!({ "mfa_required": false })).into_response();
    auth::set_cookie(&mut res, &auth::session_cookie(&token))?;
    if guest.is_some() {
        auth::set_cookie(&mut res, &auth::clear_cookie(guest::COOKIE))?;
    }
    Ok(res)
}

async fn use_recovery_code(c: &mut db::PgConnection, user_id: Uuid, code: &str) -> Result<bool, ApiError> {
    let codes = db::auth::unused_recovery_codes(c, user_id).await?;
    let code = code.to_lowercase();
    let found = tokio::task::spawn_blocking(move || {
        codes
            .into_iter()
            .find(|rc| password::verify(&code, &rc.code_hash))
            .map(|rc| rc.id)
    })
    .await
    .map_err(|_| ApiError::Internal)?;
    match found {
        Some(id) => Ok(db::auth::use_recovery_code(c, id).await?),
        None => Ok(false),
    }
}

/// Turns 2FA off after a current code. Refused while the user owns a
/// workspace that requires it.
pub async fn totp_disable(
    State(s): State<AppStateRef>,
    signed: Signed,
    Json(b): Json<Code>,
) -> Result<StatusCode, ApiError> {
    if !s.limits.per_ip.allow(&signed.0.ip_prefix) {
        return Err(ApiError::TooMany(limits::SLOW_DOWN.into()));
    }
    let mut tx = s.pools.system.begin().await?;
    let user = db::auth::user(&mut tx, signed.user_id())
        .await?
        .ok_or(ApiError::NotFound)?;
    if !user.has_totp() {
        return Err(ApiError::BadRequest(
            "Two-factor authentication is already off.".into(),
        ));
    }
    let required = db::workspaces::memberships(&mut tx, user.id)
        .await?
        .into_iter()
        .any(|m| m.require_owner_2fa && m.role == db::workspaces::Role::Owner);
    if required {
        return Err(ApiError::Forbidden(
            "You own a workspace that requires two-factor authentication, so it can't be turned off.",
        ));
    }
    let secret = open_secret(&s, &user)?;
    let step = totp(&secret, &user.email)?
        .check_current(b.code.trim())
        .ok_or_else(|| ApiError::BadRequest("That code isn't right.".into()))?;
    if !db::auth::use_totp_step(
        &mut tx,
        user.id,
        i64::try_from(step).map_err(|_| ApiError::Internal)?,
    )
    .await?
    {
        return Err(ApiError::BadRequest(
            "That code was already used. Wait for the next one.".into(),
        ));
    }
    db::auth::set_totp_secret(&mut tx, user.id, None).await?;
    db::auth::replace_recovery_codes(&mut tx, user.id, &[]).await?;
    audit_user(&mut tx, user.id, "2fa.disabled", "totp", &signed.0.ip_prefix).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Explicit claim, for a guest who signs in in another tab.
pub async fn claim_guest(State(s): State<AppStateRef>, caller: Caller) -> Result<Response, ApiError> {
    let user = caller
        .user
        .ok_or(ApiError::Unauthorized("Sign in to continue."))?;
    let guest = caller.guest.ok_or(ApiError::BadRequest(
        "There are no guest scans in this browser.".into(),
    ))?;
    let mut tx = s.pools.system.begin().await?;
    let n = auth::claim_guest(&mut tx, user.session.user_id, guest).await?;
    tx.commit().await?;
    let mut res = Json(json!({ "claimed": n })).into_response();
    auth::set_cookie(&mut res, &auth::clear_cookie(guest::COOKIE))?;
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emails_are_normalised_and_checked() {
        assert_eq!(normalise_email("  Ama@Example.COM ").unwrap(), "ama@example.com");
        for bad in ["", "nope", "a@b", "a @b.com", "@b.com", "a@.com"] {
            assert!(normalise_email(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn recovery_codes_look_right() {
        let c = recovery_code().unwrap();
        assert_eq!(c.len(), 11);
        assert_eq!(&c[5..6], "-");
    }

    #[test]
    fn totp_accepts_the_current_code_and_reports_its_step() {
        let secret = [7u8; 20];
        let t = totp(&secret, "a@b.co").unwrap();
        let now = 1_800_000_000u64;
        let code = t.generate(now).to_string();
        assert_eq!(t.check(&code, now), Some(now / 30));
        assert_eq!(t.check(&code, now + 30 * 5), None, "old codes expire");
    }
}
