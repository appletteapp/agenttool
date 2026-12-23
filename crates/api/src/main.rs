//! Sealant HTTP API. Never touches target sites: only the worker does.

mod account;
mod ai_routes;
mod auth;
mod error;
mod guest;
mod limits;
mod mail;
mod net;
mod oauth;
mod password;
mod scans;
mod turnstile;
mod workspaces;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Context;
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use safe_http::{Client, Dns, HickoryDns};
use serde_json::json;
use tower_http::{
    limit::RequestBodyLimitLayer,
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    timeout::TimeoutLayer,
    trace::TraceLayer,
};

pub struct AppState {
    pub pools: db::Pools,
    /// Seals TOTP secrets and OAuth sign-in state (SEALANT_MASTER_KEY).
    pub sealer: crypto::Sealer,
    pub mailer: Arc<dyn mail::Mailer>,
    pub breached: Arc<dyn password::Breached>,
    pub oauth: oauth::Providers,
    pub limits: limits::Limits,
    /// Argon2 hash of a random value, verified for unknown addresses.
    pub dummy_hash: String,
    /// For intake only: URL rules and DNS answers. Never fetches targets.
    pub scanner_policy: Client,
    pub turnstile: Arc<dyn turnstile::Verify>,
    pub turnstile_site_key: String,
    /// Exact origin allowed to send state-changing requests, e.g. https://sealant.app
    pub app_origin: String,
    /// Address of the reverse proxy whose X-Forwarded-For we trust.
    pub trusted_proxy: Option<std::net::IpAddr>,
    pub streams: scans::StreamLimits,
    /// Cloud provider client, self-hosted Ollama and platform key (docs/AI.md).
    pub ai: ai::config::ServerAi,
    /// Wraps workspace data keys for AI keys (SEALANT_AI_KEK). Separate from
    /// the master key, so the worker can open AI keys without holding the key
    /// that seals accounts. None: AI keys can't be saved.
    pub ai_kek: Option<crypto::Sealer>,
}

pub type AppStateRef = Arc<AppState>;

pub fn app(state: AppStateRef) -> Router {
    let api = Router::new()
        .route("/config", get(config))
        .route("/presets", get(scans::presets))
        .route("/guest/session", post(guest::create_session))
        .route("/guest/claim", post(account::claim_guest))
        .route("/auth/signup", post(account::signup))
        .route("/auth/login", post(account::login))
        .route("/auth/logout", post(account::logout))
        .route("/auth/magic-link", post(account::magic_link))
        .route("/auth/consume", post(account::consume))
        .route("/auth/password", post(account::change_password))
        .route("/auth/totp/setup", post(account::totp_setup))
        .route("/auth/totp/enable", post(account::totp_enable))
        .route("/auth/totp/disable", post(account::totp_disable))
        .route("/auth/totp/verify", post(account::totp_verify))
        .route("/auth/oauth/{provider}/start", get(oauth::start))
        .route("/auth/oauth/{provider}/callback", get(oauth::callback))
        .route("/me", get(account::me))
        .route("/me/audit", get(account::my_audit))
        .route("/sessions", get(account::sessions))
        .route("/sessions/{id}", delete(account::revoke_session))
        .route("/invites/accept", post(workspaces::accept_invite))
        .route("/workspaces", get(workspaces::list).post(workspaces::create))
        .route("/workspaces/{ws}", get(workspaces::get).patch(workspaces::patch))
        .route("/workspaces/{ws}/members", get(workspaces::members))
        .route(
            "/workspaces/{ws}/members/{user}",
            axum::routing::patch(workspaces::set_role).delete(workspaces::remove_member),
        )
        .route("/workspaces/{ws}/invites", post(workspaces::invite))
        .route("/workspaces/{ws}/invites/{id}", delete(workspaces::revoke_invite))
        .route("/workspaces/{ws}/audit", get(workspaces::audit_log))
        .route("/workspaces/{ws}/scans", get(scans::list))
        .route(
            "/workspaces/{ws}/domains",
            get(workspaces::domains).post(workspaces::add_domain),
        )
        .route("/workspaces/{ws}/domains/{id}", delete(workspaces::delete_domain))
        .route(
            "/workspaces/{ws}/domains/{id}/check",
            post(workspaces::check_domain),
        )
        .route("/scans", post(scans::create))
        .route("/scans/{id}", get(scans::get))
        .route("/scans/{id}/events", get(scans::events))
        .route("/scans/{id}/cancel", post(scans::cancel))
        .route("/scans/{id}/ai", get(ai_routes::get).post(ai_routes::rerun))
        .route("/scans/{id}/ai/requests", get(ai_routes::bridge_pending))
        .route(
            "/workspaces/{ws}/ai",
            get(ai_routes::settings).put(ai_routes::put_settings),
        )
        .route("/workspaces/{ws}/ai/keys", post(ai_routes::add_key))
        .route("/workspaces/{ws}/ai/keys/{id}", delete(ai_routes::delete_key))
        .route("/workspaces/{ws}/ai/keys/{id}/test", post(ai_routes::test_key))
        // Everything above: 16 KiB bodies, 30 s.
        .route_layer(RequestBodyLimitLayer::new(16 * 1024))
        .route_layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        // A local model's reply can be long; Ask waits on a model.
        .route("/scans/{id}/ai/requests/{rid}", post(ai_routes::bridge_answer))
        .route("/scans/{id}/ask", post(ai_routes::ask))
        .route_layer(RequestBodyLimitLayer::new(256 * 1024))
        .route_layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(120),
        ));
    let api = lab_routes(api).layer(middleware::from_fn_with_state(state.clone(), same_origin_writes));
    Router::new()
        .route("/healthz", get(healthz))
        .nest("/api", api)
        .with_state(state)
        // Per-route limits are set above; this bounds anything else.
        .layer(RequestBodyLimitLayer::new(256 * 1024))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(120),
        ))
        // Paths only: query strings can carry OAuth codes and state.
        .layer(TraceLayer::new_for_http().make_span_with(|req: &axum::http::Request<axum::body::Body>| {
            tracing::info_span!("request", method = %req.method(), path = %req.uri().path())
        }))
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
}

async fn healthz(State(s): State<AppStateRef>) -> Response {
    match sqlx_ping(&s.pools.system).await {
        true => Json(json!({ "status": "ok" })).into_response(),
        false => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "db unavailable" })),
        )
            .into_response(),
    }
}

async fn sqlx_ping(pool: &db::PgPool) -> bool {
    pool.acquire().await.is_ok()
}

async fn config(State(s): State<AppStateRef>) -> Json<serde_json::Value> {
    Json(json!({ "turnstile_site_key": s.turnstile_site_key, "oauth": s.oauth.enabled() }))
}

/// Test-only routes (vuln-lab feature, debug builds): e2e tests read the
/// mail that the outbox kept instead of sending.
fn lab_routes(api: Router<AppStateRef>) -> Router<AppStateRef> {
    #[cfg(feature = "vuln-lab")]
    if std::env::var("SEALANT_VULN_LAB").as_deref() == Ok("1") {
        return api.route("/dev/outbox", get(dev_outbox));
    }
    api
}

#[cfg(feature = "vuln-lab")]
#[derive(serde::Deserialize)]
struct OutboxQuery {
    to: String,
}

#[cfg(feature = "vuln-lab")]
async fn dev_outbox(
    State(s): State<AppStateRef>,
    axum::extract::Query(q): axum::extract::Query<OutboxQuery>,
) -> Result<Json<serde_json::Value>, error::ApiError> {
    let mut c = s.pools.system.acquire().await?;
    let mail = db::auth::outbox_latest(&mut c, &q.to.to_lowercase()).await?;
    Ok(Json(json!(mail)))
}

/// CSRF defence, first layer: every non-GET request must carry an Origin
/// header equal to the app's own origin. Signed-in writes also need the
/// session's CSRF token (auth.rs); SameSite=Lax cookies and JSON-only bodies
/// are further layers.
async fn same_origin_writes(State(s): State<AppStateRef>, req: Request, next: Next) -> Response {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        let ok =
            req.headers().get(header::ORIGIN).and_then(|o| o.to_str().ok()) == Some(s.app_origin.as_str());
        if !ok {
            return error::ApiError::Forbidden("This request didn't come from the Sealant app.")
                .into_response();
        }
    }
    next.run(req).await
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    telemetry::init();
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    // `api migrate`: the one step that holds the owner's credential. It runs
    // migrations and sets the service roles' passwords, then exits.
    if std::env::args().nth(1).as_deref() == Some("migrate") {
        let owner = env("DATABASE_URL").context("DATABASE_URL (the owner) is required to migrate")?;
        let app_pw = env("SEALANT_APP_DB_PASSWORD");
        let system_pw = env("SEALANT_SYSTEM_DB_PASSWORD");
        let mut passwords = Vec::new();
        if let Some(p) = app_pw.as_deref() {
            passwords.push(("sealant_app", p));
        }
        if let Some(p) = system_pw.as_deref() {
            passwords.push(("sealant_system", p));
        }
        db::migrate(&owner, &passwords).await.context("run migrations")?;
        tracing::info!("migrations applied");
        return Ok(());
    }
    let pools = db::Pools::connect(
        &env("DATABASE_APP_URL").context("DATABASE_APP_URL is required (log in as sealant_app)")?,
        &env("DATABASE_SYSTEM_URL").context("DATABASE_SYSTEM_URL is required (log in as sealant_system)")?,
    )
    .await
    .context("connect to database")?;

    let dns: Arc<dyn Dns> = Arc::new(HickoryDns::from_system()?);
    let dns_ai = dns.clone();
    let app_origin = env("APP_ORIGIN").context("APP_ORIGIN is required, e.g. http://127.0.0.1:5173")?;
    let sealer = crypto::Sealer::from_base64(
        &env("SEALANT_MASTER_KEY").context("SEALANT_MASTER_KEY is required: 32 random bytes, base64")?,
    )?;
    // Certificate-checking client for calls that carry credentials.
    let strict = Client::builder(dns.clone()).user_agent("Sealant/1.0").build()?;
    let mailer: Arc<dyn mail::Mailer> = match env("RESEND_API_KEY") {
        Some(api_key) => Arc::new(mail::Resend {
            client: strict.clone(),
            api_key,
            from: env("MAIL_FROM").context("MAIL_FROM is required with RESEND_API_KEY")?,
        }),
        // The outbox keeps live sign-in links, so it's for debug builds only
        // (security review M3, finding 7).
        #[cfg(debug_assertions)]
        None => {
            tracing::warn!("RESEND_API_KEY not set: email goes to the outbox table, not to people");
            Arc::new(mail::Outbox {
                pool: pools.system.clone(),
            })
        }
        #[cfg(not(debug_assertions))]
        None => anyhow::bail!("RESEND_API_KEY is required in release builds"),
    };
    let oauth = oauth::Providers {
        github: env("GITHUB_CLIENT_ID")
            .zip(env("GITHUB_CLIENT_SECRET"))
            .and_then(|(id, secret)| oauth::Provider::github(id, secret)),
        google: env("GOOGLE_CLIENT_ID")
            .zip(env("GOOGLE_CLIENT_SECRET"))
            .and_then(|(id, secret)| oauth::Provider::google(id, secret)),
        client: Some(strict.clone()),
    };
    let state = AppState {
        pools,
        sealer,
        mailer,
        breached: Arc::new(password::Hibp {
            client: strict.clone(),
        }),
        oauth,
        limits: limits::Limits::default(),
        dummy_hash: password::dummy_hash(),
        scanner_policy: lab_or(Client::builder(dns.clone()), dns.clone())?.build()?,
        turnstile: turnstile::from_env(Client::builder(dns).build()?, &app_origin)?,
        turnstile_site_key: env("TURNSTILE_SITE_KEY").unwrap_or_default(),
        app_origin,
        streams: scans::StreamLimits::default(),
        ai: ai::config::ServerAi::from_env(dns_ai, "Sealant/1.0")?,
        ai_kek: env("SEALANT_AI_KEK")
            .map(|k| crypto::Sealer::from_base64(&k))
            .transpose()?,
        trusted_proxy: env("TRUSTED_PROXY")
            .map(|v| v.parse())
            .transpose()
            .context("TRUSTED_PROXY must be an IP")?,
    };

    let addr: SocketAddr = env("API_ADDR")
        .unwrap_or_else(|| "127.0.0.1:8080".into())
        .parse()
        .context("API_ADDR")?;
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind {addr}"))?;
    tracing::info!(%addr, "api listening");
    axum::serve(
        listener,
        app(Arc::new(state)).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("server error")
}

/// In vuln-lab mode (debug builds with SEALANT_VULN_LAB) intake accepts lab hosts.
fn lab_or(builder: safe_http::ClientBuilder, dns: Arc<dyn Dns>) -> anyhow::Result<safe_http::ClientBuilder> {
    #[cfg(feature = "vuln-lab")]
    if std::env::var("SEALANT_VULN_LAB").as_deref() == Ok("1") {
        let base = std::env::var("VULN_LAB_BASE_PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(4101);
        tracing::warn!(base, "vuln-lab mode: lab hosts accepted at intake");
        return Ok(vuln_lab::scanner_client(base, dns, false)?.0);
    }
    let _ = dns;
    Ok(builder)
}

/// Ctrl-C or SIGTERM (what `docker compose down` sends).
async fn shutdown_signal() {
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = term => {}
    }
}

#[cfg(test)]
mod tests;
