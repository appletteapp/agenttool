//! Sealant HTTP API. Never touches target sites: only the worker does.

mod error;
mod guest;
mod net;
mod scans;
mod turnstile;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Context;
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use db::PgPool;
use safe_http::{Client, Dns, HickoryDns};
use serde_json::json;
use tower_http::{
    limit::RequestBodyLimitLayer,
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    timeout::TimeoutLayer,
    trace::TraceLayer,
};

pub struct AppState {
    pub pool: PgPool,
    /// For intake only: URL rules and DNS answers. Never fetches targets.
    pub scanner_policy: Client,
    pub turnstile: Arc<dyn turnstile::Verify>,
    pub turnstile_site_key: String,
    /// Exact origin allowed to send state-changing requests, e.g. https://sealant.app
    pub app_origin: String,
    /// Address of the reverse proxy whose X-Forwarded-For we trust.
    pub trusted_proxy: Option<std::net::IpAddr>,
    pub streams: scans::StreamLimits,
}

pub type AppStateRef = Arc<AppState>;

pub fn app(state: AppStateRef) -> Router {
    let api = Router::new()
        .route("/config", get(config))
        .route("/presets", get(scans::presets))
        .route("/guest/session", post(guest::create_session))
        .route("/scans", post(scans::create))
        .route("/scans/{id}", get(scans::get))
        .route("/scans/{id}/events", get(scans::events))
        .route("/scans/{id}/cancel", post(scans::cancel))
        .layer(middleware::from_fn_with_state(state.clone(), same_origin_writes));
    Router::new()
        .route("/healthz", get(healthz))
        .nest("/api", api)
        .with_state(state)
        .layer(RequestBodyLimitLayer::new(16 * 1024))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(TraceLayer::new_for_http())
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
}

async fn healthz(State(s): State<AppStateRef>) -> Response {
    match sqlx_ping(&s.pool).await {
        true => Json(json!({ "status": "ok" })).into_response(),
        false => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "db unavailable" })),
        )
            .into_response(),
    }
}

async fn sqlx_ping(pool: &PgPool) -> bool {
    pool.acquire().await.is_ok()
}

async fn config(State(s): State<AppStateRef>) -> Json<serde_json::Value> {
    Json(json!({ "turnstile_site_key": s.turnstile_site_key }))
}

/// CSRF defence for M1 (no login yet): every non-GET request must carry an
/// Origin header equal to the app's own origin. SameSite=Lax cookies and
/// JSON-only bodies are the other two layers.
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
    let db_url = env("DATABASE_URL").context("DATABASE_URL is required")?;
    let pool = db::connect(&db_url).await.context("connect to database")?;
    db::MIGRATOR.run(&pool).await.context("run migrations")?;

    let dns: Arc<dyn Dns> = Arc::new(HickoryDns::from_system()?);
    let app_origin = env("APP_ORIGIN").context("APP_ORIGIN is required, e.g. http://127.0.0.1:5173")?;
    let state = AppState {
        pool,
        scanner_policy: lab_or(Client::builder(dns.clone()), dns.clone())?.build()?,
        turnstile: turnstile::from_env(Client::builder(dns).build()?, &app_origin)?,
        turnstile_site_key: env("TURNSTILE_SITE_KEY").unwrap_or_default(),
        app_origin,
        streams: scans::StreamLimits::default(),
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
        return Ok(vuln_lab::scanner_client(base, dns)?.0);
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
