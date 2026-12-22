//! A site to verify ownership of. Tests set the token it publishes with
//! `POST /__lab/token` (lab only, on 127.0.0.1): `{"token": "...", "method":
//! "file" | "meta" | "none"}`. The redirecting twin sends every request to
//! another lab host, which must never verify the original.

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::State,
    http::{StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use serde_json::Value;

use crate::Twin;

#[derive(Default)]
struct Published {
    token: String,
    method: String,
}

type Shared = Arc<Mutex<Published>>;

pub fn router(twin: Twin, redirect_to: Option<String>) -> Router {
    if let (Twin::Vulnerable, Some(to)) = (twin, redirect_to) {
        return Router::new().fallback(move || {
            let to = to.clone();
            async move { Redirect::temporary(&to) }
        });
    }
    let state: Shared = Arc::default();
    Router::new()
        .route("/", get(home))
        .route("/.well-known/sealant-verify.txt", get(file))
        .route("/__lab/token", post(set))
        .with_state(state)
}

async fn set(State(s): State<Shared>, Json(v): Json<Value>) -> StatusCode {
    if let Ok(mut p) = s.lock() {
        p.token = v["token"].as_str().unwrap_or_default().to_owned();
        p.method = v["method"].as_str().unwrap_or_default().to_owned();
    }
    StatusCode::NO_CONTENT
}

fn published(s: &Shared, method: &str) -> Option<String> {
    let p = s.lock().ok()?;
    (p.method == method && !p.token.is_empty()).then(|| p.token.clone())
}

async fn home(State(s): State<Shared>) -> Html<String> {
    let meta = published(&s, "meta")
        .map(|t| format!("<meta name=\"sealant-verify\" content=\"{t}\">"))
        .unwrap_or_default();
    Html(format!(
        "<!doctype html><html><head><title>Mine</title>{meta}</head><body>ok</body></html>"
    ))
}

async fn file(State(s): State<Shared>) -> Response {
    match published(&s, "file") {
        Some(t) => ([(header::CONTENT_TYPE, "text/plain")], t).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
