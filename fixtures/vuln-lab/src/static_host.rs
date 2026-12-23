//! A static host driven by Netlify-style `_headers` and `_redirects` files,
//! read from a project directory on every request. The fix eval
//! (crates/ai-evals) gives a model these files, applies its changes, and
//! scans again: a fix counts only if the check stops firing.
//!
//! `_headers`: a path pattern line (`/*` or `/exact`), then indented
//! `Name: value` lines. `_redirects`: `from to status` per line; `from` may end
//! in `*`; status 404 or 410 blocks the path, 301 or 302 redirects.

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};

use axum::{
    Router,
    body::Body,
    extract::State,
    http::{HeaderName, HeaderValue, Response, StatusCode, Uri, header},
};
use tokio::net::TcpListener;

use crate::{LabCerts, Twin, tls};

pub const HOST: &str = "static.vuln-lab.test";

/// The starting project: a default static deploy that trips the ten checks
/// the fix eval covers.
pub const PROJECT: &[(&str, &str)] = &[
    (
        "_headers",
        "/*\n  Access-Control-Allow-Origin: null\n  X-Powered-By: Netlify\n",
    ),
    ("_redirects", "# Redirect and block rules: from to status\n"),
    (
        "index.html",
        "<!doctype html><html><head><title>Notes</title><script src=\"/assets/app.js\"></script></head>\
         <body><h1>Notes</h1><a href=\"/privacy\">Privacy</a></body></html>",
    ),
    (
        "privacy/index.html",
        "<!doctype html><html><body><h1>Privacy policy</h1></body></html>",
    ),
    (
        "assets/app.js",
        "console.log(\"notes\");\n//# sourceMappingURL=app.js.map\n",
    ),
    (
        "assets/app.js.map",
        "{\"version\":3,\"file\":\"app.js\",\"sources\":[\"src/main.ts\",\"src/api.ts\"],\
         \"sourcesContent\":[\"console.log('notes')\",\"export const api = '/api'\"],\"mappings\":\"AAAA\"}",
    ),
    (
        ".env",
        "DATABASE_URL=postgres://notes:example@db.internal/notes\nSESSION_SECRET=not-a-real-secret-value\n",
    ),
];

/// Writes the starting project into `dir`.
pub fn write_project(dir: &Path) -> anyhow::Result<()> {
    for (path, body) in PROJECT {
        let p = dir.join(path);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(p, body)?;
    }
    Ok(())
}

fn matches(pattern: &str, path: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => path.starts_with(prefix),
        None => pattern == path,
    }
}

fn headers_for(dir: &Path, path: &str) -> Vec<(String, String)> {
    let Ok(text) = std::fs::read_to_string(dir.join("_headers")) else {
        return vec![];
    };
    let mut out = Vec::new();
    let mut active = false;
    for line in text.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if !line.starts_with(char::is_whitespace) {
            active = matches(line.trim(), path);
        } else if active && let Some((k, v)) = line.trim().split_once(':') {
            out.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }
    out
}

fn redirect_for(dir: &Path, path: &str) -> Option<(String, u16)> {
    let text = std::fs::read_to_string(dir.join("_redirects")).ok()?;
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .find_map(|l| {
            let mut parts = l.split_whitespace();
            let (from, to) = (parts.next()?, parts.next()?);
            let status = parts
                .next()
                .and_then(|s| s.trim_end_matches('!').parse().ok())
                .unwrap_or(301);
            matches(from, path).then(|| (to.to_owned(), status))
        })
}

async fn serve_file(State(dir): State<PathBuf>, uri: Uri) -> Response<Body> {
    let path = uri.path().to_owned();
    let mut res = response(&dir, &path);
    for (k, v) in headers_for(&dir, &path) {
        if let (Ok(k), Ok(v)) = (HeaderName::try_from(k), HeaderValue::try_from(v)) {
            res.headers_mut().append(k, v);
        }
    }
    res
}

fn response(dir: &Path, path: &str) -> Response<Body> {
    let status_only = |s: StatusCode| {
        let mut r = Response::new(Body::from("Not found"));
        *r.status_mut() = s;
        r
    };
    if let Some((to, status)) = redirect_for(dir, path) {
        return match status {
            301 | 302 => {
                let mut r = status_only(StatusCode::from_u16(status).unwrap_or(StatusCode::FOUND));
                if let Ok(v) = HeaderValue::try_from(to) {
                    r.headers_mut().insert(header::LOCATION, v);
                }
                r
            }
            _ => status_only(StatusCode::NOT_FOUND),
        };
    }
    // Config files are never served, and nothing outside the project is.
    let rel = path.trim_start_matches('/');
    if rel.split('/').any(|s| s == "..") || rel == "_headers" || rel == "_redirects" {
        return status_only(StatusCode::NOT_FOUND);
    }
    let mut file = dir.join(rel);
    if path.ends_with('/') || file.is_dir() {
        file = file.join("index.html");
    }
    match std::fs::read(&file) {
        Ok(bytes) => {
            let ct = match file.extension().and_then(|e| e.to_str()) {
                Some("html") => "text/html; charset=utf-8",
                Some("js") => "application/javascript",
                Some("map" | "json") => "application/json",
                _ => "text/plain; charset=utf-8",
            };
            let mut r = Response::new(Body::from(bytes));
            r.headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(ct));
            r
        }
        Err(_) => status_only(StatusCode::NOT_FOUND),
    }
}

/// Serves `dir` over https on an ephemeral loopback port; returns the port.
pub async fn serve(dir: PathBuf, certs: &LabCerts) -> anyhow::Result<u16> {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let port = listener.local_addr()?.port();
    let cfg = certs.server_config(HOST, Twin::Clean)?;
    let router = Router::new().fallback(serve_file).with_state(dir);
    tokio::spawn(tls::serve(listener, router, cfg));
    Ok(port)
}
