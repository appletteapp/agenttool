//! Imitates an Express app.
//!
//! Vulnerable: X-Powered-By; no CSP, X-Content-Type-Options, Referrer-Policy,
//! Permissions-Policy, frame protection or HSTS; CORS reflecting any Origin with
//! credentials and allowing `null`; a session cookie without flags; /.env,
//! /.git/HEAD, /.git/config and /.DS_Store exposed; plain HTTP served without a
//! redirect; an http:// script on the https page (mixed content); a stack trace
//! at /debug; no security.txt and no privacy policy. Its TLS certificate is
//! wrong too (see tls.rs).
//!
//! Clean: none of that.

use axum::{
    Json, Router,
    extract::Request,
    http::{HeaderName, HeaderValue, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::get,
};
use serde_json::json;

use crate::{Scheme, Twin, fake};

fn page(twin: Twin, title: &str, body: &str) -> Html<String> {
    let (extra_links, extra_head) = match twin {
        // An http:// script: mixed content when the page is served over https.
        Twin::Vulnerable => (
            r#"<a href="/debug">Status</a>"#,
            r#"<script src="http://cdn.vuln-lab.test/widget.js"></script>"#,
        ),
        Twin::Clean => (r#"<a href="/privacy">Privacy policy</a>"#, ""),
    };
    Html(format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title}</title>{extra_head}</head>\
         <body><nav><a href=\"/\">Home</a> <a href=\"/about\">About</a> <a href=\"/pricing\">Pricing</a> {extra_links}</nav>\
         <h1>{title}</h1><p>{body}</p></body></html>"
    ))
}

pub fn router(twin: Twin, _scheme: Scheme) -> Router {
    let base = Router::new()
        .route(
            "/",
            get(move || async move { page(twin, "Demo shop", "Products load from /api/products.") }),
        )
        .route(
            "/about",
            get(move || async move { page(twin, "About", "We sell mugs.") }),
        )
        .route(
            "/pricing",
            get(move || async move { page(twin, "Pricing", "Mugs are $12.") }),
        )
        .route("/api/products", get(products));
    match twin {
        Twin::Vulnerable => base
            .route("/debug", get(stack_trace))
            .route("/.env", get(env_file))
            .route("/.git/HEAD", get(|| async { "ref: refs/heads/main\n" }))
            .route("/.git/config", get(git_config))
            .route("/.DS_Store", get(ds_store))
            .layer(middleware::from_fn(vulnerable_headers)),
        Twin::Clean => base
            .route(
                "/privacy",
                get(move || async move { page(twin, "Privacy policy", "We keep order data for 2 years.") }),
            )
            .route("/.well-known/security.txt", get(security_txt))
            .layer(middleware::from_fn(clean_headers)),
    }
}

/// The clean twin's plain-HTTP side: every path redirects to HTTPS.
pub fn redirect_to_https(host: &'static str, https_port: u16) -> Router {
    Router::new().fallback(move |uri: Uri| async move {
        let path = uri.path_and_query().map_or("/", |p| p.as_str()).to_owned();
        Redirect::permanent(&format!("https://{host}:{https_port}{path}"))
    })
}

async fn products() -> Json<serde_json::Value> {
    Json(json!([{ "id": 1, "name": "Mug", "price": 12 }, { "id": 2, "name": "Tote", "price": 18 }]))
}

async fn stack_trace() -> impl IntoResponse {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        [(header::CONTENT_TYPE, "text/html")],
        "<pre>TypeError: Cannot read properties of undefined (reading 'id')\n    \
         at getOrder (/app/src/routes/orders.js:42:18)\n    \
         at Layer.handle [as handle_request] (/app/node_modules/express/lib/router/layer.js:95:5)\n    \
         at next (/app/node_modules/express/lib/router/route.js:149:13)</pre>",
    )
}

async fn env_file() -> impl IntoResponse {
    let body = format!(
        "NODE_ENV=production\nDATABASE_URL={}\nSTRIPE_SECRET_KEY={}\nOPENAI_API_KEY={}\nAWS_ACCESS_KEY_ID={}\n",
        fake::database_url(),
        fake::stripe_live_key(),
        fake::openai_key(),
        fake::aws_access_key_id()
    );
    ([(header::CONTENT_TYPE, "text/plain")], body)
}

async fn git_config() -> &'static str {
    "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\
     [remote \"origin\"]\n\turl = https://github.com/example/demo-shop.git\n"
}

async fn ds_store() -> impl IntoResponse {
    let mut body = vec![0, 0, 0, 1, b'B', b'u', b'd', b'1'];
    body.extend_from_slice(&[0; 56]);
    ([(header::CONTENT_TYPE, "application/octet-stream")], body)
}

async fn security_txt() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/plain")],
        "Contact: mailto:security@example.com\nExpires: 2030-01-01T00:00:00Z\n",
    )
}

async fn vulnerable_headers(req: Request, next: Next) -> Response {
    let origin = req.headers().get(header::ORIGIN).cloned();
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(
        HeaderName::from_static("x-powered-by"),
        HeaderValue::from_static("Express"),
    );
    h.insert(
        header::SET_COOKIE,
        HeaderValue::from_static("connect.sid=s%3Afixture-session; Path=/"),
    );
    if let Some(origin) = origin {
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        h.insert(
            header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
    }
    res
}

const CLEAN_HEADERS: [(HeaderName, &str); 6] = [
    (
        header::CONTENT_SECURITY_POLICY,
        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'",
    ),
    (
        header::STRICT_TRANSPORT_SECURITY,
        "max-age=31536000; includeSubDomains",
    ),
    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (header::REFERRER_POLICY, "strict-origin-when-cross-origin"),
    (
        HeaderName::from_static("permissions-policy"),
        "camera=(), microphone=(), geolocation=()",
    ),
    (
        header::SET_COOKIE,
        "connect.sid=s%3Afixture-session; Path=/; Secure; HttpOnly; SameSite=Lax",
    ),
];

async fn clean_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    // No CORS headers at all: same-origin only.
    let h = res.headers_mut();
    for (name, value) in CLEAN_HEADERS {
        h.insert(name, HeaderValue::from_static(value));
    }
    res
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    use super::*;

    async fn get(twin: Twin, path: &str, origin: Option<&str>) -> Response {
        let mut req = Request::get(path);
        if let Some(o) = origin {
            req = req.header(header::ORIGIN, o);
        }
        router(twin, Scheme::Https)
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn text(res: Response) -> String {
        String::from_utf8(to_bytes(res.into_body(), 64 * 1024).await.unwrap().to_vec()).unwrap()
    }

    #[tokio::test]
    async fn vulnerable_twin_plants_every_flaw() {
        let res = get(Twin::Vulnerable, "/", Some("https://evil.example")).await;
        let h = res.headers();
        assert_eq!(h["x-powered-by"], "Express");
        assert_eq!(h[header::ACCESS_CONTROL_ALLOW_ORIGIN], "https://evil.example");
        assert_eq!(h[header::ACCESS_CONTROL_ALLOW_CREDENTIALS], "true");
        assert!(!h.contains_key(header::CONTENT_SECURITY_POLICY));
        assert!(!h[header::SET_COOKIE].to_str().unwrap().contains("HttpOnly"));
        assert!(text(res).await.contains("http://cdn.vuln-lab.test/widget.js"));

        let env = text(get(Twin::Vulnerable, "/.env", None).await).await;
        assert!(env.contains("STRIPE_SECRET_KEY=sk_live_"));
        assert!(
            text(get(Twin::Vulnerable, "/.git/HEAD", None).await)
                .await
                .starts_with("ref: refs/heads/")
        );
        assert!(
            text(get(Twin::Vulnerable, "/.git/config", None).await)
                .await
                .contains("[core]")
        );
        assert!(
            text(get(Twin::Vulnerable, "/debug", None).await)
                .await
                .contains("at Layer.handle")
        );
        assert_eq!(
            get(Twin::Vulnerable, "/.well-known/security.txt", None)
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn clean_twin_stays_quiet() {
        let res = get(Twin::Clean, "/", Some("https://evil.example")).await;
        let h = res.headers();
        assert!(!h.contains_key("x-powered-by"));
        assert!(!h.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
        assert!(h.contains_key(header::CONTENT_SECURITY_POLICY));
        assert!(
            h[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .contains("Secure; HttpOnly; SameSite=Lax")
        );
        for path in ["/.env", "/.git/HEAD", "/.git/config", "/.DS_Store", "/debug"] {
            assert_eq!(
                get(Twin::Clean, path, None).await.status(),
                StatusCode::NOT_FOUND,
                "{path}"
            );
        }
        assert!(
            text(get(Twin::Clean, "/.well-known/security.txt", None).await)
                .await
                .contains("Contact:")
        );
    }

    #[tokio::test]
    async fn clean_plain_http_redirects_to_https() {
        let res = redirect_to_https("express-clean.vuln-lab.test", 4112)
            .oneshot(Request::get("/about?x=1").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(
            res.headers()[header::LOCATION],
            "https://express-clean.vuln-lab.test:4112/about?x=1"
        );
    }
}
