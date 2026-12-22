//! Imitates an Express API.
//! Vulnerable: X-Powered-By, no security headers, CORS reflecting any Origin with
//! credentials, a session cookie without flags, /.env and /.git exposed, no security.txt.
//! Clean: none of that.

use axum::{
    Json, Router,
    extract::Request,
    http::{HeaderMap, HeaderName, HeaderValue, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use serde_json::json;

use crate::{Twin, fake};

const PAGE: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Demo shop</title></head>\
<body><h1>Demo shop</h1><p>Products load from <code>/api/products</code>.</p></body></html>";

pub fn router(twin: Twin) -> Router {
    let base = Router::new()
        .route("/", get(index))
        .route("/api/products", get(products));
    match twin {
        Twin::Vulnerable => base
            .route("/.env", get(env_file))
            .route("/.git/HEAD", get(|| async { "ref: refs/heads/main\n" }))
            .route("/.git/config", get(git_config))
            .layer(middleware::from_fn(vulnerable_headers)),
        Twin::Clean => base
            .route("/.well-known/security.txt", get(security_txt))
            .layer(middleware::from_fn(clean_headers)),
    }
}

async fn index() -> Html<&'static str> {
    Html(PAGE)
}

async fn products() -> Json<serde_json::Value> {
    Json(json!([{ "id": 1, "name": "Mug", "price": 12 }, { "id": 2, "name": "Tote", "price": 18 }]))
}

async fn env_file() -> impl IntoResponse {
    let body = format!(
        "NODE_ENV=production\nDATABASE_URL=postgres://shop:hunter2@db.internal:5432/shop\n\
         STRIPE_SECRET_KEY={}\nOPENAI_API_KEY={}\nAWS_ACCESS_KEY_ID={}\n",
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
        HeaderValue::from_static("session=s%3Afixture-session; Path=/"),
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
        "session=s%3Afixture-session; Path=/; Secure; HttpOnly; SameSite=Lax",
    ),
];

async fn clean_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    // No CORS headers at all: same-origin only.
    let h: &mut HeaderMap = res.headers_mut();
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
        router(twin)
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
        for path in ["/.env", "/.git/HEAD", "/.git/config"] {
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
}
