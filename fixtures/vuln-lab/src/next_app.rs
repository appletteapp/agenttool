//! Imitates a v0 app: Next.js on Vercel.
//! Vulnerable: Next.js 14.1.0, which has the middleware bypass
//! (CVE-2025-29927), and a Stripe secret key behind `NEXT_PUBLIC_`.
//! Clean: Next.js 14.2.25 (fixed) and only the publishable key.

use axum::{
    Router,
    http::header,
    response::{Html, IntoResponse},
    routing::get,
};

use crate::{Twin, fake};

const CHUNK: &str = "/_next/static/chunks/main-7c1e.js";

pub fn router(twin: Twin) -> Router {
    Router::new()
        .route("/", get(index))
        .route(CHUNK, get(move || chunk(twin)))
}

async fn index() -> impl IntoResponse {
    (
        [
            ("x-powered-by", "Next.js"),
            ("x-vercel-id", "fra1::vuln-lab-0001"),
        ],
        Html(format!(
            "<!doctype html><html><head><title>Shop</title>\
             <script src=\"{CHUNK}\" defer></script></head>\
             <body><div id=\"__next\">Shop</div>\
             <script id=\"__NEXT_DATA__\" type=\"application/json\">{{\"buildId\":\"vulnlab\",\"page\":\"/\"}}</script>\
             </body></html>"
        )),
    )
}

async fn chunk(twin: Twin) -> impl IntoResponse {
    let body = match twin {
        Twin::Vulnerable => format!(
            "window.next={{version:\"14.1.0\",appDir:!1}};\
             const env={{NEXT_PUBLIC_STRIPE_SECRET_KEY:\"{}\"}};\n",
            fake::stripe_live_key()
        ),
        Twin::Clean => format!(
            "window.next={{version:\"14.2.25\",appDir:!1}};\
             const env={{NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY:\"{}\"}};\n",
            fake::stripe_publishable_key()
        ),
    };
    ([(header::CONTENT_TYPE, "application/javascript")], body)
}
