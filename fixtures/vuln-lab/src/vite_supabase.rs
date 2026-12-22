//! Imitates a Vite + Supabase app (the Lovable / Bolt shape).
//! Vulnerable: the bundle ships a `service_role` JWT, a `VITE_` OpenAI key used
//! straight from the browser with `dangerouslyAllowBrowser: true`, and a public
//! source map. Clean: only the anon key, AI calls go through its own `/api/chat`,
//! and no source map.

use axum::{
    Json, Router,
    http::header,
    response::{Html, IntoResponse},
    routing::get,
};
use serde_json::json;

use crate::{Twin, fake};

const BUNDLE: &str = "/assets/index-4f2a.js";
const MAP: &str = "/assets/index-4f2a.js.map";

/// `origin` is where this fixture is served; the bundle's Supabase URL points there.
pub fn router(twin: Twin, origin: &str) -> Router {
    let origin = origin.to_owned();
    let base = Router::new()
        .route("/", get(index))
        .route("/rest/v1/", get(postgrest_root))
        .route(BUNDLE, get(move || bundle(twin, origin.clone())));
    match twin {
        Twin::Vulnerable => base.route(MAP, get(source_map)),
        Twin::Clean => base,
    }
}

async fn index() -> Html<String> {
    Html(format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Notes</title>\
         <script type=\"module\" crossorigin src=\"{BUNDLE}\"></script></head>\
         <body><div id=\"root\"></div></body></html>"
    ))
}

fn bundle_source(twin: Twin, origin: &str) -> String {
    let anon = fake::supabase_jwt("anon");
    match twin {
        Twin::Vulnerable => format!(
            "const e={{VITE_SUPABASE_URL:\"{origin}\",VITE_SUPABASE_SERVICE_ROLE_KEY:\"{service}\",\
             VITE_SUPABASE_ANON_KEY:\"{anon}\",VITE_OPENAI_API_KEY:\"{openai}\"}};\
             const sb=createClient(e.VITE_SUPABASE_URL,e.VITE_SUPABASE_SERVICE_ROLE_KEY);\
             const ai=new OpenAI({{apiKey:e.VITE_OPENAI_API_KEY,dangerouslyAllowBrowser:true}});\
             async function ask(q){{return ai.chat.completions.create({{model:\"gpt\",messages:[{{role:\"user\",content:q}}]}})}}\n\
             //# sourceMappingURL=index-4f2a.js.map\n",
            service = fake::supabase_jwt("service_role"),
            openai = fake::openai_key(),
        ),
        Twin::Clean => format!(
            "const e={{VITE_SUPABASE_URL:\"{origin}\",VITE_SUPABASE_ANON_KEY:\"{anon}\"}};\
             const sb=createClient(e.VITE_SUPABASE_URL,e.VITE_SUPABASE_ANON_KEY);\
             async function ask(q){{return fetch(\"/api/chat\",{{method:\"POST\",body:JSON.stringify({{q}})}})}}\n"
        ),
    }
}

async fn bundle(twin: Twin, origin: String) -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript")],
        bundle_source(twin, &origin),
    )
}

async fn source_map() -> Json<serde_json::Value> {
    Json(json!({
        "version": 3,
        "file": "index-4f2a.js",
        "sources": ["../../src/lib/supabase.ts"],
        "sourcesContent": [
            "import { createClient } from '@supabase/supabase-js'\n\
             export const supabase = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY)\n"
        ],
        "names": [],
        "mappings": "AAAA"
    }))
}

/// Minimal PostgREST OpenAPI root listing two tables. Probed only by active checks (M5).
async fn postgrest_root() -> Json<serde_json::Value> {
    Json(json!({
        "swagger": "2.0",
        "info": { "title": "PostgREST API", "version": "12" },
        "paths": { "/": {}, "/profiles": {}, "/notes": {} },
        "definitions": {
            "profiles": { "properties": { "id": {}, "email": {}, "full_name": {} } },
            "notes": { "properties": { "id": {}, "user_id": {}, "body": {} } }
        }
    }))
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    use super::*;

    async fn fetch(twin: Twin, path: &str) -> (StatusCode, String) {
        let res = router(twin, "http://vite.vuln-lab.test:1")
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let body = to_bytes(res.into_body(), 64 * 1024).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn vulnerable_bundle_plants_every_flaw() {
        let (_, html) = fetch(Twin::Vulnerable, "/").await;
        assert!(html.contains(BUNDLE));
        let (_, js) = fetch(Twin::Vulnerable, BUNDLE).await;
        assert!(js.contains(&fake::supabase_jwt("service_role")));
        assert!(js.contains("VITE_OPENAI_API_KEY:\"sk-proj-"));
        assert!(js.contains("dangerouslyAllowBrowser:true"));
        assert!(js.contains("//# sourceMappingURL="));
        let (status, map) = fetch(Twin::Vulnerable, MAP).await;
        assert_eq!(status, StatusCode::OK);
        assert!(map.contains("sourcesContent"));
    }

    #[tokio::test]
    async fn clean_bundle_has_only_the_anon_key() {
        let (_, js) = fetch(Twin::Clean, BUNDLE).await;
        assert!(js.contains(&fake::supabase_jwt("anon")));
        assert!(!js.contains(&fake::supabase_jwt("service_role")));
        for needle in ["sk-proj-", "dangerouslyAllowBrowser", "sourceMappingURL"] {
            assert!(!js.contains(needle), "{needle}");
        }
        assert_eq!(fetch(Twin::Clean, MAP).await.0, StatusCode::NOT_FOUND);
    }
}
