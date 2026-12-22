//! Imitates a Lovable app (Vite + React + Supabase).
//! Vulnerable: the bundle ships a `service_role` JWT, a `VITE_` OpenAI key used
//! straight from the browser with `dangerouslyAllowBrowser: true`, a generic
//! `VITE_` secret and a public source map; the page keeps its session token in
//! localStorage, puts a token and an email in URLs, tries to reach cloud
//! metadata, and the Supabase project allows sign-up without email
//! confirmation. Clean: only the anon key, AI calls through its own
//! `/api/chat`, no source map, no stored token, confirmation on.

use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode, header},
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
        .route("/", get(move || index(twin)))
        .route("/account", get(move || index(twin)))
        .route("/rest/v1/", get(postgrest_root))
        .route(
            "/auth/v1/settings",
            get(move |h: HeaderMap| auth_settings(twin, h)),
        )
        .route(BUNDLE, get(move || bundle(twin, origin.clone())));
    match twin {
        Twin::Vulnerable => base.route(MAP, get(source_map)),
        Twin::Clean => base,
    }
}

async fn index(twin: Twin) -> Html<String> {
    let extra = match twin {
        // Tries cloud metadata; the egress proxy must refuse it.
        Twin::Vulnerable => {
            "<script>fetch('http://169.254.169.254/latest/meta-data/').catch(()=>{})</script>\
             <a href=\"/account?email=ama%40example.com\">Account</a>"
                .to_owned()
        }
        Twin::Clean => "<a href=\"/account\">Account</a>".to_owned(),
    };
    Html(format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Notes</title>\
         <meta name=\"author\" content=\"Lovable\">\
         <script type=\"module\" crossorigin src=\"{BUNDLE}\"></script></head>\
         <body><div id=\"root\"></div>{extra}</body></html>"
    ))
}

fn bundle_source(twin: Twin, origin: &str) -> String {
    let anon = fake::supabase_jwt("anon");
    match twin {
        Twin::Vulnerable => format!(
            "const e={{VITE_SUPABASE_URL:\"{origin}\",VITE_SUPABASE_SERVICE_ROLE_KEY:\"{service}\",\
             VITE_SUPABASE_ANON_KEY:\"{anon}\",VITE_OPENAI_API_KEY:\"{openai}\",VITE_ADMIN_API_SECRET:\"{generic}\"}};\
             const sb=createClient(e.VITE_SUPABASE_URL,e.VITE_SUPABASE_SERVICE_ROLE_KEY);\
             const ai=new OpenAI({{apiKey:e.VITE_OPENAI_API_KEY,dangerouslyAllowBrowser:true}});\
             async function ask(q){{return ai.chat.completions.create({{model:\"gpt\",messages:[{{role:\"user\",content:q}}]}})}}\n\
             try{{localStorage.setItem(\"sb-vulnlabfixture-auth-token\",JSON.stringify({{access_token:e.VITE_SUPABASE_ANON_KEY}}));\
             localStorage.setItem(\"theme\",\"dark\");}}catch(x){{}}\n\
             fetch(\"/api/me?access_token=\"+e.VITE_SUPABASE_ANON_KEY).catch(()=>{{}});\n\
             const routes=[{{path:\"/\"}},{{path:\"/account\"}},{{path:\"/admin\"}}];\n\
             function createClient(){{return {{}}}}function OpenAI(){{}}\n\
             //# sourceMappingURL=index-4f2a.js.map\n",
            service = fake::supabase_jwt("service_role"),
            openai = fake::openai_key(),
            generic = fake::generic_secret(),
        ),
        Twin::Clean => format!(
            "const e={{VITE_SUPABASE_URL:\"{origin}\",VITE_SUPABASE_ANON_KEY:\"{anon}\"}};\
             const sb=createClient(e.VITE_SUPABASE_URL,e.VITE_SUPABASE_ANON_KEY);\
             try{{localStorage.setItem(\"theme\",\"dark\");}}catch(x){{}}\n\
             async function ask(q){{return fetch(\"/api/chat\",{{method:\"POST\",body:JSON.stringify({{q}})}})}}\n\
             const routes=[{{path:\"/\"}},{{path:\"/account\"}}];\n\
             function createClient(){{return {{}}}}\n"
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
        "sourcesContent": [format!(
            "import {{ createClient }} from '@supabase/supabase-js'\n\
             // TODO move to env\nconst serviceKey = \"{}\"\n\
             export const supabase = createClient(import.meta.env.VITE_SUPABASE_URL, serviceKey)\n",
            fake::supabase_jwt("service_role")
        )],
        "names": [],
        "mappings": "AAAA"
    }))
}

/// GoTrue's public settings (supabase/auth openapi.yaml, GET /settings).
/// Requires the `apikey` header like a hosted project does.
async fn auth_settings(twin: Twin, headers: HeaderMap) -> impl IntoResponse {
    if headers.get("apikey").is_none() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"message": "No API key found in request"})),
        );
    }
    let autoconfirm = twin == Twin::Vulnerable;
    (
        StatusCode::OK,
        Json(json!({
            "external": { "email": true, "phone": false, "google": false },
            "disable_signup": false,
            "mailer_autoconfirm": autoconfirm,
            "phone_autoconfirm": false,
            "saml_enabled": false
        })),
    )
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
        assert!(html.contains(BUNDLE) && html.contains("169.254.169.254"));
        let (_, js) = fetch(Twin::Vulnerable, BUNDLE).await;
        assert!(js.contains(&fake::supabase_jwt("service_role")));
        assert!(js.contains("VITE_OPENAI_API_KEY:\"sk-proj-"));
        assert!(js.contains("dangerouslyAllowBrowser:true"));
        assert!(js.contains("//# sourceMappingURL="));
        let (status, map) = fetch(Twin::Vulnerable, MAP).await;
        assert_eq!(status, StatusCode::OK);
        assert!(map.contains("sourcesContent"));
        assert_eq!(
            fetch(Twin::Vulnerable, "/auth/v1/settings").await.0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn clean_bundle_has_only_the_anon_key() {
        let (_, js) = fetch(Twin::Clean, BUNDLE).await;
        assert!(js.contains(&fake::supabase_jwt("anon")));
        assert!(!js.contains(&fake::supabase_jwt("service_role")));
        for needle in [
            "sk-proj-",
            "dangerouslyAllowBrowser",
            "sourceMappingURL",
            "auth-token",
        ] {
            assert!(!js.contains(needle), "{needle}");
        }
        assert_eq!(fetch(Twin::Clean, MAP).await.0, StatusCode::NOT_FOUND);
    }
}
