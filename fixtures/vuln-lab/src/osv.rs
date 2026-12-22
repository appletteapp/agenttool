//! A stand-in for api.osv.dev, so tests never call the real service.
//! Shapes from https://google.github.io/osv.dev/post-v1-querybatch/ and
//! https://google.github.io/osv.dev/get-v1-vulns/; the record is trimmed
//! from https://api.osv.dev/v1/vulns/GHSA-f82v-jwr5-mffw.

use axum::{
    Json, Router,
    extract::Path,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use serde_json::{Value, json};

const NEXT_BYPASS: &str = "GHSA-f82v-jwr5-mffw";

pub fn router() -> Router {
    Router::new()
        .route("/v1/querybatch", post(querybatch))
        .route("/v1/vulns/{id}", get(vuln))
}

/// next 14.1.0 is affected; every other query has no known vulnerabilities.
async fn querybatch(Json(body): Json<Value>) -> Json<Value> {
    let results: Vec<Value> = body["queries"]
        .as_array()
        .map(|qs| {
            qs.iter()
                .map(|q| {
                    let hit = q["package"]["ecosystem"] == "npm"
                        && q["package"]["name"] == "next"
                        && q["version"] == "14.1.0";
                    if hit {
                        json!({"vulns": [{"id": NEXT_BYPASS, "modified": "2026-12-22T17:00:38Z"}]})
                    } else {
                        json!({})
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    Json(json!({ "results": results }))
}

async fn vuln(Path(id): Path<String>) -> impl IntoResponse {
    if id != NEXT_BYPASS {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"code": 5, "message": "Bug not found."})),
        );
    }
    let range = |i: &str, f: &str| {
        json!({"package": {"name": "next", "ecosystem": "npm", "purl": "pkg:npm/next"},
               "ranges": [{"type": "SEMVER", "events": [{"introduced": i}, {"fixed": f}]}]})
    };
    (
        StatusCode::OK,
        Json(json!({
            "id": NEXT_BYPASS,
            "summary": "Authorization Bypass in Next.js Middleware",
            "aliases": ["CVE-2025-29927"],
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}],
            "affected": [range("13.0.0", "13.5.9"), range("14.0.0", "14.2.25"), range("15.0.0", "15.2.3"), range("12.0.0", "12.3.5")],
            "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-285", "CWE-863"]}
        })),
    )
}
