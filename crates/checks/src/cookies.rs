//! Session cookies missing Secure, HttpOnly or SameSite (docs/CHECKS.md, family C, passive).

use scanner_core::{CheckError, Finding, ScanContext};

use crate::util::{A07_AUTH, mask_cookie, passive_check};

passive_check!(SessionCookieFlags, "auth.session_cookie_flags", Auth, Medium);

fn is_session_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["sess", "sid", "auth", "token", "jwt", "login", "remember"]
        .iter()
        .any(|k| n.contains(k))
}

impl SessionCookieFlags {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let mut out = Vec::new();
        let mut seen = Vec::new();
        for page in &ctx.pages {
            for raw in page.header_all("set-cookie") {
                let name = raw.split('=').next().unwrap_or_default().trim().to_owned();
                if !is_session_name(&name) || seen.contains(&name) {
                    continue;
                }
                seen.push(name.clone());
                let attrs: Vec<String> = raw
                    .split(';')
                    .skip(1)
                    .map(|a| a.trim().to_ascii_lowercase())
                    .collect();
                let has = |a: &str| attrs.iter().any(|x| x == a || x.starts_with(&format!("{a}=")));
                let mut missing = Vec::new();
                if page.url.scheme() == "https" && !has("secure") {
                    missing.push("Secure");
                }
                if !has("httponly") {
                    missing.push("HttpOnly");
                }
                if !has("samesite") || has("samesite=none") && !has("secure") {
                    missing.push("SameSite");
                }
                if missing.is_empty() {
                    continue;
                }
                let cwe = if missing.contains(&"Secure") {
                    614
                } else if missing.contains(&"HttpOnly") {
                    1004
                } else {
                    1275
                };
                out.push(
                    Finding::new(self, format!("Session cookie \"{name}\" is missing {}", missing.join(", ")), format!("{} (cookie {name})", page.url))
                        .cwe(cwe)
                        .owasp(A07_AUTH)
                        .evidence(format!("Set-Cookie: {}", mask_cookie(&raw)))
                        .impact("Without HttpOnly, injected scripts can steal the session. Without Secure, it can travel over plain HTTP. Without SameSite, other sites can make requests with it.")
                        .fix(format!("Set the {name} cookie with Secure; HttpOnly; SameSite=Lax.")),
                );
            }
        }
        Ok(out)
    }
}
