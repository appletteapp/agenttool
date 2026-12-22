//! Security headers on the home page (docs/CHECKS.md, family E).

use scanner_core::{CheckError, Finding, ScanContext, Severity};

use crate::util::{A05_MISCONFIG, passive_check};

passive_check!(Csp, "web.headers.csp", Web, Medium);
passive_check!(FrameProtection, "web.headers.frame_ancestors", Web, Low);
passive_check!(ContentTypeOptions, "web.headers.x_content_type_options", Web, Low);
passive_check!(ReferrerPolicy, "web.headers.referrer_policy", Web, Low);
passive_check!(PermissionsPolicy, "web.headers.permissions_policy", Web, Low);

/// The directive's sources, falling back to default-src.
fn sources<'a>(csp: &'a str, directive: &str) -> Option<Vec<&'a str>> {
    let find = |name: &str| {
        csp.split(';').map(str::trim).find_map(|d| {
            let mut it = d.split_whitespace();
            (it.next()?.eq_ignore_ascii_case(name)).then(|| it.collect::<Vec<_>>())
        })
    };
    find(directive).or_else(|| find("default-src"))
}

/// Weaknesses in a CSP's script sources.
pub fn csp_weaknesses(csp: &str) -> Vec<&'static str> {
    let Some(src) = sources(csp, "script-src") else {
        return vec!["no script-src or default-src, so scripts may load from anywhere"];
    };
    let has = |s: &str| src.iter().any(|x| x.eq_ignore_ascii_case(s));
    let nonce_or_hash = src
        .iter()
        .any(|x| x.starts_with("'nonce-") || x.starts_with("'sha"));
    let mut out = Vec::new();
    if has("'unsafe-inline'") && !nonce_or_hash {
        out.push("'unsafe-inline' lets injected inline scripts run");
    }
    if has("'unsafe-eval'") {
        out.push("'unsafe-eval' allows eval()");
    }
    if has("*") || has("http:") || has("https:") || has("data:") {
        out.push("a wildcard or scheme source lets scripts load from any site");
    }
    out
}

impl Csp {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let loc = ctx.home.url.to_string();
        Ok(match ctx.home.header("content-security-policy") {
            None => vec![
                Finding::new(self, "No Content-Security-Policy header", loc)
                    .cwe(693)
                    .owasp(A05_MISCONFIG)
                    .evidence(format!("GET {} returned no Content-Security-Policy header.", ctx.home.url))
                    .impact("If anyone finds a way to inject script into a page, nothing stops it running.")
                    .fix("Send a Content-Security-Policy header. Start with \"default-src 'self'; frame-ancestors 'none'; base-uri 'none'\" and add only the sources your app needs."),
            ],
            Some(csp) => {
                let weak = csp_weaknesses(&csp);
                if weak.is_empty() {
                    vec![]
                } else {
                    vec![
                        Finding::new(self, "Content-Security-Policy allows unsafe scripts", loc)
                            .severity(Severity::Low)
                            .cwe(693)
                            .owasp(A05_MISCONFIG)
                            .evidence(format!("Content-Security-Policy: {csp}\n\n{}", weak.join("\n")))
                            .impact("The policy is there but leaves gaps that injected scripts can use.")
                            .fix("Remove 'unsafe-inline', 'unsafe-eval' and wildcard sources from script-src. Use nonces or hashes for the inline scripts you need."),
                    ]
                }
            }
        })
    }
}

impl FrameProtection {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let csp_ok = ctx
            .home
            .header("content-security-policy")
            .is_some_and(|c| c.to_ascii_lowercase().contains("frame-ancestors"));
        let xfo_ok = ctx
            .home
            .header("x-frame-options")
            .is_some_and(|v| matches!(v.trim().to_ascii_uppercase().as_str(), "DENY" | "SAMEORIGIN"));
        if csp_ok || xfo_ok {
            return Ok(vec![]);
        }
        Ok(vec![
            Finding::new(self, "Pages can be framed by other sites", ctx.home.url.to_string())
                .cwe(1021)
                .owasp(A05_MISCONFIG)
                .evidence("No frame-ancestors in Content-Security-Policy and no X-Frame-Options header.")
                .impact("Another site can load your pages in a hidden frame and trick users into clicking buttons (clickjacking).")
                .fix("Add frame-ancestors 'none' (or 'self') to your Content-Security-Policy."),
        ])
    }
}

impl ContentTypeOptions {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        if ctx
            .home
            .header("x-content-type-options")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("nosniff"))
        {
            return Ok(vec![]);
        }
        Ok(vec![
            Finding::new(
                self,
                "Missing X-Content-Type-Options: nosniff",
                ctx.home.url.to_string(),
            )
            .cwe(693)
            .owasp(A05_MISCONFIG)
            .evidence("No X-Content-Type-Options: nosniff header on the home page.")
            .impact("Browsers may guess file types, so an uploaded file can be run as a script.")
            .fix("Send X-Content-Type-Options: nosniff on every response."),
        ])
    }
}

impl ReferrerPolicy {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let weak = ["unsafe-url", "no-referrer-when-downgrade"];
        match ctx.home.header("referrer-policy") {
            Some(v) if !weak.iter().any(|w| v.to_ascii_lowercase().contains(w)) => Ok(vec![]),
            other => Ok(vec![
                Finding::new(self, "No safe Referrer-Policy", ctx.home.url.to_string())
                    .cwe(200)
                    .owasp(A05_MISCONFIG)
                    .evidence(match other {
                        Some(v) => format!("Referrer-Policy: {v}"),
                        None => "No Referrer-Policy header on the home page.".into(),
                    })
                    .impact("Full page addresses, including tokens in them, can leak to other sites through the Referer header.")
                    .fix("Send Referrer-Policy: strict-origin-when-cross-origin."),
            ]),
        }
    }
}

impl PermissionsPolicy {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        if ctx.home.header("permissions-policy").is_some() {
            return Ok(vec![]);
        }
        Ok(vec![
            Finding::new(self, "No Permissions-Policy header", ctx.home.url.to_string())
                .cwe(693)
                .owasp(A05_MISCONFIG)
                .evidence("No Permissions-Policy header on the home page.")
                .impact("Scripts on your pages, including third-party ones, can ask for the camera, microphone or location.")
                .fix("Send Permissions-Policy: camera=(), microphone=(), geolocation=() and allow only what your app uses."),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::csp_weaknesses;

    #[test]
    fn csp_parsing() {
        assert!(csp_weaknesses("default-src 'self'").is_empty());
        assert!(csp_weaknesses("script-src 'self' 'nonce-abc' 'unsafe-inline'").is_empty());
        assert_eq!(
            csp_weaknesses("default-src 'self'; script-src 'self' 'unsafe-inline'").len(),
            1
        );
        assert_eq!(csp_weaknesses("default-src * 'unsafe-eval'").len(), 2);
        assert_eq!(csp_weaknesses("img-src 'self'").len(), 1);
    }
}
