//! HTTPS redirect, HSTS and mixed content (docs/CHECKS.md, family E).

use std::sync::LazyLock;

use regex::Regex;
use safe_http::Request;
use scanner_core::{CheckError, Finding, ScanContext};

use crate::util::{A02_CRYPTO, passive_check};

passive_check!(HttpsRedirect, "web.https_redirect", Web, Medium);
passive_check!(Hsts, "web.hsts", Web, Medium);
passive_check!(MixedContent, "web.mixed_content", Web, Medium);

const ONE_YEAR: u64 = 31_536_000;

fn finding(check: &HttpsRedirect, loc: &str, evidence: String) -> Finding {
    Finding::new(check, "Plain HTTP isn't redirected to HTTPS", loc)
        .cwe(319)
        .owasp(A02_CRYPTO)
        .evidence(evidence)
        .impact("Visitors who type the address or follow an old link use an unencrypted connection that anyone on the network can read or change.")
        .fix("Redirect every http:// request to the same path on https:// with a 301, then turn on HSTS.")
}

impl HttpsRedirect {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        // Target entered as http: did the site take us to https?
        if ctx.target.scheme() == "http" {
            if ctx.home.url.scheme() == "http" {
                let ev = format!(
                    "GET {} answered {} over plain HTTP without redirecting.",
                    ctx.target, ctx.home.status
                );
                return Ok(vec![finding(self, ctx.target.as_str(), ev)]);
            }
            return Ok(vec![]);
        }
        let Some(plain) = &ctx.plain_http else {
            return Ok(vec![]);
        };
        let mut req = Request::get(plain.clone());
        req.follow_redirects = false;
        req.max_body = 4096;
        // Nothing listening on plain HTTP is fine.
        let Ok(res) = ctx.http.send(req).await else {
            return Ok(vec![]);
        };
        let to_https = res
            .headers
            .get("location")
            .and_then(|l| l.to_str().ok())
            .and_then(|l| plain.join(l).ok())
            .is_some_and(|u| u.scheme() == "https");
        if res.status.is_redirection() && to_https {
            return Ok(vec![]);
        }
        let ev = format!(
            "GET {plain} answered {} without redirecting to https.",
            res.status.as_u16()
        );
        Ok(vec![finding(self, plain.as_str(), ev)])
    }
}

fn max_age(hsts: &str) -> Option<u64> {
    hsts.split(';').find_map(|d| {
        let (k, v) = d.trim().split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("max-age")
            .then(|| v.trim().trim_matches('"').parse().ok())?
    })
}

impl Hsts {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        if ctx.home.url.scheme() != "https" {
            return Ok(vec![]); // HttpsRedirect covers plain-HTTP sites
        }
        let base = Finding::new(self, "", ctx.home.url.to_string()).cwe(319).owasp(A02_CRYPTO).fix(
            "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS response.",
        );
        Ok(match ctx.home.header("strict-transport-security") {
            None => vec![Finding {
                title: "No HSTS header".into(),
                ..base
                    .evidence("No Strict-Transport-Security header on the home page.")
                    .impact("Browsers will still try plain HTTP first, which an attacker on the same network can intercept.")
            }],
            Some(v) => match max_age(&v) {
                Some(age) if age >= ONE_YEAR => vec![],
                _ => vec![Finding {
                    title: "HSTS lasts less than a year".into(),
                    ..base
                        .evidence(format!("Strict-Transport-Security: {v}"))
                        .impact("Browsers forget to insist on HTTPS too soon, leaving a window for interception.")
                }],
            },
        })
    }
}

static INSECURE_SRC: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?i)<(?:script|link|img|iframe|audio|video|source|embed|object)\b[^>]*?\b(?:src|href)\s*=\s*["'](http://[^"']+)"#).ok()
});

impl MixedContent {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let Some(re) = INSECURE_SRC.as_ref() else {
            return Ok(vec![]);
        };
        let mut out = Vec::new();
        for page in ctx.pages.iter().filter(|p| p.url.scheme() == "https") {
            let mut urls: Vec<String> = re
                .captures_iter(&page.body)
                .filter_map(|c| c.get(1))
                .map(|m| scanner_core::strip_query(m.as_str()).chars().take(200).collect())
                .collect();
            urls.dedup();
            if urls.is_empty() {
                continue;
            }
            urls.truncate(5);
            out.push(
                Finding::new(self, "HTTPS page loads content over plain HTTP", page.url.to_string())
                    .cwe(319)
                    .owasp(A02_CRYPTO)
                    .evidence(format!("Loaded over http://:\n{}", urls.join("\n")))
                    .impact("An attacker on the network can swap these files. A swapped script takes over the whole page.")
                    .fix("Load every script, stylesheet, image and frame over https://."),
            );
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn hsts_max_age() {
        assert_eq!(
            super::max_age("max-age=31536000; includeSubDomains"),
            Some(31_536_000)
        );
        assert_eq!(super::max_age("includeSubDomains; MAX-AGE=\"600\""), Some(600));
        assert_eq!(super::max_age("includeSubDomains"), None);
    }
}
