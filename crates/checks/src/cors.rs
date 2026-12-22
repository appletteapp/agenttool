//! CORS that reflects any Origin with credentials, or allows `null`
//! (docs/CHECKS.md, family E). Two requests with a foreign Origin.

use safe_http::{HeaderValue, Request};
use scanner_core::{CheckError, Finding, ScanContext};

use crate::util::{A05_MISCONFIG, passive_check};

passive_check!(Cors, "web.cors", Web, High);

const PROBE_ORIGIN: &str = "https://cors-probe.sealant.invalid";

impl Cors {
    async fn probe(
        &self,
        ctx: &ScanContext,
        origin: &'static str,
    ) -> Result<Option<(String, bool)>, CheckError> {
        let mut req = Request::get(ctx.home.url.clone());
        req.headers.insert("origin", HeaderValue::from_static(origin));
        req.max_body = 1024;
        let res = ctx.http.send(req).await?;
        let acao = res
            .headers
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let creds = res
            .headers
            .get("access-control-allow-credentials")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        Ok(acao.filter(|a| a == origin).map(|a| (a, creds)))
    }

    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let loc = ctx.home.url.to_string();
        let mut out = Vec::new();
        if let Some((_, true)) = self.probe(ctx, PROBE_ORIGIN).await? {
            out.push(
                Finding::new(self, "Any website can read logged-in responses (CORS)", format!("{loc} (Origin)"))
                    .cwe(942)
                    .owasp(A05_MISCONFIG)
                    .evidence(format!(
                        "Request Origin: {PROBE_ORIGIN}\nAccess-Control-Allow-Origin: {PROBE_ORIGIN}\nAccess-Control-Allow-Credentials: true"
                    ))
                    .impact("A page on any other site can make requests as your logged-in users and read the answers, including their data.")
                    .fix("Only send Access-Control-Allow-Origin for an explicit list of your own origins. Never echo the request's Origin back when credentials are allowed."),
            );
        }
        if let Some((_, creds)) = self.probe(ctx, "null").await? {
            out.push(
                Finding::new(self, "CORS trusts the \"null\" origin", format!("{loc} (Origin: null)"))
                    .cwe(942)
                    .owasp(A05_MISCONFIG)
                    .evidence(format!("Request Origin: null\nAccess-Control-Allow-Origin: null\nAccess-Control-Allow-Credentials: {creds}"))
                    .impact("Sandboxed frames and local files send Origin: null, so any attacker page can pose as trusted.")
                    .fix("Remove \"null\" from your allowed origins."),
            );
        }
        Ok(out)
    }
}
