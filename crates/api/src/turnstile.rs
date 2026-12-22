//! Cloudflare Turnstile server-side validation.
//! Docs: https://developers.cloudflare.com/turnstile/get-started/server-side-validation/
//! Test keys: https://developers.cloudflare.com/turnstile/troubleshooting/testing/

use std::{net::IpAddr, sync::Arc};

use async_trait::async_trait;
use safe_http::{Client, HeaderValue, Method, Request, Url, header};
use serde::Deserialize;

const SITEVERIFY: &str = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
/// Tokens are at most 2048 characters (docs above).
const MAX_TOKEN: usize = 2048;
/// What Cloudflare's test site keys produce.
#[cfg(any(test, feature = "vuln-lab"))]
pub const DUMMY_TOKEN: &str = "XXXX.DUMMY.TOKEN.XXXX";

#[async_trait]
pub trait Verify: Send + Sync {
    /// Ok(true) only when Cloudflare says the token is valid.
    async fn verify(&self, token: &str, remote_ip: IpAddr) -> Result<bool, String>;
}

pub struct Cloudflare {
    client: Client,
    secret: String,
    /// The app's host name; a token solved on any other site is refused.
    expected_host: String,
}

#[derive(Deserialize)]
struct SiteverifyResponse {
    success: bool,
    #[serde(rename = "error-codes", default)]
    error_codes: Vec<String>,
    hostname: Option<String>,
}

/// Cloudflare's test secrets always report hostname "example.com" (testing docs above).
fn is_test_secret(secret: &str) -> bool {
    secret.starts_with("1x0000000000")
        || secret.starts_with("2x0000000000")
        || secret.starts_with("3x0000000000")
}

#[async_trait]
impl Verify for Cloudflare {
    async fn verify(&self, token: &str, remote_ip: IpAddr) -> Result<bool, String> {
        if token.is_empty() || token.len() > MAX_TOKEN {
            return Ok(false);
        }
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("secret", &self.secret)
            .append_pair("response", token)
            .append_pair("remoteip", &remote_ip.to_string())
            .finish();
        let url = Url::parse(SITEVERIFY).map_err(|e| e.to_string())?;
        let mut req = Request::get(url);
        req.method = Method::POST;
        req.follow_redirects = false;
        req.max_body = 16 * 1024;
        req.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        req.body = Some(body.into());
        let res = self.client.send(req).await.map_err(|e| e.to_string())?;
        let parsed: SiteverifyResponse =
            serde_json::from_slice(&res.body).map_err(|e| format!("siteverify: {e}"))?;
        if !parsed.success {
            tracing::info!(codes = ?parsed.error_codes, "turnstile rejected a token");
            return Ok(false);
        }
        if !is_test_secret(&self.secret) && parsed.hostname.as_deref() != Some(self.expected_host.as_str()) {
            tracing::warn!(hostname = ?parsed.hostname, "turnstile token was solved on another site");
            return Ok(false);
        }
        Ok(true)
    }
}

/// Accepts only Cloudflare's dummy token. Not compiled into release builds.
#[cfg(any(test, feature = "vuln-lab"))]
pub struct Fake;

#[cfg(any(test, feature = "vuln-lab"))]
#[async_trait]
impl Verify for Fake {
    async fn verify(&self, token: &str, _: IpAddr) -> Result<bool, String> {
        Ok(token == DUMMY_TOKEN)
    }
}

pub fn from_env(client: Client, app_origin: &str) -> anyhow::Result<Arc<dyn Verify>> {
    #[cfg(feature = "vuln-lab")]
    if std::env::var("SEALANT_VULN_LAB").as_deref() == Ok("1") {
        tracing::warn!("vuln-lab mode: Turnstile accepts only the dummy token, without calling Cloudflare");
        return Ok(Arc::new(Fake));
    }
    let secret = std::env::var("TURNSTILE_SECRET").ok().filter(|s| !s.is_empty());
    let secret = secret.ok_or_else(|| anyhow::anyhow!("TURNSTILE_SECRET is required"))?;
    let expected_host = url::Url::parse(app_origin)?
        .host_str()
        .unwrap_or_default()
        .to_owned();
    Ok(Arc::new(Cloudflare {
        client,
        secret,
        expected_host,
    }))
}
