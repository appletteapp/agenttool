//! Domain verification (docs/SPEC.md "Domain verification"): DNS TXT
//! `sealant-verify=<token>`, a file at `/.well-known/sealant-verify.txt`, or
//! a `<meta name="sealant-verify">` tag on the home page.
//!
//! Fetches use a certificate-checking client and must end on the exact host
//! being verified: a redirect to another host (one the claimant controls)
//! never verifies the original.

use std::sync::LazyLock;

use regex::Regex;
use safe_http::{Client, RecordKind, Request, Url};

const BODY_CAP: usize = 64 * 1024;

/// Why verification failed, in words the owner can act on.
pub type Failure = String;

pub async fn check(
    client: &Client,
    host: &str,
    method: &str,
    token: &str,
    base: &[Url],
) -> Result<(), Failure> {
    match method {
        "dns" => dns(client, host, token).await,
        "file" => fetch_and_match(client, host, base, "/.well-known/sealant-verify.txt", |body| {
            body.trim() == token
        })
        .await
        .map_err(|e| {
            e.unwrap_or_else(|| {
                format!("/.well-known/sealant-verify.txt doesn't contain the token for {host}.")
            })
        }),
        "meta" => fetch_and_match(client, host, base, "/", |body| {
            meta_token(body).as_deref() == Some(token)
        })
        .await
        .map_err(|e| {
            e.unwrap_or_else(|| format!("The home page of {host} has no matching sealant-verify meta tag."))
        }),
        _ => Err("Unknown verification method.".into()),
    }
}

async fn dns(client: &Client, host: &str, token: &str) -> Result<(), Failure> {
    let want = format!("sealant-verify={token}");
    let records = client
        .dns()
        .records(host, RecordKind::Txt)
        .await
        .map_err(|_| format!("Couldn't read the TXT records of {host}."))?;
    if records.iter().any(|r| r.trim().trim_matches('"').trim() == want) {
        Ok(())
    } else {
        Err(format!(
            "No TXT record {want} on {host} yet. DNS changes can take a while to show."
        ))
    }
}

/// Tries each base URL (https first in production); passes if any answers
/// 200 on the same host and `matches` the body. `Err(None)` means "reached
/// the site but the token wasn't there".
async fn fetch_and_match(
    client: &Client,
    host: &str,
    bases: &[Url],
    path: &str,
    matches: impl Fn(&str) -> bool,
) -> Result<(), Option<Failure>> {
    let mut last = Some(format!("Couldn't reach {host}."));
    for base in bases {
        let Ok(url) = base.join(path) else { continue };
        let mut req = Request::get(url);
        req.max_body = BODY_CAP;
        let res = match client.send(req).await {
            Ok(r) => r,
            Err(e) => {
                last = Some(format!("Couldn't reach {host}: {e}"));
                continue;
            }
        };
        if res.url.host_str() != Some(host) {
            return Err(Some(format!(
                "{host} redirects to {}. Put the token on {host} itself.",
                res.url.host_str().unwrap_or("another site")
            )));
        }
        if res.status.as_u16() != 200 {
            last = None;
            continue;
        }
        if matches(&String::from_utf8_lossy(&res.body)) {
            return Ok(());
        }
        last = None;
    }
    Err(last)
}

static META: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r#"(?is)<meta\b[^>]*>"#).ok());
static NAME: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)\bname\s*=\s*["']sealant-verify["']"#).ok());
static CONTENT: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)\bcontent\s*=\s*["']([^"']{1,200})["']"#).ok());

/// The content of `<meta name="sealant-verify">`, attributes in any order.
fn meta_token(html: &str) -> Option<String> {
    META.as_ref()?.find_iter(html).find_map(|m| {
        let tag = m.as_str();
        if NAME.as_ref()?.is_match(tag) {
            CONTENT
                .as_ref()?
                .captures(tag)?
                .get(1)
                .map(|c| c.as_str().trim().to_owned())
        } else {
            None
        }
    })
}

/// Where to look for a host: https on the default port in production. vuln-lab
/// fixtures listen on fixed ports, so lab mode passes their URLs instead.
pub fn default_bases(host: &str) -> Vec<Url> {
    [format!("https://{host}/"), format!("http://{host}/")]
        .iter()
        .filter_map(|u| Url::parse(u).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meta_tag_in_either_attribute_order() {
        assert_eq!(
            meta_token(r#"<head><meta name="sealant-verify" content="abc123"></head>"#).as_deref(),
            Some("abc123")
        );
        assert_eq!(
            meta_token(r#"<META CONTENT='abc123' NAME='sealant-verify'/>"#).as_deref(),
            Some("abc123")
        );
        assert_eq!(meta_token(r#"<meta name="description" content="abc123">"#), None);
    }
}
