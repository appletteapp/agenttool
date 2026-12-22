//! Domain verification (docs/SPEC.md "Domain verification"): DNS TXT
//! `sealant-verify=<token>`, a file at `/.well-known/sealant-verify.txt`, or
//! a `<meta name="sealant-verify">` tag on the home page.
//!
//! Fetches use a certificate-checking client and must end on the exact host
//! being verified: a redirect to another host (one the claimant controls)
//! never verifies the original.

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

/// The content of the one `<meta name="sealant-verify">` that is a direct
/// child of `<head>`, parsed as a browser would (html5ever 0.40 with its
/// reference DOM, https://docs.rs/html5ever/0.40.1). Tags inside comments,
/// scripts, templates, JSON or the page body don't count, so user content on
/// a page can't verify it; two candidates count as none (security review M3,
/// finding 4).
fn meta_token(html: &str) -> Option<String> {
    use html5ever::{parse_document, tendril::TendrilSink};
    use markup5ever_rcdom::{Handle, NodeData, RcDom};

    fn element<'a>(h: &'a Handle, tag: &str) -> Option<&'a std::cell::RefCell<Vec<html5ever::Attribute>>> {
        match &h.data {
            NodeData::Element { name, attrs, .. } if &*name.local == tag => Some(attrs),
            _ => None,
        }
    }
    fn child(parent: &Handle, tag: &str) -> Option<Handle> {
        parent
            .children
            .borrow()
            .iter()
            .find(|c| element(c, tag).is_some())
            .cloned()
    }

    let dom = parse_document(RcDom::default(), Default::default()).one(html);
    let head = child(&child(&dom.document, "html")?, "head")?;
    let mut found = Vec::new();
    for c in head.children.borrow().iter() {
        let Some(attrs) = element(c, "meta") else { continue };
        let attrs = attrs.borrow();
        let attr = |n: &str| {
            attrs
                .iter()
                .find(|a| &*a.name.local == n)
                .map(|a| a.value.to_string())
        };
        if attr("name").is_some_and(|n| n.eq_ignore_ascii_case("sealant-verify")) {
            found.push(attr("content").unwrap_or_default().trim().to_owned());
        }
    }
    (found.len() == 1).then(|| found.remove(0))
}

/// Where to look for a host: https on the default port only, so the
/// certificate check can't be sidestepped over plain http (security review
/// M3, finding 5). vuln-lab fixtures listen on fixed ports, so lab mode passes
/// their URLs instead.
pub fn default_bases(host: &str) -> Vec<Url> {
    Url::parse(&format!("https://{host}/")).into_iter().collect()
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

    #[test]
    fn user_content_and_hidden_tags_never_verify() {
        let tag = r#"<meta name='sealant-verify' content='attacker'>"#;
        for html in [
            format!("<html><head><title>x</title></head><body><div class=comment>{tag}</div></body></html>"),
            format!("<html><head><!-- {tag} --></head><body></body></html>"),
            format!("<html><head><script>var s = \"{tag}\";</script></head><body></body></html>"),
            format!("<html><head><template>{tag}</template></head><body></body></html>"),
            format!(
                "<html><head><script id=__NEXT_DATA__ type=application/json>{{\"x\":\"{tag}\"}}</script></head></html>"
            ),
        ] {
            assert_eq!(meta_token(&html), None, "{html}");
        }
        // Two tags in the head: ambiguous, so neither counts.
        let two = r#"<head><meta name="sealant-verify" content="a"><meta name="sealant-verify" content="b"></head>"#;
        assert_eq!(meta_token(two), None);
    }

    #[test]
    fn production_verification_is_https_only() {
        let b = default_bases("app.example.com");
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].scheme(), "https");
    }
}
