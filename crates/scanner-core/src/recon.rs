//! Stage 2: fetch what any visitor's browser would, and find a few more pages.

use std::{borrow::Cow, collections::HashMap, sync::LazyLock};

use regex::Regex;
use safe_http::{HeaderMap, Hop, Response, Url};

use crate::{Http, Preset, ScanContext};

/// A fetched page with its body decoded as text (lossy).
#[derive(Debug, Clone)]
pub struct Page {
    pub url: Url,
    pub status: u16,
    pub headers: HeaderMap,
    pub body: String,
    pub truncated: bool,
    pub redirects: Vec<Hop>,
}

impl From<Response> for Page {
    fn from(r: Response) -> Self {
        Self {
            url: r.url,
            status: r.status.as_u16(),
            headers: r.headers,
            body: String::from_utf8_lossy(&r.body).into_owned(),
            truncated: r.truncated,
            redirects: r.redirects,
        }
    }
}

impl Page {
    /// All values of a header, lowercased name.
    pub fn header_all(&self, name: &str) -> Vec<Cow<'_, str>> {
        self.headers
            .get_all(name)
            .iter()
            .map(|v| String::from_utf8_lossy(v.as_bytes()))
            .collect()
    }

    pub fn header(&self, name: &str) -> Option<Cow<'_, str>> {
        self.headers
            .get(name)
            .map(|v| String::from_utf8_lossy(v.as_bytes()))
    }

    pub fn is_html(&self) -> bool {
        self.header("content-type")
            .is_some_and(|c| c.contains("text/html"))
    }
}

const SMALL: usize = 256 * 1024;

static HREF: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)<a\b[^>]*\bhref\s*=\s*["']([^"'#]+)"#).ok());
static LOC: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"(?i)<loc>\s*([^<\s]+)\s*</loc>").ok());

fn is_asset(url: &Url) -> bool {
    let p = url.path().to_ascii_lowercase();
    [
        ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".pdf", ".zip", ".woff",
        ".woff2",
    ]
    .iter()
    .any(|ext| p.ends_with(ext))
}

/// Same-origin page links from HTML and sitemap XML, in document order.
pub fn same_origin_links(base: &Url, html: &str, sitemap: Option<&str>) -> Vec<Url> {
    let mut out: Vec<Url> = Vec::new();
    let found = HREF
        .iter()
        .flat_map(|re| {
            re.captures_iter(html)
                .filter_map(|c| c.get(1))
                .map(|m| m.as_str().to_owned())
        })
        .chain(
            LOC.iter()
                .flat_map(|re| {
                    re.captures_iter(sitemap.unwrap_or_default())
                        .filter_map(|c| c.get(1))
                })
                .map(|m| m.as_str().to_owned()),
        )
        .collect::<Vec<_>>();
    for raw in found {
        let Ok(mut u) = base.join(raw.trim()) else {
            continue;
        };
        u.set_fragment(None);
        if u.origin() == base.origin() && !is_asset(&u) && u != *base && !out.contains(&u) {
            out.push(u);
        }
    }
    out
}

/// Where to test for an HTTPS redirect: http on port 80 for a default-port
/// https target, or a mapped port (vuln-lab, where nothing listens on 80/443).
fn plain_http_for(target: &Url, http_port_for: &HashMap<u16, u16>) -> Option<Url> {
    if target.scheme() != "https" {
        return None;
    }
    let mut u = target.clone();
    let mapped = match target.port() {
        None => None,
        Some(p) => Some(*http_port_for.get(&p)?),
    };
    u.set_scheme("http").ok()?;
    u.set_port(mapped).ok()?;
    u.set_path("/");
    u.set_query(None);
    Some(u)
}

/// Stage 2 of the pipeline. Fails only if the home page itself can't be fetched.
pub async fn recon(
    target: Url,
    http: Http,
    verified_domain: bool,
    preset: &Preset,
    http_port_for: &HashMap<u16, u16>,
) -> Result<ScanContext, safe_http::Error> {
    let home = http.get(target.clone(), safe_http::PAGE_CAP).await?;
    let base = home.url.clone();
    let fetch_small = |path: &str| {
        let http = http.clone();
        let url = base.join(path).ok();
        async move {
            match url {
                Some(u) => http.get(u, SMALL).await.ok().filter(|p| p.status == 200),
                None => None,
            }
        }
    };
    let robots = fetch_small("/robots.txt").await;
    let sitemap = fetch_small("/sitemap.xml").await;
    let security_txt = fetch_small("/.well-known/security.txt").await;

    let mut pages = vec![home.clone()];
    let links = same_origin_links(&base, &home.body, sitemap.as_ref().map(|s| s.body.as_str()));
    for url in links.into_iter().take(preset.pages.saturating_sub(1)) {
        if let Ok(p) = http.get(url, safe_http::PAGE_CAP).await {
            pages.push(p);
        }
    }

    Ok(ScanContext {
        plain_http: plain_http_for(&target, http_port_for),
        target,
        http,
        verified_domain,
        home,
        pages,
        robots,
        sitemap,
        security_txt,
        client: crate::ClientSide::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_are_same_origin_pages_only() {
        let base = Url::parse("https://shop.example/").unwrap();
        let html = r#"<a href="/about">a</a><a href='pricing#x'>p</a><a href="https://evil.example/">e</a>
            <a href="/app.js">js</a><a href="/about">dup</a><A HREF="/">home</A><a href="mailto:x@y.z">m</a>"#;
        let sitemap = "<urlset><url><loc>https://shop.example/blog</loc></url></urlset>";
        let got: Vec<String> = same_origin_links(&base, html, Some(sitemap))
            .iter()
            .map(|u| u.path().to_owned())
            .collect();
        assert_eq!(got, ["/about", "/pricing", "/blog"]);
    }

    #[test]
    fn plain_http_probe_url() {
        let none = HashMap::new();
        let u = |s: &str| Url::parse(s).unwrap();
        assert_eq!(
            plain_http_for(&u("https://a.example/x?y"), &none)
                .unwrap()
                .as_str(),
            "http://a.example/"
        );
        assert!(plain_http_for(&u("http://a.example/"), &none).is_none());
        assert!(plain_http_for(&u("https://a.example:8443/"), &none).is_none());
        let lab = HashMap::from([(4111, 4101)]);
        assert_eq!(
            plain_http_for(&u("https://l.test:4111/"), &lab).unwrap().as_str(),
            "http://l.test:4101/"
        );
    }
}
