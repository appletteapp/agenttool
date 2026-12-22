//! Stages 3 and 4: render and crawl (when the preset and a browser allow it),
//! then analyse what the browser received (docs/SPEC.md "Scan pipeline").
//! Without a browser, scripts come from `<script src>` through safe-http.

use std::{
    collections::{HashMap, HashSet},
    sync::LazyLock,
};

use js_analysis::Facts;
use regex::Regex;
use safe_http::Url;
use serde::{Deserialize, Serialize};

use crate::{Event, Preset, Progress, ScanContext, same_site};

/// Static script fetches per scan, when not rendering.
const STATIC_SCRIPTS: usize = 20;
/// Most scripts analysed per scan, inline and rendered included.
const MAX_SCRIPTS: usize = 60;
const SECRETS_PER_SCAN: usize = 200;
const PATHS_PER_SCAN: usize = 1000;
const VERSIONS_PER_SCAN: usize = 50;
/// Each analysis step gives up after this long.
const ANALYSIS_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);
const MAP_FETCHES: usize = 10;

pub struct Script {
    /// Where it came from. Inline scripts get the page URL plus `#inline-N`.
    pub url: String,
    pub body: String,
    pub facts: Facts,
}

pub struct SourceMapFile {
    pub script_url: String,
    pub map_url: String,
    pub sources: Vec<String>,
    /// Original sources that came with the map.
    pub contents: Vec<String>,
}

/// Supabase project settings found in the bundle. The anon key is public by
/// design and kept in memory only, to call the project's public endpoints.
pub struct SupabaseConfig {
    pub url: Url,
    pub anon_key: Option<String>,
    pub found_in: String,
}

pub struct FirebaseConfig {
    pub project_id: String,
    pub found_in: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackItem {
    pub kind: String,
    pub name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stack {
    pub items: Vec<StackItem>,
    /// The stack pack picked from the items (docs/PRESETS.md).
    pub pack: String,
}

impl Stack {
    pub fn has(&self, name: &str) -> bool {
        self.items.iter().any(|i| i.name == name)
    }
}

/// A secret matched by a provider rule. `value` stays in memory; findings
/// carry only its fingerprint and mask.
pub struct FoundSecret {
    pub rule_id: String,
    pub provider: String,
    pub value: String,
    /// Where: script or page URL plus line.
    pub location: String,
    /// The property or variable it was assigned to, if any.
    pub key: Option<String>,
}

pub struct FoundJwt {
    pub token: String,
    pub claims: serde_json::Value,
    pub location: String,
}

impl FoundJwt {
    pub fn role(&self) -> Option<&str> {
        self.claims.get("role").and_then(|r| r.as_str())
    }
}

#[derive(Default)]
pub struct ClientSide {
    pub rendered: bool,
    pub scripts: Vec<Script>,
    /// (page url, HTML) for fetched pages, plus the DOM of rendered pages.
    pub html: Vec<(String, String)>,
    /// Every request the rendered pages made, attempts included.
    pub requests: Vec<browser::NetRequest>,
    pub storage: Vec<browser::StorageItem>,
    pub websockets: Vec<String>,
    pub console_errors: Vec<String>,
    pub source_maps: Vec<SourceMapFile>,
    pub endpoints: Vec<String>,
    pub routes: Vec<String>,
    /// (npm package, version)
    pub versions: Vec<(String, String)>,
    pub supabase: Option<SupabaseConfig>,
    pub firebase: Option<FirebaseConfig>,
    pub stack: Stack,
    pub secrets: Vec<FoundSecret>,
    pub jwts: Vec<FoundJwt>,
}

/// Provider-rule secrets and JWTs in every script and page, each value once.
/// Linear in the input: one line index per text, hash lookups, capped hits.
fn find_secrets(scripts: &[Script], html: &[(String, String)]) -> (Vec<FoundSecret>, Vec<FoundJwt>) {
    let sources = scripts
        .iter()
        .map(|s| (s.url.as_str(), s.body.as_str(), Some(&s.facts)))
        .chain(html.iter().map(|(u, h)| (u.as_str(), h.as_str(), None)));
    let mut secrets: Vec<FoundSecret> = Vec::new();
    let mut jwts: Vec<FoundJwt> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (url, text, facts) in sources {
        if secrets.len() >= SECRETS_PER_SCAN && jwts.len() >= SECRETS_PER_SCAN {
            break;
        }
        let lines = js_analysis::LineIndex::new(text);
        let at = |offset: usize| format!("{}, line {}", crate::strip_query(url), lines.line(offset));
        let keys: HashMap<&str, &str> = facts
            .map(|f| {
                f.literals
                    .iter()
                    .filter_map(|l| Some((l.value.as_str(), l.key.as_deref()?)))
                    .collect()
            })
            .unwrap_or_default();
        for hit in js_analysis::RULES.scan(text) {
            if secrets.len() >= SECRETS_PER_SCAN || !seen.insert(hit.value.clone()) {
                continue;
            }
            secrets.push(FoundSecret {
                rule_id: hit.rule().id.clone(),
                provider: hit.rule().provider.clone(),
                location: at(hit.offset),
                key: keys.get(hit.value.as_str()).map(|k| (*k).to_owned()),
                value: hit.value,
            });
        }
        for j in js_analysis::jwts(text) {
            if jwts.len() >= SECRETS_PER_SCAN || !seen.insert(j.token.clone()) {
                continue;
            }
            jwts.push(FoundJwt {
                location: at(j.offset),
                token: j.token,
                claims: j.claims,
            });
        }
    }
    (secrets, jwts)
}

/// Runs CPU-heavy analysis on the blocking pool with a deadline, so hostile
/// input can't stall the async threads or the scan.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    match tokio::time::timeout(ANALYSIS_DEADLINE, tokio::task::spawn_blocking(f)).await {
        Ok(Ok(v)) => Some(v),
        Ok(Err(_)) => None,
        Err(_) => {
            tracing::warn!("analysis hit its deadline");
            None
        }
    }
}

static SCRIPT_TAG: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?is)<script\b([^>]*)>(.*?)</script>").ok());
static SRC_ATTR: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)\bsrc\s*=\s*["']([^"']+)["']"#).ok());
static PRELOAD: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?i)<link\b[^>]*\brel\s*=\s*["']modulepreload["'][^>]*\bhref\s*=\s*["']([^"']+)["']"#).ok()
});

/// Script URLs (same site only) and inline script bodies in a page.
fn scripts_in(page_url: &Url, html: &str) -> (Vec<Url>, Vec<String>) {
    let mut urls: Vec<Url> = Vec::new();
    let mut inline = Vec::new();
    let mut add = |raw: &str| {
        if let Ok(u) = page_url.join(raw.trim())
            && u.host_str()
                .zip(page_url.host_str())
                .is_some_and(|(a, b)| same_site(a, b))
            && !urls.contains(&u)
        {
            urls.push(u);
        }
    };
    for c in SCRIPT_TAG.iter().flat_map(|re| re.captures_iter(html)) {
        let attrs = c.get(1).map_or("", |m| m.as_str());
        match SRC_ATTR
            .as_ref()
            .and_then(|re| re.captures(attrs))
            .and_then(|s| s.get(1))
        {
            Some(src) => add(src.as_str()),
            None => {
                let body = c.get(2).map_or("", |m| m.as_str()).trim();
                if !body.is_empty() && !attrs.to_ascii_lowercase().contains("application/ld+json") {
                    inline.push(body.to_owned());
                }
            }
        }
    }
    for c in PRELOAD.iter().flat_map(|re| re.captures_iter(html)) {
        if let Some(h) = c.get(1) {
            add(h.as_str());
        }
    }
    (urls, inline)
}

/// Parses every script. `js_analysis::facts` guards against deep nesting and
/// runs oxc on a large-stack thread.
fn analyse_all(raw: Vec<(String, String)>) -> Vec<Script> {
    raw.into_iter()
        .map(|(url, body)| {
            let facts = js_analysis::facts(&body);
            Script { url, body, facts }
        })
        .collect()
}

struct Derived {
    endpoints: Vec<String>,
    routes: Vec<String>,
    versions: Vec<(String, String)>,
    secrets: Vec<FoundSecret>,
    jwts: Vec<FoundJwt>,
}

fn derive(scripts: &[Script], html: &[(String, String)]) -> Derived {
    let mut endpoints = Vec::new();
    let mut routes = Vec::new();
    let mut seen = HashSet::new();
    for s in scripts {
        for e in js_analysis::endpoints(&s.facts) {
            if endpoints.len() < PATHS_PER_SCAN && seen.insert(e.clone()) {
                endpoints.push(e);
            }
        }
        for r in js_analysis::routes(&s.facts) {
            if routes.len() < PATHS_PER_SCAN && seen.insert(r.clone()) {
                routes.push(r);
            }
        }
    }
    let mut versions = Vec::new();
    let texts = scripts
        .iter()
        .map(|s| s.body.as_str())
        .chain(html.iter().map(|(_, h)| h.as_str()));
    for t in texts {
        for v in js_analysis::versions(t) {
            if versions.len() < VERSIONS_PER_SCAN && !versions.contains(&v) {
                versions.push(v);
            }
        }
    }
    let (secrets, jwts) = find_secrets(scripts, html);
    Derived {
        endpoints,
        routes,
        versions,
        secrets,
        jwts,
    }
}

/// Stages 3 and 4. Never fails the scan: a browser problem falls back to
/// static fetches and is reported as a stage detail.
pub async fn client_side(
    ctx: &mut ScanContext,
    browser: Option<&browser::Browser>,
    preset: &Preset,
    progress: &dyn Progress,
) {
    let mut cs = ClientSide::default();
    for p in &ctx.pages {
        if p.is_html() {
            cs.html.push((p.url.to_string(), p.body.clone()));
        }
    }

    let mut raw_scripts: Vec<(String, String)> = Vec::new();
    if preset.render
        && let Some(b) = browser
    {
        progress.emit(Event::stage("render", "started", None)).await;
        let seeds: Vec<Url> = ctx.pages.iter().skip(1).map(|p| p.url.clone()).collect();
        let limits = browser::Limits {
            pages: preset.pages,
            depth: preset.depth,
        };
        match b.crawl(&ctx.home.url, &seeds, limits, ctx.http.pace()).await {
            Ok(cap) => {
                cs.rendered = true;
                let detail = format!("{} pages, {} requests", cap.pages.len(), cap.requests.len());
                for p in cap.pages {
                    cs.html.push((p.url, p.html));
                }
                // First-party scripts only: a third party's code (CDNs,
                // analytics, or a host the page chose) isn't the target's.
                let home = ctx.home.url.host_str().unwrap_or_default().to_owned();
                raw_scripts.extend(
                    cap.scripts
                        .into_iter()
                        .filter(|s| {
                            Url::parse(&s.url)
                                .ok()
                                .and_then(|u| u.host_str().map(|h| same_site(h, &home)))
                                .unwrap_or(false)
                        })
                        .map(|s| (s.url, s.body)),
                );
                cs.requests = cap.requests;
                cs.storage = cap.storage;
                cs.websockets = cap.websockets;
                cs.console_errors = cap.console_errors;
                progress.emit(Event::stage("render", "done", Some(detail))).await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "render failed, falling back to static fetches");
                progress
                    .emit(Event::stage(
                        "render",
                        "failed",
                        Some("The browser couldn't load the site. Scripts were fetched directly.".into()),
                    ))
                    .await;
            }
        }
    }

    progress.emit(Event::stage("analyse", "started", None)).await;
    // Inline scripts from every page; external ones fetched unless the browser got them.
    let mut to_fetch: Vec<Url> = Vec::new();
    let mut have_url: HashSet<String> = raw_scripts.iter().map(|(u, _)| u.clone()).collect();
    let mut have_body: HashSet<String> = raw_scripts.iter().map(|(_, b)| b.clone()).collect();
    for (page_url, html) in &cs.html {
        let Ok(pu) = Url::parse(page_url) else { continue };
        let (urls, inline) = scripts_in(&pu, html);
        for (i, body) in inline.into_iter().enumerate() {
            if raw_scripts.len() < MAX_SCRIPTS && have_body.insert(body.clone()) {
                raw_scripts.push((format!("{}#inline-{}", crate::strip_query(page_url), i + 1), body));
            }
        }
        for u in urls {
            if have_url.insert(u.to_string()) {
                to_fetch.push(u);
            }
        }
    }
    for u in to_fetch.into_iter().take(STATIC_SCRIPTS) {
        if raw_scripts.len() >= MAX_SCRIPTS {
            break;
        }
        if let Ok(p) = ctx.http.get(u.clone(), safe_http::ASSET_CAP).await
            && p.status == 200
            && !p.is_html()
        {
            raw_scripts.push((u.to_string(), p.body));
        }
    }
    raw_scripts.truncate(MAX_SCRIPTS);
    cs.scripts = blocking(move || analyse_all(raw_scripts))
        .await
        .unwrap_or_default();

    // Public source maps of first-party scripts.
    let mut fetched = 0;
    for s in &cs.scripts {
        if fetched >= MAP_FETCHES {
            break;
        }
        let Some(rel) = js_analysis::source_map_url(&s.body) else {
            continue;
        };
        let Ok(script_url) = Url::parse(&s.url) else {
            continue;
        };
        let Ok(map_url) = script_url.join(&rel) else {
            continue;
        };
        if !map_url
            .host_str()
            .zip(ctx.home.url.host_str())
            .is_some_and(|(a, b)| same_site(a, b))
        {
            continue;
        }
        fetched += 1;
        let Ok(p) = ctx.http.get(map_url.clone(), safe_http::ASSET_CAP).await else {
            continue;
        };
        if p.status != 200 {
            continue;
        }
        if let Some(m) = js_analysis::source_map(&p.body) {
            cs.source_maps.push(SourceMapFile {
                script_url: s.url.clone(),
                map_url: map_url.to_string(),
                sources: m.sources,
                contents: m.sources_content.into_iter().flatten().collect(),
            });
        }
    }

    // Moved out and back so the blocking task can own them.
    let scripts = std::mem::take(&mut cs.scripts);
    let html = std::mem::take(&mut cs.html);
    let (scripts, html, derived) = blocking(move || {
        let d = derive(&scripts, &html);
        (scripts, html, Some(d))
    })
    .await
    .unwrap_or_default();
    cs.scripts = scripts;
    cs.html = html;
    if let Some(d) = derived {
        cs.endpoints = d.endpoints;
        cs.routes = d.routes;
        cs.versions = d.versions;
        cs.secrets = d.secrets;
        cs.jwts = d.jwts;
    }
    cs.supabase = supabase_config(&cs.scripts, ctx.home.url.host_str().unwrap_or_default());
    cs.firebase = firebase_config(&cs.scripts);
    cs.stack = fingerprint(ctx, &cs);
    let detail = format!(
        "{} scripts, stack: {}",
        cs.scripts.len(),
        if cs.stack.items.is_empty() {
            "unknown".to_owned()
        } else {
            cs.stack
                .items
                .iter()
                .map(|i| i.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    progress.emit(Event::stage("analyse", "done", Some(detail))).await;
    ctx.client = cs;
}

static SUPABASE_HOST: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^https://([a-z0-9]{20})\.supabase\.co/?$").ok());

/// A Supabase project the scanner may call: a hosted project
/// (`https://<ref>.supabase.co`, and the anon key's `ref` claim must name it)
/// or one served from the target's own site (self-hosted). A bundle can't
/// point the scanner at an arbitrary host (security review M2, finding 6).
fn supabase_config(scripts: &[Script], target_host: &str) -> Option<SupabaseConfig> {
    for s in scripts {
        let anon = js_analysis::jwts(&s.body)
            .into_iter()
            .find(|j| j.role() == Some("anon"));
        let url = s.facts.literals.iter().find_map(|l| {
            let named = l
                .key
                .as_deref()
                .is_some_and(|k| k.to_ascii_uppercase().ends_with("SUPABASE_URL"));
            let hosted_ref = SUPABASE_HOST
                .as_ref()
                .and_then(|re| re.captures(&l.value))
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_owned());
            let url = Url::parse(&l.value).ok()?;
            match hosted_ref {
                Some(r) => {
                    let claimed = anon
                        .as_ref()
                        .and_then(|j| j.claims.get("ref"))
                        .and_then(|v| v.as_str());
                    (claimed.is_none() || claimed == Some(r.as_str())).then_some(url)
                }
                None => (named && url.host_str().is_some_and(|h| same_site(h, target_host))).then_some(url),
            }
        });
        let Some(url) = url else { continue };
        return Some(SupabaseConfig {
            url,
            anon_key: anon.map(|j| j.token),
            found_in: s.url.clone(),
        });
    }
    None
}

fn firebase_config(scripts: &[Script]) -> Option<FirebaseConfig> {
    for s in scripts {
        let get = |k: &str| {
            s.facts
                .literals
                .iter()
                .find(|l| l.key.as_deref() == Some(k))
                .map(|l| l.value.clone())
        };
        if let (Some(project_id), Some(_), Some(_)) = (get("projectId"), get("authDomain"), get("apiKey")) {
            return Some(FirebaseConfig {
                project_id,
                found_in: s.url.clone(),
            });
        }
    }
    None
}

#[derive(Deserialize)]
struct FingerprintFile {
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
struct Rule {
    kind: String,
    name: String,
    header: Option<[String; 2]>,
    html: Option<String>,
    script: Option<String>,
    host: Option<String>,
}

struct Compiled {
    rule: Rule,
    html: Option<Regex>,
    script: Option<Regex>,
}

static FINGERPRINTS: LazyLock<Vec<Compiled>> = LazyLock::new(|| {
    toml::from_str::<FingerprintFile>(include_str!("../fingerprints.toml"))
        .map(|f| {
            f.rules
                .into_iter()
                .map(|rule| Compiled {
                    html: rule.html.as_deref().and_then(|r| Regex::new(r).ok()),
                    script: rule.script.as_deref().and_then(|r| Regex::new(r).ok()),
                    rule,
                })
                .collect()
        })
        .unwrap_or_default()
});

fn fingerprint(ctx: &ScanContext, cs: &ClientSide) -> Stack {
    let mut hosts: Vec<String> = vec![ctx.host().to_ascii_lowercase()];
    for r in &cs.requests {
        if let Some(h) = Url::parse(&r.url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            && !hosts.contains(&h)
        {
            hosts.push(h);
        }
    }
    let mut items: Vec<StackItem> = Vec::new();
    let mut add = |kind: &str, name: &str| {
        if !items.iter().any(|i| i.name == name) {
            items.push(StackItem {
                kind: kind.into(),
                name: name.into(),
            });
        }
    };
    for c in FINGERPRINTS.iter() {
        let r = &c.rule;
        let header = r.header.as_ref().is_some_and(|[name, needle]| {
            ctx.home
                .header_all(name)
                .iter()
                .any(|v| v.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()))
        });
        let html = c
            .html
            .as_ref()
            .is_some_and(|re| cs.html.iter().any(|(_, h)| re.is_match(h)));
        let script = c
            .script
            .as_ref()
            .is_some_and(|re| cs.scripts.iter().any(|s| re.is_match(&s.body)));
        let host = r
            .host
            .as_ref()
            .is_some_and(|suffix| hosts.iter().any(|h| h.ends_with(suffix.as_str())));
        if header || html || script || host {
            add(&r.kind, &r.name);
        }
    }
    if cs.supabase.is_some() {
        add("backend", "Supabase");
    }
    if cs.firebase.is_some() {
        add("backend", "Firebase");
    }
    let has = |n: &str| items.iter().any(|i| i.name == n);
    let pack = if has("Lovable") || (has("Supabase") && has("Vite")) {
        "Lovable + Supabase"
    } else if has("Bolt") {
        "Bolt.new and StackBlitz exports"
    } else if has("v0") || has("Next.js") {
        "v0 and Next.js on Vercel"
    } else if has("Replit") {
        "Replit"
    } else if has("Firebase") {
        "Firebase Studio"
    } else if has("Base44") {
        "Base44 and other hosted builders"
    } else {
        "Generic"
    };
    Stack {
        pack: pack.into(),
        items,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_fingerprint_rule_compiles() {
        let src = include_str!("../fingerprints.toml");
        let f: FingerprintFile = toml::from_str(src).unwrap();
        assert_eq!(f.rules.len(), FINGERPRINTS.len());
        for c in FINGERPRINTS.iter() {
            assert_eq!(c.rule.html.is_some(), c.html.is_some(), "{}", c.rule.name);
            assert_eq!(c.rule.script.is_some(), c.script.is_some(), "{}", c.rule.name);
        }
    }

    fn script(body: &str) -> Script {
        Script {
            url: "https://app.example/a.js".into(),
            body: body.into(),
            facts: js_analysis::facts(body),
        }
    }

    fn anon_jwt(project_ref: &str) -> String {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        let p = URL_SAFE_NO_PAD.encode(format!(r#"{{"role":"anon","ref":"{project_ref}"}}"#));
        format!("eyJhbGciOiJIUzI1NiJ9.{p}.c2lnbmF0dXJlLW5vdC1yZWFs")
    }

    #[test]
    fn supabase_config_only_accepts_hosted_projects_or_the_target_site() {
        let r = "abcdefghijklmnopqrst";
        let hosted = script(&format!(
            "const e={{VITE_SUPABASE_URL:\"https://{r}.supabase.co\",k:\"{}\"}}",
            anon_jwt(r)
        ));
        assert!(supabase_config(&[hosted], "app.example").is_some());
        // The anon key's ref must name the same project.
        let mismatch = script(&format!(
            "const e={{VITE_SUPABASE_URL:\"https://{r}.supabase.co\",k:\"{}\"}}",
            anon_jwt("zzzzzzzzzzzzzzzzzzzz")
        ));
        assert!(supabase_config(&[mismatch], "app.example").is_none());
        // A bundle can't point the scanner at an arbitrary host.
        let elsewhere = script("const e={VITE_SUPABASE_URL:\"http://third-party.example:8080\"}");
        assert!(supabase_config(&[elsewhere], "app.example").is_none());
        // Self-hosted on the target's own site is fine.
        let own = script("const e={VITE_SUPABASE_URL:\"https://www.app.example\"}");
        assert!(supabase_config(&[own], "app.example").is_some());
    }

    #[test]
    fn scripts_in_finds_same_site_sources_preloads_and_inline() {
        let page = Url::parse("https://app.example/").unwrap();
        let html = r#"<script type="module" src="/assets/index-1.js"></script>
            <link rel="modulepreload" href="/assets/vendor-2.js">
            <script src="https://cdn.other.example/x.js"></script>
            <script>window.cfg={a:1}</script><script type="application/ld+json">{"x":1}</script>"#;
        let (urls, inline) = scripts_in(&page, html);
        let paths: Vec<&str> = urls.iter().map(|u| u.path()).collect();
        assert_eq!(paths, ["/assets/index-1.js", "/assets/vendor-2.js"]);
        assert_eq!(inline, ["window.cfg={a:1}"]);
    }
}
