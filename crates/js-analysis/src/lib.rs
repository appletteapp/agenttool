//! What the browser received: secrets, JWTs, endpoints, routes, backend
//! config, source maps and library versions (docs/SPEC.md stage 4).

mod ast;
mod secrets;

use std::sync::LazyLock;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use regex::Regex;
use serde::Deserialize;

pub use ast::{Facts, Literal, facts};
pub use secrets::{HITS_PER_TEXT, RULES, Rule, RuleSet, SecretHit, entropy, fingerprint, mask};

/// Byte offset to 1-based line, by binary search over newline positions.
/// Built once per text, so many lookups stay linear overall.
pub struct LineIndex(Vec<usize>);

impl LineIndex {
    pub fn new(text: &str) -> Self {
        Self(
            text.bytes()
                .enumerate()
                .filter(|(_, b)| *b == b'\n')
                .map(|(i, _)| i)
                .collect(),
        )
    }

    pub fn line(&self, offset: usize) -> usize {
        self.0.partition_point(|&nl| nl < offset) + 1
    }
}

/// Environment prefixes that bundlers publish to the browser.
pub const PUBLIC_ENV_PREFIXES: [&str; 4] = ["VITE_", "NEXT_PUBLIC_", "EXPO_PUBLIC_", "REACT_APP_"];

static JWT: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}").ok());

/// A JWT in the text and its decoded claims. The token itself stays in memory only.
pub struct Jwt {
    pub token: String,
    pub claims: serde_json::Value,
    pub offset: usize,
}

/// Distinct JWTs in `text`, at most `HITS_PER_TEXT`.
pub fn jwts(text: &str) -> Vec<Jwt> {
    let mut out: Vec<Jwt> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for m in JWT.iter().flat_map(|re| re.find_iter(text)) {
        if out.len() >= HITS_PER_TEXT {
            break;
        }
        if !seen.insert(m.as_str()) {
            continue;
        }
        let Some(payload) = m.as_str().split('.').nth(1) else {
            continue;
        };
        let Ok(bytes) = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')) else {
            continue;
        };
        if let Ok(claims) = serde_json::from_slice::<serde_json::Value>(&bytes) {
            out.push(Jwt {
                token: m.as_str().to_owned(),
                claims,
                offset: m.start(),
            });
        }
    }
    out
}

impl Jwt {
    pub fn role(&self) -> Option<&str> {
        self.claims.get("role").and_then(|r| r.as_str())
    }
}

static MAP_URL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t]*//[#@]\s*sourceMappingURL=(\S+)\s*$").ok());

/// The last `sourceMappingURL` comment, unless it's an inline data: URL.
pub fn source_map_url(text: &str) -> Option<String> {
    let last = MAP_URL.as_ref()?.captures_iter(text).last()?;
    let u = last.get(1)?.as_str();
    (!u.starts_with("data:")).then(|| u.to_owned())
}

#[derive(Debug, Deserialize)]
pub struct SourceMap {
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default, rename = "sourcesContent")]
    pub sources_content: Vec<Option<String>>,
}

/// A source map, if `body` is one (version 3 with a sources list).
pub fn source_map(body: &str) -> Option<SourceMap> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    if v.get("version").and_then(|x| x.as_u64()) != Some(3) {
        return None;
    }
    let map: SourceMap = serde_json::from_value(v).ok()?;
    (!map.sources.is_empty()).then_some(map)
}

#[derive(Deserialize)]
struct VersionFile {
    versions: Vec<VersionDef>,
}

#[derive(Deserialize)]
struct VersionDef {
    package: String,
    regex: String,
}

static VERSIONS: LazyLock<Vec<(String, Regex)>> = LazyLock::new(|| {
    toml::from_str::<VersionFile>(include_str!("../rules/versions.toml"))
        .map(|f| {
            f.versions
                .into_iter()
                .filter_map(|v| Regex::new(&v.regex).ok().map(|r| (v.package, r)))
                .collect()
        })
        .unwrap_or_default()
});

/// Most (package, version) pairs taken from one text.
pub const VERSIONS_PER_TEXT: usize = 20;

/// (npm package, version) pairs announced in `text`.
pub fn versions(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (pkg, re) in VERSIONS.iter() {
        for c in re.captures_iter(text) {
            if out.len() >= VERSIONS_PER_TEXT {
                return out;
            }
            if let Some(v) = c.get(1) {
                let pair = (pkg.clone(), v.as_str().to_owned());
                if !out.contains(&pair) {
                    out.push(pair);
                }
            }
        }
    }
    out
}

static ENDPOINT: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^/(?:api|rest|graphql|auth|functions|trpc|v\d+)(?:/|$)").ok());

/// Most endpoints or routes kept per script.
pub const PATHS_PER_SCRIPT: usize = 500;

/// API paths and absolute http(s) URLs among a script's literals.
pub fn endpoints(facts: &Facts) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for l in &facts.literals {
        let v = l.value.trim();
        let hit = ENDPOINT.as_ref().is_some_and(|re| re.is_match(v))
            || ((v.starts_with("https://") || v.starts_with("http://")) && !v.contains(char::is_whitespace));
        if hit && v.len() <= 512 && seen.insert(v) {
            out.push(v.to_owned());
            if out.len() >= PATHS_PER_SCRIPT {
                break;
            }
        }
    }
    out
}

/// Client-side routes from router config: `path: "/admin"`, without params.
pub fn routes(facts: &Facts) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for l in &facts.literals {
        if l.key.as_deref() == Some("path")
            && l.value.starts_with('/')
            && !l.value.contains([':', '*', '?', ' '])
            && l.value.len() <= 200
            && seen.insert(l.value.as_str())
        {
            out.push(l.value.clone());
            if out.len() >= PATHS_PER_SCRIPT {
                break;
            }
        }
    }
    out
}

/// True when the literal's name says it's published config, not a secret.
pub fn public_env_name(key: &str) -> Option<&'static str> {
    PUBLIC_ENV_PREFIXES.iter().copied().find(|p| key.starts_with(p))
}

/// Looks like a secret value rather than a URL, flag, ID or word.
pub fn secret_looking(value: &str) -> bool {
    value.len() >= 16
        && value.len() <= 512
        && !value.contains(char::is_whitespace)
        && !value.starts_with("http://")
        && !value.starts_with("https://")
        && !value.starts_with('/')
        && entropy(value) >= 3.5
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jwt(payload: &str) -> String {
        format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#),
            URL_SAFE_NO_PAD.encode(payload),
            URL_SAFE_NO_PAD.encode("not-a-real-signature")
        )
    }

    #[test]
    fn jwt_roles_decode() {
        let t = format!(
            "a=\"{}\";b=\"{}\"",
            jwt(r#"{"role":"service_role","iss":"supabase"}"#),
            jwt(r#"{"role":"anon"}"#)
        );
        let roles: Vec<_> = jwts(&t).iter().map(|j| j.role().unwrap().to_owned()).collect();
        assert_eq!(roles, ["service_role", "anon"]);
    }

    #[test]
    fn source_map_comment_and_body() {
        assert_eq!(
            source_map_url("x()\n//# sourceMappingURL=index.js.map\n").as_deref(),
            Some("index.js.map")
        );
        assert_eq!(
            source_map_url("//# sourceMappingURL=data:application/json;base64,e30="),
            None
        );
        let m = source_map(r#"{"version":3,"sources":["a.ts"],"sourcesContent":["let x=1"],"mappings":""}"#)
            .unwrap();
        assert_eq!(m.sources, ["a.ts"]);
        assert!(source_map("{\"version\":3}").is_none());
    }

    #[test]
    fn version_banners() {
        let v = versions(
            r#"window.next={version:"14.1.0",router:r}; Xe({bundleType:0,version:"18.2.0",rendererPackageName:"react-dom"});
               /*! jQuery v3.4.1 | (c) */ <app ng-version="16.2.1">"#,
        );
        for want in [
            ("next", "14.1.0"),
            ("react-dom", "18.2.0"),
            ("jquery", "3.4.1"),
            ("@angular/core", "16.2.1"),
        ] {
            assert!(v.contains(&(want.0.into(), want.1.into())), "{want:?} in {v:?}");
        }
    }

    #[test]
    fn endpoints_and_routes() {
        let f = facts(
            r#"const r=[{path:"/admin"},{path:"/users/:id"}];fetch("/api/notes");x("/about");y("https://api.example.com/v1/x")"#,
        );
        assert_eq!(endpoints(&f), ["/api/notes", "https://api.example.com/v1/x"]);
        assert_eq!(routes(&f), ["/admin"]);
    }

    #[test]
    fn line_index_matches_a_naive_count() {
        let t = "a\nbb\n\nccc";
        let idx = LineIndex::new(t);
        for off in 0..=t.len() {
            assert_eq!(idx.line(off), t[..off].matches('\n').count() + 1, "{off}");
        }
    }

    #[test]
    fn hostile_volumes_are_capped() {
        let many: String = (0..1000)
            .map(|i| format!("window.next={{version:\"1.0.{i}\"}};"))
            .collect();
        assert_eq!(versions(&many).len(), VERSIONS_PER_TEXT);
        let long = format!("window.next={{version:\"1.0.0{}\"}}", "x".repeat(100));
        assert!(
            versions(&long).is_empty(),
            "unbounded version strings are refused"
        );
    }

    #[test]
    fn secret_looking_values() {
        assert!(secret_looking("q8Zr2LmX0vB7nW4kTy6Ps1"));
        assert!(!secret_looking("https://abc.supabase.co"));
        assert!(!secret_looking("production"));
        assert!(!secret_looking("aaaaaaaaaaaaaaaaaaaa"));
    }
}
