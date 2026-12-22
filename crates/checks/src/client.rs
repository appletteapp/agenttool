//! Checks on what the browser received (docs/CHECKS.md families A, B, D, F):
//! secrets, JWTs, env-prefixed values, source maps, storage, URLs, browser LLM
//! calls, vector-DB credentials, Supabase and Firebase config, library CVEs.
//!
//! Each secret value is reported once, by the most specific check: a
//! service_role JWT, then a provider rule, then a vector-DB name, then the
//! env prefix. Values only ever appear masked (first 4 and last 4).

use std::{collections::HashSet, sync::LazyLock};

use js_analysis::{fingerprint, mask, secret_looking};
use regex::Regex;
use safe_http::{HeaderValue, Method, Request, Url, header};
use scanner_core::{CheckError, ClientSide, Confidence, Finding, ScanContext, Severity};

use crate::util::{A05_MISCONFIG, A07_AUTH, passive_check};

pub const A06_COMPONENTS: &str = "A06:2021 Vulnerable and Outdated Components";
pub const LLM08_VECTORS: &str = "LLM08:2025 Vector and Embedding Weaknesses";

/// Secret values and JWTs already found, for constant-time lookups.
struct Known<'a> {
    claimed: HashSet<&'a str>,
    anon: HashSet<&'a str>,
}

impl<'a> Known<'a> {
    fn new(cs: &'a ClientSide) -> Self {
        Self {
            claimed: cs
                .secrets
                .iter()
                .map(|s| s.value.as_str())
                .chain(cs.jwts.iter().map(|j| j.token.as_str()))
                .collect(),
            anon: cs
                .jwts
                .iter()
                .filter(|j| j.role() == Some("anon"))
                .map(|j| j.token.as_str())
                .collect(),
        }
    }

    /// JWTs inside a value (a literal can wrap one, as in "Bearer eyJ…").
    fn tokens_in(value: &str) -> Vec<String> {
        if value.contains("eyJ") {
            js_analysis::jwts(value).into_iter().map(|j| j.token).collect()
        } else {
            Vec::new()
        }
    }

    /// Values another, more specific check already reports.
    fn claimed(&self, value: &str) -> bool {
        self.claimed.contains(value)
            || Self::tokens_in(value)
                .iter()
                .any(|t| self.claimed.contains(t.as_str()))
    }

    fn anon(&self, value: &str) -> bool {
        self.anon.contains(value)
            || Self::tokens_in(value)
                .iter()
                .any(|t| self.anon.contains(t.as_str()))
    }
}

/// Public by design (docs/PLAN.md section 8 revisions): anon JWTs, publishable
/// keys, Firebase and other browser API keys, and names that say so.
fn public_by_design(key: Option<&str>, value: &str, known: &Known<'_>) -> bool {
    let key = key.unwrap_or_default().to_ascii_uppercase();
    let named_public = [
        "PUBLISHABLE",
        "ANON",
        "SITE_KEY",
        "MEASUREMENT_ID",
        "PUBLIC_KEY",
        "DSN",
        "CLIENT_ID",
    ]
    .iter()
    .any(|n| key.contains(n));
    named_public
        || value.starts_with("pk_live_")
        || value.starts_with("pk_test_")
        || value.starts_with("AIza")
        || known.anon(value)
}

fn secret_evidence(value: &str, key: Option<&str>, location: &str, rule: Option<&str>) -> String {
    let mut e = format!("Value: {}\nFound in: {location}\n", mask(value));
    if let Some(k) = key {
        e.push_str(&format!("Assigned to: {k}\n"));
    }
    if let Some(r) = rule {
        e.push_str(&format!("Matched rule: {r}\n"));
    }
    e
}

passive_check!(ClientSecrets, "secrets.client_secrets", Secrets, Critical);

impl ClientSecrets {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let cs = &ctx.client;
        let known = Known::new(cs);
        Ok(cs
            .secrets
            .iter()
            .filter(|s| !public_by_design(s.key.as_deref(), &s.value, &known))
            .map(|s| {
                Finding::new(
                    self,
                    format!("{} key exposed in the site's code", s.provider),
                    &s.location,
                )
                .dedupe_on(&fingerprint(&s.value))
                .cwe(798)
                .owasp(A07_AUTH)
                .evidence(secret_evidence(
                    &s.value,
                    s.key.as_deref(),
                    &s.location,
                    Some(&s.rule_id),
                ))
                .secret(&s.value)
                .impact(format!(
                    "Anyone who opens the site can copy this {} key and use it as you: run up charges, \
                         read data or change settings.",
                    s.provider
                ))
                .fix(
                    "Revoke the key now and create a new one. Keep the new key on the server (an API route \
                         or edge function) and call that from the browser instead.",
                )
            })
            .collect())
    }
}

passive_check!(
    SupabaseServiceRole,
    "secrets.supabase_service_role",
    Secrets,
    Critical
);

impl SupabaseServiceRole {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        Ok(ctx
            .client
            .jwts
            .iter()
            .filter(|j| j.role() == Some("service_role"))
            .map(|j| {
                let claim = |k: &str| j.claims.get(k).and_then(|v| v.as_str()).unwrap_or("?").to_owned();
                Finding::new(self, "Supabase service_role key in the site's code", &j.location)
                    .dedupe_on(&fingerprint(&j.token))
                    .cwe(798)
                    .owasp(A07_AUTH)
                    .evidence(format!(
                        "Value: {}\nFound in: {}\nDecoded claims: role={}, iss={}, ref={}\n",
                        mask(&j.token),
                        j.location,
                        claim("role"),
                        claim("iss"),
                        claim("ref")
                    ))
                    .secret(&j.token)
                    .impact(
                        "The service_role key skips every row-level security rule. Anyone with it can read, \
                         change and delete all data in your Supabase project.",
                    )
                    .fix(
                        "Roll the JWT secret in Supabase (Settings, API) so this key stops working. Use only \
                         the anon key in the browser and keep service_role in server code or edge functions.",
                    )
            })
            .collect())
    }
}

passive_check!(PublicEnvPrefix, "secrets.public_env_prefix", Secrets, High);

impl PublicEnvPrefix {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let cs = &ctx.client;
        let known = Known::new(cs);
        let mut out: Vec<Finding> = Vec::new();
        let mut seen = HashSet::new();
        for s in &cs.scripts {
            for l in &s.facts.literals {
                let Some(key) = l.key.as_deref() else { continue };
                let Some(prefix) = js_analysis::public_env_name(key) else {
                    continue;
                };
                if !secret_looking(&l.value)
                    || public_by_design(Some(key), &l.value, &known)
                    || known.claimed(&l.value)
                    || vector_key_name(key)
                    || !seen.insert(l.value.as_str())
                {
                    continue;
                }
                let location = format!("{}, line {}", scanner_core::strip_query(&s.url), l.line);
                let f = Finding::new(self, format!("Secret-looking value in {key}"), &location)
                    .dedupe_on(&fingerprint(&l.value))
                    .confidence(Confidence::Likely)
                    .cwe(798)
                    .owasp(A07_AUTH)
                    .evidence(secret_evidence(&l.value, Some(key), &location, None))
                    .secret(&l.value)
                    .impact(format!(
                        "Variables starting with {prefix} are copied into the JavaScript every visitor downloads. \
                         This one looks like a secret, so anyone can read it."
                    ))
                    .fix(format!(
                        "If it's a secret, rotate it and move it to a server-only variable (without {prefix}). \
                         If it's meant to be public, mark this finding as a false positive."
                    ));
                out.push(f);
            }
        }
        Ok(out)
    }
}

passive_check!(SourceMaps, "secrets.source_maps", Secrets, Medium);

impl SourceMaps {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        Ok(ctx
            .client
            .source_maps
            .iter()
            .map(|m| {
                let secrets: usize = m
                    .contents
                    .iter()
                    .map(|c| {
                        js_analysis::RULES.scan(c).len()
                            + js_analysis::jwts(c)
                                .iter()
                                .filter(|j| j.role() == Some("service_role"))
                                .count()
                    })
                    .sum();
                let shown: Vec<&str> = m.sources.iter().take(20).map(String::as_str).collect();
                let mut evidence = format!(
                    "Map: {}\nFor script: {}\nOriginal files ({}): {}\n",
                    scanner_core::strip_query(&m.map_url),
                    scanner_core::strip_query(&m.script_url),
                    m.sources.len(),
                    shown.join(", ")
                );
                let mut f = Finding::new(self, "Public source map reveals the original source code", &m.map_url)
                    .cwe(540)
                    .owasp(A05_MISCONFIG)
                    .impact(
                        "Source maps rebuild your original code, comments and file layout, which makes it much \
                         easier to find weak spots.",
                    )
                    .fix(
                        "Turn off production source maps (Vite: build.sourcemap = false; Next.js: \
                         productionBrowserSourceMaps = false), or upload them to your error tracker privately.",
                    );
                if secrets > 0 {
                    evidence.push_str(&format!("The original source holds {secrets} secret(s). Values not shown.\n"));
                    f = f.severity(Severity::High).impact(
                        "Source maps rebuild your original code, and this code holds secrets anyone can copy.",
                    );
                }
                f.evidence(evidence)
            })
            .collect())
    }
}

passive_check!(StorageTokens, "secrets.storage_tokens", Secrets, Medium);

impl StorageTokens {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let home = ctx.home.url.to_string();
        Ok(ctx
            .client
            .storage
            .iter()
            .filter(|s| s.token)
            .map(|s| {
                let area = if s.area == "session" {
                    "sessionStorage"
                } else {
                    "localStorage"
                };
                Finding::new(self, format!("Login token kept in {area}"), &home)
                    .dedupe_on(&format!("{area}:{}", s.key))
                    .confidence(Confidence::Likely)
                    .cwe(922)
                    .owasp(A07_AUTH)
                    .evidence(format!(
                        "{area} key \"{}\" holds a token. The value isn't recorded.\n",
                        s.key
                    ))
                    .impact(
                        "Any script that runs on the page, including one injected through an XSS bug or a \
                         compromised package, can read this token and sign in as the user.",
                    )
                    .fix(
                        "Keep session tokens in HttpOnly, Secure, SameSite cookies set by the server. With \
                         Supabase, use the SSR helpers (@supabase/ssr) so the session lives in cookies.",
                    )
            })
            .collect())
    }
}

static SENSITIVE_PARAM: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)^(access_token|id_token|refresh_token|token|auth|jwt|api_?key|secret|password|passwd|session(_?id)?|email)$").ok()
});
static EMAIL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[a-z]{2,}$").ok());
static HREF: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)\bhref\s*=\s*["']([^"']+)["']"#).ok());

passive_check!(TokensInUrls, "secrets.tokens_in_urls", Secrets, Medium);

impl TokensInUrls {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let cs = &ctx.client;
        let mut urls: Vec<Url> = cs
            .requests
            .iter()
            .filter_map(|r| Url::parse(&r.url).ok())
            .collect();
        for (page, html) in &cs.html {
            let Ok(base) = Url::parse(page) else { continue };
            for c in HREF.iter().flat_map(|re| re.captures_iter(html)) {
                if let Some(u) = c.get(1).and_then(|h| base.join(h.as_str()).ok()) {
                    urls.push(u);
                }
            }
        }
        let mut out: Vec<Finding> = Vec::new();
        for u in urls {
            if !matches!(u.scheme(), "http" | "https") {
                continue;
            }
            for (name, value) in u.query_pairs() {
                let is_jwt = value.starts_with("eyJ") && value.matches('.').count() == 2;
                let anon = cs
                    .jwts
                    .iter()
                    .any(|j| j.token == value && j.role() == Some("anon"));
                // Supabase realtime sends the public anon key as `apikey`.
                if anon && name.eq_ignore_ascii_case("apikey") {
                    continue;
                }
                let sensitive = SENSITIVE_PARAM.as_ref().is_some_and(|re| re.is_match(&name));
                let email = EMAIL.as_ref().is_some_and(|re| re.is_match(&value));
                if value.is_empty() || !(sensitive || is_jwt || email) {
                    continue;
                }
                let location = scanner_core::strip_query(u.as_str());
                let what = if email { "Personal data" } else { "Token" };
                let f = Finding::new(self, format!("{what} in a URL (\"{name}\" parameter)"), &location)
                    .dedupe_on(&name.to_ascii_lowercase())
                    .confidence(Confidence::Likely)
                    .cwe(598)
                    .owasp(A05_MISCONFIG)
                    .evidence(format!("URL: {location}\nParameter: {name} = {}\n", mask(&value)))
                    .impact(
                        "Values in URLs end up in browser history, server and proxy logs, and the Referer \
                         header sent to other sites.",
                    )
                    .fix("Send tokens in an Authorization header or a cookie, and personal data in a POST body.");
                if !out.iter().any(|o| o.dedupe_key == f.dedupe_key) {
                    out.push(f);
                }
            }
        }
        Ok(out)
    }
}

/// LLM API hosts a browser should never call directly with a key.
const LLM_HOSTS: [&str; 7] = [
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.groq.com",
    "api.mistral.ai",
    "openrouter.ai",
    "api.deepseek.com",
];

fn llm_host(url: &str) -> Option<&'static str> {
    let host = Url::parse(url).ok()?.host_str()?.to_ascii_lowercase();
    LLM_HOSTS.iter().copied().find(|h| host == *h)
}

passive_check!(BrowserLlmCalls, "secrets.browser_llm_calls", Secrets, Critical);

impl BrowserLlmCalls {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let cs = &ctx.client;
        let mut out: Vec<Finding> = Vec::new();
        let impact = "The AI provider key travels to every visitor. Anyone can copy it and run up your bill, \
                      or use your account for their own traffic (OWASP LLM10, unbounded consumption).";
        let fix = "Call the AI provider from your server (an API route or edge function) that holds the key, \
                   checks who is asking and limits usage. Rotate the exposed key.";
        for s in cs.scripts.iter().filter(|s| s.facts.dangerously_allow_browser) {
            out.push(
                Finding::new(
                    self,
                    "AI SDK set to run in the browser (dangerouslyAllowBrowser)",
                    scanner_core::strip_query(&s.url),
                )
                .cwe(798)
                .owasp(A07_AUTH)
                .evidence(format!(
                    "dangerouslyAllowBrowser: true in {}\n",
                    scanner_core::strip_query(&s.url)
                ))
                .impact(impact)
                .fix(fix),
            );
        }
        let mut hosts: Vec<(&'static str, String, bool)> = Vec::new();
        for r in &cs.requests {
            if let Some(h) = llm_host(&r.url)
                && !hosts.iter().any(|(x, _, _)| *x == h)
            {
                hosts.push((h, ctx.home.url.to_string(), true));
            }
        }
        for s in &cs.scripts {
            for l in &s.facts.literals {
                if let Some(h) = llm_host(&l.value)
                    && !hosts.iter().any(|(x, _, _)| *x == h)
                {
                    hosts.push((h, scanner_core::strip_query(&s.url), false));
                }
            }
        }
        for (host, location, seen_live) in hosts {
            let how = if seen_live {
                "The page sent a request to it while loading."
            } else {
                "Its address is in the page's code."
            };
            out.push(
                Finding::new(self, format!("The browser calls {host} directly"), &location)
                    .dedupe_on(host)
                    .confidence(Confidence::Likely)
                    .cwe(798)
                    .owasp(A07_AUTH)
                    .evidence(format!("Host: {host}\n{how}\n"))
                    .impact(impact)
                    .fix(fix),
            );
        }
        Ok(out)
    }
}

fn vector_key_name(key: &str) -> bool {
    let k = key.to_ascii_uppercase();
    ["PINECONE", "QDRANT", "CHROMA", "WEAVIATE"]
        .iter()
        .any(|p| k.contains(p))
        && ["KEY", "TOKEN", "SECRET"].iter().any(|p| k.contains(p))
}

const VECTOR_HOSTS: [&str; 4] = [
    ".pinecone.io",
    ".qdrant.io",
    ".trychroma.com",
    ".weaviate.network",
];

passive_check!(VectorDbCredentials, "llm.vector_db_credentials", Llm, High);

impl VectorDbCredentials {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let mut out = Vec::new();
        for s in &ctx.client.scripts {
            let host = s.facts.literals.iter().find_map(|l| {
                let h = Url::parse(&l.value).ok()?.host_str()?.to_ascii_lowercase();
                VECTOR_HOSTS.iter().any(|v| h.ends_with(v)).then_some(h)
            });
            for l in &s.facts.literals {
                let Some(key) = l.key.as_deref() else { continue };
                if !vector_key_name(key) || !secret_looking(&l.value) {
                    continue;
                }
                let location = format!("{}, line {}", scanner_core::strip_query(&s.url), l.line);
                let mut evidence = secret_evidence(&l.value, Some(key), &location, None);
                if let Some(h) = &host {
                    evidence.push_str(&format!("Index host: {h}\n"));
                }
                out.push(
                    Finding::new(
                        self,
                        format!("Vector database key in the site's code ({key})"),
                        &location,
                    )
                    .dedupe_on(&fingerprint(&l.value))
                    .cwe(798)
                    .owasp(LLM08_VECTORS)
                    .evidence(evidence)
                    .secret(&l.value)
                    .impact(
                        "With this key anyone can read, overwrite or delete the embeddings your AI feature \
                             searches, which can leak documents or poison its answers.",
                    )
                    .fix("Rotate the key and query the vector database only from your server."),
                );
            }
        }
        Ok(out)
    }
}

passive_check!(SupabaseDetected, "backend.supabase_detected", Backend, Info);

impl SupabaseDetected {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let Some(sb) = &ctx.client.supabase else {
            return Ok(vec![]);
        };
        let key = sb.anon_key.as_deref().map_or("not found".to_owned(), mask);
        Ok(vec![
            Finding::new(self, "Supabase backend found", &sb.found_in)
                .evidence(format!(
                    "Project URL: {}\nAnon key: {key} (public by design)\n",
                    sb.url
                ))
                .impact(
                    "The anon key is meant to be public. Your data is only as safe as the row-level security \
                     policies on each table.",
                )
                .fix("Make sure every table has row-level security on, with policies that check auth.uid()."),
        ])
    }
}

passive_check!(FirebaseDetected, "backend.firebase_detected", Backend, Info);

impl FirebaseDetected {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let Some(fb) = &ctx.client.firebase else {
            return Ok(vec![]);
        };
        Ok(vec![
            Finding::new(self, "Firebase backend found", &fb.found_in)
                .evidence(format!("Project ID: {}\nThe web API key is public by design.\n", fb.project_id))
                .impact("Your data is only as safe as the Firestore, Realtime Database and Storage rules.")
                .fix("Check that no rule says allow read, write: if true, and that each rule checks request.auth."),
        ])
    }
}

passive_check!(
    SupabaseAuthSettings,
    "backend.supabase_auth_settings",
    Backend,
    Medium
);

impl SupabaseAuthSettings {
    /// GET /auth/v1/settings with the public anon key. Field names from the
    /// supabase/auth OpenAPI spec:
    /// https://github.com/supabase/auth/blob/master/openapi.yaml (GET /settings).
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let Some(sb) = &ctx.client.supabase else {
            return Ok(vec![]);
        };
        let Ok(url) = sb.url.join("/auth/v1/settings") else {
            return Ok(vec![]);
        };
        let mut req = Request::get(url.clone());
        req.max_body = 64 * 1024;
        if let Some(key) = sb.anon_key.as_deref().and_then(|k| HeaderValue::from_str(k).ok()) {
            req.headers.insert("apikey", key);
        }
        let res = ctx.http.send(req).await?;
        if res.status.as_u16() != 200 {
            return Ok(vec![]);
        }
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&res.body) else {
            return Ok(vec![]);
        };
        let open = v.get("disable_signup").and_then(|x| x.as_bool()) == Some(false);
        let autoconfirm = v.get("mailer_autoconfirm").and_then(|x| x.as_bool()) == Some(true);
        if !(open && autoconfirm) {
            return Ok(vec![]);
        }
        Ok(vec![
            Finding::new(
                self,
                "Anyone can sign up without confirming an email",
                url.as_str(),
            )
            .cwe(287)
            .owasp(A07_AUTH)
            .evidence(format!(
                "GET {url}\ndisable_signup: false\nmailer_autoconfirm: true\n"
            ))
            .impact(
                "Anyone can create accounts with made-up addresses and get straight in, which defeats \
                     policies that trust any signed-in user.",
            )
            .fix(
                "In Supabase, Authentication, turn on Confirm email, or turn off sign-ups if the app is \
                     invite-only. Write RLS policies that check more than 'is signed in'.",
            ),
        ])
    }
}

/// Library versions checked against OSV.dev. Sends only package names and
/// versions. API: https://google.github.io/osv.dev/post-v1-querybatch/ (ids
/// only) then https://google.github.io/osv.dev/get-v1-vulns/ per id; severity
/// from `database_specific.severity` (GitHub advisories), per
/// https://ossf.github.io/osv-schema/.
pub struct VulnerableLibraries {
    pub osv_url: String,
}

/// Most advisories fetched per scan.
const MAX_ADVISORIES: usize = 10;

#[async_trait::async_trait]
impl scanner_core::Check for VulnerableLibraries {
    fn id(&self) -> &'static str {
        "infra.vulnerable_libraries"
    }
    fn family(&self) -> scanner_core::Family {
        scanner_core::Family::Infra
    }
    fn mode(&self) -> scanner_core::Mode {
        scanner_core::Mode::Passive
    }
    fn needs(&self) -> scanner_core::Needs {
        scanner_core::Needs::default()
    }
    fn default_severity(&self) -> Severity {
        Severity::High
    }
    async fn run(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let versions = &ctx.client.versions;
        if versions.is_empty() {
            return Ok(vec![]);
        }
        let base = Url::parse(&self.osv_url).map_err(|e| CheckError::Other(e.to_string()))?;
        let queries: Vec<serde_json::Value> = versions
            .iter()
            .map(|(name, version)| serde_json::json!({"package": {"name": name, "ecosystem": "npm"}, "version": version}))
            .collect();
        let url = base
            .join("/v1/querybatch")
            .map_err(|e| CheckError::Other(e.to_string()))?;
        let mut req = Request::get(url);
        req.method = Method::POST;
        req.headers
            .insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        req.body = Some(serde_json::json!({ "queries": queries }).to_string().into());
        req.max_body = 1024 * 1024;
        let res = ctx.http.send(req).await?;
        let batch: serde_json::Value = serde_json::from_slice(&res.body)
            .map_err(|_| CheckError::Other("OSV answered with invalid JSON".into()))?;
        let mut out = Vec::new();
        let results = batch["results"].as_array().cloned().unwrap_or_default();
        for ((name, version), result) in versions.iter().zip(results) {
            for id in result["vulns"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v["id"].as_str())
            {
                if out.len() >= MAX_ADVISORIES {
                    break;
                }
                let Ok(vu) = base.join(&format!("/v1/vulns/{id}")) else {
                    continue;
                };
                let mut req = Request::get(vu);
                req.max_body = 1024 * 1024;
                let Ok(res) = ctx.http.send(req).await else {
                    continue;
                };
                let Ok(v) = serde_json::from_slice::<serde_json::Value>(&res.body) else {
                    continue;
                };
                out.push(self.finding(ctx, name, version, id, &v));
            }
        }
        Ok(out)
    }
}

/// Numeric (major, minor, patch), ignoring pre-release tags.
fn semver(v: &str) -> Option<(u64, u64, u64)> {
    let core = v.split(['-', '+']).next()?;
    let mut it = core.split('.').map(|p| p.parse::<u64>().ok());
    Some((
        it.next()??,
        it.next().flatten().unwrap_or(0),
        it.next().flatten().unwrap_or(0),
    ))
}

/// The first `fixed` version of the range that contains `version`.
fn fixed_in(v: &serde_json::Value, name: &str, version: &str) -> Option<String> {
    let have = semver(version)?;
    for a in v["affected"].as_array()? {
        if a["package"]["name"] != name {
            continue;
        }
        for r in a["ranges"].as_array().into_iter().flatten() {
            let events = r["events"].as_array()?;
            let intro = events
                .iter()
                .find_map(|e| e["introduced"].as_str())
                .and_then(semver);
            let fixed = events.iter().find_map(|e| e["fixed"].as_str());
            if let (Some(i), Some(f)) = (intro, fixed)
                && i <= have
                && semver(f).is_some_and(|fv| have < fv)
            {
                return Some(f.to_owned());
            }
        }
    }
    None
}

impl VulnerableLibraries {
    fn finding(
        &self,
        ctx: &ScanContext,
        name: &str,
        version: &str,
        id: &str,
        v: &serde_json::Value,
    ) -> Finding {
        let summary = v["summary"].as_str().unwrap_or("Known vulnerability");
        let aliases: Vec<&str> = v["aliases"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|a| a.as_str())
            .collect();
        let cve = aliases.iter().find(|a| a.starts_with("CVE-")).copied();
        let severity = match v["database_specific"]["severity"].as_str() {
            Some("CRITICAL") => Severity::Critical,
            Some("HIGH") => Severity::High,
            Some("MODERATE") => Severity::Medium,
            Some("LOW") => Severity::Low,
            _ => Severity::Medium,
        };
        let label = cve.map_or(id.to_owned(), |c| format!("{c}, {id}"));
        let fixed = fixed_in(v, name, version);
        let fix = match &fixed {
            Some(f) => format!("Upgrade {name} to {f} or later, then redeploy."),
            None => format!("Upgrade {name} to a version without {label}, then redeploy."),
        };
        Finding::new(self, format!("{name} {version} has a known flaw: {summary}"), ctx.home.url.as_str())
            .dedupe_on(id)
            .severity(severity)
            .confidence(Confidence::Likely)
            .cwe(1104)
            .owasp(A06_COMPONENTS)
            .evidence(format!(
                "Package: {name} (npm) {version}, from a version banner in the delivered code\nAdvisory: {label}\n\
                 Fixed in: {}\nSource: OSV.dev\n",
                fixed.as_deref().unwrap_or("see the advisory")
            ))
            .impact(format!("This version of {name} has a published vulnerability: {summary}."))
            .fix(fix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_version_comes_from_the_matching_range() {
        let v = serde_json::json!({"affected": [
            {"package": {"name": "next"}, "ranges": [{"events": [{"introduced": "13.0.0"}, {"fixed": "13.5.9"}]}]},
            {"package": {"name": "next"}, "ranges": [{"events": [{"introduced": "14.0.0"}, {"fixed": "14.2.25"}]}]}
        ]});
        assert_eq!(fixed_in(&v, "next", "14.1.0").as_deref(), Some("14.2.25"));
        assert_eq!(fixed_in(&v, "next", "14.2.25"), None);
        assert_eq!(fixed_in(&v, "react", "14.1.0"), None);
    }

    #[test]
    fn llm_hosts_match_exactly() {
        assert_eq!(llm_host("https://api.openai.com/v1/chat"), Some("api.openai.com"));
        assert_eq!(llm_host("https://api.openai.com.evil.example/"), None);
        assert_eq!(llm_host("not a url"), None);
    }

    #[test]
    fn vector_key_names() {
        assert!(vector_key_name("PINECONE_API_KEY"));
        assert!(vector_key_name("qdrantApiKey"));
        assert!(!vector_key_name("PINECONE_INDEX"));
    }
}
