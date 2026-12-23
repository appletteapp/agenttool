//! Shared pieces of the AI evals: scanning vuln-lab targets, the fix harness,
//! and the golden findings. Used by the `evals` binary (real models) and by
//! CI tests (scripted models).

use std::{
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    sync::Arc,
};

use ai::{FindingInput, ScanInput, engine::SourceFile};
use async_trait::async_trait;
use safe_http::{Client, StaticDns};
use scanner_core::{Event, Finding, Http, Intensity, Outcome, Preset, Progress};
use serde::Deserialize;
use serde_json::Value;
use vuln_lab::{LabCerts, static_host};

pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// The ten findings the fix eval covers: the passive findings a default
/// static deploy from an AI builder trips, all fixable in its host config.
/// Chosen by reasoning about default deploys, not from production data.
pub const FIX_CHECKS: [&str; 10] = [
    "web.headers.csp",
    "web.headers.frame_ancestors",
    "web.headers.x_content_type_options",
    "web.headers.referrer_policy",
    "web.headers.permissions_policy",
    "web.hsts",
    "web.cors",
    "secrets.exposed_files",
    "secrets.source_maps",
    "infra.security_txt",
];

struct Quiet;
#[async_trait]
impl Progress for Quiet {
    async fn emit(&self, _: Event) {}
}

/// Scans `url` with the quick-check checks at Standard pace. `client` must
/// allow the lab target.
pub async fn scan(client: Client, url: &str) -> Result<Outcome, Error> {
    scan_only(client, url, None).await
}

/// Like `scan`, running only the check `only` when given.
pub async fn scan_only(client: Client, url: &str, only: Option<&str>) -> Result<Outcome, Error> {
    let preset = Preset::load("quick-check")?;
    let http = Http::new(client, Intensity::Standard, preset.max_requests);
    let target = safe_http::normalise_url(url)?;
    let checks: Vec<_> = checks::all(&checks::Config {
        extra_roots_pem: None,
        osv_url: String::new(),
    })
    .into_iter()
    .filter(|c| only.is_none_or(|o| c.id() == o))
    .collect();
    let mut ctx = scanner_core::recon(target, http, false, &preset, &Default::default()).await?;
    scanner_core::client_side(&mut ctx, None, &preset, &Quiet).await;
    Ok(scanner_core::run(&ctx, &checks, &preset, &Quiet).await)
}

/// Serves `dir` as the static host and scans it, for `only` one check when given.
pub async fn scan_static(dir: &Path, certs: &LabCerts, only: Option<&str>) -> Result<Vec<Finding>, Error> {
    let port = static_host::serve(dir.to_path_buf(), certs).await?;
    let dns = StaticDns::new().ip(static_host::HOST, IpAddr::V4(Ipv4Addr::LOCALHOST));
    let client = Client::builder(Arc::new(dns))
        .tolerate_bad_certs()
        .allow_lab_target(static_host::HOST, port)
        .build()?;
    Ok(
        scan_only(client, &format!("https://{}:{port}/", static_host::HOST), only)
            .await?
            .findings,
    )
}

/// A fresh copy of the starting project in its own temporary directory.
pub fn fresh_project(name: &str) -> Result<PathBuf, Error> {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("sealant-fix-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    static_host::write_project(&dir)?;
    Ok(dir)
}

/// The project files a fix may edit, plus a listing of the rest.
pub fn project_files(dir: &Path) -> Vec<SourceFile> {
    let mut files: Vec<SourceFile> = ["_headers", "_redirects", "index.html"]
        .iter()
        .filter_map(|p| {
            Some(SourceFile {
                path: (*p).to_owned(),
                content: std::fs::read_to_string(dir.join(p)).ok()?,
            })
        })
        .collect();
    let listing: Vec<&str> = static_host::PROJECT.iter().map(|(p, _)| *p).collect();
    files.push(SourceFile {
        path: "(file list)".into(),
        content: format!(
            "Files in the project, served from its root: {}",
            listing.join(", ")
        ),
    });
    files
}

/// Applies a `fix` output's changes inside `dir`. Paths were checked by the
/// engine; checked again here so nothing lands outside the project.
pub fn apply(dir: &Path, fix: &Value) -> Result<usize, Error> {
    let mut n = 0;
    for c in fix["changes"].as_array().into_iter().flatten() {
        let rel = c["path"].as_str().ok_or("change without a path")?;
        if rel.starts_with('/') || rel.split('/').any(|s| s == ".." || s.is_empty()) {
            return Err(format!("unsafe path {rel}").into());
        }
        let target = dir.join(rel);
        match c["action"].as_str() {
            Some("delete") => {
                let _ = std::fs::remove_file(&target);
            }
            Some("write") => {
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&target, c["content"].as_str().unwrap_or_default())?;
            }
            _ => return Err("unknown action".into()),
        }
        n += 1;
    }
    Ok(n)
}

pub fn input(host: &str, findings: &[Finding]) -> ScanInput {
    ScanInput {
        host: host.to_owned(),
        stack: vec!["static host".into()],
        grade: "C".into(),
        score: 60,
        findings: findings
            .iter()
            .map(|f| FindingInput {
                id: f.dedupe_key.clone(),
                check_id: f.check_id.clone(),
                title: f.title.clone(),
                severity: f.severity.as_str().to_owned(),
                confidence: f.confidence.as_str().to_owned(),
                location: f.location.clone(),
                evidence: f.evidence.clone(),
                impact: f.impact.clone(),
                fix: f.fix.clone(),
            })
            .collect(),
        files: vec![],
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Golden {
    pub check_id: String,
    pub title: String,
    pub severity: String,
    pub location: String,
    pub evidence: String,
    pub impact: String,
    pub fix: String,
    /// Phrases a good explanation or fix mentions (any one of each `|`-separated group).
    pub facts: Vec<String>,
}

#[derive(Deserialize)]
struct GoldenFile {
    finding: Vec<Golden>,
}

pub fn golden() -> Result<Vec<Golden>, Error> {
    let text = include_str!("../../ai/evals/golden.toml");
    Ok(toml::from_str::<GoldenFile>(text)?.finding)
}

/// Share of `facts` groups that appear in `text` (case-insensitive).
pub fn facts_covered(facts: &[String], text: &str) -> (usize, usize) {
    let t = text.to_ascii_lowercase();
    let hit = facts
        .iter()
        .filter(|group| {
            group
                .split('|')
                .any(|alt| t.contains(&alt.trim().to_ascii_lowercase()))
        })
        .count();
    (hit, facts.len())
}
