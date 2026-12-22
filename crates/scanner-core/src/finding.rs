use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ScanContext;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Passive,
    ActiveSafe,
    ActiveIntrusive,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Needs {
    pub verified_domain: bool,
    pub test_accounts: bool,
    pub source_code: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    Secrets,
    Backend,
    Auth,
    Llm,
    Web,
    Infra,
    Code,
}

impl Family {
    pub fn as_str(self) -> &'static str {
        match self {
            Family::Secrets => "secrets",
            Family::Backend => "backend",
            Family::Auth => "auth",
            Family::Llm => "llm",
            Family::Web => "web",
            Family::Infra => "infra",
            Family::Code => "code",
        }
    }
}

/// Ordered from least to most severe, so `max()` picks the worst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Proved by a response.
    Confirmed,
    /// Strong signal.
    Likely,
    /// Heuristic or AI-only.
    NeedsReview,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::Confirmed => "confirmed",
            Confidence::Likely => "likely",
            Confidence::NeedsReview => "needs_review",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Open,
    Fixed,
    AcceptedRisk,
    FalsePositive,
}

pub const EVIDENCE_CAP: usize = 8 * 1024;
/// Cap for titles and locations, which come partly from scanned pages.
pub const FIELD_CAP: usize = 512;

fn cap(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut cut = max - 3;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push_str("...");
    }
    s
}

/// Query strings can carry tokens: page URLs keep only scheme, host and path.
pub fn strip_query(url: &str) -> String {
    match url.split_once(['?', '#']) {
        Some((head, _)) if url.contains("://") => head.to_owned(),
        _ => url.to_owned(),
    }
}

fn clean_location(location: String) -> String {
    cap(strip_query(&location), FIELD_CAP)
}

/// One issue. Evidence is already redacted when it gets here; a found secret
/// is only ever held as `secret_fingerprint`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub check_id: String,
    pub family: Family,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub cwe: Option<u32>,
    pub owasp: Option<String>,
    /// URL, method and parameter, or file and line.
    pub location: String,
    pub evidence: String,
    pub secret_fingerprint: Option<String>,
    pub impact: String,
    pub fix: String,
    pub status: Status,
    pub dedupe_key: String,
}

impl Finding {
    /// A finding for `check` at `location`, with the check's default severity,
    /// `confirmed` confidence and a dedupe key of check id + location.
    pub fn new(check: &dyn Check, title: impl Into<String>, location: impl Into<String>) -> Self {
        let location = clean_location(location.into());
        let title = cap(title.into(), FIELD_CAP);
        let dedupe_key = hex::encode(&Sha256::digest(format!("{}\n{location}", check.id()))[..16]);
        Self {
            check_id: check.id().to_owned(),
            family: check.family(),
            title,
            severity: check.default_severity(),
            confidence: Confidence::Confirmed,
            cwe: None,
            owasp: None,
            location,
            evidence: String::new(),
            secret_fingerprint: None,
            impact: String::new(),
            fix: String::new(),
            status: Status::Open,
            dedupe_key,
        }
    }

    pub fn severity(mut self, s: Severity) -> Self {
        self.severity = s;
        self
    }

    pub fn confidence(mut self, c: Confidence) -> Self {
        self.confidence = c;
        self
    }

    pub fn cwe(mut self, id: u32) -> Self {
        self.cwe = Some(id);
        self
    }

    pub fn owasp(mut self, category: &str) -> Self {
        self.owasp = Some(category.to_owned());
        self
    }

    /// Already-redacted evidence, cut to 8 KB on a character boundary.
    pub fn evidence(mut self, text: impl Into<String>) -> Self {
        let mut text = text.into();
        if text.len() > EVIDENCE_CAP {
            let mut cut = EVIDENCE_CAP - 3;
            while !text.is_char_boundary(cut) {
                cut -= 1;
            }
            text.truncate(cut);
            text.push_str("...");
        }
        self.evidence = text;
        self
    }

    /// Also key on `extra` (a secret's fingerprint, a parameter name), for
    /// checks that can report several issues at one location.
    pub fn dedupe_on(mut self, extra: &str) -> Self {
        self.dedupe_key =
            hex::encode(&Sha256::digest(format!("{}\n{}\n{extra}", self.check_id, self.location))[..16]);
        self
    }

    /// Records a found secret as its SHA-256 and mask only (CLAUDE.md).
    pub fn secret(mut self, value: &str) -> Self {
        self.secret_fingerprint = Some(js_analysis::fingerprint(value));
        self
    }

    pub fn impact(mut self, text: impl Into<String>) -> Self {
        self.impact = text.into();
        self
    }

    pub fn fix(mut self, text: impl Into<String>) -> Self {
        self.fix = text.into();
        self
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    #[error(transparent)]
    Http(#[from] safe_http::Error),
    #[error("{0}")]
    Other(String),
}

#[async_trait]
pub trait Check: Send + Sync {
    /// e.g. "secrets.supabase_service_role"
    fn id(&self) -> &'static str;
    fn family(&self) -> Family;
    fn mode(&self) -> Mode;
    fn needs(&self) -> Needs;
    fn default_severity(&self) -> Severity;
    async fn run(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dummy;
    #[async_trait]
    impl Check for Dummy {
        fn id(&self) -> &'static str {
            "web.dummy"
        }
        fn family(&self) -> Family {
            Family::Web
        }
        fn mode(&self) -> Mode {
            Mode::Passive
        }
        fn needs(&self) -> Needs {
            Needs::default()
        }
        fn default_severity(&self) -> Severity {
            Severity::Low
        }
        async fn run(&self, _: &ScanContext) -> Result<Vec<Finding>, CheckError> {
            Ok(vec![])
        }
    }

    #[test]
    fn evidence_is_capped_at_8kb_on_a_char_boundary() {
        let f = Finding::new(&Dummy, "t", "/").evidence("é".repeat(5000));
        assert!(f.evidence.len() <= EVIDENCE_CAP);
        assert!(f.evidence.ends_with("..."));
    }

    #[test]
    fn titles_and_locations_are_capped_and_queries_dropped() {
        let f = Finding::new(&Dummy, "t".repeat(2000), "https://a.example/p?token=secret#x");
        assert!(f.title.len() <= FIELD_CAP);
        assert_eq!(f.location, "https://a.example/p");
        assert_eq!(
            Finding::new(&Dummy, "t", "_dmarc.a.example").location,
            "_dmarc.a.example"
        );
    }

    #[test]
    fn dedupe_key_depends_on_check_and_location() {
        let a = Finding::new(&Dummy, "t", "/a");
        assert_eq!(a.dedupe_key, Finding::new(&Dummy, "other title", "/a").dedupe_key);
        assert_ne!(a.dedupe_key, Finding::new(&Dummy, "t", "/b").dedupe_key);
    }
}
