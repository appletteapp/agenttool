use async_trait::async_trait;
use serde::{Deserialize, Serialize};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Open,
    Fixed,
    AcceptedRisk,
    FalsePositive,
}

/// One issue a check found. Evidence is already redacted; a found secret is
/// only ever held as `secret_fingerprint` (SHA-256 + first 4 and last 4 chars).
/// The rest of the brief's fields (location, cwe, owasp, fix prompts, dedupe)
/// arrive with the M1 schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub check_id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub status: Status,
}

/// What a check may look at. Filled in by the M1 pipeline.
#[derive(Debug, Clone, Default)]
pub struct ScanContext {
    pub target: String,
    pub verified_domain: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    #[error("target unreachable: {0}")]
    Unreachable(String),
    #[error("check timed out")]
    Timeout,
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
