//! Check trait, scan context, findings model, scheduler and scoring.
//! See docs/SPEC.md "Scan pipeline".

mod context;
mod finding;
mod pipeline;
mod preset;
mod recon;
mod score;

/// True when the host publishes DNS TXT `sealant-optout` (docs/THREAT_MODEL.md).
pub async fn opted_out(dns: &dyn safe_http::Dns, host: &str) -> bool {
    dns.records(host, safe_http::RecordKind::Txt)
        .await
        .unwrap_or_default()
        .iter()
        .any(|t| t.trim().eq_ignore_ascii_case("sealant-optout"))
}

pub use context::{Http, Intensity, ScanContext};
pub use finding::{Check, CheckError, Confidence, Family, Finding, Mode, Needs, Severity, Status};
pub use pipeline::{Event, Outcome, Progress, Skip, gate, run, summary};
pub use preset::{Preset, PresetError};
pub use recon::{Page, recon};
pub use score::{Grade, grade, ship_readiness};
