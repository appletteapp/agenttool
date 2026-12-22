//! Check trait, findings model and scoring. See docs/SPEC.md "Scan pipeline".

mod finding;
mod score;

pub use finding::{
    Check, CheckError, Confidence, Family, Finding, Mode, Needs, ScanContext, Severity, Status,
};
pub use score::{Grade, grade, ship_readiness};
