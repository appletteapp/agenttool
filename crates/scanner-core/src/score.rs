//! Ship-readiness score and grade, exactly as docs/SPEC.md "Scoring" defines them.

use crate::{Confidence, Finding, Severity, Status};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Grade {
    #[serde(rename = "A+")]
    APlus,
    A,
    B,
    C,
    D,
    F,
}

fn counts(f: &Finding) -> bool {
    f.status == Status::Open && matches!(f.confidence, Confidence::Confirmed | Confidence::Likely)
}

/// 100 minus 40/15/5/1 per open critical/high/medium/low finding, floored at 0.
/// Only confirmed and likely findings count.
pub fn ship_readiness(findings: &[Finding]) -> u8 {
    let penalty: u32 = findings
        .iter()
        .filter(|f| counts(f))
        .map(|f| match f.severity {
            Severity::Critical => 40,
            Severity::High => 15,
            Severity::Medium => 5,
            Severity::Low => 1,
            Severity::Info => 0,
        })
        .sum();
    // Bounded by 100, so the cast cannot truncate.
    100u32.saturating_sub(penalty) as u8
}

/// A+ at 97 and up, A at 90, B at 80, C at 65, D at 40, F below.
/// Any open confirmed critical forces an F.
pub fn grade(findings: &[Finding]) -> Grade {
    let confirmed_critical = findings.iter().any(|f| {
        f.status == Status::Open && f.confidence == Confidence::Confirmed && f.severity == Severity::Critical
    });
    if confirmed_critical {
        return Grade::F;
    }
    match ship_readiness(findings) {
        97.. => Grade::APlus,
        90.. => Grade::A,
        80.. => Grade::B,
        65.. => Grade::C,
        40.. => Grade::D,
        _ => Grade::F,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(severity: Severity, confidence: Confidence, status: Status) -> Finding {
        Finding {
            check_id: "t".into(),
            family: crate::Family::Web,
            title: "t".into(),
            severity,
            confidence,
            cwe: None,
            owasp: None,
            location: "/".into(),
            evidence: String::new(),
            secret_fingerprint: None,
            impact: String::new(),
            fix: String::new(),
            status,
            dedupe_key: "k".into(),
        }
    }
    fn open(severity: Severity) -> Finding {
        f(severity, Confidence::Likely, Status::Open)
    }

    #[test]
    fn empty_report_is_a_plus() {
        assert_eq!(ship_readiness(&[]), 100);
        assert_eq!(grade(&[]), Grade::APlus);
    }

    #[test]
    fn penalties_per_severity() {
        assert_eq!(ship_readiness(&[open(Severity::Critical)]), 60);
        assert_eq!(ship_readiness(&[open(Severity::High)]), 85);
        assert_eq!(ship_readiness(&[open(Severity::Medium)]), 95);
        assert_eq!(ship_readiness(&[open(Severity::Low)]), 99);
        assert_eq!(ship_readiness(&[open(Severity::Info)]), 100);
    }

    #[test]
    fn floored_at_zero() {
        assert_eq!(ship_readiness(&vec![open(Severity::Critical); 5]), 0);
    }

    #[test]
    fn only_open_confirmed_or_likely_count() {
        let ignored = [
            f(Severity::Critical, Confidence::NeedsReview, Status::Open),
            f(Severity::Critical, Confidence::Confirmed, Status::Fixed),
            f(Severity::Critical, Confidence::Confirmed, Status::AcceptedRisk),
            f(Severity::Critical, Confidence::Confirmed, Status::FalsePositive),
        ];
        assert_eq!(ship_readiness(&ignored), 100);
        assert_eq!(grade(&ignored), Grade::APlus);
    }

    #[test]
    fn grade_boundaries() {
        let lows = |n| vec![open(Severity::Low); n];
        assert_eq!(grade(&lows(3)), Grade::APlus); // 97
        assert_eq!(grade(&lows(4)), Grade::A); // 96
        assert_eq!(grade(&lows(10)), Grade::A); // 90
        assert_eq!(grade(&lows(11)), Grade::B); // 89
        assert_eq!(grade(&lows(20)), Grade::B); // 80
        assert_eq!(grade(&lows(21)), Grade::C); // 79
        assert_eq!(grade(&lows(35)), Grade::C); // 65
        assert_eq!(grade(&lows(36)), Grade::D); // 64
        assert_eq!(grade(&lows(60)), Grade::D); // 40
        assert_eq!(grade(&lows(61)), Grade::F); // 39
    }

    #[test]
    fn confirmed_critical_forces_f() {
        // Score alone would be 60 (D).
        let one = [f(Severity::Critical, Confidence::Confirmed, Status::Open)];
        assert_eq!(ship_readiness(&one), 60);
        assert_eq!(grade(&one), Grade::F);
        // A likely critical does not force F.
        assert_eq!(grade(&[open(Severity::Critical)]), Grade::D);
    }
}
