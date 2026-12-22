//! Stages 5 to 7: gate and run checks, write the rule-based summary, score.

use async_trait::async_trait;
use serde::Serialize;

use crate::{Check, Finding, Grade, Mode, Preset, ScanContext, Severity, grade, ship_readiness};

/// One live progress event. Streamed to the browser over SSE, so it carries
/// titles and locations, never evidence.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Event {
    Stage {
        stage: String,
        state: String,
        detail: Option<String>,
    },
    Finding {
        check_id: String,
        title: String,
        severity: Severity,
        location: String,
    },
    Skipped {
        check_id: String,
        reason: String,
    },
    CheckFailed {
        check_id: String,
        error: String,
    },
    Done {
        score: u8,
        grade: Grade,
        findings: usize,
        requests: usize,
    },
    Failed {
        error: String,
    },
}

impl Event {
    pub fn stage(stage: &str, state: &str, detail: Option<String>) -> Self {
        Event::Stage {
            stage: stage.into(),
            state: state.into(),
            detail,
        }
    }
}

/// Most findings one check may add to a report.
pub const FINDINGS_PER_CHECK: usize = 50;

#[async_trait]
pub trait Progress: Send + Sync {
    async fn emit(&self, event: Event);
}

/// Why a check didn't run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    NotInPreset,
    NeedsVerification,
    AboveMaxMode,
    NeedsTestAccounts,
    NeedsSourceCode,
}

impl Skip {
    pub fn message(self) -> &'static str {
        match self {
            Skip::NotInPreset => "Not part of this preset.",
            Skip::NeedsVerification => "Verify ownership to run this test.",
            Skip::AboveMaxMode => "This preset doesn't run attack-style tests.",
            Skip::NeedsTestAccounts => "Add two test accounts to run this test.",
            Skip::NeedsSourceCode => "Connect the source code to run this test.",
        }
    }
}

/// The scheduler's gate. Verification is checked first and on its own, so no
/// preset setting can let an active check run against an unverified domain.
pub fn gate(check: &dyn Check, preset: &Preset, verified: bool) -> Result<(), Skip> {
    if !preset.families.contains(&check.family()) {
        return Err(Skip::NotInPreset);
    }
    let needs = check.needs();
    if (check.mode() != Mode::Passive || needs.verified_domain) && !verified {
        return Err(Skip::NeedsVerification);
    }
    if check.mode() > preset.max_mode {
        return Err(Skip::AboveMaxMode);
    }
    if needs.test_accounts {
        return Err(Skip::NeedsTestAccounts);
    }
    if needs.source_code {
        return Err(Skip::NeedsSourceCode);
    }
    Ok(())
}

pub struct Outcome {
    pub findings: Vec<Finding>,
    pub score: u8,
    pub grade: Grade,
    pub summary: String,
    pub requests: usize,
    /// Active checks that would have run with a verified domain.
    pub skipped_for_verification: usize,
}

pub async fn run(
    ctx: &ScanContext,
    checks: &[Box<dyn Check>],
    preset: &Preset,
    progress: &dyn Progress,
) -> Outcome {
    progress.emit(Event::stage("checks", "started", None)).await;
    let mut findings: Vec<Finding> = Vec::new();
    let mut skipped_for_verification = 0;
    for check in checks {
        match gate(check.as_ref(), preset, ctx.verified_domain) {
            Err(Skip::NotInPreset) => continue,
            Err(skip) => {
                if skip == Skip::NeedsVerification {
                    skipped_for_verification += 1;
                }
                let e = Event::Skipped {
                    check_id: check.id().into(),
                    reason: skip.message().into(),
                };
                progress.emit(e).await;
                continue;
            }
            Ok(()) => {}
        }
        let started = std::time::Instant::now();
        tracing::debug!(check = check.id(), "check started");
        let result = check.run(ctx).await;
        tracing::debug!(
            check = check.id(),
            ms = started.elapsed().as_millis() as u64,
            "check finished"
        );
        if started.elapsed() > std::time::Duration::from_secs(5) {
            tracing::warn!(
                check = check.id(),
                ms = started.elapsed().as_millis() as u64,
                "slow check"
            );
        }
        match result {
            Ok(found) => {
                // A hostile site can't flood the report: most findings per check.
                for f in found.into_iter().take(FINDINGS_PER_CHECK) {
                    progress
                        .emit(Event::Finding {
                            check_id: f.check_id.clone(),
                            title: f.title.clone(),
                            severity: f.severity,
                            location: f.location.clone(),
                        })
                        .await;
                    findings.push(f);
                }
            }
            Err(e) => {
                progress
                    .emit(Event::CheckFailed {
                        check_id: check.id().into(),
                        error: e.to_string(),
                    })
                    .await;
            }
        }
    }
    progress
        .emit(Event::stage(
            "checks",
            "done",
            Some(format!("{} found", findings.len())),
        ))
        .await;

    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    let score = ship_readiness(&findings);
    let grade = grade(&findings);
    let summary = summary(&findings);
    progress.emit(Event::stage("summary", "done", None)).await;
    Outcome {
        findings,
        score,
        grade,
        summary,
        requests: ctx.http.requests_made(),
        skipped_for_verification,
    }
}

/// The rule-based summary guests get (docs/SPEC.md "Guest mode").
pub fn summary(findings: &[Finding]) -> String {
    let real: Vec<&Finding> = findings.iter().filter(|f| f.severity != Severity::Info).collect();
    if real.is_empty() {
        return "No security issues found by the checks in this preset. That isn't proof the site is safe: \
                deeper presets test more."
            .into();
    }
    let count = |s: Severity| real.iter().filter(|f| f.severity == s).count();
    let parts: Vec<String> = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
    ]
    .into_iter()
    .filter_map(|s| match count(s) {
        0 => None,
        n => Some(format!("{n} {}", s.as_str())),
    })
    .collect();
    let worst = real
        .iter()
        .max_by_key(|f| f.severity)
        .map(|f| f.title.as_str())
        .unwrap_or_default();
    let noun = if real.len() == 1 { "issue" } else { "issues" };
    format!(
        "Found {} {noun}: {}. Fix this first: {worst}.",
        real.len(),
        parts.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CheckError, Family, Intensity, Needs};

    struct C(Mode, Needs, Family);
    #[async_trait]
    impl Check for C {
        fn id(&self) -> &'static str {
            "t.c"
        }
        fn family(&self) -> Family {
            self.2
        }
        fn mode(&self) -> Mode {
            self.0
        }
        fn needs(&self) -> Needs {
            self.1
        }
        fn default_severity(&self) -> Severity {
            Severity::High
        }
        async fn run(&self, _: &ScanContext) -> Result<Vec<Finding>, CheckError> {
            Ok(vec![])
        }
    }

    fn preset(max_mode: Mode) -> Preset {
        Preset {
            id: "t".into(),
            name: "t".into(),
            families: vec![Family::Web],
            max_mode,
            pages: 1,
            depth: 1,
            intensity: Intensity::Gentle,
            max_requests: 10,
            render: false,
            ai_tasks: vec![],
            min_plan: "guest".into(),
        }
    }

    #[test]
    fn active_checks_never_run_unverified_whatever_the_preset() {
        let p = preset(Mode::ActiveIntrusive);
        let none = Needs::default();
        for mode in [Mode::ActiveSafe, Mode::ActiveIntrusive] {
            assert_eq!(
                gate(&C(mode, none, Family::Web), &p, false),
                Err(Skip::NeedsVerification)
            );
            assert_eq!(gate(&C(mode, none, Family::Web), &p, true), Ok(()));
        }
        let needs_verified = Needs {
            verified_domain: true,
            ..none
        };
        assert_eq!(
            gate(&C(Mode::Passive, needs_verified, Family::Web), &p, false),
            Err(Skip::NeedsVerification)
        );
    }

    #[test]
    fn preset_caps_mode_and_family() {
        let p = preset(Mode::Passive);
        let none = Needs::default();
        assert_eq!(gate(&C(Mode::Passive, none, Family::Web), &p, false), Ok(()));
        assert_eq!(
            gate(&C(Mode::ActiveSafe, none, Family::Web), &p, true),
            Err(Skip::AboveMaxMode)
        );
        assert_eq!(
            gate(&C(Mode::Passive, none, Family::Llm), &p, true),
            Err(Skip::NotInPreset)
        );
        let accounts = Needs {
            test_accounts: true,
            ..none
        };
        assert_eq!(
            gate(&C(Mode::Passive, accounts, Family::Web), &p, true),
            Err(Skip::NeedsTestAccounts)
        );
    }

    #[test]
    fn summary_counts_and_names_the_worst() {
        assert!(summary(&[]).starts_with("No security issues"));
        let f = |sev: Severity, title: &str| {
            Finding::new(&C(Mode::Passive, Needs::default(), Family::Web), title, title).severity(sev)
        };
        let s = summary(&[
            f(Severity::Low, "a"),
            f(Severity::Critical, "leak"),
            f(Severity::Low, "b"),
            f(Severity::Info, "i"),
        ]);
        assert_eq!(s, "Found 3 issues: 1 critical, 2 low. Fix this first: leak.");
    }
}
