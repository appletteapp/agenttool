//! Rule-based text for every task, used when AI is off, unavailable or its
//! answer fails validation. A report never depends on a model (docs/AI.md).

use serde_json::{Value, json};

use crate::engine::{FindingInput, ScanInput};

pub const BUILDERS: [(&str, &str); 6] = [
    ("lovable", "Lovable"),
    ("bolt", "Bolt"),
    ("v0", "v0"),
    ("cursor", "Cursor"),
    ("claude_code", "Claude Code"),
    ("replit", "Replit"),
];

fn who(severity: &str) -> &'static str {
    match severity {
        "critical" | "high" => "Anyone who visits the site can find this without special tools.",
        "medium" => "An attacker who targets the site could use this as part of an attack.",
        _ => "This mostly matters as one layer of defence among several.",
    }
}

pub fn explain(f: &FindingInput) -> Value {
    json!({
        "builder": {"what": f.title, "why": f.impact, "who": who(&f.severity)},
        "engineer": {
            "what": format!("{} ({}).", f.title, f.check_id),
            "why": f.impact,
            "who": who(&f.severity),
        },
    })
}

pub fn fix(f: &FindingInput) -> Value {
    json!({"steps": [f.fix], "changes": []})
}

pub fn fix_prompts(f: &FindingInput, host: &str) -> Value {
    let mut out = serde_json::Map::new();
    for (key, name) in BUILDERS {
        let place = if matches!(key, "cursor" | "claude_code") {
            "codebase"
        } else {
            "app"
        };
        out.insert(
            key.to_owned(),
            Value::String(format!(
                "A security scan of {host} found this in my {place}: {}. {} Make only the change needed for this, keep everything else working, and tell me which files you changed. ({name})",
                f.title.trim_end_matches('.'),
                f.fix
            )),
        );
    }
    Value::Object(out)
}

pub fn summary(s: &ScanInput) -> Value {
    let count = |sev: &str| s.findings.iter().filter(|f| f.severity == sev).count();
    let (c, h, m) = (count("critical"), count("high"), count("medium"));
    let headline = match s.findings.iter().max_by_key(|f| rank(&f.severity)) {
        Some(f) if rank(&f.severity) >= 3 => format!("Fix this first: {}.", f.title.trim_end_matches('.')),
        Some(_) => "No critical or high issues were found in what this scan tested.".to_owned(),
        None => "This scan found no issues in what it tested.".to_owned(),
    };
    json!({
        "headline": headline,
        "body": format!(
            "Grade {} ({}/100). {} findings: {c} critical, {h} high, {m} medium. Open each finding for its fix and a prompt for your AI builder, then re-scan.",
            s.grade, s.score, s.findings.len()
        ),
    })
}

pub fn rank(severity: &str) -> u8 {
    match severity {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

pub fn triage() -> Value {
    json!({"duplicates": [], "weak": []})
}

pub fn attack_paths() -> Value {
    json!({"paths": []})
}

pub fn ask() -> Value {
    json!({
        "answer": "AI answers aren't available for this report. Add an AI key or connect Ollama in workspace settings.",
        "answerable": false,
        "finding_ids": [],
    })
}
