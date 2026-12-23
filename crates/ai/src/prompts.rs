//! Versioned prompts and schemas (CLAUDE.md: prompts are versioned files in
//! crates/ai/prompts). Bump the file's version when its meaning changes; each
//! stored output records the version that produced it.

use serde_json::Value;

use crate::Task;

pub const RULES: &str = include_str!("../prompts/rules.v1.md");
pub const RULES_VERSION: &str = "rules.v1";

pub struct Prompt {
    pub version: &'static str,
    pub text: &'static str,
    schema: &'static str,
}

impl Prompt {
    /// The task's schema; `None` (never expected: a test parses each one)
    /// makes the engine skip AI rather than accept unvalidated output.
    pub fn schema(&self) -> Option<Value> {
        serde_json::from_str::<Value>(self.schema)
            .ok()
            .filter(Value::is_object)
    }

    /// System prompt: shared rules, then the task.
    pub fn system(&self) -> String {
        format!("{RULES}\n{}", self.text)
    }

    /// What an output stores as its prompt version.
    pub fn full_version(&self) -> String {
        format!("{}+{RULES_VERSION}", self.version)
    }
}

pub fn get(task: Task) -> Prompt {
    macro_rules! p {
        ($name:literal) => {
            Prompt {
                version: concat!($name, ".v1"),
                text: include_str!(concat!("../prompts/", $name, ".v1.md")),
                schema: include_str!(concat!("../schemas/", $name, ".v1.json")),
            }
        };
    }
    match task {
        Task::Triage => p!("triage"),
        Task::Explain => p!("explain"),
        Task::Fix => p!("fix"),
        Task::FixPrompts => p!("fix_prompts"),
        Task::AttackPaths => p!("attack_paths"),
        Task::Summary => p!("summary"),
        Task::Ask => p!("ask"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_schema_parses_and_stays_in_the_supported_subset() {
        for t in Task::ALL {
            let p = get(t);
            let s = p
                .schema()
                .unwrap_or_else(|| panic!("{} schema doesn't parse", p.version));
            if let Err(e) = crate::schema::check_subset(&s) {
                panic!("{}: {e}", p.version);
            }
            assert!(
                p.system().contains("untrusted-"),
                "{} lacks the fence rule",
                p.version
            );
        }
    }
}
