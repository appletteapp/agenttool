//! Secret rules (rules/secrets.toml, ported from gitleaks, plus rules/sealant.toml):
//! an aho-corasick keyword prefilter, then each matching rule's regex, then
//! an optional Shannon-entropy floor on the captured secret.

use std::sync::{LazyLock, OnceLock};

use aho_corasick::AhoCorasick;
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
struct File {
    rules: Vec<RuleDef>,
}

#[derive(Deserialize)]
struct RuleDef {
    id: String,
    provider: String,
    regex: String,
    #[serde(default)]
    keywords: Vec<String>,
    entropy: Option<f64>,
    secret_group: Option<usize>,
}

pub struct Rule {
    pub id: String,
    pub provider: String,
    source: String,
    /// Compiled the first time the rule's keyword shows up.
    regex: OnceLock<Option<Regex>>,
    entropy: Option<f64>,
    secret_group: Option<usize>,
}

pub struct RuleSet {
    pub rules: Vec<Rule>,
    /// keyword pattern index -> rule indices
    keyword_rules: Vec<Vec<usize>>,
    keywords: Option<AhoCorasick>,
    /// Rules with no keyword always run.
    always: Vec<usize>,
    /// Rule files that failed to load or compile, for the test to catch.
    pub errors: Vec<String>,
}

const FILES: [&str; 2] = [
    include_str!("../rules/secrets.toml"),
    include_str!("../rules/sealant.toml"),
];

pub static RULES: LazyLock<RuleSet> = LazyLock::new(RuleSet::load);

/// Most distinct secrets (or JWTs) taken from one text. A real bundle has a
/// handful; hostile input could have millions.
pub const HITS_PER_TEXT: usize = 200;

impl RuleSet {
    fn load() -> Self {
        let mut rules = Vec::new();
        let mut errors = Vec::new();
        let mut kw: Vec<String> = Vec::new();
        let mut keyword_rules: Vec<Vec<usize>> = Vec::new();
        let mut always = Vec::new();
        for src in FILES {
            let file: File = match toml::from_str(src) {
                Ok(f) => f,
                Err(e) => {
                    errors.push(e.to_string());
                    continue;
                }
            };
            for d in file.rules {
                let i = rules.len();
                if d.keywords.is_empty() {
                    always.push(i);
                }
                for k in d.keywords {
                    let k = k.to_ascii_lowercase();
                    match kw.iter().position(|x| *x == k) {
                        Some(j) => keyword_rules[j].push(i),
                        None => {
                            kw.push(k);
                            keyword_rules.push(vec![i]);
                        }
                    }
                }
                rules.push(Rule {
                    id: d.id,
                    provider: d.provider,
                    source: d.regex,
                    regex: OnceLock::new(),
                    entropy: d.entropy,
                    secret_group: d.secret_group,
                });
            }
        }
        let keywords = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&kw)
            .map_err(|e| errors.push(e.to_string()))
            .ok();
        Self {
            rules,
            keyword_rules,
            keywords,
            always,
            errors,
        }
    }

    pub fn providers(&self) -> usize {
        let mut p: Vec<&str> = self.rules.iter().map(|r| r.provider.as_str()).collect();
        p.sort_unstable();
        p.dedup();
        p.len()
    }

    /// Every distinct secret in `text`.
    pub fn scan(&self, text: &str) -> Vec<SecretHit> {
        let mut wanted = vec![false; self.rules.len()];
        for &i in &self.always {
            wanted[i] = true;
        }
        if let Some(ac) = &self.keywords {
            for m in ac.find_overlapping_iter(text) {
                for &i in &self.keyword_rules[m.pattern().as_usize()] {
                    wanted[i] = true;
                }
            }
        }
        let mut out: Vec<SecretHit> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (i, rule) in self.rules.iter().enumerate().filter(|(i, _)| wanted[*i]) {
            let Some(re) = rule.regex() else { continue };
            for caps in re.captures_iter(text) {
                // gitleaks semantics: secretGroup, else the first non-empty group, else the match.
                let m = match rule.secret_group {
                    Some(g) => caps.get(g),
                    None => caps.iter().skip(1).flatten().find(|m| !m.as_str().is_empty()),
                }
                .or_else(|| caps.get(0));
                let Some(m) = m else { continue };
                let value = m.as_str().trim_matches(|c| c == '"' || c == '\'');
                if rule.entropy.is_some_and(|min| entropy(value) < min) {
                    continue;
                }
                if !seen.insert(value) {
                    continue;
                }
                out.push(SecretHit {
                    rule: i,
                    value: value.to_owned(),
                    offset: m.start(),
                });
                if out.len() >= HITS_PER_TEXT {
                    return out;
                }
            }
        }
        out
    }
}

impl Rule {
    /// Some gitleaks patterns (long bounded repeats) need more than the
    /// regex crate's default 10 MB compiled size.
    fn regex(&self) -> Option<&Regex> {
        self.regex
            .get_or_init(|| RegexBuilder::new(&self.source).size_limit(64 << 20).build().ok())
            .as_ref()
    }
}

/// A secret found in text. `value` lives only in memory: findings store the
/// fingerprint and mask, never the value (CLAUDE.md).
pub struct SecretHit {
    pub rule: usize,
    pub value: String,
    pub offset: usize,
}

impl std::fmt::Debug for SecretHit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SecretHit({}, {})",
            RULES.rules.get(self.rule).map_or("?", |r| &r.id),
            mask(&self.value)
        )
    }
}

impl SecretHit {
    pub fn rule(&self) -> &Rule {
        &RULES.rules[self.rule]
    }
}

/// Shannon entropy in bits per character.
pub fn entropy(s: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    let mut n = 0f64;
    for c in s.chars() {
        *counts.entry(c).or_insert(0f64) += 1.0;
        n += 1.0;
    }
    counts.values().map(|&c| -(c / n) * (c / n).log2()).sum()
}

/// The only part of a secret ever shown: first and last 4 characters for
/// values of 32+ characters, 2 and 2 from 16, nothing below. Shorter values
/// would give away too large a share (security review M2, finding 10).
pub fn mask(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let keep = match chars.len() {
        n if n >= 32 => 4,
        n if n >= 16 => 2,
        _ => return "[redacted]".into(),
    };
    let head: String = chars[..keep].iter().collect();
    let tail: String = chars[chars.len() - keep..].iter().collect();
    format!("{head}…{tail}")
}

/// SHA-256 of the secret plus its mask (docs/SPEC.md "Finding fields").
pub fn fingerprint(s: &str) -> String {
    format!("sha256:{} {}", hex::encode(Sha256::digest(s.as_bytes())), mask(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_rule_compiles_and_there_are_80_plus_providers() {
        assert!(RULES.errors.is_empty(), "{:?}", RULES.errors);
        for r in &RULES.rules {
            assert!(r.regex().is_some(), "{} doesn't compile", r.id);
        }
        assert!(RULES.providers() >= 80, "{} providers", RULES.providers());
    }

    // Samples are assembled at runtime so no secret-shaped literal sits in the repo.
    fn noise(n: usize, seed: u64) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        let mut x = seed;
        (0..n)
            .map(|_| {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                A[((x >> 33) % A.len() as u64) as usize] as char
            })
            .collect()
    }

    #[test]
    fn finds_provider_keys_with_their_rule() {
        let openai = format!("sk-{}-{}T3BlbkFJ{}", "proj", noise(58, 1), noise(58, 2));
        let github = format!("ghp_{}", noise(36, 3));
        let aws = format!("{}{}", "AKIA", "Q7RZ2M5TXK3WYB4N");
        let text = format!("const a=\"{openai}\";const g='{github}';let k=\"{aws}\";");
        let ids: Vec<String> = RULES.scan(&text).iter().map(|h| h.rule().id.clone()).collect();
        assert!(ids.contains(&"openai-api-key".to_owned()), "{ids:?}");
        assert!(ids.contains(&"github-pat".to_owned()), "{ids:?}");
        assert!(ids.contains(&"aws-access-token".to_owned()), "{ids:?}");
    }

    #[test]
    fn hits_per_text_are_capped() {
        let text: String = (0..1000u64)
            .map(|i| format!("k=\"ghp_{}\";", noise(36, i + 100)))
            .collect();
        assert_eq!(RULES.scan(&text).len(), HITS_PER_TEXT);
    }

    #[test]
    fn low_entropy_and_ordinary_code_stay_quiet() {
        let text = format!(
            "function render(){{return document.getElementById('root')}} var key=\"ghp_{}\";",
            "a".repeat(36)
        );
        assert!(RULES.scan(&text).is_empty());
    }

    #[test]
    fn mask_and_fingerprint_never_hold_the_middle() {
        let s = format!("sk-proj-{}9xQa", "M".repeat(30));
        assert_eq!(mask(&s), "sk-p…9xQa");
        let fp = fingerprint(&s);
        assert!(fp.starts_with("sha256:") && fp.ends_with("sk-p…9xQa"));
        assert!(!fp.contains(&"M".repeat(8)));
        assert_eq!(mask("short"), "[redacted]");
        assert_eq!(mask("abcdefghijklmnop"), "ab…op");
    }
}
