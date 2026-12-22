//! Structural facts from one script, parsed with oxc
//! (https://docs.rs/oxc_parser/0.164.0, https://docs.rs/oxc_ast_visit/0.164.0).
//! Falls back to text patterns when the parser gives up.

use std::{collections::HashSet, sync::LazyLock};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Expression, ObjectProperty, StringLiteral, TemplateLiteral, UnaryOperator, VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_span::SourceType;
use regex::Regex;

/// A string literal and the property or variable name it was assigned to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Literal {
    pub key: Option<String>,
    pub value: String,
    pub offset: usize,
    /// 1-based line of `offset`.
    pub line: usize,
}

#[derive(Debug, Clone, Default)]
pub struct Facts {
    /// oxc parsed the script. False means the text fallback ran.
    pub parsed: bool,
    pub literals: Vec<Literal>,
    /// `dangerouslyAllowBrowser: true` (or the minified `!0`).
    pub dangerously_allow_browser: bool,
}

/// Longest literal kept. Longer ones are usually data blobs.
const LITERAL_CAP: usize = 4096;
/// Most literals kept per script, so hostile input can't make later loops quadratic.
pub const LITERALS_PER_SCRIPT: usize = 50_000;
/// Above these, the parser could exhaust even a large stack (security review
/// M2, finding 1): the script goes to the text fallback instead.
const MAX_NESTING: usize = 1_500;
const MAX_OPERATOR_RUN: usize = 3_000;
/// The parser and visitor recurse; they run on their own thread with this stack.
const PARSE_STACK: usize = 64 << 20;

struct Collector {
    facts: Facts,
    keyed: HashSet<u32>,
    lines: crate::LineIndex,
}

fn truthy(e: &Expression<'_>) -> bool {
    match e {
        Expression::BooleanLiteral(b) => b.value,
        Expression::UnaryExpression(u) => {
            u.operator == UnaryOperator::LogicalNot
                && matches!(&u.argument, Expression::NumericLiteral(n) if n.value == 0.0)
        }
        _ => false,
    }
}

impl Collector {
    fn push(&mut self, key: Option<String>, value: &str, offset: u32) {
        if value.is_empty() || value.len() > LITERAL_CAP || self.facts.literals.len() >= LITERALS_PER_SCRIPT {
            return;
        }
        let offset = offset as usize;
        self.facts.literals.push(Literal {
            key,
            value: value.to_owned(),
            offset,
            line: self.lines.line(offset),
        });
    }
}

impl<'a> Visit<'a> for Collector {
    fn visit_object_property(&mut self, it: &ObjectProperty<'a>) {
        if let Some(name) = it.key.static_name() {
            let name = name.display().to_string();
            if name == "dangerouslyAllowBrowser" && truthy(&it.value) {
                self.facts.dangerously_allow_browser = true;
            }
            if let Expression::StringLiteral(s) = &it.value {
                self.keyed.insert(s.span.start);
                self.push(Some(name), &s.value.display().to_string(), s.span.start);
            }
        }
        walk::walk_object_property(self, it);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let (Some(name), Some(Expression::StringLiteral(s))) = (it.id.get_identifier_name(), &it.init) {
            self.keyed.insert(s.span.start);
            self.push(
                Some(name.to_string()),
                &s.value.display().to_string(),
                s.span.start,
            );
        }
        walk::walk_variable_declarator(self, it);
    }

    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        if !self.keyed.contains(&it.span.start) {
            self.push(None, &it.value.display().to_string(), it.span.start);
        }
    }

    fn visit_template_literal(&mut self, it: &TemplateLiteral<'a>) {
        for q in &it.quasis {
            self.push(None, q.value.raw.as_ref(), q.span.start);
        }
        walk::walk_template_literal(self, it);
    }
}

static PAIR: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"([A-Za-z_$][\w$]*)["']?\s*[:=]\s*["']((?:[^"'\\\n]|\\.){1,4096})["']"#).ok()
});
static STR: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"["'`]((?:[^"'`\\\n]|\\.){1,4096})["'`]"#).ok());
static DAB: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"dangerouslyAllowBrowser\s*:\s*(?:true|!0)").ok());

fn fallback(text: &str) -> Facts {
    let mut facts = Facts::default();
    let mut keyed = HashSet::new();
    let lines = crate::LineIndex::new(text);
    for c in PAIR
        .iter()
        .flat_map(|re| re.captures_iter(text))
        .take(LITERALS_PER_SCRIPT)
    {
        if let (Some(k), Some(v)) = (c.get(1), c.get(2)) {
            keyed.insert(v.start());
            facts.literals.push(Literal {
                key: Some(k.as_str().to_owned()),
                value: v.as_str().to_owned(),
                offset: v.start(),
                line: lines.line(v.start()),
            });
        }
    }
    for c in STR.iter().flat_map(|re| re.captures_iter(text)) {
        if facts.literals.len() >= LITERALS_PER_SCRIPT {
            break;
        }
        if let Some(v) = c.get(1)
            && !keyed.contains(&v.start())
        {
            facts.literals.push(Literal {
                key: None,
                value: v.as_str().to_owned(),
                offset: v.start(),
                line: lines.line(v.start()),
            });
        }
    }
    facts.dangerously_allow_browser = DAB.as_ref().is_some_and(|re| re.is_match(text));
    facts
}

/// True when the input nests deeper than the parser can safely recurse: one
/// linear pass over brackets and over runs of operators that the parser and
/// visitor handle recursively (ternaries, arrows, unary and binary chains).
/// String, template and comment contents are skipped roughly; erring towards
/// the fallback is fine.
fn too_deep(text: &str) -> bool {
    let b = text.as_bytes();
    let (mut depth, mut run, mut i) = (0usize, 0usize, 0usize);
    while i < b.len() {
        match b[i] {
            q @ (b'"' | b'\'' | b'`') => {
                i += 1;
                while i < b.len() && b[i] != q {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i += 1;
            }
            b'(' | b'[' | b'{' => {
                depth += 1;
                if depth > MAX_NESTING {
                    return true;
                }
                if b[i] == b'{' {
                    run = 0;
                }
            }
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                if b[i] == b'}' {
                    run = 0;
                }
            }
            b';' | b',' => run = 0,
            b'?' | b'!' | b'+' | b'-' | b'*' | b'%' | b'&' | b'|' | b'^' | b'~' | b'<' | b'>' | b'='
            | b':' => {
                run += 1;
                if run > MAX_OPERATOR_RUN {
                    return true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn parse(text: &str) -> Facts {
    let alloc = Allocator::default();
    let ret = Parser::new(&alloc, text, SourceType::mjs().with_jsx(true)).parse();
    if ret.fatal_error || !ret.diagnostics.is_empty() {
        return fallback(text);
    }
    let mut c = Collector {
        facts: Facts {
            parsed: true,
            ..Facts::default()
        },
        keyed: HashSet::new(),
        lines: crate::LineIndex::new(text),
    };
    c.visit_program(&ret.program);
    c.facts
}

/// Parses `text` as a module (oxc accepts scripts too), on its own thread with
/// a large stack. Text fallback when the input nests too deeply or parsing fails.
/// Blocking: call it from blocking code, not on an async executor thread.
pub fn facts(text: &str) -> Facts {
    if too_deep(text) {
        return fallback(text);
    }
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("js-parse".into())
            .stack_size(PARSE_STACK)
            .spawn_scoped(scope, || parse(text))
            .ok()
            .and_then(|h| h.join().ok())
    })
    .unwrap_or_else(|| fallback(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_keep_their_property_or_variable_name() {
        let f = facts(
            r#"const e={VITE_SUPABASE_URL:"https://x.supabase.co",VITE_KEY:"abc"};
               const ai=new OpenAI({apiKey:e.VITE_KEY,dangerouslyAllowBrowser:!0});
               let token="t1"; fetch(`/api/users/${id}`); call("/rest/v1/notes");"#,
        );
        assert!(f.parsed);
        assert!(f.dangerously_allow_browser);
        let has = |k: Option<&str>, v: &str| f.literals.iter().any(|l| l.key.as_deref() == k && l.value == v);
        assert!(has(Some("VITE_SUPABASE_URL"), "https://x.supabase.co"));
        assert!(has(Some("token"), "t1"));
        assert!(has(None, "/api/users/"));
        assert!(has(None, "/rest/v1/notes"));
        // A keyed literal isn't repeated without its key.
        assert!(!has(None, "abc"));
    }

    #[test]
    fn broken_scripts_fall_back_to_text_patterns() {
        let f = facts(r#"var e={VITE_OPENAI_API_KEY:"zzz",dangerouslyAllowBrowser:true}; <<<broken"#);
        assert!(!f.parsed);
        assert!(f.dangerously_allow_browser);
        assert!(
            f.literals
                .iter()
                .any(|l| l.key.as_deref() == Some("VITE_OPENAI_API_KEY") && l.value == "zzz")
        );
    }

    #[test]
    fn hostile_nesting_never_overflows_the_stack() {
        // Each of these aborted the process before the depth check (security review M2).
        let n = 200_000;
        for src in [
            "[".repeat(n) + &"]".repeat(n),
            "x=".to_owned() + &"()=>".repeat(n) + "0",
            "x=".to_owned() + &"a?b:".repeat(n) + "c",
            "x=".to_owned() + &"1+".repeat(n) + "1",
            "x=".to_owned() + &"!".repeat(n) + "0",
        ] {
            let f = facts(&src);
            assert!(!f.parsed, "{}…", &src[..10]);
        }
        // Just under the limits still parses with oxc.
        let ok = "x=".to_owned() + &"(".repeat(MAX_NESTING - 2) + "1" + &")".repeat(MAX_NESTING - 2);
        assert!(facts(&ok).parsed);
        let ok = "x=".to_owned() + &"a?b:".repeat(MAX_OPERATOR_RUN / 2 - 2) + "c";
        assert!(facts(&ok).parsed);
    }

    #[test]
    fn literals_are_capped_per_script() {
        let src = "\"a\",".repeat(LITERALS_PER_SCRIPT + 10);
        assert_eq!(facts(&src).literals.len(), LITERALS_PER_SCRIPT);
    }

    #[test]
    fn false_flag_is_not_reported() {
        assert!(!facts("new OpenAI({dangerouslyAllowBrowser:false})").dangerously_allow_browser);
    }
}
