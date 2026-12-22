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

struct Collector {
    facts: Facts,
    keyed: HashSet<u32>,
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
        if value.is_empty() || value.len() > LITERAL_CAP {
            return;
        }
        self.facts.literals.push(Literal {
            key,
            value: value.to_owned(),
            offset: offset as usize,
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
    for c in PAIR.iter().flat_map(|re| re.captures_iter(text)) {
        if let (Some(k), Some(v)) = (c.get(1), c.get(2)) {
            keyed.insert(v.start());
            facts.literals.push(Literal {
                key: Some(k.as_str().to_owned()),
                value: v.as_str().to_owned(),
                offset: v.start(),
            });
        }
    }
    for c in STR.iter().flat_map(|re| re.captures_iter(text)) {
        if let Some(v) = c.get(1)
            && !keyed.contains(&v.start())
        {
            facts.literals.push(Literal {
                key: None,
                value: v.as_str().to_owned(),
                offset: v.start(),
            });
        }
    }
    facts.dangerously_allow_browser = DAB.as_ref().is_some_and(|re| re.is_match(text));
    facts
}

/// Parses `text` as a module (oxc accepts scripts too); text fallback on failure.
pub fn facts(text: &str) -> Facts {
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
    };
    c.visit_program(&ret.program);
    c.facts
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
    fn false_flag_is_not_reported() {
        assert!(!facts("new OpenAI({dangerouslyAllowBrowser:false})").dangerously_allow_browser);
    }
}
