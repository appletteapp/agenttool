//! Redaction before any model sees scan data (docs/AI.md "Privacy"): secrets
//! masked, cookie and auth headers stripped, emails and phone numbers masked,
//! excerpts capped. Findings are already redacted when stored; this is a
//! second pass, because evidence quotes pages and a check can miss things.

use std::sync::LazyLock;

use regex::Regex;

/// Longest excerpt of one finding's evidence sent to a model.
pub const EXCERPT: usize = 1500;

static HEADER: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?im)^(\s*(?:cookie|set-cookie|authorization|proxy-authorization|x-api-key|x-goog-api-key|api-key)\s*:).*$").ok()
});
static EMAIL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").ok());
static PHONE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"\+?\d[\d\s().-]{7,}\d").ok());
static BEARER: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}").ok());

fn replace(re: &LazyLock<Option<Regex>>, text: &str, with: &str) -> String {
    match re.as_ref() {
        Some(r) => r.replace_all(text, with).into_owned(),
        None => text.to_owned(),
    }
}

/// Redacts `text` and cuts it to `max` bytes on a character boundary.
pub fn redact(text: &str, max: usize) -> String {
    let mut out = text.to_owned();
    // Provider-rule secrets and JWTs first, while their full shape is intact.
    for hit in js_analysis::RULES.scan(&out) {
        out = out.replace(&hit.value, &js_analysis::mask(&hit.value));
    }
    for jwt in js_analysis::jwts(&out) {
        out = out.replace(&jwt.token, "[jwt redacted]");
    }
    out = replace(&HEADER, &out, "$1 [redacted]");
    out = replace(&BEARER, &out, "$1 [redacted]");
    out = replace(&EMAIL, &out, "[email]");
    out = replace(&PHONE, &out, "[phone]");
    // Any other long high-entropy word: a token no rule knows.
    let words: Vec<String> = out
        .split(|c: char| c.is_whitespace() || "\"'`=:,;()<>[]{}".contains(c))
        .filter(|w| js_analysis::secret_looking(w) && !w.contains('…'))
        .map(str::to_owned)
        .collect();
    for w in words {
        out = out.replace(&w, &js_analysis::mask(&w));
    }
    cap(out, max)
}

pub fn cap(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut cut = max.saturating_sub(3);
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push_str("...");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_secrets_headers_emails_and_phones() {
        let key = ["sk-proj-", "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb7cDe0fGh3iJk"].concat();
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.c2lnbmF0dXJlc2lnbmF0dXJlc2ln";
        let text = format!(
            "const k = \"{key}\";\nCookie: sid=abc123\nAuthorization: Bearer abcdefghijkl\nfetch(x, {{headers: {{Authorization: \"Bearer zzzzzzzzzzzz\"}}}})\ncontact ana@example.com or +1 (555) 123-4567\ntoken {jwt}"
        );
        let r = redact(&text, 10_000);
        assert!(!r.contains(&key), "{r}");
        assert!(!r.contains("sid=abc123"), "{r}");
        assert!(!r.contains("abcdefghijkl"), "{r}");
        assert!(!r.contains("zzzzzzzzzzzz"), "{r}");
        assert!(!r.contains("ana@example.com"), "{r}");
        assert!(!r.contains("123-4567"), "{r}");
        assert!(!r.contains(jwt), "{r}");
        assert!(r.contains("const k"), "{r}");
    }

    #[test]
    fn caps_on_a_char_boundary() {
        let r = redact(&"é".repeat(2000), 100);
        assert!(r.len() <= 100);
        assert!(r.ends_with("..."));
    }
}
