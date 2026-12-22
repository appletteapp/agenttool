//! Verbose errors and debug pages (docs/CHECKS.md, family E), on pages recon fetched.

use std::sync::LazyLock;

use regex::Regex;
use scanner_core::{CheckError, Finding, ScanContext};

use crate::util::{A05_MISCONFIG, passive_check};

passive_check!(VerboseErrors, "web.verbose_errors", Web, Medium);

static PATTERNS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    [
        (
            "Node.js stack trace",
            r"\n\s+at [\w.<>\[\] ]+ \(?/[^\s)]+:\d+:\d+\)?",
        ),
        ("Python traceback", r"Traceback \(most recent call last\)"),
        (
            "Werkzeug debugger",
            r"Werkzeug Debugger|The debugger caught an exception",
        ),
        (
            "Django debug page",
            r"You're seeing this error because you have <code>DEBUG = True</code>",
        ),
        (
            "Laravel debug page",
            r"Whoops! There was an error|Illuminate\\[A-Za-z\\]+Exception",
        ),
        ("Rails debug page", r"Action Controller: Exception caught"),
        ("Java stack trace", r"\n\s+at [\w.$]+\([\w]+\.java:\d+\)"),
    ]
    .into_iter()
    .filter_map(|(name, re)| Regex::new(re).ok().map(|r| (name, r)))
    .collect()
});

impl VerboseErrors {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let mut out = Vec::new();
        for page in &ctx.pages {
            let Some((name, m)) = PATTERNS
                .iter()
                .find_map(|(n, re)| re.find(&page.body).map(|m| (*n, m)))
            else {
                continue;
            };
            // Only the matched signature, capped: debug pages often print
            // environment variables and settings further down.
            let excerpt: String = m.as_str().trim().chars().take(200).collect();
            out.push(
                Finding::new(self, format!("{name} shown to visitors"), page.url.to_string())
                    .cwe(209)
                    .owasp(A05_MISCONFIG)
                    .evidence(format!(
                        "GET {} returned {}:\n{excerpt}\n[Rest hidden. Verify ownership to see it.]",
                        page.url, page.status
                    ))
                    .impact("Error details show file paths, library versions and code structure that help attackers plan.")
                    .fix("Turn off debug mode in production and return a plain error page. Log the details on the server instead."),
            );
        }
        Ok(out)
    }
}
