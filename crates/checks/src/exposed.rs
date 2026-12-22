//! Exposed files (docs/CHECKS.md, family A). Unverified scans read at most
//! 512 bytes, enough to confirm a signature, and never keep the contents.

use safe_http::Request;
use scanner_core::{CheckError, Finding, ScanContext, Severity};

use crate::util::{A05_MISCONFIG, passive_check};

passive_check!(ExposedFiles, "secrets.exposed_files", Secrets, Critical);

pub const SIGNATURE_BYTES: usize = 512;

#[derive(Clone, Copy)]
struct Probe {
    path: &'static str,
    what: &'static str,
    severity: Severity,
    signature: fn(&[u8]) -> bool,
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).to_ascii_lowercase()
}

fn looks_like_html(b: &[u8]) -> bool {
    let t = text(b);
    let t = t.trim_start();
    t.starts_with("<!doctype") || t.starts_with("<html") || t.starts_with("<head") || t.starts_with("<body")
}

/// KEY=value lines, as in a dotenv file.
fn dotenv(b: &[u8]) -> bool {
    let t = String::from_utf8_lossy(b);
    let lines: Vec<&str> = t
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    !lines.is_empty()
        && lines
            .iter()
            .filter(|l| {
                l.split_once('=').is_some_and(|(k, _)| {
                    !k.is_empty()
                        && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        && k.chars().any(|c| c.is_ascii_uppercase())
                })
            })
            .count()
            * 2
            >= lines.len()
}

/// `KEY=[masked]` for each assignment, comments dropped: names only.
fn masked_dotenv(b: &[u8]) -> String {
    String::from_utf8_lossy(b)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('=').map(|(k, _)| k.trim()))
        .filter(|k| {
            !k.is_empty() && k.len() <= 80 && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
        .map(|k| format!("{k}=[masked]"))
        .collect::<Vec<_>>()
        .join("\n")
}

const PROBES: &[Probe] = &[
    Probe {
        path: "/.env",
        what: "environment file",
        severity: Severity::Critical,
        signature: dotenv,
    },
    Probe {
        path: "/.env.local",
        what: "environment file",
        severity: Severity::Critical,
        signature: dotenv,
    },
    Probe {
        path: "/.env.production",
        what: "environment file",
        severity: Severity::Critical,
        signature: dotenv,
    },
    Probe {
        path: "/.git/HEAD",
        what: "Git repository",
        severity: Severity::High,
        signature: |b| text(b).starts_with("ref: refs/"),
    },
    Probe {
        path: "/.git/config",
        what: "Git repository config",
        severity: Severity::High,
        signature: |b| text(b).contains("[core]"),
    },
    Probe {
        path: "/docker-compose.yml",
        what: "Docker Compose file",
        severity: Severity::Medium,
        signature: |b| !looks_like_html(b) && text(b).contains("services:"),
    },
    Probe {
        path: "/backup.sql",
        what: "database dump",
        severity: Severity::Critical,
        signature: sql_dump,
    },
    Probe {
        path: "/dump.sql",
        what: "database dump",
        severity: Severity::Critical,
        signature: sql_dump,
    },
    Probe {
        path: "/database.sql",
        what: "database dump",
        severity: Severity::Critical,
        signature: sql_dump,
    },
    Probe {
        path: "/backup.zip",
        what: "backup archive",
        severity: Severity::High,
        signature: |b| b.starts_with(b"PK\x03\x04"),
    },
    Probe {
        path: "/site.zip",
        what: "backup archive",
        severity: Severity::High,
        signature: |b| b.starts_with(b"PK\x03\x04"),
    },
    Probe {
        path: "/.DS_Store",
        what: "macOS folder index",
        severity: Severity::Low,
        signature: |b| b.get(4..8) == Some(b"Bud1"),
    },
    Probe {
        path: "/.vscode/settings.json",
        what: "editor settings",
        severity: Severity::Low,
        signature: |b| !looks_like_html(b) && text(b).trim_start().starts_with('{'),
    },
    Probe {
        path: "/npm-debug.log",
        what: "debug log",
        severity: Severity::Medium,
        signature: |b| text(b).contains("npm") && text(b).contains("verbose"),
    },
    Probe {
        path: "/debug.log",
        what: "debug log",
        severity: Severity::Medium,
        signature: |b| !looks_like_html(b) && (text(b).contains("error") || text(b).contains("debug")),
    },
];

fn sql_dump(b: &[u8]) -> bool {
    let t = text(b);
    !looks_like_html(b)
        && (t.contains("mysql dump")
            || t.contains("postgresql database dump")
            || t.contains("create table")
            || t.contains("insert into"))
}

impl ExposedFiles {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let mut out = Vec::new();
        for probe in PROBES {
            let Ok(url) = ctx.home.url.join(probe.path) else {
                continue;
            };
            let mut req = Request::get(url.clone());
            req.follow_redirects = false;
            req.max_body = SIGNATURE_BYTES;
            let Ok(res) = ctx.http.send(req).await else {
                continue;
            };
            if res.status.as_u16() != 200 || !(probe.signature)(&res.body) {
                continue;
            }
            // Contents are never stored: unverified scans only confirm the signature.
            out.push(
                Finding::new(self, format!("Public {}: {}", probe.what, probe.path), url.to_string())
                    .severity(probe.severity)
                    .cwe(538)
                    .owasp(A05_MISCONFIG)
                    .evidence(match (ctx.verified_domain, probe.path.starts_with("/.env")) {
                        // Verified owners see which variables leaked, never their values.
                        (true, true) => format!(
                            "GET {url}\n200 OK, first bytes match a {}.\nVariables in the first {SIGNATURE_BYTES} bytes:\n{}",
                            probe.what,
                            masked_dotenv(&res.body)
                        ),
                        _ => format!(
                            "GET {url}\n200 OK, first bytes match a {}.\n[Contents hidden. Verify ownership to see them.]",
                            probe.what
                        ),
                    })
                    .impact(match probe.severity {
                        Severity::Critical => "Anyone can download this file. It usually holds passwords, API keys or customer data.",
                        Severity::High => "Anyone can download this. A public .git folder often lets people rebuild your whole source code, secrets included.",
                        _ => "This file tells attackers about your setup and sometimes holds secrets.",
                    })
                    .fix(format!(
                        "Delete {} from the public folder or block it in your host's settings, then redeploy. If it held keys, rotate them now: assume they're copied.",
                        probe.path
                    )),
            );
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotenv_signature() {
        assert!(dotenv(b"NODE_ENV=production\nAPI_KEY=abc\n"));
        assert!(dotenv(b"# comment\nDATABASE_URL=postgres://x\n"));
        assert!(!dotenv(b"<!doctype html><html>"));
        assert!(!dotenv(b"hello world"));
        assert!(!dotenv(b""));
    }

    #[test]
    fn verified_excerpt_shows_names_never_values() {
        let out =
            masked_dotenv(b"# db\nDATABASE_URL=postgres://u:pw@h/db\nAPI_KEY = sk_live_x\nbad line\n=nokey");
        assert_eq!(out, "DATABASE_URL=[masked]\nAPI_KEY=[masked]");
        assert!(!out.contains("pw") && !out.contains("sk_live"));
    }

    #[test]
    fn spa_catch_all_pages_match_nothing() {
        let html =
            b"<!doctype html><html><head><title>App</title></head><body>services: create table</body></html>";
        for p in PROBES {
            assert!(!(p.signature)(html), "{} matched an HTML page", p.path);
        }
    }
}
