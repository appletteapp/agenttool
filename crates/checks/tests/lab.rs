#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

//! Quick check against the vuln-lab Express twins, end to end through recon
//! and every check, with the real Gentle limiter (docs/MILESTONES.md M1).

use std::{
    collections::BTreeSet,
    sync::Arc,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use safe_http::Client;
use scanner_core::{Event, Http, Intensity, Outcome, Preset, Progress, recon, run};
use vuln_lab::{App, Lab, Twin};

struct Quiet;
#[async_trait]
impl Progress for Quiet {
    async fn emit(&self, _: Event) {}
}

async fn quick_check(lab: &Lab, twin: Twin) -> (Outcome, Http, Duration) {
    let preset = Preset::load("quick-check").unwrap();
    let mut b = Client::builder(Arc::new(vuln_lab::dns())).tolerate_bad_certs();
    for (host, port) in lab.targets() {
        b = b.allow_lab_target(host, port);
    }
    let http = Http::new(b.build().unwrap(), Intensity::Gentle, 100);
    let target = safe_http::normalise_url(&lab.get(App::ExpressApi, twin).url()).unwrap();
    let checks = checks::all(&checks::Config {
        extra_roots_pem: Some(lab.certs.ca_pem.clone()),
        osv_url: lab.osv_url(),
    });

    let started = Instant::now();
    let mut ctx = recon(target, http.clone(), false, &preset, &lab.http_port_map())
        .await
        .unwrap();
    scanner_core::client_side(&mut ctx, None, &preset, &Quiet).await;
    let outcome = run(&ctx, &checks, &preset, &Quiet).await;
    (outcome, http, started.elapsed())
}

fn titles(o: &Outcome) -> BTreeSet<String> {
    o.findings
        .iter()
        .map(|f| format!("{}: {}", f.check_id, f.title))
        .collect()
}

/// At most 2 requests started in any 1-second window, with a small allowance for timer jitter.
fn assert_gentle(http: &Http) {
    let times = http.request_times();
    for pair in times.windows(2) {
        let gap = pair[1] - pair[0];
        assert!(
            gap >= Duration::from_millis(490),
            "requests {gap:?} apart, faster than 2 per second"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn vulnerable_express_twin_reports_every_planted_issue() {
    let lab = Lab::start(None).await.unwrap();
    let (outcome, http, took) = quick_check(&lab, Twin::Vulnerable).await;
    let got = titles(&outcome);

    let expected = [
        "secrets.exposed_files: Public environment file: /.env",
        "secrets.exposed_files: Public Git repository: /.git/HEAD",
        "secrets.exposed_files: Public Git repository config: /.git/config",
        "secrets.exposed_files: Public macOS folder index: /.DS_Store",
        "auth.session_cookie_flags: Session cookie \"connect.sid\" is missing Secure, HttpOnly, SameSite",
        "web.https_redirect: Plain HTTP isn't redirected to HTTPS",
        "web.hsts: No HSTS header",
        "web.mixed_content: HTTPS page loads content over plain HTTP",
        "web.tls_certificate: TLS certificate isn't trusted by browsers",
        "web.tls_certificate: TLS certificate is for a different name",
        "web.tls_certificate: TLS certificate expires in 4 days",
        "web.cors: Any website can read logged-in responses (CORS)",
        "web.cors: CORS trusts the \"null\" origin",
        "web.headers.csp: No Content-Security-Policy header",
        "web.headers.frame_ancestors: Pages can be framed by other sites",
        "web.headers.x_content_type_options: Missing X-Content-Type-Options: nosniff",
        "web.headers.referrer_policy: No safe Referrer-Policy",
        "web.headers.permissions_policy: No Permissions-Policy header",
        "web.verbose_errors: Node.js stack trace shown to visitors",
        "infra.email_spoofing: No SPF record",
        "infra.email_spoofing: DMARC only monitors, it doesn't block",
        "infra.email_spoofing: No MTA-STS policy",
        "infra.caa: No CAA record",
        "infra.dnssec: DNSSEC is off",
        "infra.security_txt: No security.txt",
        "infra.privacy_policy: No privacy policy found",
    ];
    let missing: Vec<&&str> = expected.iter().filter(|e| !got.contains(**e)).collect();
    assert!(missing.is_empty(), "missing {missing:#?}\n\ngot {got:#?}");
    assert_eq!(got.len(), expected.len(), "unexpected extra findings: {got:#?}");

    // Mixed content mentions its pages; there are 4 https pages with the script.
    assert!(
        outcome.findings.iter().all(|f| !f.evidence.contains("sk_live_")),
        "secret value leaked into evidence"
    );
    assert!(took < Duration::from_secs(60), "quick check took {took:?}");
    assert!(http.requests_made() <= 100);
    assert_gentle(&http);
    assert_eq!(outcome.grade, scanner_core::Grade::F);
}

#[tokio::test(flavor = "multi_thread")]
async fn clean_express_twin_is_silent() {
    let lab = Lab::start(None).await.unwrap();
    let (outcome, http, took) = quick_check(&lab, Twin::Clean).await;
    assert!(
        outcome.findings.is_empty(),
        "clean twin fired: {:#?}",
        titles(&outcome)
    );
    assert_eq!(outcome.score, 100);
    assert!(took < Duration::from_secs(60));
    assert_gentle(&http);
}
