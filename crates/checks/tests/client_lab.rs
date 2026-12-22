#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

//! M2 end to end against vuln-lab (docs/MILESTONES.md M2): recon, render in
//! a real Chromium behind the egress proxy, analyse, run every check.
//! Rendered tests need SEALANT_CHROMIUM and fail without it.

use std::{collections::BTreeSet, sync::Arc};

use async_trait::async_trait;
use browser::Browser;
use safe_http::{
    Client,
    proxy::{Refusals, serve},
};
use scanner_core::{Event, Family, Http, Intensity, Outcome, Preset, Progress, Stack, recon, run};
use tokio::net::TcpListener;
use vuln_lab::{App, Lab, Twin};

struct Quiet;
#[async_trait]
impl Progress for Quiet {
    async fn emit(&self, _: Event) {}
}

fn lab_client(lab: &Lab) -> Client {
    let mut b = Client::builder(Arc::new(vuln_lab::dns())).tolerate_bad_certs();
    for (host, port) in lab.targets() {
        b = b.allow_lab_target(host, port);
    }
    b.build().unwrap()
}

/// A browser behind an egress proxy that follows the lab client's rules.
async fn browser(lab: &Lab) -> (Browser, Refusals) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let refusals = Refusals::default();
    tokio::spawn(serve(l, lab_client(lab), refusals.clone()));
    let exe = std::env::var("SEALANT_CHROMIUM")
        .expect("set SEALANT_CHROMIUM to a Chromium or chrome-headless-shell binary");
    let b = Browser::start(browser::Config {
        executable: Some(exe.into()),
        connect: None,
        proxy: format!("127.0.0.1:{port}"),
        user_agent: "SealantScanner/1.0 (vuln-lab)".into(),
    })
    .await
    .unwrap();
    (b, refusals)
}

struct Scan {
    outcome: Outcome,
    stack: Stack,
}

async fn scan(lab: &Lab, app: App, twin: Twin, preset: &str, browser: Option<&Browser>) -> Scan {
    let preset = Preset::load(preset).unwrap();
    let http = Http::new(lab_client(lab), Intensity::Standard, preset.max_requests);
    let target = safe_http::normalise_url(&lab.get(app, twin).url()).unwrap();
    let checks = checks::all(&checks::Config {
        extra_roots_pem: Some(lab.certs.ca_pem.clone()),
        osv_url: lab.osv_url(),
    });
    let mut ctx = recon(target, http, false, &preset, &lab.http_port_map())
        .await
        .unwrap();
    scanner_core::client_side(&mut ctx, browser, &preset, &Quiet).await;
    if browser.is_some() {
        assert!(ctx.client.rendered, "render failed for {app:?} {twin:?}");
    }
    let outcome = run(&ctx, &checks, &preset, &Quiet).await;
    // No secret value may reach evidence, titles or locations: provider-rule
    // secrets, JWTs, and every secret-looking literal (env-prefix and
    // vector-DB values aren't in `secrets`).
    let mut values: Vec<&str> = ctx.client.secrets.iter().map(|s| s.value.as_str()).collect();
    values.extend(ctx.client.jwts.iter().map(|j| j.token.as_str()));
    values.extend(
        ctx.client
            .scripts
            .iter()
            .flat_map(|s| &s.facts.literals)
            .filter(|l| l.key.is_some() && js_analysis::secret_looking(&l.value))
            .map(|l| l.value.as_str()),
    );
    for f in &outcome.findings {
        let blob = format!("{} {} {}", f.title, f.location, f.evidence);
        for v in &values {
            assert!(!blob.contains(v), "{} leaked a secret-looking value", f.check_id);
        }
    }
    Scan {
        outcome,
        stack: ctx.client.stack.clone(),
    }
}

fn ids(o: &Outcome) -> BTreeSet<String> {
    o.findings
        .iter()
        .map(|f| format!("{}: {}", f.check_id, f.title))
        .collect()
}

fn assert_has(o: &Outcome, want: &[&str]) {
    let got = ids(o);
    let missing: Vec<&&str> = want.iter().filter(|w| !got.contains(**w)).collect();
    assert!(missing.is_empty(), "missing {missing:#?}\n\ngot {got:#?}");
}

const VITE_FAMILY_A: &[&str] = &[
    "secrets.supabase_service_role: Supabase service_role key in the site's code",
    "secrets.client_secrets: OpenAI key exposed in the site's code",
    "secrets.public_env_prefix: Secret-looking value in VITE_ADMIN_API_SECRET",
    "secrets.source_maps: Public source map reveals the original source code",
    "secrets.browser_llm_calls: AI SDK set to run in the browser (dangerouslyAllowBrowser)",
];

#[tokio::test(flavor = "multi_thread")]
async fn quick_check_finds_the_vite_bundle_flaws_without_a_browser() {
    let lab = Lab::start(None).await.unwrap();
    let s = scan(&lab, App::ViteSupabase, Twin::Vulnerable, "quick-check", None).await;
    assert_has(&s.outcome, VITE_FAMILY_A);
    assert_has(
        &s.outcome,
        &["secrets.tokens_in_urls: Personal data in a URL (\"email\" parameter)"],
    );
    let map = s
        .outcome
        .findings
        .iter()
        .find(|f| f.check_id == "secrets.source_maps")
        .unwrap();
    assert_eq!(
        map.severity,
        scanner_core::Severity::High,
        "the map holds a secret"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn vibe_audit_renders_the_vite_app_and_blocks_metadata() {
    let lab = Lab::start(None).await.unwrap();
    let (b, refusals) = browser(&lab).await;
    let s = scan(&lab, App::ViteSupabase, Twin::Vulnerable, "vibe-audit", Some(&b)).await;
    assert_has(&s.outcome, VITE_FAMILY_A);
    assert_has(
        &s.outcome,
        &[
            "secrets.storage_tokens: Login token kept in localStorage",
            "secrets.tokens_in_urls: Token in a URL (\"access_token\" parameter)",
            "backend.supabase_detected: Supabase backend found",
            "backend.supabase_auth_settings: Anyone can sign up without confirming an email",
        ],
    );
    // The fixture page's fetch('http://169.254.169.254') was refused by the proxy.
    assert!(
        refusals
            .list()
            .iter()
            .any(|r| r.target.starts_with("169.254.169.254")),
        "{:?}",
        refusals.list()
    );
    // One secret, one finding: the OpenAI key isn't repeated by the env-prefix check.
    let env = s
        .outcome
        .findings
        .iter()
        .filter(|f| f.check_id == "secrets.public_env_prefix")
        .count();
    assert_eq!(env, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn other_vulnerable_apps_fire_their_checks() {
    let lab = Lab::start(None).await.unwrap();
    let (b, _) = browser(&lab).await;
    let next = scan(&lab, App::NextJs, Twin::Vulnerable, "vibe-audit", Some(&b)).await;
    assert_has(
        &next.outcome,
        &[
            "secrets.client_secrets: Stripe or Paystack key exposed in the site's code",
            "infra.vulnerable_libraries: next 14.1.0 has a known flaw: Authorization Bypass in Next.js Middleware",
        ],
    );
    let osv = next
        .outcome
        .findings
        .iter()
        .find(|f| f.check_id == "infra.vulnerable_libraries")
        .unwrap();
    assert_eq!(osv.severity, scanner_core::Severity::Critical);
    assert!(osv.fix.contains("14.2.25"), "{}", osv.fix);

    let fb = scan(&lab, App::Firebase, Twin::Vulnerable, "vibe-audit", Some(&b)).await;
    assert_has(
        &fb.outcome,
        &[
            "secrets.client_secrets: Google Cloud service account key exposed in the site's code",
            "backend.firebase_detected: Firebase backend found",
        ],
    );

    let chat = scan(&lab, App::Chatbot, Twin::Vulnerable, "vibe-audit", Some(&b)).await;
    assert_has(
        &chat.outcome,
        &[
            "secrets.client_secrets: Anthropic key exposed in the site's code",
            "secrets.browser_llm_calls: The browser calls api.anthropic.com directly",
            "llm.vector_db_credentials: Vector database key in the site's code (PINECONE_API_KEY)",
        ],
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn clean_twins_produce_no_family_a_findings() {
    let lab = Lab::start(None).await.unwrap();
    let (b, _) = browser(&lab).await;
    for app in [
        App::ViteSupabase,
        App::NextJs,
        App::Firebase,
        App::Chatbot,
        App::ExpressApi,
    ] {
        let s = scan(&lab, app, Twin::Clean, "vibe-audit", Some(&b)).await;
        let family_a: Vec<String> = s
            .outcome
            .findings
            .iter()
            .filter(|f| f.family == Family::Secrets || f.check_id == "llm.vector_db_credentials")
            .map(|f| format!("{}: {}", f.check_id, f.title))
            .collect();
        assert!(family_a.is_empty(), "{app:?} clean twin: {family_a:#?}");
        assert!(
            !s.outcome
                .findings
                .iter()
                .any(|f| f.check_id == "infra.vulnerable_libraries"),
            "{app:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn stack_is_identified_on_five_fixture_apps() {
    let lab = Lab::start(None).await.unwrap();
    let (b, _) = browser(&lab).await;
    let cases: [(App, &[&str], &str); 5] = [
        (App::ExpressApi, &["Express"], "Generic"),
        (
            App::ViteSupabase,
            &["Vite", "Lovable", "Supabase"],
            "Lovable + Supabase",
        ),
        (App::NextJs, &["Next.js", "Vercel"], "v0 and Next.js on Vercel"),
        (App::Firebase, &["Firebase"], "Firebase Studio"),
        (App::Chatbot, &["FastAPI"], "Generic"),
    ];
    for (app, want, pack) in cases {
        let s = scan(&lab, app, Twin::Vulnerable, "vibe-audit", Some(&b)).await;
        let mut got: Vec<&str> = s.stack.items.iter().map(|i| i.name.as_str()).collect();
        got.sort_unstable();
        let mut want = want.to_vec();
        want.sort_unstable();
        assert_eq!(got, want, "{app:?}");
        assert_eq!(s.stack.pack, pack, "{app:?}");
    }
}
