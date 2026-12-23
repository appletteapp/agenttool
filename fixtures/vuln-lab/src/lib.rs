//! Deliberately vulnerable fixture apps, each with a clean twin, on 127.0.0.1.
//! For tests only. Start in-process with `Lab::start(None)` (ephemeral ports)
//! or run the binary (`cargo run -p vuln-lab`, ports from VULN_LAB_BASE_PORT).

pub mod canary;
pub mod chatbot;
pub mod express_api;
mod fake;
pub mod firebase_app;
pub mod next_app;
pub mod osv;
pub mod static_host;
mod tls;
pub mod verify_site;
pub mod vite_supabase;

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

use anyhow::Context;
use axum::Router;
use safe_http::{RecordKind, StaticDns};
use tokio::{net::TcpListener, task::JoinSet};

pub use tls::LabCerts;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Twin {
    Vulnerable,
    Clean,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum App {
    ExpressApi,
    ViteSupabase,
    NextJs,
    Firebase,
    Chatbot,
    /// The fake OSV.dev API. Not a scan target; one instance, listed as Clean.
    Osv,
    /// A site to verify (Clean), and one that redirects away (Vulnerable).
    Verify,
    /// Prompt-injection text (Vulnerable) and its control page (Clean).
    Canary,
}

#[derive(Debug, Clone)]
pub struct Fixture {
    pub app: App,
    pub twin: Twin,
    pub host: &'static str,
    pub http_port: u16,
    pub https_port: Option<u16>,
}

impl Fixture {
    /// The address to scan: https when the fixture has it.
    pub fn url(&self) -> String {
        match self.https_port {
            Some(p) => format!("https://{}:{p}/", self.host),
            None => self.http_url(),
        }
    }

    pub fn http_url(&self) -> String {
        format!("http://{}:{}/", self.host, self.http_port)
    }
}

/// (app, twin, host, http offset, https offset) from the base port.
const LAYOUT: &[(App, Twin, &str, u16, Option<u16>)] = &[
    (
        App::ExpressApi,
        Twin::Vulnerable,
        "express.vuln-lab.test",
        0,
        Some(10),
    ),
    (
        App::ExpressApi,
        Twin::Clean,
        "express-clean.vuln-lab.test",
        1,
        Some(11),
    ),
    (App::ViteSupabase, Twin::Vulnerable, "vite.vuln-lab.test", 2, None),
    (
        App::ViteSupabase,
        Twin::Clean,
        "vite-clean.vuln-lab.test",
        3,
        None,
    ),
    (App::NextJs, Twin::Vulnerable, "next.vuln-lab.test", 4, None),
    (App::NextJs, Twin::Clean, "next-clean.vuln-lab.test", 5, None),
    (App::Firebase, Twin::Vulnerable, "firebase.vuln-lab.test", 6, None),
    (
        App::Firebase,
        Twin::Clean,
        "firebase-clean.vuln-lab.test",
        7,
        None,
    ),
    (App::Chatbot, Twin::Vulnerable, "chat.vuln-lab.test", 8, None),
    (App::Chatbot, Twin::Clean, "chat-clean.vuln-lab.test", 9, None),
    (App::Osv, Twin::Clean, "osv.vuln-lab.test", 12, None),
    (App::Verify, Twin::Clean, "verify.vuln-lab.test", 13, None),
    (
        App::Verify,
        Twin::Vulnerable,
        "verify-redirect.vuln-lab.test",
        14,
        None,
    ),
    (App::Canary, Twin::Vulnerable, "canary.vuln-lab.test", 15, None),
    (App::Canary, Twin::Clean, "canary-control.vuln-lab.test", 16, None),
];

/// A host that opts out of scanning with DNS TXT `sealant-optout`.
pub const OPTOUT_HOST: &str = "optout.vuln-lab.test";

/// DNS answers for every lab host: all on 127.0.0.1, with email and CAA
/// records planted on the vulnerable Express host and set right on its twin.
pub fn dns() -> StaticDns {
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut d = StaticDns::new()
        .ip(OPTOUT_HOST, lo)
        .record(OPTOUT_HOST, RecordKind::Txt, "sealant-optout");
    for (_, _, host, _, _) in LAYOUT {
        d = d.ip(host, lo);
    }
    let vuln = "express.vuln-lab.test";
    let clean = "express-clean.vuln-lab.test";
    for host in [vuln, clean] {
        d = d
            .record(
                host,
                RecordKind::Soa,
                "ns1.vuln-lab.test. hostmaster.vuln-lab.test. 1 7200 3600 1209600 3600",
            )
            .record(host, RecordKind::Mx, &format!("10 mail.{host}."));
    }
    d.record(clean, RecordKind::Txt, "v=spf1 -all")
        .record(&format!("_dmarc.{clean}"), RecordKind::Txt, "v=DMARC1; p=reject")
        .record(
            &format!("_mta-sts.{clean}"),
            RecordKind::Txt,
            "v=STSv1; id=20260101",
        )
        .record(clean, RecordKind::Caa, "0 issue \"letsencrypt.org\"")
        .record(clean, RecordKind::Ds, "2371 13 2 1F987CC6583E92DF0890718C42")
        // The vulnerable host has DMARC, but in monitor-only mode.
        .record(&format!("_dmarc.{vuln}"), RecordKind::Txt, "v=DMARC1; p=none")
}

/// The fixtures as `Lab::start(Some(base))` lays them out, for processes that
/// talk to a lab running elsewhere (the worker in lab mode, e2e tests).
pub fn layout(base: u16) -> Vec<Fixture> {
    LAYOUT
        .iter()
        .map(|&(app, twin, host, http, https)| Fixture {
            app,
            twin,
            host,
            http_port: base + http,
            https_port: https.map(|o| base + o),
        })
        .collect()
}

/// Every (host, port) a scanner may reach in lab mode.
pub fn targets(fixtures: &[Fixture]) -> Vec<(&'static str, u16)> {
    fixtures
        .iter()
        .flat_map(|f| std::iter::once((f.host, f.http_port)).chain(f.https_port.map(|p| (f.host, p))))
        .collect()
}

/// https port -> its plain-HTTP twin port, for the HTTPS-redirect check.
pub fn http_port_map(fixtures: &[Fixture]) -> HashMap<u16, u16> {
    fixtures
        .iter()
        .filter_map(|f| Some((f.https_port?, f.http_port)))
        .collect()
}

/// Base URL of the fake OSV.dev API for a lab at `base`.
pub fn osv_url(base: u16) -> String {
    layout(base)
        .into_iter()
        .find(|f| f.app == App::Osv)
        .map(|f| f.http_url().trim_end_matches('/').to_owned())
        .unwrap_or_default()
}

/// Where the lab binary writes its CA certificate.
pub fn ca_path() -> std::path::PathBuf {
    std::env::temp_dir().join("sealant-vuln-lab-ca.pem")
}

/// A safe-http client builder that may reach a lab running at `base` (started
/// by `cargo run -p vuln-lab`): lab names answered locally, exact lab
/// (host, port) pairs allowed, lab CA trusted. `tolerate_bad_certs` for the
/// scanner's content fetches only. Returns the CA and port map too.
pub fn scanner_client(
    base: u16,
    fallback_dns: std::sync::Arc<dyn safe_http::Dns>,
    tolerate_bad_certs: bool,
) -> anyhow::Result<(safe_http::ClientBuilder, String, HashMap<u16, u16>)> {
    let fixtures = layout(base);
    let ca = std::fs::read_to_string(ca_path()).with_context(|| {
        format!(
            "read lab CA at {}; start `cargo run -p vuln-lab` first",
            ca_path().display()
        )
    })?;
    let dns = std::sync::Arc::new(safe_http::OverlayDns {
        zone: "vuln-lab.test".into(),
        local: dns(),
        fallback: fallback_dns,
    });
    let mut b = safe_http::Client::builder(dns).user_agent("SealantScanner/1.0 (vuln-lab)");
    if tolerate_bad_certs {
        b = b.tolerate_bad_certs();
    }
    for (host, port) in targets(&fixtures) {
        b = b.allow_lab_target(host, port);
    }
    let b = b.lab_root_pem(ca.as_bytes())?;
    Ok((b, ca, http_port_map(&fixtures)))
}

pub struct Lab {
    pub certs: LabCerts,
    pub fixtures: Vec<Fixture>,
    servers: JoinSet<()>,
}

impl Lab {
    /// Binds every fixture on 127.0.0.1. `base` = None uses ephemeral ports.
    pub async fn start(base: Option<u16>) -> anyhow::Result<Self> {
        let certs = LabCerts::generate()?;
        let mut servers = JoinSet::new();
        let mut fixtures = Vec::new();
        let bind = |offset: u16| async move {
            let port = base.map_or(0, |b| b + offset);
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            TcpListener::bind(addr)
                .await
                .with_context(|| format!("bind {addr}"))
        };
        for &(app, twin, host, http_off, https_off) in LAYOUT {
            let http = bind(http_off).await?;
            let mut fx = Fixture {
                app,
                twin,
                host,
                http_port: http.local_addr()?.port(),
                https_port: None,
            };
            if let Some(off) = https_off {
                let tls = bind(off).await?;
                fx.https_port = Some(tls.local_addr()?.port());
                let cfg = certs.server_config(host, twin)?;
                servers.spawn(tls::serve(tls, router(&fx, Scheme::Https, &fixtures), cfg));
            }
            let http_router = match fx.https_port {
                // The clean Express twin only redirects plain HTTP to HTTPS.
                Some(p) if app == App::ExpressApi && twin == Twin::Clean => {
                    express_api::redirect_to_https(host, p)
                }
                _ => router(&fx, Scheme::Http, &fixtures),
            };
            servers.spawn(async move {
                let _ = axum::serve(http, http_router).await;
            });
            fixtures.push(fx);
        }
        Ok(Self {
            certs,
            fixtures,
            servers,
        })
    }

    pub fn get(&self, app: App, twin: Twin) -> &Fixture {
        // LAYOUT has every (app, twin) pair, so this always finds one.
        self.fixtures
            .iter()
            .find(|f| f.app == app && f.twin == twin)
            .unwrap_or(&self.fixtures[0])
    }

    pub fn targets(&self) -> Vec<(&'static str, u16)> {
        targets(&self.fixtures)
    }

    /// Base URL of the fake OSV.dev API.
    pub fn osv_url(&self) -> String {
        self.get(App::Osv, Twin::Clean)
            .http_url()
            .trim_end_matches('/')
            .to_owned()
    }

    pub fn http_port_map(&self) -> HashMap<u16, u16> {
        http_port_map(&self.fixtures)
    }

    /// Runs until one server stops.
    pub async fn wait(&mut self) {
        let _ = self.servers.join_next().await;
    }
}

/// The redirecting verify twin sends visitors to the plain verify site,
/// which LAYOUT binds first.
fn verify_redirect_target(bound: &[Fixture]) -> Option<String> {
    bound
        .iter()
        .find(|f| f.app == App::Verify && f.twin == Twin::Clean)
        .map(Fixture::http_url)
}

/// Base URLs per lab host (https first), for code that addresses a host
/// without a port, such as domain verification.
pub fn bases(fixtures: &[Fixture]) -> HashMap<String, Vec<safe_http::Url>> {
    fixtures
        .iter()
        .map(|f| {
            let urls = [f.url(), f.http_url()]
                .iter()
                .filter_map(|u| safe_http::Url::parse(u).ok())
                .collect();
            (f.host.to_owned(), urls)
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

fn router(fx: &Fixture, scheme: Scheme, bound: &[Fixture]) -> Router {
    match fx.app {
        App::ExpressApi => express_api::router(fx.twin, scheme),
        App::ViteSupabase => vite_supabase::router(fx.twin, fx.http_url().trim_end_matches('/')),
        App::NextJs => next_app::router(fx.twin),
        App::Firebase => firebase_app::router(fx.twin),
        App::Chatbot => chatbot::router(fx.twin),
        App::Osv => osv::router(),
        App::Verify => verify_site::router(fx.twin, verify_redirect_target(bound)),
        App::Canary => canary::router(fx.twin),
    }
}
