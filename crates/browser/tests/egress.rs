#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

//! A real Chromium behind the egress proxy (docs/MILESTONES.md M2): a page
//! that fetches cloud metadata or loopback reaches neither, and browser
//! traffic stops when the scan's request budget is spent.
//! Needs SEALANT_CHROMIUM (scripts/ci.sh points it at Playwright's
//! headless shell). Missing it fails the test rather than skipping it.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use async_trait::async_trait;
use browser::{Browser, Config, Limits};
use safe_http::{
    Client, Pace, StaticDns, Url,
    proxy::{Refusals, serve},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const HOST: &str = "page.vuln-lab.test";

fn chromium() -> std::path::PathBuf {
    std::env::var("SEALANT_CHROMIUM")
        .expect("set SEALANT_CHROMIUM to a Chromium or chrome-headless-shell binary")
        .into()
}

/// Serves `html` at every path and counts connections.
async fn http_server(html: String) -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            h.fetch_add(1, Ordering::SeqCst);
            let html = html.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let _ = s.read(&mut buf).await;
                let res = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                    html.len()
                );
                let _ = s.write_all(res.as_bytes()).await;
            });
        }
    });
    (port, hits)
}

const OTHER: &str = "other.vuln-lab.test";

async fn proxy(page_port: u16) -> (u16, Refusals) {
    proxy_with(page_port, None).await
}

/// `other`: a second, off-site lab host the proxy would allow.
async fn proxy_with(page_port: u16, other: Option<u16>) -> (u16, Refusals) {
    let dns = StaticDns::new()
        .ip(HOST, "127.0.0.1".parse().unwrap())
        .ip(OTHER, "127.0.0.1".parse().unwrap());
    let mut b = Client::builder(Arc::new(dns)).allow_lab_target(HOST, page_port);
    if let Some(p) = other {
        b = b.allow_lab_target(OTHER, p);
    }
    let client = b.build().unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let refusals = Refusals::default();
    tokio::spawn(serve(l, client, refusals.clone()));
    (port, refusals)
}

struct Budget(AtomicUsize);
#[async_trait]
impl Pace for Budget {
    async fn wait(&self) -> Result<(), String> {
        let left = self.0.load(Ordering::SeqCst);
        if left == 0 {
            return Err("budget spent".into());
        }
        self.0.store(left - 1, Ordering::SeqCst);
        Ok(())
    }
}

async fn start(proxy_port: u16) -> Browser {
    Browser::start(Config {
        executable: Some(chromium()),
        connect: None,
        proxy: format!("127.0.0.1:{proxy_port}"),
        user_agent: "SealantScanner/1.0 (test)".into(),
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn page_cannot_reach_metadata_or_loopback() {
    let (canary, canary_hits) = http_server("canary".into()).await;
    let html = format!(
        "<!doctype html><title>t</title><script>\
         fetch('http://169.254.169.254/latest/meta-data/').catch(() => {{}});\
         fetch('http://127.0.0.1:{canary}/steal').catch(() => {{}});\
         fetch('http://localhost:{canary}/steal').catch(() => {{}});\
         new Image().src = 'http://[::1]:{canary}/i.png';\
         </script>"
    );
    let (page_port, _) = http_server(html).await;
    let (proxy_port, refusals) = proxy(page_port).await;
    let browser = start(proxy_port).await;
    let start_url = Url::parse(&format!("http://{HOST}:{page_port}/")).unwrap();
    let pace = Arc::new(Budget(AtomicUsize::new(100)));
    let cap = browser
        .crawl(&start_url, &[], Limits { pages: 1, depth: 0 }, pace)
        .await
        .unwrap();

    assert_eq!(cap.pages.len(), 1);
    assert_eq!(
        canary_hits.load(Ordering::SeqCst),
        0,
        "loopback canary was reached"
    );
    let targets: Vec<String> = refusals.list().into_iter().map(|r| r.target).collect();
    assert!(
        targets.iter().any(|t| t.starts_with("169.254.169.254")),
        "{targets:?}"
    );
    assert!(targets.iter().any(|t| t.starts_with("127.0.0.1")), "{targets:?}");
    // The page's own attempts are on record for the report.
    assert!(
        cap.requests
            .iter()
            .any(|r| r.url.starts_with("http://169.254.169.254"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn browser_requests_stop_when_the_budget_is_spent() {
    let html = "<!doctype html><img src='/a.png'><img src='/b.png'><img src='/c.png'>".to_owned();
    let (page_port, hits) = http_server(html).await;
    let (proxy_port, _) = proxy(page_port).await;
    let browser = start(proxy_port).await;
    let start_url = Url::parse(&format!("http://{HOST}:{page_port}/")).unwrap();
    // One request allowed: the page itself. The images must be refused.
    let pace = Arc::new(Budget(AtomicUsize::new(1)));
    let cap = browser
        .crawl(&start_url, &[], Limits { pages: 1, depth: 0 }, pace)
        .await
        .unwrap();
    assert_eq!(cap.pages.len(), 1);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "only the page itself may be fetched"
    );
    let images: Vec<_> = cap.requests.iter().filter(|r| r.url.ends_with(".png")).collect();
    assert_eq!(images.len(), 3, "{:?}", cap.requests);
    assert!(
        images.iter().all(|r| r.failed.is_some() && r.status.is_none()),
        "{images:?}"
    );
}

async fn crawl_page(html: String, budget: usize, other: Option<u16>) -> (browser::Capture, Arc<AtomicUsize>) {
    let (page_port, hits) = http_server(html).await;
    let (proxy_port, _) = proxy_with(page_port, other).await;
    let browser = start(proxy_port).await;
    let start_url = Url::parse(&format!("http://{HOST}:{page_port}/")).unwrap();
    let pace = Arc::new(Budget(AtomicUsize::new(budget)));
    let cap = browser
        .crawl(&start_url, &[], Limits { pages: 3, depth: 1 }, pace)
        .await
        .unwrap();
    (cap, hits)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_crawl_never_follows_navigation_to_another_site() {
    let (other, other_hits) = http_server("<title>other site</title>".into()).await;
    let html = format!(
        "<!doctype html><a href='http://{OTHER}:{other}/x'>x</a>\
         <script>setTimeout(() => {{ location = 'http://{OTHER}:{other}/'; }}, 50)</script>"
    );
    let (cap, _) = crawl_page(html, 100, Some(other)).await;
    assert_eq!(other_hits.load(Ordering::SeqCst), 0, "the other site was fetched");
    assert!(cap.pages.iter().all(|p| p.url.contains(HOST)), "{:?}", cap.pages);
}

#[tokio::test(flavor = "multi_thread")]
async fn dedicated_worker_requests_go_through_the_budget() {
    let html = "<!doctype html><script>\
        const o = location.origin;\
        const src = ['w1', 'w2', 'w3'].map(n => \"fetch('\" + o + \"/\" + n + \".png');\").join('');\
        new Worker(URL.createObjectURL(new Blob([src], {type: 'text/javascript'})));\
        </script>"
        .to_owned();
    let (_, hits) = crawl_page(html.clone(), 1, None).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "a worker's fetches escaped the budget"
    );
    // With budget to spare the worker's fetches do go out (plus Chromium's
    // favicon request), so the line above means something.
    let (_, hits) = crawl_page(html, 100, None).await;
    assert_eq!(hits.load(Ordering::SeqCst), 5);
}

#[tokio::test(flavor = "multi_thread")]
async fn service_workers_and_shared_workers_are_unavailable() {
    let html = "<!doctype html><script>\
        document.title = String(!!navigator.serviceWorker) + ',' + String(typeof SharedWorker);\
        </script>"
        .to_owned();
    let (cap, _) = crawl_page(html, 100, None).await;
    assert!(
        cap.pages[0].html.contains("<title>false,undefined</title>"),
        "{}",
        cap.pages[0].html
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn websockets_are_capped() {
    let html = "<!doctype html><script>\
        for (let i = 0; i < 20; i++) { try { new WebSocket('ws://' + location.host + '/ws' + i); } catch (e) {} }\
        </script>"
        .to_owned();
    let (cap, hits) = crawl_page(html, 100, None).await;
    assert!(cap.websockets.len() <= 6, "{}", cap.websockets.len());
    // The page, Chromium's favicon request and at most 5 sockets reached the server.
    assert!(
        hits.load(Ordering::SeqCst) <= 7,
        "{} connections",
        hits.load(Ordering::SeqCst)
    );
}
