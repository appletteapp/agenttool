//! Headless Chromium over CDP (chromiumoxide 0.9, https://docs.rs/chromiumoxide/0.9.1).
//!
//! Each scan gets a fresh browser context whose traffic all goes to the
//! egress proxy (loopback included). Every request is paused with CDP
//! `Fetch.requestPaused` and only continued once the scan's pacer allows it,
//! so browser traffic shares the scan's rate limit and request budget.
//! CDP Fetch domain: https://chromedevtools.github.io/devtools-protocol/tot/Fetch/
//! (shapes checked against devtools-protocol `json/browser_protocol.json`).

use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use chromiumoxide::{
    Page,
    browser::{Browser as Cdp, BrowserConfig},
    cdp::{
        browser_protocol::{
            fetch::{ContinueRequestParams, EventRequestPaused, FailRequestParams},
            network::{
                ErrorReason, EventLoadingFailed, EventLoadingFinished, EventRequestWillBeSent,
                EventResponseReceived, EventWebSocketCreated, GetResponseBodyParams, ResourceType,
            },
            target::{CreateBrowserContextParams, CreateTargetParams},
        },
        js_protocol::runtime::{ConsoleApiCalledType, EventConsoleApiCalled, EventExceptionThrown},
    },
};
use futures::StreamExt;
use safe_http::{Pace, Url};
use serde::Deserialize;
use tokio::{task::JoinHandle, time::Instant};

/// Per script body, and for all script bodies in one scan.
pub const SCRIPT_CAP: usize = 5 * 1024 * 1024;
pub const SCRIPTS_TOTAL_CAP: usize = 20 * 1024 * 1024;
/// Most requests and console lines kept in one capture.
const LOG_CAP: usize = 2000;
/// A page counts as settled after this long without network activity.
const QUIET: Duration = Duration::from_millis(600);
const PAGE_MAX: Duration = Duration::from_secs(15);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the browser failed: {0}")]
    Cdp(#[from] chromiumoxide::error::CdpError),
    #[error("the browser couldn't start: {0}")]
    Launch(String),
}

pub struct Config {
    /// Launch this binary. Ignored when `connect` is set.
    pub executable: Option<PathBuf>,
    /// Connect to a running Chromium's DevTools endpoint instead (Compose).
    pub connect: Option<String>,
    /// The egress proxy, as `host:port`. Every request goes there.
    pub proxy: String,
    pub user_agent: String,
}

pub struct Browser {
    cdp: tokio::sync::Mutex<Cdp>,
    handler: JoinHandle<()>,
    proxy: String,
    user_agent: String,
}

impl Drop for Browser {
    fn drop(&mut self) {
        self.handler.abort();
    }
}

/// Flags that keep Chromium's own traffic in check. All page traffic goes
/// through the proxy, loopback too (`<-loopback>` removes Chromium's implicit
/// bypass), and WebRTC may not open non-proxied UDP.
fn args(proxy: &str) -> Vec<String> {
    vec![
        format!("--proxy-server=http://{proxy}"),
        "--proxy-bypass-list=<-loopback>".into(),
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
        "--webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
        "--disable-quic".into(),
        "--disable-component-update".into(),
        "--disable-domain-reliability".into(),
        "--no-pings".into(),
        "--dns-prefetch-disable".into(),
        "--ignore-certificate-errors".into(), // the TLS check judges certificates itself
    ]
}

impl Browser {
    pub async fn start(config: Config) -> Result<Self, Error> {
        let (cdp, mut handler) = match &config.connect {
            Some(ws) => Cdp::connect(ws.clone()).await?,
            None => {
                let mut b = BrowserConfig::builder()
                    .enable_request_intercept()
                    .args(args(&config.proxy))
                    .request_timeout(Duration::from_secs(20));
                if let Some(exe) = &config.executable {
                    b = b.chrome_executable(exe);
                }
                Cdp::launch(b.build().map_err(Error::Launch)?).await?
            }
        };
        let handler = tokio::spawn(async move {
            while let Some(r) = handler.next().await {
                if r.is_err() {
                    tracing::debug!("cdp handler message error");
                }
            }
        });
        Ok(Self {
            cdp: tokio::sync::Mutex::new(cdp),
            handler,
            proxy: config.proxy,
            user_agent: config.user_agent,
        })
    }

    /// Renders `start` and same-origin pages breadth-first. `seeds` are more
    /// same-origin URLs to visit (sitemap, routes found in bundles).
    pub async fn crawl(
        &self,
        start: &Url,
        seeds: &[Url],
        limits: Limits,
        pace: Arc<dyn Pace>,
    ) -> Result<Capture, Error> {
        let cdp = self.cdp.lock().await;
        let ctx = cdp
            .create_browser_context(
                CreateBrowserContextParams::builder()
                    .dispose_on_detach(true)
                    .proxy_server(format!("http://{}", self.proxy))
                    .proxy_bypass_list("<-loopback>")
                    .build(),
            )
            .await?;
        let page = cdp
            .new_page(
                CreateTargetParams::builder()
                    .url("about:blank")
                    .browser_context_id(ctx.clone())
                    .build()
                    .map_err(Error::Launch)?,
            )
            .await;
        drop(cdp);
        let page = match page {
            Ok(p) => p,
            Err(e) => {
                let _ = self.cdp.lock().await.dispose_browser_context(ctx).await;
                return Err(e.into());
            }
        };
        let result = run_crawl(&page, &self.user_agent, start, seeds, limits, pace).await;
        let _ = page.close().await;
        let _ = self.cdp.lock().await.dispose_browser_context(ctx).await;
        result
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub pages: usize,
    pub depth: u32,
}

#[derive(Debug, Clone)]
pub struct NetRequest {
    pub url: String,
    pub method: String,
    pub resource_type: String,
    pub status: Option<u16>,
    pub failed: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Script {
    pub url: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct StorageItem {
    /// "local" or "session"
    pub area: String,
    pub key: String,
    /// The value looks like an auth token (JWT, or JSON holding one).
    /// Values themselves never leave the browser.
    pub token: bool,
}

#[derive(Debug, Clone)]
pub struct RenderedPage {
    pub url: String,
    /// The DOM after scripts ran.
    pub html: String,
}

#[derive(Debug, Clone, Default)]
pub struct Capture {
    pub pages: Vec<RenderedPage>,
    pub requests: Vec<NetRequest>,
    pub scripts: Vec<Script>,
    pub storage: Vec<StorageItem>,
    pub cookie_names: Vec<String>,
    pub console_errors: Vec<String>,
    pub websockets: Vec<String>,
}

#[derive(Default)]
struct Shared {
    capture: Capture,
    /// network request id -> (index into requests, resource type)
    index: HashMap<String, (usize, ResourceType)>,
    script_bytes: usize,
    last_activity: Option<Instant>,
}

fn lock(s: &Mutex<Shared>) -> std::sync::MutexGuard<'_, Shared> {
    s.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn touch(s: &Mutex<Shared>) {
    lock(s).last_activity = Some(Instant::now());
}

const LINKS_JS: &str = "[...document.querySelectorAll('a[href]')].map(a => a.href)";
const STORAGE_JS: &str = r#"(() => {
  const tok = v => /^eyJ[\w-]+\.[\w-]+\./.test(v) || /"(access_token|refresh_token|id_token)"\s*:/.test(v);
  const out = [];
  for (const [area, s] of [["local", window.localStorage], ["session", window.sessionStorage]]) {
    for (let i = 0; i < s.length; i++) { const k = s.key(i); out.push({ area, key: k, token: tok(s.getItem(k) || "") }); }
  }
  return out;
})()"#;

async fn run_crawl(
    page: &Page,
    user_agent: &str,
    start: &Url,
    seeds: &[Url],
    limits: Limits,
    pace: Arc<dyn Pace>,
) -> Result<Capture, Error> {
    let shared = Arc::new(Mutex::new(Shared::default()));
    let mut tasks = Vec::new();
    let _ = page.set_user_agent(user_agent).await;

    // Gate: every request waits on the pacer, or fails once the budget is spent.
    let mut paused = page.event_listener::<EventRequestPaused>().await?;
    let p = page.clone();
    tasks.push(tokio::spawn(async move {
        while let Some(ev) = paused.next().await {
            let (p, pace) = (p.clone(), pace.clone());
            tokio::spawn(async move {
                let web = ev.request.url.starts_with("http:") || ev.request.url.starts_with("https:");
                let allowed = !web || pace.wait().await.is_ok();
                let _ = if allowed {
                    p.execute(ContinueRequestParams::new(ev.request_id.clone()))
                        .await
                        .map(|_| ())
                } else {
                    p.execute(FailRequestParams::new(
                        ev.request_id.clone(),
                        ErrorReason::BlockedByClient,
                    ))
                    .await
                    .map(|_| ())
                };
            });
        }
    }));

    let mut sent = page.event_listener::<EventRequestWillBeSent>().await?;
    let s = shared.clone();
    tasks.push(tokio::spawn(async move {
        while let Some(ev) = sent.next().await {
            touch(&s);
            let mut g = lock(&s);
            if g.capture.requests.len() >= LOG_CAP {
                continue;
            }
            let rt = ev.r#type.clone().unwrap_or(ResourceType::Other);
            let i = g.capture.requests.len();
            g.capture.requests.push(NetRequest {
                url: ev.request.url.clone(),
                method: ev.request.method.clone(),
                resource_type: rt.as_ref().to_owned(),
                status: None,
                failed: None,
            });
            g.index.insert(ev.request_id.inner().clone(), (i, rt));
        }
    }));

    let mut received = page.event_listener::<EventResponseReceived>().await?;
    let s = shared.clone();
    tasks.push(tokio::spawn(async move {
        while let Some(ev) = received.next().await {
            touch(&s);
            let mut g = lock(&s);
            if let Some(&(i, _)) = g.index.get(ev.request_id.inner()) {
                g.capture.requests[i].status = u16::try_from(ev.response.status).ok();
            }
        }
    }));

    let mut finished = page.event_listener::<EventLoadingFinished>().await?;
    let (s, p) = (shared.clone(), page.clone());
    tasks.push(tokio::spawn(async move {
        while let Some(ev) = finished.next().await {
            touch(&s);
            let entry = lock(&s).index.get(ev.request_id.inner()).cloned();
            let Some((i, ResourceType::Script)) = entry else {
                continue;
            };
            if lock(&s).script_bytes >= SCRIPTS_TOTAL_CAP {
                continue;
            }
            let Ok(res) = p.execute(GetResponseBodyParams::new(ev.request_id.clone())).await else {
                continue;
            };
            if res.result.base64_encoded {
                continue; // not text
            }
            let mut body = res.result.body.clone();
            if body.len() > SCRIPT_CAP {
                let mut cut = SCRIPT_CAP;
                while !body.is_char_boundary(cut) {
                    cut -= 1;
                }
                body.truncate(cut);
            }
            let mut g = lock(&s);
            g.script_bytes += body.len();
            let url = g.capture.requests[i].url.clone();
            if !g.capture.scripts.iter().any(|x| x.url == url) {
                g.capture.scripts.push(Script { url, body });
            }
        }
    }));

    let mut failed = page.event_listener::<EventLoadingFailed>().await?;
    let s = shared.clone();
    tasks.push(tokio::spawn(async move {
        while let Some(ev) = failed.next().await {
            touch(&s);
            let mut g = lock(&s);
            if let Some(&(i, _)) = g.index.get(ev.request_id.inner()) {
                g.capture.requests[i].failed = Some(ev.error_text.clone());
            }
        }
    }));

    let mut ws = page.event_listener::<EventWebSocketCreated>().await?;
    let s = shared.clone();
    tasks.push(tokio::spawn(async move {
        while let Some(ev) = ws.next().await {
            let mut g = lock(&s);
            if g.capture.websockets.len() < LOG_CAP {
                g.capture.websockets.push(ev.url.clone());
            }
        }
    }));

    let mut console = page.event_listener::<EventConsoleApiCalled>().await?;
    let s = shared.clone();
    tasks.push(tokio::spawn(async move {
        while let Some(ev) = console.next().await {
            if ev.r#type != ConsoleApiCalledType::Error {
                continue;
            }
            let text: Vec<String> = ev
                .args
                .iter()
                .filter_map(|a| a.value.as_ref().map(|v| v.to_string()))
                .collect();
            let mut g = lock(&s);
            if g.capture.console_errors.len() < LOG_CAP {
                g.capture.console_errors.push(text.join(" "));
            }
        }
    }));

    let mut thrown = page.event_listener::<EventExceptionThrown>().await?;
    let s = shared.clone();
    tasks.push(tokio::spawn(async move {
        while let Some(ev) = thrown.next().await {
            let mut g = lock(&s);
            if g.capture.console_errors.len() < LOG_CAP {
                g.capture.console_errors.push(ev.exception_details.text.clone());
            }
        }
    }));

    let mut queue: VecDeque<(Url, u32)> = VecDeque::from([(start.clone(), 0)]);
    queue.extend(seeds.iter().cloned().map(|u| (u, 1)));
    let mut seen: HashSet<String> = HashSet::new();
    let mut pages = Vec::new();
    let mut storage: Vec<StorageItem> = Vec::new();
    while let Some((url, depth)) = queue.pop_front() {
        if pages.len() >= limits.pages {
            break;
        }
        let mut key = url.clone();
        key.set_fragment(None);
        if !seen.insert(key.to_string()) {
            continue;
        }
        if tokio::time::timeout(PAGE_MAX, page.goto(url.as_str()))
            .await
            .is_err()
        {
            continue;
        }
        settle(&shared).await;
        let final_url = page.url().await.ok().flatten().unwrap_or_else(|| url.to_string());
        let html = page.content().await.unwrap_or_default();
        pages.push(RenderedPage { url: final_url, html });
        if let Ok(items) = page.evaluate(STORAGE_JS).await.and_then(|r| {
            r.into_value::<Vec<StorageItem>>()
                .map_err(|e| chromiumoxide::error::CdpError::msg(e.to_string()))
        }) {
            for it in items {
                if !storage.contains(&it) {
                    storage.push(it);
                }
            }
        }
        if depth < limits.depth
            && let Ok(links) = page.evaluate(LINKS_JS).await.and_then(|r| {
                r.into_value::<Vec<String>>()
                    .map_err(|e| chromiumoxide::error::CdpError::msg(e.to_string()))
            })
        {
            for l in links {
                if let Ok(u) = Url::parse(&l)
                    && u.origin() == start.origin()
                {
                    queue.push_back((u, depth + 1));
                }
            }
        }
    }
    let cookie_names = page
        .get_cookies()
        .await
        .map(|c| c.into_iter().map(|c| c.name).collect())
        .unwrap_or_default();
    // Let in-flight body fetches land, then stop listening.
    settle(&shared).await;
    for t in tasks {
        t.abort();
    }
    let mut g = lock(&shared);
    let mut capture = std::mem::take(&mut g.capture);
    capture.pages = pages;
    capture.storage = storage;
    capture.cookie_names = cookie_names;
    Ok(capture)
}

/// Waits until the network has been quiet for `QUIET`, at most `PAGE_MAX`.
async fn settle(shared: &Mutex<Shared>) {
    let started = Instant::now();
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let last = lock(shared).last_activity.unwrap_or(started);
        if last.elapsed() >= QUIET || started.elapsed() >= PAGE_MAX {
            return;
        }
    }
}
