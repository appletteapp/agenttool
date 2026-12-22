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
                ErrorReason, EventDataReceived, EventLoadingFailed, EventLoadingFinished,
                EventRequestWillBeSent, EventResponseReceived, EventWebSocketCreated, GetResponseBodyParams,
                ResourceType,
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
/// Longest URL or console line kept.
const LINE_CAP: usize = 2048;
/// Most DOM characters read back per page.
const DOM_CAP: usize = 2_000_000;
/// WebSockets aren't paused by CDP Fetch, so each one costs a request from
/// the budget, and a page that opens more than this many ends the crawl.
const MAX_WEBSOCKETS: usize = 5;

/// Runs before any page script in every frame: no service workers or shared
/// workers (their own targets, outside the page's Fetch gate), and at most
/// `MAX_WEBSOCKETS` sockets per document, refused synchronously. The CDP
/// listener that closes the page is the backstop for sockets opened elsewhere.
const INIT_JS: &str = "(() => { try { Object.defineProperty(navigator, 'serviceWorker', { get: () => undefined }); } catch (e) {} \
  try { delete window.SharedWorker; window.SharedWorker = undefined; } catch (e) {} \
  try { const WS = window.WebSocket; let n = 0; \
    window.WebSocket = new Proxy(WS, { construct(t, a) { if (++n > 5) { throw new DOMException('blocked', 'SecurityError'); } return Reflect.construct(t, a); } }); } catch (e) {} })();";

fn cut(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut c = max;
        while !s.is_char_boundary(c) {
            c -= 1;
        }
        s.truncate(c);
    }
    s
}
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
    /// Connect to a running Chromium instead (Compose): a ws:// DevTools
    /// address, or its http:// address to look one up.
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
    /// This launch's own profile directory, removed on drop.
    profile: Option<PathBuf>,
}

impl Drop for Browser {
    fn drop(&mut self) {
        self.handler.abort();
        if let Some(p) = &self.profile {
            let _ = std::fs::remove_dir_all(p);
        }
    }
}

/// Reads a DevTools browser's ws:// address from `GET /json/version` on our
/// own Chromium service (`http://chromium:9222`). An internal service, like
/// the database, so a plain TCP request rather than safe-http (which refuses
/// internal names by design). Host is sent as `localhost`, which Chromium
/// requires, and the answer's host is swapped back for the configured one.
async fn discover_ws(http_url: &str) -> Result<String, Error> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let bad = |m: &str| Error::Launch(format!("{m}: {http_url}"));
    let u = Url::parse(http_url).map_err(|_| bad("invalid Chromium address"))?;
    let host = u.host_str().ok_or_else(|| bad("invalid Chromium address"))?;
    let port = u.port().unwrap_or(9222);
    let mut s = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect((host, port)),
    )
    .await
    .map_err(|_| bad("Chromium didn't answer"))?
    .map_err(|_| bad("can't reach Chromium"))?;
    s.write_all(b"GET /json/version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .map_err(|_| bad("can't reach Chromium"))?;
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.take(64 * 1024).read_to_end(&mut buf)).await;
    let text = String::from_utf8_lossy(&buf);
    let body = text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    let v: serde_json::Value =
        serde_json::from_str(body).map_err(|_| bad("unexpected /json/version answer"))?;
    let ws = v["webSocketDebuggerUrl"]
        .as_str()
        .ok_or_else(|| bad("no webSocketDebuggerUrl"))?;
    let mut ws = Url::parse(ws).map_err(|_| bad("bad webSocketDebuggerUrl"))?;
    ws.set_host(Some(host))
        .map_err(|_| bad("bad webSocketDebuggerUrl"))?;
    ws.set_port(Some(port))
        .map_err(|()| bad("bad webSocketDebuggerUrl"))?;
    Ok(ws.to_string())
}

/// A fresh profile directory per launch. chromiumoxide's default is one shared
/// directory, so two browsers would collide and share state.
fn profile_dir() -> PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!("sealant-chromium-{}-{nanos}-{n}", std::process::id()))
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
        // Keep cross-site frames in the page's process, under the page's Fetch gate.
        "--disable-site-isolation-trials".into(),
        "--ignore-certificate-errors".into(), // the TLS check judges certificates itself
    ]
}

impl Browser {
    pub async fn start(config: Config) -> Result<Self, Error> {
        let profile = config.connect.is_none().then(profile_dir);
        let (cdp, mut handler) = match &config.connect {
            Some(ws) => {
                // An http:// address is resolved here, not by chromiumoxide,
                // which would use its own HTTP client.
                let ws = if ws.starts_with("http://") {
                    discover_ws(ws).await?
                } else {
                    ws.clone()
                };
                let cfg = chromiumoxide::handler::HandlerConfig {
                    request_intercept: true,
                    ignore_https_errors: true,
                    request_timeout: Duration::from_secs(20),
                    ..Default::default()
                };
                Cdp::connect_with_config(ws, cfg).await?
            }
            None => {
                let mut b = BrowserConfig::builder()
                    .enable_request_intercept()
                    .args(args(&config.proxy))
                    .request_timeout(Duration::from_secs(20));
                if let Some(dir) = &profile {
                    b = b.user_data_dir(dir);
                }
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
            profile,
        })
    }

    /// False once the DevTools connection has ended (Chromium crashed or was killed).
    pub fn alive(&self) -> bool {
        !self.handler.is_finished()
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
    /// network request id -> decoded bytes received so far
    received: HashMap<String, i64>,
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
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut tasks = Vec::new();
    let _ = page.set_user_agent(user_agent).await;
    page.evaluate_on_new_document(INIT_JS).await?;
    let start_host = start.host_str().unwrap_or_default().to_owned();

    // Gate: every request waits on the pacer, or fails once the budget is
    // spent. Documents from another site are refused: a redirect or script
    // navigation must not carry the crawl off the target (review M2, finding 3).
    let mut paused = page.event_listener::<EventRequestPaused>().await?;
    let (p, stop_gate, pace_gate) = (page.clone(), stop.clone(), pace.clone());
    tasks.push(tokio::spawn(async move {
        while let Some(ev) = paused.next().await {
            let (p, pace, stop) = (p.clone(), pace_gate.clone(), stop_gate.clone());
            let start_host = start_host.clone();
            tokio::spawn(async move {
                let web = ev.request.url.starts_with("http:") || ev.request.url.starts_with("https:");
                let off_site = ev.resource_type == ResourceType::Document
                    && Url::parse(&ev.request.url)
                        .ok()
                        .and_then(|u| u.host_str().map(|h| !safe_http::same_site(h, &start_host)))
                        .unwrap_or(true);
                let allowed = !off_site && (!web || pace.wait().await.is_ok());
                if web && !off_site && !allowed {
                    stop.store(true, std::sync::atomic::Ordering::SeqCst); // budget spent
                }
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
                url: cut(ev.request.url.clone(), LINE_CAP),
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

    let mut data = page.event_listener::<EventDataReceived>().await?;
    let s = shared.clone();
    tasks.push(tokio::spawn(async move {
        while let Some(ev) = data.next().await {
            touch(&s);
            let mut g = lock(&s);
            if g.received.len() < LOG_CAP || g.received.contains_key(ev.request_id.inner()) {
                *g.received.entry(ev.request_id.inner().clone()).or_insert(0) += ev.data_length;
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
            // Never pull an oversized body over CDP: check the decoded size first.
            let size = lock(&s).received.get(ev.request_id.inner()).copied().unwrap_or(0);
            if lock(&s).script_bytes >= SCRIPTS_TOTAL_CAP || size > SCRIPT_CAP as i64 || size == 0 {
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
    let (s, stop_ws, p_ws) = (shared.clone(), stop.clone(), page.clone());
    tasks.push(tokio::spawn(async move {
        while let Some(ev) = ws.next().await {
            let opened = {
                let mut g = lock(&s);
                g.capture.websockets.push(cut(ev.url.clone(), LINE_CAP));
                g.capture.websockets.len()
            };
            if opened > MAX_WEBSOCKETS || pace.wait().await.is_err() {
                // Closing the page closes its sockets and ends the crawl.
                stop_ws.store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = p_ws.clone().close().await;
                break;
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
                g.capture.console_errors.push(cut(text.join(" "), LINE_CAP));
            }
        }
    }));

    let mut thrown = page.event_listener::<EventExceptionThrown>().await?;
    let s = shared.clone();
    tasks.push(tokio::spawn(async move {
        while let Some(ev) = thrown.next().await {
            let mut g = lock(&s);
            if g.capture.console_errors.len() < LOG_CAP {
                g.capture
                    .console_errors
                    .push(cut(ev.exception_details.text.clone(), LINE_CAP));
            }
        }
    }));

    let mut queue: VecDeque<(Url, u32)> = VecDeque::from([(start.clone(), 0)]);
    queue.extend(seeds.iter().cloned().map(|u| (u, 1)));
    let mut seen: HashSet<String> = HashSet::new();
    let mut pages = Vec::new();
    let mut storage: Vec<StorageItem> = Vec::new();
    while let Some((url, depth)) = queue.pop_front() {
        if pages.len() >= limits.pages || stop.load(std::sync::atomic::Ordering::SeqCst) {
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
        // Off-site navigations are refused at the gate; this is the backstop.
        let on_site = Url::parse(&final_url)
            .ok()
            .and_then(|u| {
                u.host_str()
                    .map(|h| safe_http::same_site(h, start.host_str().unwrap_or_default()))
            })
            .unwrap_or(false);
        if !on_site {
            continue;
        }
        let html = page
            .evaluate(format!(
                "document.documentElement ? document.documentElement.outerHTML.slice(0, {DOM_CAP}) : ''"
            ))
            .await
            .ok()
            .and_then(|r| r.into_value::<String>().ok())
            .unwrap_or_default();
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn discovers_the_devtools_address_and_keeps_the_configured_host() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let n = s.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).contains("Host: localhost"));
            let body = r#"{"webSocketDebuggerUrl":"ws://localhost:9222/devtools/browser/abc"}"#;
            let res = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            s.write_all(res.as_bytes()).await.unwrap();
        });
        let ws = super::discover_ws(&format!("http://127.0.0.1:{port}"))
            .await
            .unwrap();
        assert_eq!(ws, format!("ws://127.0.0.1:{port}/devtools/browser/abc"));
    }
}
