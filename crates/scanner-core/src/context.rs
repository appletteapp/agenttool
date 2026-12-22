use std::{
    net::SocketAddr,
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use async_trait::async_trait;
use safe_http::{Client, Dns, Pace, Request, Response, Url};
use serde::Deserialize;
use tokio::{net::TcpStream, sync::Mutex, time::Instant};

use crate::Page;

/// Requests per second per host (docs/PRESETS.md "Intensity"). Checks run one
/// at a time, so concurrency is 1 for every intensity until M5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Intensity {
    Gentle,
    Standard,
    Fast,
}

impl Intensity {
    pub fn min_interval(self) -> Duration {
        match self {
            Intensity::Gentle => Duration::from_millis(500),   // 2 rps
            Intensity::Standard => Duration::from_millis(200), // 5 rps
            Intensity::Fast => Duration::from_millis(67),      // 15 rps
        }
    }
}

struct Pacer {
    interval: Duration,
    budget: usize,
    last: Mutex<Option<Instant>>,
    /// Start time of every request, for the rate tests and `requests_made`.
    sent: StdMutex<Vec<Instant>>,
}

#[async_trait]
impl Pace for Pacer {
    async fn wait(&self) -> Result<(), String> {
        let mut last = self.last.lock().await;
        if self.sent.lock().map_err(|_| "pacer poisoned")?.len() >= self.budget {
            return Err("This scan used its whole request budget.".into());
        }
        if let Some(prev) = *last {
            tokio::time::sleep_until(prev + self.interval).await;
        }
        let now = Instant::now();
        *last = Some(now);
        self.sent.lock().map_err(|_| "pacer poisoned")?.push(now);
        Ok(())
    }
}

/// The scan's only way out: safe-http plus per-scan pacing and a request budget.
#[derive(Clone)]
pub struct Http {
    client: Client,
    pacer: Arc<Pacer>,
}

impl Http {
    pub fn new(client: Client, intensity: Intensity, budget: usize) -> Self {
        let pacer = Pacer {
            interval: intensity.min_interval(),
            budget,
            last: Mutex::new(None),
            sent: StdMutex::new(Vec::new()),
        };
        Self {
            client,
            pacer: Arc::new(pacer),
        }
    }

    pub async fn send(&self, mut req: Request) -> Result<Response, safe_http::Error> {
        req.pace = Some(self.pacer.clone());
        self.client.send(req).await
    }

    pub async fn get(&self, url: Url, max_body: usize) -> Result<Page, safe_http::Error> {
        let mut req = Request::get(url);
        req.max_body = max_body;
        Ok(Page::from(self.send(req).await?))
    }

    pub async fn connect_tcp(
        &self,
        host: &str,
        port: u16,
    ) -> Result<(TcpStream, SocketAddr), safe_http::Error> {
        self.pacer.wait().await.map_err(safe_http::Error::Paced)?;
        self.client.connect_tcp(host, port).await
    }

    pub fn dns(&self) -> &Arc<dyn Dns> {
        self.client.dns()
    }

    /// The pacer, for traffic that doesn't go through `send` (the browser).
    pub fn pace(&self) -> Arc<dyn Pace> {
        self.pacer.clone()
    }

    pub fn requests_made(&self) -> usize {
        self.pacer.sent.lock().map(|v| v.len()).unwrap_or(0)
    }

    /// Start times of every request so far.
    pub fn request_times(&self) -> Vec<Instant> {
        self.pacer.sent.lock().map(|v| v.clone()).unwrap_or_default()
    }
}

/// Everything a check may look at, filled in by `recon`.
pub struct ScanContext {
    /// Normalised target, as entered.
    pub target: Url,
    pub http: Http,
    pub verified_domain: bool,
    /// The home page after redirects.
    pub home: Page,
    /// Home page plus same-origin pages found from links and the sitemap.
    pub pages: Vec<Page>,
    pub robots: Option<Page>,
    pub sitemap: Option<Page>,
    pub security_txt: Option<Page>,
    /// Plain-HTTP address to test for an HTTPS redirect, when the target is https.
    pub plain_http: Option<Url>,
    /// Filled in by `client_side` (stages 3 and 4).
    pub client: crate::ClientSide,
}

impl ScanContext {
    pub fn host(&self) -> &str {
        self.home.url.host_str().unwrap_or_default()
    }
}
