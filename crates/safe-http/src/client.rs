use std::{net::SocketAddr, sync::Arc, time::Duration};

use bytes::{Bytes, BytesMut};
use reqwest::{
    Method, StatusCode,
    dns::{Addrs, Name, Resolve, Resolving},
    header::{HeaderMap, LOCATION},
};
use tokio::net::TcpStream;
use url::Url;

use crate::{Blocked, Dns, Policy, policy::normalise_url};

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_REDIRECTS: usize = 5;
/// Longest any one request may take (a slow AI completion).
pub const MAX_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Blocked(#[from] Blocked),
    #[error("The site took too long to answer.")]
    Timeout,
    #[error("The site redirected more than 5 times.")]
    TooManyRedirects,
    #[error("Couldn't connect: {0}")]
    Connect(String),
    /// The caller's pacer refused (request budget spent, scan cancelled).
    #[error("{0}")]
    Paced(String),
}

/// Called before every hop, redirects included, so rate limits and request
/// budgets count what actually goes on the wire.
#[async_trait::async_trait]
pub trait Pace: Send + Sync {
    async fn wait(&self) -> Result<(), String>;
}

impl Error {
    /// Pulls a policy refusal out of reqwest's error chain, so callers see
    /// "That address points to a private network." rather than a transport error.
    fn from_reqwest(e: reqwest::Error) -> Self {
        let mut src: Option<&(dyn std::error::Error + 'static)> = Some(&e);
        while let Some(s) = src {
            if let Some(b) = s.downcast_ref::<Blocked>() {
                return Error::Blocked(b.clone());
            }
            src = s.source();
        }
        if e.is_timeout() {
            return Error::Timeout;
        }
        // Without the URL: it can carry query strings we don't want in logs.
        Error::Connect(e.without_url().to_string())
    }
}

/// One outbound request. Defaults: GET, page-size cap, follow redirects, no pacer.
#[derive(Clone)]
pub struct Request {
    pub method: Method,
    pub url: Url,
    pub headers: HeaderMap,
    pub body: Option<Bytes>,
    pub max_body: usize,
    pub follow_redirects: bool,
    pub pace: Option<Arc<dyn Pace>>,
    /// Total time for this request, redirects included. Defaults to 30 s;
    /// AI completions need longer. Capped at `MAX_TIMEOUT`.
    pub timeout: Option<Duration>,
}

impl Request {
    pub fn get(url: Url) -> Self {
        Self {
            method: Method::GET,
            url,
            headers: HeaderMap::new(),
            body: None,
            max_body: crate::PAGE_CAP,
            follow_redirects: true,
            pace: None,
            timeout: None,
        }
    }
}

/// A redirect that was followed.
#[derive(Debug, Clone)]
pub struct Hop {
    pub url: Url,
    pub status: StatusCode,
    pub location: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Response {
    pub url: Url,
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    /// The body was longer than `max_body` and was cut.
    pub truncated: bool,
    pub redirects: Vec<Hop>,
}

/// reqwest's resolver hook: every answer is checked before reqwest connects to
/// it, so the checked address is the connected address.
struct PolicyResolver {
    policy: Arc<Policy>,
    dns: Arc<dyn Dns>,
}

impl Resolve for PolicyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = self.policy.clone();
        let dns = self.dns.clone();
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let ips = dns.ips(&host).await?;
            if ips.is_empty() {
                return Err(Box::new(Blocked::NoSuchHost) as Box<dyn std::error::Error + Send + Sync>);
            }
            // Refuse if any answer is private: attackers mix public and private records.
            for ip in &ips {
                policy.check_ip(&host, *ip)?;
            }
            let addrs: Addrs = Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

pub struct ClientBuilder {
    policy: Policy,
    dns: Arc<dyn Dns>,
    user_agent: String,
    tolerate_bad_certs: bool,
    #[cfg(feature = "vuln-lab")]
    lab_roots: Vec<reqwest::Certificate>,
}

impl ClientBuilder {
    /// For the scanner's content fetches only: keep going when a target's
    /// certificate is invalid. The TLS check reports certificate problems on
    /// its own handshake. Never set this on clients that send credentials
    /// (Turnstile, AI providers, webhooks).
    pub fn tolerate_bad_certs(mut self) -> Self {
        self.tolerate_bad_certs = true;
        self
    }

    pub fn user_agent(mut self, ua: impl Into<String>) -> Self {
        self.user_agent = ua.into();
        self
    }

    /// Lets this client reach one operator-configured internal service (a
    /// self-hosted Ollama). Build a separate client for it: never set this on
    /// the scanner's client or on one that takes user-supplied URLs.
    pub fn allow_internal_service(mut self, host: &str, port: u16) -> Self {
        self.policy.allow_internal_service(host, port);
        self
    }

    /// Tests only: reach this exact vuln-lab host and port on loopback.
    #[cfg(feature = "vuln-lab")]
    pub fn allow_lab_target(mut self, host: &str, port: u16) -> Self {
        self.policy.allow_lab_target(host, port);
        self
    }

    /// Tests only: trust the vuln-lab test CA.
    #[cfg(feature = "vuln-lab")]
    pub fn lab_root_pem(mut self, pem: &[u8]) -> Result<Self, Error> {
        let cert = reqwest::Certificate::from_pem(pem).map_err(|e| Error::Connect(e.to_string()))?;
        self.lab_roots.push(cert);
        Ok(self)
    }

    #[allow(clippy::disallowed_types)] // the one place a reqwest client is built
    pub fn build(self) -> Result<Client, Error> {
        let policy = Arc::new(self.policy);
        let resolver = Arc::new(PolicyResolver {
            policy: policy.clone(),
            dns: self.dns.clone(),
        });
        let builder = reqwest::Client::builder()
            .no_proxy() // a proxy would bypass our resolver
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(CONNECT_TIMEOUT)
            .user_agent(self.user_agent)
            .dns_resolver(resolver)
            .tls_danger_accept_invalid_certs(self.tolerate_bad_certs);
        #[cfg(feature = "vuln-lab")]
        let builder = builder.tls_certs_merge(self.lab_roots);
        let inner = builder.build().map_err(|e| Error::Connect(e.to_string()))?;
        Ok(Client {
            inner,
            policy,
            dns: self.dns,
        })
    }
}

#[derive(Clone)]
pub struct Client {
    #[allow(clippy::disallowed_types)]
    inner: reqwest::Client,
    policy: Arc<Policy>,
    dns: Arc<dyn Dns>,
}

impl Client {
    pub fn builder(dns: Arc<dyn Dns>) -> ClientBuilder {
        ClientBuilder {
            policy: Policy::default(),
            dns,
            user_agent: "SealantScanner/1.0".into(),
            tolerate_bad_certs: false,
            #[cfg(feature = "vuln-lab")]
            lab_roots: Vec::new(),
        }
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn dns(&self) -> &Arc<dyn Dns> {
        &self.dns
    }

    /// Parses, normalises and checks a user-supplied address without fetching it.
    pub fn check(&self, input: &str) -> Result<Url, Blocked> {
        let url = normalise_url(input)?;
        self.policy.check_url(&url)?;
        Ok(url)
    }

    pub async fn send(&self, req: Request) -> Result<Response, Error> {
        let total = req.timeout.unwrap_or(TOTAL_TIMEOUT).min(MAX_TIMEOUT);
        tokio::time::timeout(total, self.send_inner(req, total))
            .await
            .map_err(|_| Error::Timeout)?
    }

    async fn send_inner(&self, mut req: Request, total: Duration) -> Result<Response, Error> {
        let mut redirects = Vec::new();
        loop {
            self.policy.check_url(&req.url)?;
            if let Some(p) = &req.pace {
                p.wait().await.map_err(Error::Paced)?;
            }
            let mut builder = self
                .inner
                .request(req.method.clone(), req.url.clone())
                .headers(req.headers.clone())
                .timeout(total);
            if let Some(body) = &req.body {
                builder = builder.body(body.clone());
            }
            let mut res = builder.send().await.map_err(Error::from_reqwest)?;
            let status = res.status();
            let location = res
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);

            if req.follow_redirects
                && status.is_redirection()
                && let Some(next) = location.as_deref().and_then(|l| req.url.join(l).ok())
            {
                if redirects.len() == MAX_REDIRECTS {
                    return Err(Error::TooManyRedirects);
                }
                redirects.push(Hop {
                    url: req.url.clone(),
                    status,
                    location: location.clone(),
                });
                if next.origin() != req.url.origin() {
                    req.headers.clear(); // never carry our headers to another origin
                }
                if status == StatusCode::SEE_OTHER
                    || (matches!(status.as_u16(), 301 | 302) && req.method == Method::POST)
                {
                    req.method = Method::GET;
                    req.body = None;
                }
                req.url = next;
                continue;
            }

            let headers = res.headers().clone();
            let mut body = BytesMut::new();
            let mut truncated = false;
            while let Some(chunk) = res.chunk().await.map_err(Error::from_reqwest)? {
                let room = req.max_body - body.len();
                if chunk.len() > room {
                    body.extend_from_slice(&chunk[..room]);
                    truncated = true;
                    break;
                }
                body.extend_from_slice(&chunk);
            }
            return Ok(Response {
                url: req.url,
                status,
                headers,
                body: body.freeze(),
                truncated,
                redirects,
            });
        }
    }

    /// A raw TCP connection to `host:port` under the same rules, for the TLS
    /// check's own handshake. Returns the stream and the address it reached.
    pub async fn connect_tcp(&self, host: &str, port: u16) -> Result<(TcpStream, SocketAddr), Error> {
        connect_tcp(&self.policy, self.dns.as_ref(), host, port).await
    }
}

pub async fn connect_tcp(
    policy: &Policy,
    dns: &dyn Dns,
    host: &str,
    port: u16,
) -> Result<(TcpStream, SocketAddr), Error> {
    let url = Url::parse(&format!("https://{host}:{port}/")).map_err(|_| Blocked::Invalid)?;
    policy.check_url(&url)?;
    // Use only what was checked: the parsed host and port, never the raw arguments.
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return Err(Blocked::Invalid.into());
    };
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(Blocked::Invalid.into()); // the host argument smuggled in a path
    }
    let ips = match url.host() {
        Some(url::Host::Ipv4(ip)) => vec![ip.into()],
        Some(url::Host::Ipv6(ip)) => vec![ip.into()],
        _ => dns.ips(host).await.map_err(|e| Error::Connect(e.to_string()))?,
    };
    if ips.is_empty() {
        return Err(Blocked::NoSuchHost.into());
    }
    for ip in &ips {
        policy.check_ip(host, *ip)?;
    }
    let mut last = None;
    for ip in ips {
        let addr = SocketAddr::new(ip, port);
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => return Ok((s, addr)),
            Ok(Err(e)) => last = Some(Error::Connect(e.to_string())),
            Err(_) => last = Some(Error::Timeout),
        }
    }
    Err(last.unwrap_or(Error::Timeout))
}
