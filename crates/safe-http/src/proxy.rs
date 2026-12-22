//! Egress proxy for Chromium (docs/THREAT_MODEL.md, "SSRF ... Chromium
//! subresources"). An HTTP forward proxy that accepts `CONNECT host:port` and
//! absolute-form `http://` requests, and opens every upstream connection with
//! `connect_tcp`. Chromium therefore gets the same rules as safe-http: allowed
//! schemes and ports, our own DNS answers, private ranges refused, and the
//! checked address is the one connected to.
//!
//! What a CONNECT tunnel carries is encrypted, so per-request pacing happens
//! in the browser (CDP Fetch). This layer is the floor that holds even if the
//! browser is compromised.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use url::Url;

use crate::{Client, Error, client::connect_tcp};

/// Longest request head we read before giving up.
const HEAD_CAP: usize = 16 * 1024;
/// Bytes either side may send through one connection. A tunnel can carry many
/// responses, so this is above the 10 MB page cap.
pub const CONNECTION_CAP: u64 = 32 * 1024 * 1024;
/// A connection is closed after this long, whatever it is doing.
pub const CONNECTION_LIFETIME: Duration = Duration::from_secs(120);
/// Time allowed for a client to send its request head.
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// Most open client connections at once.
const MAX_CONNECTIONS: usize = 256;
/// Largest request body forwarded on a plain-HTTP request.
const BODY_CAP: usize = 10 * 1024 * 1024;

/// One refused connection: where it tried to go and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub target: String,
    pub reason: String,
}

#[derive(Clone, Default)]
pub struct Refusals(Arc<Mutex<Vec<Refusal>>>);

impl Refusals {
    fn push(&self, r: Refusal) {
        tracing::warn!(target = %r.target, reason = %r.reason, "egress refused");
        if let Ok(mut v) = self.0.lock()
            && v.len() < 1000
        {
            v.push(r);
        }
    }

    pub fn list(&self) -> Vec<Refusal> {
        self.0.lock().map(|v| v.clone()).unwrap_or_default()
    }
}

/// Serves until the listener fails. Uses `client`'s policy and DNS.
pub async fn serve(listener: TcpListener, client: Client, refusals: Refusals) {
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok(permit) = slots.clone().acquire_owned().await else {
            return;
        };
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let client = client.clone();
        let refusals = refusals.clone();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(CONNECTION_LIFETIME, handle(stream, &client, &refusals)).await;
            drop(permit);
        });
    }
}

/// Reads up to the end of the request head. Returns head and any extra bytes.
async fn read_head(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(end + 4);
            return Some((String::from_utf8(buf).ok()?, rest));
        }
        if buf.len() > HEAD_CAP {
            return None;
        }
    }
}

async fn refuse(stream: &mut TcpStream, refusals: &Refusals, target: &str, e: &Error) {
    refusals.push(Refusal {
        target: target.to_owned(),
        reason: e.to_string(),
    });
    let _ = stream
        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await;
}

async fn handle(mut stream: TcpStream, client: &Client, refusals: &Refusals) {
    let Ok(Some((head, rest))) = tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut stream)).await else {
        return;
    };
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or_default();
    let mut parts = first.split(' ');
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next()) else {
        return;
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        // IPv6 literals keep their brackets: connect_tcp parses them as a URL host.
        let Some((host, port)) = target.rsplit_once(':') else {
            return;
        };
        let Ok(port) = port.parse::<u16>() else {
            return;
        };
        match connect_tcp(client.policy(), client.dns().as_ref(), host, port).await {
            Ok((upstream, _)) => {
                if stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_ok()
                {
                    pipe(stream, upstream, &rest).await;
                }
            }
            Err(e) => refuse(&mut stream, refusals, target, &e).await,
        }
        return;
    }

    // Absolute-form plain HTTP: GET http://host:port/path HTTP/1.1
    let Ok(url) = Url::parse(target) else {
        return;
    };
    if url.scheme() != "http" {
        refuse(
            &mut stream,
            refusals,
            target,
            &Error::Blocked(crate::Blocked::Scheme),
        )
        .await;
        return;
    }
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return;
    };
    let shown = format!("{host}:{port}");
    if let Err(e) = client.policy().check_url(&url) {
        refuse(&mut stream, refusals, &shown, &Error::Blocked(e)).await;
        return;
    }
    // One request per connection (security review M2, finding 8): only this
    // request's body goes upstream, then only the response comes back, so a
    // later request on the same client connection can't reach this upstream.
    let mut content_length = 0usize;
    for line in head.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            refuse(
                &mut stream,
                refusals,
                &shown,
                &Error::Connect("chunked request bodies aren't forwarded".into()),
            )
            .await;
            return;
        }
        if name.eq_ignore_ascii_case("content-length") {
            match value.trim().parse::<usize>() {
                Ok(n) if n <= BODY_CAP => content_length = n,
                _ => {
                    refuse(
                        &mut stream,
                        refusals,
                        &shown,
                        &Error::Connect("request body too large".into()),
                    )
                    .await;
                    return;
                }
            }
        }
    }
    let mut upstream = match connect_tcp(client.policy(), client.dns().as_ref(), host, port).await {
        Ok((s, _)) => s,
        Err(e) => {
            refuse(&mut stream, refusals, &shown, &e).await;
            return;
        }
    };
    // Origin-form request line, no proxy headers.
    let path = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_owned(),
    };
    let mut out = format!("{method} {path} {version}\r\n");
    for line in lines.filter(|l| !l.is_empty()) {
        let name = line
            .split(':')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if name.starts_with("proxy-") || name == "connection" || name == "keep-alive" {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    if upstream.write_all(out.as_bytes()).await.is_err() {
        return;
    }
    let mut body = rest;
    body.truncate(content_length);
    while body.len() < content_length {
        let mut chunk = vec![0u8; (content_length - body.len()).min(64 * 1024)];
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    if upstream.write_all(&body).await.is_err() {
        return;
    }
    // Nothing more from the client goes up. No half-close: servers such as
    // hyper drop the response when they see EOF; `Connection: close` ends it.
    let (mut ur, _uw) = upstream.into_split();
    let mut limited = (&mut ur).take(CONNECTION_CAP);
    let _ = tokio::io::copy(&mut limited, &mut stream).await;
    let _ = stream.shutdown().await;
}

/// Copies both ways, each direction capped at `CONNECTION_CAP` bytes.
async fn pipe(client: TcpStream, mut upstream: TcpStream, early: &[u8]) {
    if !early.is_empty() && upstream.write_all(early).await.is_err() {
        return;
    }
    let (cr, cw) = client.into_split();
    let (ur, uw) = upstream.into_split();
    tokio::join!(copy_capped(cr, uw), copy_capped(ur, cw));
}

async fn copy_capped<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(r: R, mut w: W) {
    let mut limited = r.take(CONNECTION_CAP);
    let _ = tokio::io::copy(&mut limited, &mut w).await;
    let _ = w.shutdown().await;
}
