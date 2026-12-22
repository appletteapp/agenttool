#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

//! Integration half of the SSRF suite (docs/THREAT_MODEL.md): every listed
//! address blocked through the real client, plus redirects and DNS rebinding.

use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use safe_http::{Blocked, Client, Dns, DnsError, Error, RecordKind, Request, StaticDns};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const LAB_HOST: &str = "public.vuln-lab.test";

/// Serves one fixed raw HTTP response per connection, forever.
async fn serve(response: String) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let response = response.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(response.as_bytes()).await;
            });
        }
    });
    port
}

fn redirect_to(location: &str) -> String {
    format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

fn ok_body(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn lab_dns() -> StaticDns {
    StaticDns::new()
        .ip(LAB_HOST, "127.0.0.1".parse().unwrap())
        .ip("metadata.google.internal", "169.254.169.254".parse().unwrap())
        .ip("evil.example", "10.0.0.1".parse().unwrap())
        .ip("mixed.example", "1.1.1.1".parse().unwrap())
        .ip("mixed.example", "10.0.0.1".parse().unwrap())
        .ip("v6.example", "::1".parse().unwrap())
}

fn client(port: u16) -> Client {
    Client::builder(Arc::new(lab_dns()))
        .allow_lab_target(LAB_HOST, port)
        .build()
        .unwrap()
}

async fn get(c: &Client, url: &str) -> Result<safe_http::Response, Error> {
    let url = safe_http::normalise_url(url)?;
    c.send(Request::get(url)).await
}

fn assert_blocked(r: Result<safe_http::Response, Error>, what: &str) {
    match r {
        Err(Error::Blocked(_)) => {}
        Err(other) => panic!("{what}: expected a policy block, got {other:?}"),
        Ok(res) => panic!("{what}: expected a block, got HTTP {}", res.status),
    }
}

const PRIVATE_TARGETS: &[&str] = &[
    "http://127.0.0.1",
    "http://127.1",
    "http://2130706433",
    "http://0x7f000001",
    "http://0177.0.0.1",
    "http://[::1]",
    "http://[::ffff:127.0.0.1]",
    "http://[64:ff9b::7f00:1]",
    "http://localhost.",
    "http://169.254.169.254/latest/meta-data/",
    "http://metadata.google.internal",
    "http://10.0.0.1",
    "http://172.16.0.1",
    "http://192.168.1.1",
    "http://100.64.0.1",
    "file:///etc/passwd",
    "gopher://example.com",
    "ftp://example.com",
    "ws://10.0.0.1",
];

#[tokio::test]
async fn every_listed_address_is_blocked_by_the_client() {
    let c = client(1);
    for url in PRIVATE_TARGETS {
        assert_blocked(get(&c, url).await, url);
    }
}

#[tokio::test]
async fn names_resolving_to_private_addresses_are_blocked() {
    let c = client(1);
    for url in ["http://evil.example", "http://mixed.example", "http://v6.example"] {
        match get(&c, url).await {
            Err(Error::Blocked(Blocked::PrivateAddress)) => {}
            other => panic!("{url}: {other:?}"),
        }
    }
}

#[tokio::test]
async fn a_public_host_redirecting_to_any_private_address_is_blocked() {
    for target in PRIVATE_TARGETS {
        let port = serve(redirect_to(target)).await;
        let r = get(&client(port), &format!("http://{LAB_HOST}:{port}/")).await;
        assert_blocked(r, &format!("redirect to {target}"));
    }
    // Even raw loopback on the lab server's own port: the opt-in is for the lab name only.
    let port = serve(String::new()).await;
    let bounce = serve(redirect_to(&format!("http://127.0.0.1:{port}/"))).await;
    let mut c = Client::builder(Arc::new(lab_dns())).allow_lab_target(LAB_HOST, bounce);
    c = c.allow_lab_target(LAB_HOST, port);
    assert_blocked(
        get(&c.build().unwrap(), &format!("http://{LAB_HOST}:{bounce}/")).await,
        "loopback literal",
    );
}

/// First answer is the lab server, every later answer is cloud metadata.
struct RebindingDns {
    calls: AtomicUsize,
}

#[async_trait]
impl Dns for RebindingDns {
    async fn ips(&self, _host: &str) -> Result<Vec<IpAddr>, DnsError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(vec![
            if n == 0 { "127.0.0.1" } else { "169.254.169.254" }
                .parse()
                .unwrap(),
        ])
    }
    async fn records(&self, _: &str, _: RecordKind) -> Result<Vec<String>, DnsError> {
        Ok(vec![])
    }
}

#[tokio::test]
async fn dns_rebinding_is_blocked_on_the_next_lookup() {
    let port = serve(ok_body("hello")).await;
    let dns = Arc::new(RebindingDns {
        calls: AtomicUsize::new(0),
    });
    let fresh = || {
        Client::builder(dns.clone())
            .allow_lab_target(LAB_HOST, port)
            .build()
            .unwrap()
    };
    let url = format!("http://{LAB_HOST}:{port}/");

    let first = get(&fresh(), &url).await.unwrap();
    assert_eq!(&first.body[..], b"hello");
    match get(&fresh(), &url).await {
        Err(Error::Blocked(Blocked::PrivateAddress)) => {}
        other => panic!("rebinding not blocked: {other:?}"),
    }
}

#[tokio::test]
async fn bodies_are_capped() {
    let port = serve(ok_body(&"x".repeat(2000))).await;
    let mut req = Request::get(safe_http::normalise_url(&format!("http://{LAB_HOST}:{port}/")).unwrap());
    req.max_body = 512;
    let res = client(port).send(req).await.unwrap();
    assert_eq!(res.body.len(), 512);
    assert!(res.truncated);
}

#[tokio::test]
async fn redirect_loops_stop_after_five_hops() {
    let port = serve(redirect_to("/again")).await;
    match get(&client(port), &format!("http://{LAB_HOST}:{port}/")).await {
        Err(Error::TooManyRedirects) => {}
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn the_raw_tcp_path_obeys_the_same_rules() {
    let c = client(1);
    for (host, port) in [
        ("127.0.0.1", 443),
        ("evil.example", 443),
        ("localhost", 443),
        ("example.com", 22),
        ("example.com/#", 22),
    ] {
        assert!(
            matches!(c.connect_tcp(host, port).await, Err(Error::Blocked(_))),
            "{host}:{port}"
        );
    }
    let port = serve(ok_body("")).await;
    let (_, addr) = client(port).connect_tcp(LAB_HOST, port).await.unwrap();
    assert_eq!(addr, SocketAddr::from(([127, 0, 0, 1], port)));
}
