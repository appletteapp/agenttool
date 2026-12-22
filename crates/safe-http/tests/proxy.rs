#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

//! The egress proxy applies safe-http's rules to everything Chromium sends.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use safe_http::{
    Client, StaticDns,
    proxy::{Refusals, serve},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

const LAB_HOST: &str = "public.vuln-lab.test";

/// Counts connections and answers each with a tiny HTTP response.
async fn canary() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            h.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });
    (port, hits)
}

async fn proxy(lab_port: u16) -> (u16, Refusals) {
    let dns = StaticDns::new()
        .ip(LAB_HOST, "127.0.0.1".parse().unwrap())
        .ip("evil.example", "10.0.0.1".parse().unwrap());
    let client = Client::builder(Arc::new(dns))
        .allow_lab_target(LAB_HOST, lab_port)
        .build()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let refusals = Refusals::default();
    tokio::spawn(serve(listener, client, refusals.clone()));
    (port, refusals)
}

async fn send(proxy: u16, raw: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
    s.write_all(raw.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn private_targets_are_refused_and_never_connected() {
    let (lab, _) = canary().await;
    let (loopback, loopback_hits) = canary().await;
    let (p, refusals) = proxy(lab).await;
    for raw in [
        format!("CONNECT 127.0.0.1:{loopback} HTTP/1.1\r\nHost: x\r\n\r\n"),
        format!("GET http://127.0.0.1:{loopback}/ HTTP/1.1\r\nHost: x\r\n\r\n"),
        "CONNECT 169.254.169.254:80 HTTP/1.1\r\n\r\n".into(),
        "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\n\r\n".into(),
        "CONNECT evil.example:443 HTTP/1.1\r\n\r\n".into(),
        "CONNECT [::1]:443 HTTP/1.1\r\n\r\n".into(),
        format!("CONNECT {LAB_HOST}:22 HTTP/1.1\r\n\r\n"),
    ] {
        let res = send(p, &raw).await;
        assert!(res.starts_with("HTTP/1.1 403"), "{raw:?} got {res:?}");
    }
    assert_eq!(loopback_hits.load(Ordering::SeqCst), 0);
    let targets: Vec<String> = refusals.list().into_iter().map(|r| r.target).collect();
    assert!(
        targets.iter().any(|t| t.starts_with("169.254.169.254")),
        "{targets:?}"
    );
    assert!(targets.iter().any(|t| t.starts_with("127.0.0.1")), "{targets:?}");
}

#[tokio::test]
async fn allowed_targets_pass_through() {
    let (lab, hits) = canary().await;
    let (p, refusals) = proxy(lab).await;
    let res = send(
        p,
        &format!(
            "GET http://{LAB_HOST}:{lab}/x HTTP/1.1\r\nHost: {LAB_HOST}\r\nProxy-Authorization: no\r\n\r\n"
        ),
    )
    .await;
    assert!(res.starts_with("HTTP/1.1 200") && res.ends_with("ok"), "{res:?}");
    let res = send(
        p,
        &format!("CONNECT {LAB_HOST}:{lab} HTTP/1.1\r\n\r\nGET / HTTP/1.1\r\n\r\n"),
    )
    .await;
    assert!(res.starts_with("HTTP/1.1 200 Connection Established"), "{res:?}");
    assert!(res.ends_with("ok"), "{res:?}");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert!(refusals.list().is_empty());
}

#[tokio::test]
async fn a_second_request_on_a_plain_http_connection_never_reaches_the_first_upstream() {
    let (lab, hits) = canary().await;
    let (p, _) = proxy(lab).await;
    // Two pipelined requests: the second, for another host, must not be piped
    // to the first request's upstream.
    let res = send(
        p,
        &format!(
            "GET http://{LAB_HOST}:{lab}/a HTTP/1.1\r\nHost: x\r\n\r\n\
             GET http://evil.example/ HTTP/1.1\r\nHost: evil.example\r\n\r\n"
        ),
    )
    .await;
    assert!(res.starts_with("HTTP/1.1 200"), "{res:?}");
    assert_eq!(res.matches("HTTP/1.1").count(), 1, "{res:?}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn chunked_and_oversized_bodies_are_refused() {
    let (lab, hits) = canary().await;
    let (p, _) = proxy(lab).await;
    for head in ["Transfer-Encoding: chunked", "Content-Length: 99999999999"] {
        let res = send(
            p,
            &format!("POST http://{LAB_HOST}:{lab}/ HTTP/1.1\r\n{head}\r\n\r\n"),
        )
        .await;
        assert!(res.starts_with("HTTP/1.1 403"), "{head}: {res:?}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

/// Like hyper: answers only if the client hasn't half-closed after its request.
async fn strict_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let mut probe = [0u8; 1];
                let eof = matches!(
                    tokio::time::timeout(std::time::Duration::from_millis(200), s.read(&mut probe)).await,
                    Ok(Ok(0))
                );
                if !eof {
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                        .await;
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn the_proxy_does_not_half_close_the_upstream() {
    let lab = strict_server().await;
    let (p, _) = proxy(lab).await;
    let res = send(
        p,
        &format!("GET http://{LAB_HOST}:{lab}/ HTTP/1.1\r\nHost: x\r\n\r\n"),
    )
    .await;
    assert!(res.ends_with("ok"), "{res:?}");
}
