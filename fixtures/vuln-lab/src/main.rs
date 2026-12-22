//! Deliberately vulnerable fixture apps, each with a clean twin.
//! Binds 127.0.0.1 only. For tests; never expose it.

mod express_api;
mod fake;
mod vite_supabase;

use std::net::{Ipv4Addr, SocketAddr};

use anyhow::Context;
use axum::Router;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Twin {
    Vulnerable,
    Clean,
}

fn apps() -> [(&'static str, Router); 4] {
    [
        ("express-api (vulnerable)", express_api::router(Twin::Vulnerable)),
        ("express-api (clean)", express_api::router(Twin::Clean)),
        (
            "vite-supabase (vulnerable)",
            vite_supabase::router(Twin::Vulnerable),
        ),
        ("vite-supabase (clean)", vite_supabase::router(Twin::Clean)),
    ]
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let base: u16 = std::env::var("VULN_LAB_BASE_PORT")
        .unwrap_or_else(|_| "4101".into())
        .parse()
        .context("VULN_LAB_BASE_PORT must be a port number")?;

    let mut servers = tokio::task::JoinSet::new();
    for (port, (name, router)) in (base..).zip(apps()) {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("bind {addr}"))?;
        tracing::info!("{name}: http://{addr}");
        servers.spawn(async move { axum::serve(listener, router).await });
    }
    tokio::select! {
        _ = tokio::signal::ctrl_c() => Ok(()),
        Some(res) = servers.join_next() => res.context("server task")?.context("server"),
    }
}
