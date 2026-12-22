//! Egress proxy for the Chromium container (docs/THREAT_MODEL.md). Listens on
//! EGRESS_LISTEN (default 0.0.0.0:3128) and applies safe-http's rules to every
//! connection. Holds no database credentials.

use std::sync::Arc;

use anyhow::Context;
use safe_http::{HickoryDns, proxy};

#[path = "../lab.rs"]
mod lab;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    telemetry::init();
    let listen = std::env::var("EGRESS_LISTEN").unwrap_or_else(|_| "0.0.0.0:3128".into());
    let dns: Arc<dyn safe_http::Dns> = Arc::new(HickoryDns::from_system()?);
    // The browser checks certificates itself; the proxy only tunnels.
    let (builder, _, _, _) = lab::configure(dns, "SealantScanner/1.0", true)?;
    let client = builder.build()?;
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .with_context(|| format!("bind {listen}"))?;
    tracing::info!(%listen, "egress proxy listening");
    proxy::serve(listener, client, proxy::Refusals::default()).await;
    Ok(())
}
