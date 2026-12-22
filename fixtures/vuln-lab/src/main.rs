use anyhow::Context;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let base: u16 = std::env::var("VULN_LAB_BASE_PORT")
        .unwrap_or_else(|_| "4101".into())
        .parse()
        .context("VULN_LAB_BASE_PORT must be a port number")?;
    let mut lab = vuln_lab::Lab::start(Some(base)).await?;
    for f in &lab.fixtures {
        tracing::info!("{:?} {:?}: {} (http {})", f.app, f.twin, f.url(), f.http_port);
    }
    let ca = vuln_lab::ca_path();
    std::fs::write(&ca, &lab.certs.ca_pem).with_context(|| format!("write {}", ca.display()))?;
    tracing::info!("test CA written to {}", ca.display());
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = lab.wait() => {}
    }
    Ok(())
}
