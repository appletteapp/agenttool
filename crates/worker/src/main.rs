//! Scan worker. M0: starts and waits; the job loop arrives in M1.

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .json()
        .init();
    tracing::info!("worker started; no job queue until M1");
    tokio::signal::ctrl_c().await?;
    Ok(())
}
