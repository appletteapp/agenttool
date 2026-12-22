//! Scan worker: claims jobs from Postgres, runs the pipeline, writes events,
//! findings and results. The only process that talks to target sites, and
//! only through safe-http.

mod lab;

use std::{collections::HashMap, sync::Arc, time::Duration};

use anyhow::Context;
use async_trait::async_trait;
use db::{PgPool, worker as q};
use safe_http::{Client, Dns, HickoryDns, normalise_url};
use scanner_core::{Event, Http, Intensity, Outcome, Preset, Progress};
use tokio::sync::Semaphore;
use uuid::Uuid;

/// docs/THREAT_MODEL.md: hard stop at 10 minutes.
const HARD_STOP: Duration = Duration::from_secs(600);
const POLL: Duration = Duration::from_millis(500);

struct State {
    pool: PgPool,
    client: Client,
    checks: Vec<Box<dyn scanner_core::Check>>,
    http_port_for: HashMap<u16, u16>,
    worker_id: String,
}

struct DbProgress {
    pool: PgPool,
    scan_id: Uuid,
}

#[async_trait]
impl Progress for DbProgress {
    async fn emit(&self, event: Event) {
        let data = serde_json::to_value(&event).unwrap_or_default();
        let kind = data
            .get("kind")
            .and_then(|k| k.as_str())
            .unwrap_or("event")
            .to_owned();
        if let Err(e) = q::event(&self.pool, self.scan_id, &kind, &data).await {
            tracing::warn!(scan = %self.scan_id, error = %e, "could not write scan event");
        }
    }
}

fn user_agent() -> String {
    let domain = std::env::var("SEALANT_PUBLIC_DOMAIN").unwrap_or_else(|_| "sealant.example".into());
    format!("SealantScanner/1.0 (+https://{domain}/scanner)")
}

async fn scan(state: &State, claimed: &q::Claimed, progress: &DbProgress) -> Result<Outcome, String> {
    let preset = Preset::load(&claimed.preset_id).map_err(|e| e.to_string())?;
    let target = normalise_url(&claimed.target_url).map_err(|e| e.to_string())?;
    progress.emit(Event::stage("recon", "started", None)).await;
    let host = target.host_str().unwrap_or_default().to_owned();
    if scanner_core::opted_out(state.client.dns().as_ref(), &host).await {
        return Err("This site has opted out of Sealant scans.".into());
    }
    // Unverified domains always get Gentle, whatever the preset says.
    let intensity = if claimed.verified {
        preset.intensity
    } else {
        Intensity::Gentle
    };
    let http = Http::new(state.client.clone(), intensity, preset.max_requests);
    let ctx = scanner_core::recon(target, http, claimed.verified, &preset, &state.http_port_for)
        .await
        .map_err(|e| e.to_string())?;
    // Limits and opt-outs are per host: a redirect must not carry the scan to
    // a different site. Scan that site directly instead.
    let final_host = ctx.home.url.host_str().unwrap_or_default();
    if !scanner_core::same_site(&host, final_host) {
        return Err(format!(
            "This address redirects to {final_host}. Scan {final_host} directly."
        ));
    }
    progress
        .emit(Event::stage(
            "recon",
            "done",
            Some(format!("{} pages", ctx.pages.len())),
        ))
        .await;
    Ok(scanner_core::run(&ctx, &state.checks, &preset, progress).await)
}

async fn until_cancelled(pool: &PgPool, scan_id: Uuid) {
    loop {
        tokio::time::sleep(POLL).await;
        if q::is_cancelled(pool, scan_id).await.unwrap_or(false) {
            return;
        }
    }
}

async fn handle(state: Arc<State>, claimed: q::Claimed) {
    let progress = DbProgress {
        pool: state.pool.clone(),
        scan_id: claimed.scan_id,
    };
    tracing::info!(scan = %claimed.scan_id, "scan started");
    // Dropping the scan future aborts its in-flight requests: cancel and the
    // hard stop take effect within one poll interval.
    let result = tokio::select! {
        r = tokio::time::timeout(HARD_STOP, scan(&state, &claimed, &progress)) => {
            r.unwrap_or_else(|_| Err("The scan hit the 10-minute limit and was stopped.".into()))
        }
        () = until_cancelled(&state.pool, claimed.scan_id) => {
            tracing::info!(scan = %claimed.scan_id, "scan cancelled");
            let _ = q::release_cancelled(&state.pool, claimed.job_id).await;
            return;
        }
    };
    match result {
        Ok(o) => {
            let rows: Vec<q::FindingRow<'_>> = o
                .findings
                .iter()
                .map(|f| q::FindingRow {
                    check_id: &f.check_id,
                    family: f.family.as_str(),
                    title: &f.title,
                    severity: f.severity.as_str(),
                    confidence: f.confidence.as_str(),
                    cwe: f.cwe.and_then(|c| i32::try_from(c).ok()),
                    owasp: f.owasp.as_deref(),
                    location: &f.location,
                    evidence: &f.evidence,
                    secret_fingerprint: f.secret_fingerprint.as_deref(),
                    impact: &f.impact,
                    fix: &f.fix,
                    dedupe_key: &f.dedupe_key,
                })
                .collect();
            let grade = serde_json::to_value(o.grade)
                .ok()
                .and_then(|g| g.as_str().map(str::to_owned))
                .unwrap_or_default();
            let done = q::Done {
                score: i16::from(o.score),
                grade: &grade,
                summary: &o.summary,
                requests: i32::try_from(o.requests).unwrap_or(i32::MAX),
            };
            if let Err(e) = q::finish(&state.pool, claimed.job_id, claimed.scan_id, &rows, done).await {
                tracing::error!(scan = %claimed.scan_id, error = %e, "could not store results");
                let _ = q::fail(
                    &state.pool,
                    claimed.job_id,
                    claimed.scan_id,
                    "Couldn't save the report.",
                )
                .await;
                return;
            }
            progress
                .emit(Event::Done {
                    score: o.score,
                    grade: o.grade,
                    findings: o.findings.len(),
                    requests: o.requests,
                })
                .await;
            tracing::info!(scan = %claimed.scan_id, findings = o.findings.len(), requests = o.requests, "scan done");
        }
        Err(msg) => {
            tracing::info!(scan = %claimed.scan_id, error = %msg, "scan failed");
            let _ = q::fail(&state.pool, claimed.job_id, claimed.scan_id, &msg).await;
            progress.emit(Event::Failed { error: msg }).await;
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    telemetry::init();
    let url = std::env::var("DATABASE_URL").context("DATABASE_URL is required")?;
    let pool = db::connect(&url).await.context("connect to database")?;
    db::MIGRATOR.run(&pool).await.context("run migrations")?;
    let concurrency: usize = std::env::var("WORKER_CONCURRENCY")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4);

    let dns: Arc<dyn Dns> = Arc::new(HickoryDns::from_system()?);
    let builder = Client::builder(dns.clone())
        .user_agent(user_agent())
        .tolerate_bad_certs();
    let (builder, checks_config, http_port_for) = lab::configure(builder, dns)?;
    let state = Arc::new(State {
        pool: pool.clone(),
        client: builder.build()?,
        checks: checks::all(&checks_config),
        http_port_for,
        worker_id: format!("{}-{}", std::process::id(), Uuid::now_v7()),
    });

    tracing::info!(concurrency, "worker started");
    let slots = Arc::new(Semaphore::new(concurrency));
    let mut cleanup = tokio::time::interval(Duration::from_secs(600));
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            _ = cleanup.tick() => {
                if let Err(e) = q::fail_abandoned(&state.pool).await {
                    tracing::warn!(error = %e, "could not fail abandoned jobs");
                }
                match q::delete_expired(&state.pool).await {
                    Ok(n) if n > 0 => tracing::info!(deleted = n, "expired reports deleted"),
                    Ok(_) => {}
                    Err(e) => tracing::warn!(error = %e, "cleanup failed"),
                }
            }
            permit = slots.clone().acquire_owned() => {
                let Ok(permit) = permit else { break };
                match q::claim(&state.pool, &state.worker_id).await {
                    Ok(Some(claimed)) => {
                        let state = state.clone();
                        tokio::spawn(async move {
                            handle(state, claimed).await;
                            drop(permit);
                        });
                    }
                    Ok(None) => tokio::time::sleep(POLL).await,
                    Err(e) => {
                        tracing::warn!(error = %e, "claim failed");
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                }
            }
        }
    }
    tracing::info!("worker stopping");
    Ok(())
}

/// Ctrl-C or SIGTERM (what `docker compose down` sends).
async fn shutdown_signal() {
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = term => {}
    }
}
