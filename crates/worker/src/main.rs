//! Scan worker: claims jobs from Postgres, runs the pipeline, writes events,
//! findings and results. The only process that talks to target sites, and
//! only through safe-http.

mod ai_pass;
#[cfg(test)]
mod ai_tests;
mod lab;
#[cfg(test)]
mod tests;
mod verify;

use std::{collections::HashMap, sync::Arc, time::Duration};

use anyhow::Context;
use async_trait::async_trait;
use db::{PgPool, worker as q};
use safe_http::{Client, Dns, HickoryDns, normalise_url};
use scanner_core::{Event, Http, Intensity, Outcome, Preset, Progress, Stack};
use tokio::sync::Semaphore;
use uuid::Uuid;

/// docs/THREAT_MODEL.md: hard stop at 10 minutes.
const HARD_STOP: Duration = Duration::from_secs(600);
const POLL: Duration = Duration::from_millis(500);

struct State {
    pool: PgPool,
    client: Client,
    /// Certificate-checking client for domain verification.
    strict: Client,
    bases: lab::Bases,
    checks: Vec<Box<dyn scanner_core::Check>>,
    http_port_for: HashMap<u16, u16>,
    worker_id: String,
    /// Headless Chromium, when configured. Presets that render need it.
    browser: BrowserSlot,
    ai: ai_pass::AiConfig,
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

/// Re-checks the token of the domain that made this scan verified
/// (docs/SPEC.md: before every active scan). If it's gone, the domain loses
/// its verification and the scan runs passive, saying why.
async fn recheck(state: &State, claimed: &q::ClaimedScan, progress: &dyn Progress) -> bool {
    let Some(ws) = claimed.workspace_id else {
        return false;
    };
    let mut c = match state.pool.acquire().await {
        Ok(c) => c,
        Err(_) => return false,
    };
    let reason = match db::domains::covering(&mut c, ws, &claimed.target_host).await {
        Ok(Some(d)) => {
            let bases = state
                .bases
                .get(&d.host)
                .cloned()
                .unwrap_or_else(|| verify::default_bases(&d.host));
            match verify::check(&state.strict, &d.host, &d.method, &d.token, &bases).await {
                Ok(()) => {
                    let _ = db::audit::record(
                        &mut c,
                        db::audit::Entry {
                            workspace_id: Some(ws),
                            user_id: None,
                            action: "scan.verified_start",
                            target: &claimed.target_host,
                            ip_prefix: "",
                            meta: serde_json::json!({ "scan_id": claimed.scan_id }),
                        },
                    )
                    .await;
                    return true;
                }
                Err(why) => {
                    let _ = db::domains::record_check(&mut c, d.id, Some(&why)).await;
                    let _ = db::audit::record(
                        &mut c,
                        db::audit::Entry {
                            workspace_id: Some(ws),
                            user_id: None,
                            action: "domain.lost",
                            target: &d.host,
                            ip_prefix: "",
                            meta: serde_json::json!({ "method": d.method }),
                        },
                    )
                    .await;
                    format!("Ownership couldn't be confirmed again, so this scan ran passive only. {why}")
                }
            }
        }
        _ => "This domain is no longer verified, so this scan ran passive only.".to_owned(),
    };
    let _ = q::downgrade(&state.pool, claimed.scan_id, &reason).await;
    progress
        .emit(Event::stage("verification", "failed", Some(reason)))
        .await;
    false
}

async fn scan(
    state: &State,
    claimed: &q::ClaimedScan,
    progress: &DbProgress,
) -> Result<(Outcome, Stack), String> {
    let preset = Preset::load(&claimed.preset_id).map_err(|e| e.to_string())?;
    let target = normalise_url(&claimed.target_url).map_err(|e| e.to_string())?;
    progress.emit(Event::stage("recon", "started", None)).await;
    let host = target.host_str().unwrap_or_default().to_owned();
    if scanner_core::opted_out(state.client.dns().as_ref(), &host).await {
        return Err("This site has opted out of Sealant scans.".into());
    }
    let verified = claimed.verified && recheck(state, claimed, progress).await;
    // Unverified domains always get Gentle, whatever the preset says.
    let intensity = if verified {
        preset.intensity
    } else {
        Intensity::Gentle
    };
    let http = Http::new(state.client.clone(), intensity, preset.max_requests);
    let mut ctx = scanner_core::recon(target, http, verified, &preset, &state.http_port_for)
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
    let browser = if preset.render {
        state.browser.get(&state.client).await
    } else {
        None
    };
    scanner_core::client_side(&mut ctx, browser.as_deref(), &preset, progress).await;
    let outcome = scanner_core::run(&ctx, &state.checks, &preset, progress).await;
    Ok((outcome, ctx.client.stack))
}

async fn until_cancelled(pool: &PgPool, scan_id: Uuid) {
    loop {
        tokio::time::sleep(POLL).await;
        if q::is_cancelled(pool, scan_id).await.unwrap_or(false) {
            return;
        }
    }
}

async fn handle(state: Arc<State>, claimed: q::ClaimedScan) {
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
        Ok((o, stack)) => {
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
                stack: serde_json::to_value(&stack).ok(),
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
    // The worker logs in as sealant_system; migrations are the `api migrate` step.
    let url = std::env::var("DATABASE_SYSTEM_URL").context("DATABASE_SYSTEM_URL is required")?;
    let pool = db::Pools::system_only(&url)
        .await
        .context("connect to database")?;
    let concurrency: usize = std::env::var("WORKER_CONCURRENCY")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4);

    let dns: Arc<dyn Dns> = Arc::new(HickoryDns::from_system()?);
    let (builder, checks_config, http_port_for, bases) = lab::configure(dns.clone(), &user_agent(), true)?;
    let client = builder.build()?;
    let strict = lab::configure(dns.clone(), &user_agent(), false)?.0.build()?;
    let ai = ai_pass::config_from_env(dns, &user_agent())?;
    let browser = BrowserSlot(tokio::sync::RwLock::new(
        start_browser(&client).await?.map(Arc::new),
    ));
    let state = Arc::new(State {
        pool: pool.clone(),
        browser,
        ai,
        client,
        strict,
        bases,
        checks: checks::all(&checks_config),
        http_port_for,
        worker_id: format!("{}-{}", std::process::id(), Uuid::now_v7()),
    });

    // AI passes get their own few slots, so slow models (or a user who never
    // answers the browser bridge) can't hold up scans.
    let ai_concurrency: usize = std::env::var("AI_CONCURRENCY")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);
    tracing::info!(concurrency, ai_concurrency, "worker started");
    let slots = Arc::new(Semaphore::new(concurrency));
    let ai_slots = Arc::new(Semaphore::new(ai_concurrency));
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
                let ai_permit = ai_slots.clone().try_acquire_owned().ok();
                match q::claim(&state.pool, &state.worker_id, ai_permit.is_some()).await {
                    Ok(Some(q::Claimed::Scan(claimed))) => {
                        let state = state.clone();
                        tokio::spawn(async move {
                            handle(state, claimed).await;
                            drop(permit);
                        });
                    }
                    Ok(Some(q::Claimed::Verify { job_id, domain_id })) => {
                        let state = state.clone();
                        tokio::spawn(async move {
                            verify_job(&state, job_id, domain_id).await;
                            drop(permit);
                        });
                    }
                    Ok(Some(q::Claimed::Ai { job_id, scan_id })) => {
                        // Runs on its AI slot; the scan slot is free again at once.
                        drop(permit);
                        let state = state.clone();
                        tokio::spawn(async move {
                            ai_pass::run(&state.pool, &state.ai, job_id, scan_id).await;
                            drop(ai_permit);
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

/// "Check now": looks for the token and records the result.
async fn verify_job(state: &State, job_id: i64, domain_id: Uuid) {
    let Ok(mut c) = state.pool.acquire().await else {
        return;
    };
    let Ok(Some(d)) = db::domains::by_id(&mut c, domain_id).await else {
        let _ = q::finish_job(&state.pool, job_id, Some("domain gone")).await;
        return;
    };
    let bases = state
        .bases
        .get(&d.host)
        .cloned()
        .unwrap_or_else(|| verify::default_bases(&d.host));
    let result = verify::check(&state.strict, &d.host, &d.method, &d.token, &bases).await;
    let was_verified = d.verified_at.is_some();
    let error = match db::domains::record_check(&mut c, d.id, result.err().as_deref()).await {
        Ok(recorded) => recorded,
        Err(e) => {
            tracing::warn!(error = %e, "could not record verification");
            return;
        }
    };
    let action = match (&error, was_verified) {
        (None, _) => "domain.verified",
        (Some(_), true) => "domain.lost",
        (Some(_), false) => "domain.check_failed",
    };
    let _ = db::audit::record(
        &mut c,
        db::audit::Entry {
            workspace_id: Some(d.workspace_id),
            user_id: None,
            action,
            target: &d.host,
            ip_prefix: "",
            meta: serde_json::json!({ "method": d.method }),
        },
    )
    .await;
    let _ = q::finish_job(&state.pool, job_id, None).await;
}

/// The shared browser, relaunched when it has died, so one crashed Chromium
/// doesn't leave every later scan without rendering.
struct BrowserSlot(tokio::sync::RwLock<Option<Arc<browser::Browser>>>);

impl BrowserSlot {
    async fn get(&self, client: &Client) -> Option<Arc<browser::Browser>> {
        let current = self.0.read().await.clone()?;
        if current.alive() {
            return Some(current);
        }
        let mut slot = self.0.write().await;
        if let Some(b) = slot.as_ref()
            && b.alive()
        {
            return Some(b.clone()); // another scan already relaunched it
        }
        tracing::warn!("browser connection lost, restarting");
        match start_browser(client).await {
            Ok(Some(b)) => {
                let b = Arc::new(b);
                *slot = Some(b.clone());
                Some(b)
            }
            Ok(None) => None,
            Err(e) => {
                tracing::error!(error = %e, "browser restart failed");
                None
            }
        }
    }
}

/// Chromium from SEALANT_CHROMIUM (a binary to launch) or CHROMIUM_WS (a
/// running browser: its ws:// DevTools address, or http://host:9222). Its traffic goes to
/// EGRESS_PROXY; when that's unset and Chromium runs locally, the worker
/// serves the proxy itself on loopback with its own safe-http rules.
async fn start_browser(client: &Client) -> anyhow::Result<Option<browser::Browser>> {
    let executable = std::env::var("SEALANT_CHROMIUM").ok().filter(|v| !v.is_empty());
    let connect = std::env::var("CHROMIUM_WS").ok().filter(|v| !v.is_empty());
    if executable.is_none() && connect.is_none() {
        tracing::warn!("no browser configured: scans fetch scripts directly and skip rendering");
        return Ok(None);
    }
    #[cfg(not(debug_assertions))]
    if executable.is_some() {
        tracing::warn!(
            "SEALANT_CHROMIUM launches Chromium inside the worker, next to its database credentials. \
             In production, run Chromium in its own container and set CHROMIUM_WS."
        );
    }
    let proxy = match std::env::var("EGRESS_PROXY").ok().filter(|v| !v.is_empty()) {
        Some(p) => p,
        None if connect.is_some() => anyhow::bail!("CHROMIUM_WS needs EGRESS_PROXY"),
        None => {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            tokio::spawn(safe_http::proxy::serve(
                listener,
                client.clone(),
                safe_http::proxy::Refusals::default(),
            ));
            addr.to_string()
        }
    };
    let b = browser::Browser::start(browser::Config {
        executable: executable.map(Into::into),
        connect,
        proxy,
        user_agent: user_agent(),
    })
    .await
    .context("start Chromium")?;
    tracing::info!("browser ready");
    Ok(Some(b))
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
