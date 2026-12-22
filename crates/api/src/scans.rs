//! Scan routes. Every read is scoped to the caller's guest session in SQL.

use std::{
    collections::HashMap,
    convert::Infallible,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use axum::{
    Json,
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, StatusCode},
    response::sse::{Event as SseEvent, KeepAlive, Sse},
};
use futures_util::{Stream, StreamExt, stream};
use scanner_core::Preset;
use serde::Deserialize;
use serde_json::json;
use url::Host;
use uuid::Uuid;

use crate::{AppStateRef, error::ApiError, guest::Guest, net};

/// Presets a guest may run (docs/PRESETS.md: Quick check is the guest preset).
const GUEST_PRESETS: &[&str] = &["quick-check"];

pub async fn presets() -> Json<serde_json::Value> {
    let list: Vec<_> = GUEST_PRESETS
        .iter()
        .filter_map(|id| Preset::load(id).ok())
        .map(|p| json!({ "id": p.id, "name": p.name, "pages": p.pages }))
        .collect();
    Json(json!(list))
}

#[derive(Deserialize)]
pub struct NewScan {
    url: String,
    preset: Option<String>,
}

/// Stage 1, intake: normalise, run the SSRF guard (including a DNS look at
/// where the name points), honour opt-outs, check quotas, enqueue.
pub async fn create(
    State(s): State<AppStateRef>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    guest: Guest,
    Json(body): Json<NewScan>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let preset = body.preset.as_deref().unwrap_or("quick-check");
    if !GUEST_PRESETS.contains(&preset) {
        return Err(ApiError::Forbidden("Create a free account to use this preset."));
    }
    let url = s
        .scanner_policy
        .check(&body.url)
        .map_err(|b| ApiError::BadRequest(b.to_string()))?;
    let host = url
        .host_str()
        .ok_or_else(|| ApiError::BadRequest("That isn't a valid web address.".into()))?
        .to_owned();
    if let Some(Host::Domain(name)) = url.host() {
        let ips = s.scanner_policy.dns().ips(name).await.unwrap_or_default();
        if ips.is_empty() {
            return Err(ApiError::BadRequest(safe_http::Blocked::NoSuchHost.to_string()));
        }
        for ip in ips {
            s.scanner_policy
                .policy()
                .check_ip(name, ip)
                .map_err(|b| ApiError::BadRequest(b.to_string()))?;
        }
    }
    if scanner_core::opted_out(s.scanner_policy.dns().as_ref(), &host).await {
        return Err(ApiError::BadRequest(
            "This site's owner has opted out of Sealant scans.".into(),
        ));
    }

    let ip_prefix = net::prefix(net::client_ip(peer, &headers, s.trusted_proxy));
    let new = db::scans::NewScan {
        guest_id: guest.id,
        ip_prefix: &ip_prefix,
        target_url: url.as_str(),
        target_host: &host,
        preset_id: preset,
        expires_at: time::OffsetDateTime::now_utc() + time::Duration::hours(db::guests::GUEST_HOURS),
    };
    match db::scans::create_guest_scan(&s.pool, new).await {
        Ok(id) => Ok((StatusCode::CREATED, Json(json!({ "id": id })))),
        Err(db::scans::CreateError::Refused(r)) => Err(ApiError::TooMany(r.to_string())),
        Err(db::scans::CreateError::Db(e)) => Err(e.into()),
    }
}

pub async fn get(
    State(s): State<AppStateRef>,
    guest: Guest,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let scan = db::scans::get_for_guest(&s.pool, id, guest.id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let findings = db::scans::findings(&s.pool, id).await?;
    // Guests can't share reports and always see redacted evidence (nothing
    // secret is stored in the first place).
    Ok(Json(
        json!({ "scan": scan, "findings": findings, "shareable": false }),
    ))
}

pub async fn cancel(
    State(s): State<AppStateRef>,
    guest: Guest,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    if db::scans::cancel_for_guest(&s.pool, id, guest.id).await? {
        return Ok(StatusCode::NO_CONTENT);
    }
    match db::scans::get_for_guest(&s.pool, id, guest.id).await? {
        Some(_) => Err(ApiError::BadRequest("This scan has already finished.".into())),
        None => Err(ApiError::NotFound),
    }
}

const TERMINAL: [&str; 3] = ["done", "failed", "cancelled"];

/// Each open stream polls Postgres, so streams are capped per guest and overall.
pub const STREAMS_PER_GUEST: usize = 2;
pub const STREAMS_TOTAL: usize = 200;

pub struct StreamLimits {
    total: Arc<Semaphore>,
    per_guest: Arc<Mutex<HashMap<Uuid, usize>>>,
}

impl Default for StreamLimits {
    fn default() -> Self {
        Self {
            total: Arc::new(Semaphore::new(STREAMS_TOTAL)),
            per_guest: Arc::default(),
        }
    }
}

/// Holds a stream's slots; releases them when the stream is dropped.
struct StreamSlot {
    _total: OwnedSemaphorePermit,
    per_guest: Arc<Mutex<HashMap<Uuid, usize>>>,
    guest: Uuid,
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        if let Ok(mut m) = self.per_guest.lock()
            && let Some(n) = m.get_mut(&self.guest)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.guest);
            }
        }
    }
}

impl StreamLimits {
    fn acquire(&self, guest: Uuid) -> Result<StreamSlot, ApiError> {
        let busy = || ApiError::TooMany("Too many live views are open. Close a tab and try again.".into());
        let total = self.total.clone().try_acquire_owned().map_err(|_| busy())?;
        let mut m = self.per_guest.lock().map_err(|_| ApiError::Internal)?;
        let n = m.entry(guest).or_insert(0);
        if *n >= STREAMS_PER_GUEST {
            return Err(busy());
        }
        *n += 1;
        Ok(StreamSlot {
            _total: total,
            per_guest: self.per_guest.clone(),
            guest,
        })
    }

    #[cfg(test)]
    pub fn acquire_for_test(&self, guest: Uuid) -> Result<impl Drop, ApiError> {
        self.acquire(guest)
    }
}
const STREAM_LIMIT: Duration = Duration::from_secs(11 * 60);

/// Live progress over SSE, resuming after `Last-Event-ID`.
pub async fn events(
    State(s): State<AppStateRef>,
    guest: Guest,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>, ApiError> {
    db::scans::get_for_guest(&s.pool, id, guest.id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let slot = Arc::new(s.streams.acquire(guest.id)?);
    let after: i64 = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let pool = s.pool.clone();
    let deadline = tokio::time::Instant::now() + STREAM_LIMIT;
    let polls = stream::unfold((after, false), move |(after, finished)| {
        let pool = pool.clone();
        let _slot = slot.clone(); // released when the stream ends or the client leaves
        async move {
            let _slot = _slot;
            if finished || tokio::time::Instant::now() > deadline {
                return None;
            }
            let rows = match db::scans::events_after(&pool, id, after).await {
                Ok(rows) => rows,
                Err(e) => {
                    tracing::warn!(error = %e, "event poll failed");
                    return None;
                }
            };
            if rows.is_empty() {
                // A scan can end without a terminal event (e.g. expired); stop then too.
                let status = db::scans::status(&pool, id).await.ok().flatten();
                let ended = status.as_deref().is_none_or(|s| TERMINAL.contains(&s));
                tokio::time::sleep(Duration::from_millis(500)).await;
                return Some((Vec::new(), (after, ended)));
            }
            let last = rows.last().map_or(after, |r| r.id);
            let ended = rows.iter().any(|r| {
                r.data
                    .get("kind")
                    .and_then(|k| k.as_str())
                    .is_some_and(|k| TERMINAL.contains(&k))
            });
            let events: Vec<Result<SseEvent, Infallible>> = rows
                .into_iter()
                .map(|r| Ok(SseEvent::default().id(r.id.to_string()).data(r.data.to_string())))
                .collect();
            Some((events, (last, ended)))
        }
    });
    Ok(Sse::new(polls.flat_map(stream::iter)).keep_alive(KeepAlive::default()))
}
