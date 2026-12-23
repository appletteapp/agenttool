//! Scan routes. Guests reach their own session's scans; signed-in users reach
//! scans in workspaces they belong to. Each read runs in a tenant transaction
//! scoped to the scan's holder, and still names the holder in SQL.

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
use db::{
    scans::{Holder, Owner},
    workspaces::Role,
};
use futures_util::{Stream, StreamExt, stream};
use scanner_core::Preset;
use serde::Deserialize;
use serde_json::json;
use url::Host;
use uuid::Uuid;

use crate::{
    AppStateRef,
    auth::{Caller, Signed},
    error::ApiError,
    net, workspaces,
};

/// Presets a guest may run (docs/PRESETS.md: Quick check is the guest preset).
const GUEST_PRESETS: &[&str] = &["quick-check"];
/// Free plan presets (docs/PLANS.md).
const FREE_PRESETS: &[&str] = &["quick-check", "vibe-audit"];

pub async fn presets(caller: Caller) -> Json<serde_json::Value> {
    let ids = if caller.user.is_some() {
        FREE_PRESETS
    } else {
        GUEST_PRESETS
    };
    let list: Vec<_> = ids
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
    /// Signed-in callers pick the workspace; guests leave it out.
    workspace_id: Option<Uuid>,
}

/// Stage 1, intake: normalise, run the SSRF guard (including a DNS look at
/// where the name points), honour opt-outs, check quotas, enqueue.
pub async fn create(
    State(s): State<AppStateRef>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    caller: Caller,
    Json(body): Json<NewScan>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let preset = body.preset.as_deref().unwrap_or("quick-check");
    let owner = match (&caller.user, body.workspace_id, caller.guest) {
        (Some(u), Some(ws), _) => {
            let signed = Signed(u.clone());
            let w = workspaces::access(&s, &signed, ws, Role::Member).await?;
            if !FREE_PRESETS.contains(&preset) {
                return Err(ApiError::Forbidden("Your plan doesn't include this preset."));
            }
            Owner::Workspace {
                id: w.workspace_id,
                user: w.user_id,
            }
        }
        (_, None, Some(g)) => {
            if !GUEST_PRESETS.contains(&preset) {
                return Err(ApiError::Forbidden("Create a free account to use this preset."));
            }
            Owner::Guest(g)
        }
        (Some(_), None, None) => return Err(ApiError::BadRequest("Pick a workspace for this scan.".into())),
        _ => {
            return Err(ApiError::Unauthorized(
                "Your guest session has ended. Reload the page to start a new one.",
            ));
        }
    };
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
    // System pool: the shared limits must count every scan, whoever owns it.
    let mut tx = s.pools.system.begin().await?;
    let (verified, expires_at) = match owner {
        Owner::Workspace { id, .. } => (
            db::domains::covering(&mut tx, id, &host).await?.is_some(),
            time::OffsetDateTime::now_utc() + time::Duration::days(db::scans::FREE_HISTORY_DAYS),
        ),
        Owner::Guest(_) => (
            false,
            time::OffsetDateTime::now_utc() + time::Duration::hours(db::guests::GUEST_HOURS),
        ),
    };
    let new = db::scans::NewScan {
        owner,
        ip_prefix: &ip_prefix,
        target_url: url.as_str(),
        target_host: &host,
        preset_id: preset,
        verified,
        expires_at,
    };
    match db::scans::create(&mut tx, new).await {
        Ok(id) => {
            tx.commit().await?;
            Ok((
                StatusCode::CREATED,
                Json(json!({ "id": id, "verified": verified })),
            ))
        }
        Err(db::scans::CreateError::Refused(r)) => Err(ApiError::TooMany(r.to_string())),
        Err(db::scans::CreateError::Db(e)) => Err(e.into()),
    }
}

/// Who may see scan `id`, and as which holder. Not allowed looks like not
/// found, so scan ids can't be probed.
pub(crate) async fn authorise(
    s: &AppStateRef,
    caller: &Caller,
    id: Uuid,
    min: Role,
) -> Result<(Holder, db::Scope, Uuid), ApiError> {
    let holder = {
        let mut c = s.pools.system.acquire().await?;
        db::scans::holder(&mut c, id).await?.ok_or(ApiError::NotFound)?
    };
    match holder {
        Holder::Guest(g) if caller.guest == Some(g) => Ok((holder, db::Scope::guest(g), g)),
        Holder::Workspace(ws) => {
            let user = caller.user.as_ref().ok_or(ApiError::NotFound)?;
            let signed = Signed(user.clone());
            match workspaces::access(s, &signed, ws, min).await {
                Ok(w) => Ok((holder, w.scope(), w.user_id)),
                Err(ApiError::Forbidden(m)) if m == workspaces::TWO_FA_NEEDED => Err(ApiError::Forbidden(m)),
                Err(ApiError::Forbidden(m)) if min > Role::Viewer => Err(ApiError::Forbidden(m)),
                Err(_) => Err(ApiError::NotFound),
            }
        }
        Holder::Guest(_) => Err(ApiError::NotFound),
    }
}

pub async fn get(
    State(s): State<AppStateRef>,
    caller: Caller,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (holder, scope, _) = authorise(&s, &caller, id, Role::Viewer).await?;
    let mut tx = db::tenant(&s.pools.app, &scope).await?;
    let scan = db::scans::get(&mut tx, id, holder)
        .await?
        .ok_or(ApiError::NotFound)?;
    let findings = db::scans::findings(&mut tx, id).await?;
    tx.commit().await?;
    // Nothing secret is stored in the first place; sharing arrives in M7.
    Ok(Json(
        json!({ "scan": scan, "findings": findings, "shareable": false }),
    ))
}

pub async fn cancel(
    State(s): State<AppStateRef>,
    caller: Caller,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let (holder, scope, _) = authorise(&s, &caller, id, Role::Member).await?;
    let mut tx = db::tenant(&s.pools.app, &scope).await?;
    let done = db::scans::cancel(&mut tx, id, holder).await?;
    tx.commit().await?;
    if done {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::BadRequest("This scan has already finished.".into()))
    }
}

pub async fn list(
    State(s): State<AppStateRef>,
    signed: Signed,
    Path(ws): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let w = workspaces::access(&s, &signed, ws, Role::Viewer).await?;
    let mut tx = db::tenant(&s.pools.app, &w.scope()).await?;
    let rows = db::scans::list(&mut tx, ws, 200).await?;
    tx.commit().await?;
    Ok(Json(json!(rows)))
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
    caller: Caller,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>, ApiError> {
    let (holder, scope, who) = authorise(&s, &caller, id, Role::Viewer).await?;
    let slot = Arc::new(s.streams.acquire(who)?);
    let after: i64 = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let pool = s.pools.app.clone();
    let deadline = tokio::time::Instant::now() + STREAM_LIMIT;
    let polls = stream::unfold((after, false), move |(after, finished)| {
        let pool = pool.clone();
        let scope = scope.clone();
        let _slot = slot.clone(); // released when the stream ends or the client leaves
        async move {
            let _slot = _slot;
            if finished || tokio::time::Instant::now() > deadline {
                return None;
            }
            // One short tenant transaction per poll, so open streams don't hold connections.
            let poll = async {
                let mut tx = db::tenant(&pool, &scope).await?;
                if db::scans::get(&mut tx, id, holder).await?.is_none() {
                    return Ok::<_, db::SqlxError>(None);
                }
                let rows = db::scans::events_after(&mut tx, id, after).await?;
                let status = db::scans::status(&mut tx, id).await?;
                tx.commit().await?;
                Ok(Some((rows, status)))
            };
            let (rows, status) = match poll.await {
                Ok(Some(v)) => v,
                Ok(None) => return None,
                Err(e) => {
                    tracing::warn!(error = %e, "event poll failed");
                    return None;
                }
            };
            if rows.is_empty() {
                // A scan can end without a terminal event (e.g. expired); stop then too.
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
