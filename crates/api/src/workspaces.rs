//! Workspaces, members, invitations, domains and the workspace audit log.
//!
//! Every `/workspaces/:ws/...` route goes through [`access`]: the caller's
//! membership and role in that one workspace are checked on the system pool,
//! owners must have 2FA where the workspace requires it, and the tenant
//! transaction is scoped to that workspace alone (docs/PLAN.md section 10).

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use db::workspaces::Role;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::{
    AppStateRef,
    account::normalise_email,
    auth::{Signed, hash_token},
    error::ApiError,
    mail,
};

pub struct WsCtx {
    pub workspace_id: Uuid,
    pub role: Role,
    pub user_id: Uuid,
    pub ip_prefix: String,
}

impl WsCtx {
    pub fn scope(&self) -> db::Scope {
        db::Scope::workspace(self.workspace_id)
    }
}

pub const TWO_FA_NEEDED: &str = "Turn on two-factor authentication to open this workspace.";

/// Checks that the signed-in user is at least `min` in `ws`. Not a member
/// looks the same as no such workspace (404), so ids can't be probed.
pub async fn access(s: &AppStateRef, signed: &Signed, ws: Uuid, min: Role) -> Result<WsCtx, ApiError> {
    let mut c = s.pools.system.acquire().await?;
    let m = db::workspaces::membership(&mut c, ws, signed.user_id())
        .await?
        .ok_or(ApiError::NotFound)?;
    if m.require_owner_2fa && m.role == Role::Owner {
        let user = db::auth::user(&mut c, signed.user_id())
            .await?
            .ok_or(ApiError::NotFound)?;
        if !user.has_totp() {
            return Err(ApiError::Forbidden(TWO_FA_NEEDED));
        }
    }
    if m.role < min {
        return Err(ApiError::Forbidden("Your role in this workspace can't do that."));
    }
    Ok(WsCtx {
        workspace_id: ws,
        role: m.role,
        user_id: signed.user_id(),
        ip_prefix: signed.0.ip_prefix.clone(),
    })
}

pub(crate) async fn audit(
    s: &AppStateRef,
    w: &WsCtx,
    action: &str,
    target: &str,
    meta: serde_json::Value,
) -> Result<(), ApiError> {
    let mut c = s.pools.system.acquire().await?;
    db::audit::record(
        &mut c,
        db::audit::Entry {
            workspace_id: Some(w.workspace_id),
            user_id: Some(w.user_id),
            action,
            target,
            ip_prefix: &w.ip_prefix,
            meta,
        },
    )
    .await?;
    Ok(())
}

pub async fn list(State(s): State<AppStateRef>, signed: Signed) -> Result<Json<serde_json::Value>, ApiError> {
    let mut c = s.pools.system.acquire().await?;
    Ok(Json(json!(
        db::workspaces::memberships(&mut c, signed.user_id()).await?
    )))
}

#[derive(Deserialize)]
pub struct NewWorkspace {
    name: String,
}

/// Names appear in invite emails from Sealant's own address, so no control
/// characters, links or markup (security review M3, finding 10).
fn valid_name(name: &str) -> Result<String, ApiError> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 80 {
        return Err(ApiError::BadRequest("Use a name of 1 to 80 characters.".into()));
    }
    let lower = n.to_ascii_lowercase();
    if n.chars().any(char::is_control)
        || n.contains(['<', '>'])
        || lower.contains("://")
        || lower.contains("www.")
    {
        return Err(ApiError::BadRequest(
            "Use plain words for the name, without links.".into(),
        ));
    }
    Ok(n.to_owned())
}

/// Invitations per workspace per day, and domains per workspace.
const INVITES_PER_DAY: i64 = 50;
const DOMAINS_PER_WORKSPACE: usize = 20;

pub async fn create(
    State(s): State<AppStateRef>,
    signed: Signed,
    Json(b): Json<NewWorkspace>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let name = valid_name(&b.name)?;
    let mut tx = s.pools.system.begin().await?;
    let id = db::workspaces::create_team(&mut tx, &name, signed.user_id()).await?;
    db::audit::record(
        &mut tx,
        db::audit::Entry {
            workspace_id: Some(id),
            user_id: Some(signed.user_id()),
            action: "workspace.created",
            target: &name,
            ip_prefix: &signed.0.ip_prefix,
            meta: json!({}),
        },
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

pub async fn get(
    State(s): State<AppStateRef>,
    signed: Signed,
    Path(ws): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let w = access(&s, &signed, ws, Role::Viewer).await?;
    let mut c = s.pools.system.acquire().await?;
    let m = db::workspaces::membership(&mut c, ws, w.user_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(json!(m)))
}

#[derive(Deserialize)]
pub struct Patch {
    name: Option<String>,
    require_owner_2fa: Option<bool>,
}

pub async fn patch(
    State(s): State<AppStateRef>,
    signed: Signed,
    Path(ws): Path<Uuid>,
    Json(b): Json<Patch>,
) -> Result<StatusCode, ApiError> {
    if let Some(name) = &b.name {
        let w = access(&s, &signed, ws, Role::Admin).await?;
        let name = valid_name(name)?;
        let mut tx = db::tenant(&s.pools.app, &w.scope()).await?;
        db::workspaces::rename(&mut tx, ws, &name).await?;
        tx.commit().await?;
        audit(&s, &w, "workspace.renamed", &name, json!({})).await?;
    }
    if let Some(on) = b.require_owner_2fa {
        let w = access(&s, &signed, ws, Role::Owner).await?;
        if on {
            let mut c = s.pools.system.acquire().await?;
            let missing = db::workspaces::owners_without_totp(&mut c, ws).await?;
            if !missing.is_empty() {
                return Err(ApiError::BadRequest(format!(
                    "Every owner needs two-factor authentication first. Not yet: {}.",
                    missing.join(", ")
                )));
            }
        }
        let mut tx = db::tenant(&s.pools.app, &w.scope()).await?;
        db::workspaces::set_require_owner_2fa(&mut tx, ws, on).await?;
        tx.commit().await?;
        audit(
            &s,
            &w,
            "workspace.require_owner_2fa",
            if on { "on" } else { "off" },
            json!({}),
        )
        .await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn members(
    State(s): State<AppStateRef>,
    signed: Signed,
    Path(ws): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let w = access(&s, &signed, ws, Role::Viewer).await?;
    let mut c = s.pools.system.acquire().await?;
    let members = db::workspaces::members(&mut c, ws).await?;
    let invites = if w.role >= Role::Admin {
        let mut tx = db::tenant(&s.pools.app, &w.scope()).await?;
        let v = db::workspaces::pending_invites(&mut tx, ws).await?;
        tx.commit().await?;
        v
    } else {
        Vec::new()
    };
    Ok(Json(json!({ "members": members, "invites": invites })))
}

#[derive(Deserialize)]
pub struct RoleChange {
    role: String,
}

fn assignable(actor: Role, role: Role) -> Result<(), ApiError> {
    // Admins manage members up to admin; only owners create or demote owners.
    if role == Role::Owner && actor != Role::Owner {
        return Err(ApiError::Forbidden("Only an owner can make someone an owner."));
    }
    Ok(())
}

pub async fn set_role(
    State(s): State<AppStateRef>,
    signed: Signed,
    Path((ws, user)): Path<(Uuid, Uuid)>,
    Json(b): Json<RoleChange>,
) -> Result<StatusCode, ApiError> {
    let w = access(&s, &signed, ws, Role::Admin).await?;
    let role = Role::parse(&b.role).ok_or_else(|| ApiError::BadRequest("Unknown role.".into()))?;
    assignable(w.role, role)?;
    let mut c = s.pools.system.acquire().await?;
    let target = db::workspaces::membership(&mut c, ws, user)
        .await?
        .ok_or(ApiError::NotFound)?;
    if target.role == Role::Owner && w.role != Role::Owner {
        return Err(ApiError::Forbidden(
            "Only an owner can change another owner's role.",
        ));
    }
    let mut tx = db::tenant(&s.pools.app, &w.scope()).await?;
    db::workspaces::set_role(&mut tx, ws, user, role)
        .await
        .map_err(member_error)?;
    tx.commit().await?;
    // A changed role starts from fresh sessions (docs/THREAT_MODEL.md).
    db::auth::revoke_all_sessions(&mut c, user, (user == w.user_id).then_some(signed.0.session.id)).await?;
    audit(
        &s,
        &w,
        "member.role_changed",
        &user.to_string(),
        json!({ "role": role.as_str() }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn member_error(e: db::workspaces::MemberError) -> ApiError {
    match e {
        db::workspaces::MemberError::Db(e) => e.into(),
        other => ApiError::BadRequest(other.to_string()),
    }
}

pub async fn remove_member(
    State(s): State<AppStateRef>,
    signed: Signed,
    Path((ws, user)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    // Anyone may leave; removing others needs admin (and owner for owners).
    let min = if user == signed.user_id() {
        Role::Viewer
    } else {
        Role::Admin
    };
    let w = access(&s, &signed, ws, min).await?;
    let mut c = s.pools.system.acquire().await?;
    let target = db::workspaces::membership(&mut c, ws, user)
        .await?
        .ok_or(ApiError::NotFound)?;
    if target.kind == "personal" {
        return Err(ApiError::BadRequest(
            "A personal workspace always keeps its owner.".into(),
        ));
    }
    if target.role == Role::Owner && w.role != Role::Owner {
        return Err(ApiError::Forbidden("Only an owner can remove another owner."));
    }
    let mut tx = db::tenant(&s.pools.app, &w.scope()).await?;
    db::workspaces::remove_member(&mut tx, ws, user)
        .await
        .map_err(member_error)?;
    tx.commit().await?;
    audit(&s, &w, "member.removed", &user.to_string(), json!({})).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct Invite {
    email: String,
    role: String,
}

pub async fn invite(
    State(s): State<AppStateRef>,
    signed: Signed,
    Path(ws): Path<Uuid>,
    Json(b): Json<Invite>,
) -> Result<StatusCode, ApiError> {
    let w = access(&s, &signed, ws, Role::Admin).await?;
    let email = normalise_email(&b.email)?;
    let role = Role::parse(&b.role)
        .filter(|r| *r != Role::Owner)
        .ok_or_else(|| ApiError::BadRequest("Invite as admin, member or viewer.".into()))?;
    if !s.limits.per_ip.allow(&w.ip_prefix) {
        return Err(ApiError::TooMany(crate::limits::SLOW_DOWN.into()));
    }
    let mut c = s.pools.system.acquire().await?;
    let m = db::workspaces::membership(&mut c, ws, w.user_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if m.kind == "personal" {
        return Err(ApiError::BadRequest(
            "Create a team workspace to invite people.".into(),
        ));
    }
    let token = crypto::random_hex(32).map_err(|_| ApiError::Internal)?;
    let mut tx = db::tenant(&s.pools.app, &w.scope()).await?;
    if db::workspaces::invites_today(&mut tx, ws).await? >= INVITES_PER_DAY {
        return Err(ApiError::TooMany(
            "This workspace has sent today's 50 invitations.".into(),
        ));
    }
    db::workspaces::invite(&mut tx, ws, &email, role, &hash_token(&token), w.user_id).await?;
    tx.commit().await?;
    let body = format!(
        "You've been invited to a Sealant workspace as {}.\n\nWorkspace name (chosen by its members): \"{}\"\n\n\
         Accept the invitation (valid 7 days):\n{}/invite#token={token}\n\n\
         Sign in or sign up with this address ({email}) to accept. If you don't know this workspace, ignore this email.",
        role.as_str(),
        m.name,
        s.app_origin
    );
    mail::send(
        s.mailer.as_ref(),
        &email,
        "You're invited to a Sealant workspace",
        &body,
    )
    .await;
    audit(&s, &w, "member.invited", &email, json!({ "role": role.as_str() })).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn revoke_invite(
    State(s): State<AppStateRef>,
    signed: Signed,
    Path((ws, id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let w = access(&s, &signed, ws, Role::Admin).await?;
    let mut tx = db::tenant(&s.pools.app, &w.scope()).await?;
    let ok = db::workspaces::revoke_invite(&mut tx, ws, id).await?;
    tx.commit().await?;
    if !ok {
        return Err(ApiError::NotFound);
    }
    audit(&s, &w, "member.invite_revoked", &id.to_string(), json!({})).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct Accept {
    token: String,
}

/// Accepts an invite as the signed-in user, whose (always verified) email
/// must match the invited address.
pub async fn accept_invite(
    State(s): State<AppStateRef>,
    signed: Signed,
    Json(b): Json<Accept>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if b.token.len() != 64 {
        return Err(ApiError::BadRequest("This invitation link isn't valid.".into()));
    }
    let mut tx = s.pools.system.begin().await?;
    let user = db::auth::user(&mut tx, signed.user_id())
        .await?
        .ok_or(ApiError::NotFound)?;
    let accepted = db::workspaces::accept_invite(&mut tx, &hash_token(&b.token), user.id, &user.email)
        .await
        .map_err(|e| match e {
            db::workspaces::AcceptError::Db(e) => e.into(),
            other => ApiError::BadRequest(other.to_string()),
        })?;
    db::audit::record(
        &mut tx,
        db::audit::Entry {
            workspace_id: Some(accepted.workspace_id),
            user_id: Some(user.id),
            action: "member.joined",
            target: &user.email,
            ip_prefix: &signed.0.ip_prefix,
            meta: json!({ "role": accepted.role }),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "workspace_id": accepted.workspace_id })))
}

pub async fn audit_log(
    State(s): State<AppStateRef>,
    signed: Signed,
    Path(ws): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    access(&s, &signed, ws, Role::Admin).await?;
    let mut c = s.pools.system.acquire().await?;
    Ok(Json(json!(db::audit::for_workspace(&mut c, ws, 200).await?)))
}

// Domains ----------------------------------------------------------------------

#[derive(Deserialize)]
pub struct NewDomain {
    host: String,
    method: String,
}

/// A bare host name. Adding a domain fetches nothing (the worker's checks go
/// through safe-http), so only the name is validated here.
fn domain_host(raw: &str) -> Result<String, ApiError> {
    let bad = || ApiError::BadRequest("Enter a domain name such as app.example.com.".into());
    let url = safe_http::normalise_url(raw).map_err(|_| bad())?;
    match url.host() {
        Some(url::Host::Domain(d)) if d.contains('.') && d.len() <= 253 => Ok(d.to_ascii_lowercase()),
        Some(url::Host::Domain(_)) => Err(bad()),
        _ => Err(ApiError::BadRequest(
            "Enter a domain name, not an IP address.".into(),
        )),
    }
}

pub async fn domains(
    State(s): State<AppStateRef>,
    signed: Signed,
    Path(ws): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let w = access(&s, &signed, ws, Role::Viewer).await?;
    let mut tx = db::tenant(&s.pools.app, &w.scope()).await?;
    let list = db::domains::list(&mut tx, ws).await?;
    tx.commit().await?;
    Ok(Json(json!(list)))
}

pub async fn add_domain(
    State(s): State<AppStateRef>,
    signed: Signed,
    Path(ws): Path<Uuid>,
    Json(b): Json<NewDomain>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let w = access(&s, &signed, ws, Role::Admin).await?;
    let host = domain_host(&b.host)?;
    if !matches!(b.method.as_str(), "dns" | "file" | "meta") {
        return Err(ApiError::BadRequest("Pick DNS, file or meta tag.".into()));
    }
    let token = crypto::random_hex(16).map_err(|_| ApiError::Internal)?;
    let mut tx = db::tenant(&s.pools.app, &w.scope()).await?;
    if db::domains::list(&mut tx, ws).await?.len() >= DOMAINS_PER_WORKSPACE {
        return Err(ApiError::BadRequest(
            "A workspace can hold 20 domains. Remove one first.".into(),
        ));
    }
    let d = db::domains::add(&mut tx, ws, &host, &b.method, &token)
        .await?
        .ok_or_else(|| ApiError::BadRequest("This domain is already in the workspace.".into()))?;
    tx.commit().await?;
    audit(&s, &w, "domain.added", &host, json!({ "method": b.method })).await?;
    Ok((StatusCode::CREATED, Json(json!(d))))
}

pub async fn delete_domain(
    State(s): State<AppStateRef>,
    signed: Signed,
    Path((ws, id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let w = access(&s, &signed, ws, Role::Admin).await?;
    let mut tx = db::tenant(&s.pools.app, &w.scope()).await?;
    let ok = db::domains::delete(&mut tx, ws, id).await?;
    tx.commit().await?;
    if !ok {
        return Err(ApiError::NotFound);
    }
    audit(&s, &w, "domain.removed", &id.to_string(), json!({})).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// "Check now": the worker looks for the token (the API never contacts sites).
pub async fn check_domain(
    State(s): State<AppStateRef>,
    signed: Signed,
    Path((ws, id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let w = access(&s, &signed, ws, Role::Admin).await?;
    let mut tx = db::tenant(&s.pools.app, &w.scope()).await?;
    let d = db::domains::get(&mut tx, ws, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if d.verified_at.is_none()
        && db::domains::verified_count(&mut tx, ws).await? >= db::domains::FREE_VERIFIED_DOMAINS
    {
        return Err(ApiError::Forbidden(
            "The Free plan includes 1 verified domain. Remove the other one first.",
        ));
    }
    tx.commit().await?;
    let mut c = s.pools.system.acquire().await?;
    if !db::domains::enqueue_check(&mut c, ws, id).await? {
        return Err(ApiError::TooMany(
            "A check is already running or ran a moment ago. Try again in a minute.".into(),
        ));
    }
    Ok(StatusCode::ACCEPTED)
}

#[cfg(test)]
mod tests {
    use super::domain_host;

    #[test]
    fn workspace_names_are_plain_words() {
        assert_eq!(super::valid_name("  Acme team ").unwrap(), "Acme team");
        for bad in [
            "",
            "Your account is suspended, verify at https://evil.example",
            "a\nb",
            "<b>x</b>",
            "go to www.evil.example",
        ] {
            assert!(super::valid_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn domain_names_are_validated_without_a_port_policy() {
        assert_eq!(domain_host("App.Example.com").unwrap(), "app.example.com");
        assert_eq!(
            domain_host("https://verify.vuln-lab.test:4114/x").unwrap(),
            "verify.vuln-lab.test"
        );
        for bad in ["localhost", "10.0.0.1", "http://[::1]/", "", "not a host"] {
            assert!(domain_host(bad).is_err(), "{bad}");
        }
    }
}
