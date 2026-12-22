//! Workspaces, memberships and invitations.
//!
//! Which workspaces a user is in, and their role, is read on the system pool
//! with the user id in SQL: that's how a request decides its scope. Changes to
//! a workspace run in a tenant transaction scoped to it.

use serde::Serialize;
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

pub const INVITE_DAYS: i32 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Viewer,
    Member,
    Admin,
    Owner,
}

impl Role {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "viewer" => Some(Role::Viewer),
            "member" => Some(Role::Member),
            "admin" => Some(Role::Admin),
            "owner" => Some(Role::Owner),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Member => "member",
            Role::Admin => "admin",
            Role::Owner => "owner",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Membership {
    pub workspace_id: Uuid,
    pub name: String,
    pub kind: String,
    pub role: Role,
    pub require_owner_2fa: bool,
}

/// System pool: every workspace the user belongs to.
pub async fn memberships(c: &mut PgConnection, user_id: Uuid) -> Result<Vec<Membership>, sqlx::Error> {
    let rows = sqlx::query!(
        "select w.id, w.name, w.kind, m.role, w.require_owner_2fa
         from memberships m join workspaces w on w.id = m.workspace_id
         where m.user_id = $1 order by w.kind desc, w.created_at",
        user_id
    )
    .fetch_all(c)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|r| {
            Some(Membership {
                workspace_id: r.id,
                name: r.name,
                kind: r.kind,
                role: Role::parse(&r.role)?,
                require_owner_2fa: r.require_owner_2fa,
            })
        })
        .collect())
}

/// System pool: the user's membership in one workspace.
pub async fn membership(
    c: &mut PgConnection,
    workspace_id: Uuid,
    user_id: Uuid,
) -> Result<Option<Membership>, sqlx::Error> {
    Ok(memberships(c, user_id)
        .await?
        .into_iter()
        .find(|m| m.workspace_id == workspace_id))
}

/// System pool: the user's personal workspace.
pub async fn personal(c: &mut PgConnection, user_id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    Ok(memberships(c, user_id)
        .await?
        .into_iter()
        .find(|m| m.kind == "personal")
        .map(|m| m.workspace_id))
}

/// System pool: a new team workspace with `user_id` as owner.
pub async fn create_team(c: &mut PgConnection, name: &str, user_id: Uuid) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::now_v7();
    sqlx::query!(
        "insert into workspaces (id, name, kind) values ($1, $2, 'team')",
        id,
        name
    )
    .execute(&mut *c)
    .await?;
    sqlx::query!(
        "insert into memberships (workspace_id, user_id, role) values ($1, $2, 'owner')",
        id,
        user_id
    )
    .execute(&mut *c)
    .await?;
    Ok(id)
}

/// Tenant transaction scoped to `id`.
pub async fn rename(c: &mut PgConnection, id: Uuid, name: &str) -> Result<(), sqlx::Error> {
    sqlx::query!("update workspaces set name = $2 where id = $1", id, name)
        .execute(c)
        .await?;
    Ok(())
}

/// Tenant transaction scoped to `id`.
pub async fn set_require_owner_2fa(c: &mut PgConnection, id: Uuid, on: bool) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "update workspaces set require_owner_2fa = $2 where id = $1",
        id,
        on
    )
    .execute(c)
    .await?;
    Ok(())
}

/// System pool: owners of a workspace who haven't turned on TOTP.
pub async fn owners_without_totp(c: &mut PgConnection, id: Uuid) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar!(
        "select u.email from memberships m join users u on u.id = m.user_id
         where m.workspace_id = $1 and m.role = 'owner' and u.totp_enabled_at is null",
        id
    )
    .fetch_all(c)
    .await
}

#[derive(Debug, Serialize)]
pub struct Member {
    pub user_id: Uuid,
    pub email: String,
    pub role: String,
    pub two_factor: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub joined_at: OffsetDateTime,
}

/// System pool, after the caller's membership was checked: members with
/// their emails (the users table isn't visible to the app role).
pub async fn members(c: &mut PgConnection, workspace_id: Uuid) -> Result<Vec<Member>, sqlx::Error> {
    sqlx::query_as!(
        Member,
        r#"select m.user_id, u.email, m.role, (u.totp_enabled_at is not null) as "two_factor!", m.created_at as joined_at
         from memberships m join users u on u.id = m.user_id
         where m.workspace_id = $1 order by m.created_at"#,
        workspace_id
    )
    .fetch_all(c)
    .await
}

#[derive(Debug, thiserror::Error)]
pub enum MemberError {
    #[error("A workspace needs at least one owner.")]
    LastOwner,
    #[error("That person isn't a member of this workspace.")]
    NotMember,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

/// Tenant transaction scoped to `workspace_id`. Never leaves it without an owner.
pub async fn set_role(
    c: &mut PgConnection,
    workspace_id: Uuid,
    user_id: Uuid,
    role: Role,
) -> Result<(), MemberError> {
    let current = sqlx::query_scalar!(
        "select role from memberships where workspace_id = $1 and user_id = $2 for update",
        workspace_id,
        user_id
    )
    .fetch_optional(&mut *c)
    .await?
    .ok_or(MemberError::NotMember)?;
    if current == "owner" && role != Role::Owner && owner_count(c, workspace_id).await? <= 1 {
        return Err(MemberError::LastOwner);
    }
    sqlx::query!(
        "update memberships set role = $3 where workspace_id = $1 and user_id = $2",
        workspace_id,
        user_id,
        role.as_str()
    )
    .execute(c)
    .await?;
    Ok(())
}

/// Tenant transaction scoped to `workspace_id`.
pub async fn remove_member(
    c: &mut PgConnection,
    workspace_id: Uuid,
    user_id: Uuid,
) -> Result<(), MemberError> {
    let current = sqlx::query_scalar!(
        "select role from memberships where workspace_id = $1 and user_id = $2 for update",
        workspace_id,
        user_id
    )
    .fetch_optional(&mut *c)
    .await?
    .ok_or(MemberError::NotMember)?;
    if current == "owner" && owner_count(c, workspace_id).await? <= 1 {
        return Err(MemberError::LastOwner);
    }
    sqlx::query!(
        "delete from memberships where workspace_id = $1 and user_id = $2",
        workspace_id,
        user_id
    )
    .execute(c)
    .await?;
    Ok(())
}

async fn owner_count(c: &mut PgConnection, workspace_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar!(
        r#"select count(*) as "n!" from memberships where workspace_id = $1 and role = 'owner'"#,
        workspace_id
    )
    .fetch_one(c)
    .await
}

// Invitations ----------------------------------------------------------------------

/// Tenant transaction scoped to `workspace_id`. Replaces any pending invite
/// for the same address.
pub async fn invite(
    c: &mut PgConnection,
    workspace_id: Uuid,
    email: &str,
    role: Role,
    token_hash: &[u8],
    invited_by: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "delete from invitations where workspace_id = $1 and email = $2 and accepted_at is null",
        workspace_id,
        email
    )
    .execute(&mut *c)
    .await?;
    sqlx::query!(
        "insert into invitations (id, workspace_id, email, role, token_hash, invited_by, expires_at)
         values ($1, $2, $3, $4, $5, $6, now() + make_interval(days => $7))",
        Uuid::now_v7(),
        workspace_id,
        email,
        role.as_str(),
        token_hash,
        invited_by,
        INVITE_DAYS
    )
    .execute(c)
    .await?;
    Ok(())
}

/// Tenant transaction scoped to `workspace_id`.
pub async fn invites_today(c: &mut PgConnection, workspace_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar!(
        r#"select count(*) as "n!" from invitations where workspace_id = $1 and created_at > now() - interval '1 day'"#,
        workspace_id
    )
    .fetch_one(c)
    .await
}

#[derive(Debug, Serialize)]
pub struct Invitation {
    pub id: Uuid,
    pub email: String,
    pub role: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// Tenant transaction scoped to `workspace_id`.
pub async fn pending_invites(
    c: &mut PgConnection,
    workspace_id: Uuid,
) -> Result<Vec<Invitation>, sqlx::Error> {
    sqlx::query_as!(
        Invitation,
        "select id, email, role, expires_at from invitations
         where workspace_id = $1 and accepted_at is null and expires_at > now() order by created_at",
        workspace_id
    )
    .fetch_all(c)
    .await
}

/// Tenant transaction scoped to `workspace_id`.
pub async fn revoke_invite(c: &mut PgConnection, workspace_id: Uuid, id: Uuid) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query!(
        "delete from invitations where id = $1 and workspace_id = $2 and accepted_at is null",
        id,
        workspace_id
    )
    .execute(c)
    .await?
    .rows_affected()
        == 1)
}

pub struct Accepted {
    pub workspace_id: Uuid,
    pub role: String,
}

#[derive(Debug, thiserror::Error)]
pub enum AcceptError {
    #[error("This invitation has expired or was already used.")]
    Invalid,
    #[error("This invitation was sent to a different address. Sign in with that address to accept it.")]
    WrongAddress,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

/// System pool transaction: accepts an invite for a signed-in user whose
/// verified email matches the invited address.
pub async fn accept_invite(
    c: &mut PgConnection,
    token_hash: &[u8],
    user_id: Uuid,
    verified_email: &str,
) -> Result<Accepted, AcceptError> {
    let inv = sqlx::query!(
        "select id, workspace_id, email, role from invitations
         where token_hash = $1 and accepted_at is null and expires_at > now() for update",
        token_hash
    )
    .fetch_optional(&mut *c)
    .await?
    .ok_or(AcceptError::Invalid)?;
    if inv.email != verified_email {
        return Err(AcceptError::WrongAddress);
    }
    sqlx::query!("update invitations set accepted_at = now() where id = $1", inv.id)
        .execute(&mut *c)
        .await?;
    sqlx::query!(
        "insert into memberships (workspace_id, user_id, role) values ($1, $2, $3)
         on conflict (workspace_id, user_id) do nothing",
        inv.workspace_id,
        user_id,
        inv.role
    )
    .execute(&mut *c)
    .await?;
    Ok(Accepted {
        workspace_id: inv.workspace_id,
        role: inv.role,
    })
}
