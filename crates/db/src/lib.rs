//! SQLx models and migrations. Every query is a checked `sqlx::query!` macro;
//! `.sqlx/` holds the offline data for builds without a database.
//!
//! Two pools, each logging in as its own role (docs/PLAN.md sections 10
//! and 11). Neither is a superuser, and the running services never hold the
//! migrator's credential:
//! - `app` logs in as `sealant_app`: tenant data only, under row-level
//!   security. Use it through [`tenant`], which scopes one transaction to one
//!   workspace (and/or one guest session).
//! - `system` logs in as `sealant_system` (BYPASSRLS): auth tables, guest
//!   sessions, shared per-host limits, and the worker. Queries here must
//!   filter by owner in SQL themselves.

pub mod ai;
pub mod audit;
pub mod auth;
pub mod domains;
pub mod guests;
pub mod scans;
pub mod worker;
pub mod workspaces;

use sqlx::{
    Postgres, Transaction,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use uuid::Uuid;

pub use sqlx::{Error as SqlxError, PgConnection, PgPool};

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

#[derive(Clone)]
pub struct Pools {
    pub app: PgPool,
    pub system: PgPool,
}

#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error("{0}")]
    WrongRole(String),
}

async fn pool(opts: PgConnectOptions) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .connect_with(opts)
        .await
}

/// Refuses to run on a role with more power than intended.
async fn assert_role(pool: &PgPool, want: &str, bypass_rls: bool) -> Result<(), ConnectError> {
    let r = sqlx::query!(
        r#"select current_user as "user!", rolsuper as "rolsuper!", rolbypassrls as "rolbypassrls!" from pg_roles where rolname = current_user"#
    )
    .fetch_one(pool)
    .await?;
    if r.user != want || r.rolsuper || r.rolbypassrls != bypass_rls {
        return Err(ConnectError::WrongRole(format!(
            "expected to connect as {want} (no superuser, bypassrls={bypass_rls}), got {} (superuser={}, bypassrls={})",
            r.user, r.rolsuper, r.rolbypassrls
        )));
    }
    Ok(())
}

impl Pools {
    /// `DATABASE_APP_URL` and `DATABASE_SYSTEM_URL`.
    pub async fn connect(app_url: &str, system_url: &str) -> Result<Self, ConnectError> {
        Self::from_options(app_url.parse()?, system_url.parse()?).await
    }

    pub async fn from_options(app: PgConnectOptions, system: PgConnectOptions) -> Result<Self, ConnectError> {
        let pools = Self {
            app: pool(app).await?,
            system: pool(system).await?,
        };
        assert_role(&pools.app, "sealant_app", false).await?;
        assert_role(&pools.system, "sealant_system", true).await?;
        Ok(pools)
    }

    /// The worker needs only the system role.
    pub async fn system_only(url: &str) -> Result<PgPool, ConnectError> {
        let p = pool(url.parse()?).await?;
        assert_role(&p, "sealant_system", true).await?;
        Ok(p)
    }

    /// Tests: both roles on the database behind `owner` (a sqlx::test pool),
    /// with a test password set through the migrator's function.
    pub async fn for_tests(owner: &PgPool) -> Result<Self, ConnectError> {
        // Roles are cluster-wide; parallel tests may race on ALTER ROLE.
        for role in ["sealant_app", "sealant_system"] {
            let mut tries = 0;
            loop {
                match sqlx::query!("select sealant_set_password($1, 'sealant-test-only')", role)
                    .fetch_one(owner)
                    .await
                {
                    Ok(_) => break,
                    Err(_) if tries < 20 => {
                        tries += 1;
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        let base = (*owner.connect_options()).clone();
        Self::from_options(
            base.clone().username("sealant_app").password("sealant-test-only"),
            base.username("sealant_system").password("sealant-test-only"),
        )
        .await
    }
}

/// Runs migrations as the owner (the `migrate` step, never the running
/// services), then sets the service roles' passwords when given.
pub async fn migrate(owner_url: &str, passwords: &[(&str, &str)]) -> Result<(), sqlx::migrate::MigrateError> {
    let pool = PgPoolOptions::new().max_connections(1).connect(owner_url).await?;
    MIGRATOR.run(&pool).await?;
    for (role, pw) in passwords {
        sqlx::query!("select sealant_set_password($1, $2)", role, pw)
            .fetch_one(&pool)
            .await?;
    }
    Ok(())
}

/// Who a tenant transaction acts for.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    /// The one workspace a route acts on (empty for guests).
    pub workspace_ids: Vec<Uuid>,
    pub guest_session_id: Option<Uuid>,
}

impl Scope {
    pub fn workspace(id: Uuid) -> Self {
        Self {
            workspace_ids: vec![id],
            guest_session_id: None,
        }
    }

    pub fn guest(id: Uuid) -> Self {
        Self {
            workspace_ids: Vec::new(),
            guest_session_id: Some(id),
        }
    }
}

/// A transaction on the app pool with the row-level-security settings for
/// `scope`. Settings are transaction-local, so a reused connection starts
/// with none (and the policies then match nothing).
pub async fn tenant(app: &PgPool, scope: &Scope) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    let mut tx = app.begin().await?;
    let ids: Vec<String> = scope.workspace_ids.iter().map(Uuid::to_string).collect();
    let ws = format!("{{{}}}", ids.join(","));
    let guest = scope.guest_session_id.map(|g| g.to_string()).unwrap_or_default();
    sqlx::query!(
        "select set_config('app.workspace_ids', $1, true) as ws, set_config('app.guest_session_id', $2, true) as guest",
        ws,
        guest
    )
    .fetch_one(&mut *tx)
    .await?;
    Ok(tx)
}
