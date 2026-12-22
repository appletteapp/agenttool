//! SQLx models and migrations. Every query is a checked `sqlx::query!` macro;
//! `.sqlx/` holds the offline data for builds without a database.
//!
//! Two pools (docs/PLAN.md section 10):
//! - `app`: `SET ROLE sealant_app`. Tenant data only, under row-level security.
//!   Use it through [`tenant`], which scopes one transaction to one workspace
//!   (and/or one guest session).
//! - `system`: `SET ROLE sealant_system` (BYPASSRLS). Auth tables, guest
//!   sessions, shared per-host limits, and the worker. Queries here must
//!   filter by owner in SQL themselves.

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

#[derive(Clone, Copy)]
enum Role {
    App,
    System,
}

async fn pool(opts: PgConnectOptions, role: Role, max: u32) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .max_connections(max)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .after_connect(move |conn, _| {
            Box::pin(async move {
                match role {
                    Role::App => sqlx::query!("set role sealant_app").execute(&mut *conn).await?,
                    Role::System => {
                        sqlx::query!("set role sealant_system")
                            .execute(&mut *conn)
                            .await?
                    }
                };
                Ok(())
            })
        })
        .connect_with(opts)
        .await
}

impl Pools {
    pub async fn connect(url: &str) -> Result<Self, sqlx::Error> {
        Self::from_options(url.parse()?).await
    }

    pub async fn from_options(opts: PgConnectOptions) -> Result<Self, sqlx::Error> {
        Ok(Self {
            app: pool(opts.clone(), Role::App, 10).await?,
            system: pool(opts, Role::System, 10).await?,
        })
    }

    /// The worker needs only the system role.
    pub async fn system_only(url: &str) -> Result<PgPool, sqlx::Error> {
        pool(url.parse()?, Role::System, 10).await
    }
}

/// Runs migrations on a plain connection as the login role, so tables are
/// owned by it and the migration can create and grant the two roles.
pub async fn migrate(url: &str) -> Result<(), sqlx::migrate::MigrateError> {
    let pool = PgPoolOptions::new().max_connections(1).connect(url).await?;
    MIGRATOR.run(&pool).await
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
