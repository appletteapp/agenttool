//! SQLx models and migrations. Every query is a checked `sqlx::query!` macro;
//! `.sqlx/` holds the offline data for builds without a database.

pub mod guests;
pub mod scans;
pub mod worker;

pub use sqlx::{Error as SqlxError, PgPool};

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

pub async fn connect(url: &str) -> Result<PgPool, sqlx::Error> {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .connect(url)
        .await
}
