use sqlx::Pool;

use super::Backend;
use crate::error::Result;

/// Returns the Postgres SQL needed to create all FutureAuth tables.
///
/// Useful if you manage migrations yourself (e.g. with sqlx-cli or refinery)
/// and want to include FutureAuth's schema in your own migration files.
#[cfg(feature = "postgres")]
pub fn migration_sql() -> &'static str {
    super::postgres::SCHEMA
}

/// Returns the SQLite SQL needed to create all FutureAuth tables.
///
/// The SQLite counterpart of `migration_sql`. Every statement is
/// `IF NOT EXISTS`, so it is safe to run repeatedly.
#[cfg(feature = "sqlite")]
pub fn sqlite_migration_sql() -> &'static str {
    super::sqlite::SCHEMA
}

/// Create all FutureAuth tables if they don't exist, on Postgres or SQLite.
pub async fn ensure_tables<DB: Backend>(pool: &Pool<DB>) -> Result<()> {
    DB::ensure_tables(pool).await?;
    tracing::info!("futureauth: auth tables ready");
    Ok(())
}
