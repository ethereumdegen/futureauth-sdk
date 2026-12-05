//! Postgres flow tests, run only when `FUTUREAUTH_TEST_POSTGRES_URL` is set, e.g.
//! `FUTUREAUTH_TEST_POSTGRES_URL='postgres:///postgres?host=/tmp' cargo test --all-features`.
//! Each test creates (and afterwards drops) its own `futureauth_test_*` database,
//! so the role needs `CREATEDB`.
#![cfg(feature = "postgres")]

mod common;

use std::sync::Arc;

use common::TestBackend;
use futureauth::{FutureAuth, Postgres};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;

const URL_VAR: &str = "FUTUREAUTH_TEST_POSTGRES_URL";

impl TestBackend for Postgres {
    async fn attempts(pool: &PgPool, identifier: &str) -> Option<i32> {
        sqlx::query_scalar("SELECT attempts FROM verification WHERE identifier = $1 AND kind = 'otp'")
            .bind(identifier)
            .fetch_optional(pool)
            .await
            .unwrap()
    }

    async fn insert_unverified_user(pool: &PgPool, id: &str, email: Option<&str>, phone: Option<&str>) {
        sqlx::query(r#"INSERT INTO "user" (id, email, phone_number) VALUES ($1, $2, $3)"#)
            .bind(id)
            .bind(email)
            .bind(phone)
            .execute(pool)
            .await
            .unwrap();
    }

    async fn log_attempt_updates(pool: &PgPool) {
        sqlx::raw_sql(
            "CREATE TABLE attempt_log (attempts INTEGER NOT NULL);
             CREATE FUNCTION log_attempt() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN INSERT INTO attempt_log VALUES (NEW.attempts); RETURN NEW; END $$;
             CREATE TRIGGER log_attempt AFTER UPDATE OF attempts ON verification
             FOR EACH ROW EXECUTE FUNCTION log_attempt();",
        )
        .execute(pool)
        .await
        .unwrap();
    }

    async fn attempt_updates(pool: &PgPool) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM attempt_log").fetch_one(pool).await.unwrap()
    }
}

struct TestDb {
    admin: PgPool,
    name: String,
    auth: Arc<FutureAuth>,
}

impl TestDb {
    /// `None` (test skipped) when the env var isn't set.
    async fn new() -> Option<Self> {
        let Ok(url) = std::env::var(URL_VAR) else {
            eprintln!("{URL_VAR} not set; skipping Postgres test");
            return None;
        };
        let admin = PgPool::connect(&url).await.expect("connect to FUTUREAUTH_TEST_POSTGRES_URL");
        let alphabet: Vec<char> = "abcdefghijklmnopqrstuvwxyz0123456789".chars().collect();
        let name = format!("futureauth_test_{}", nanoid::nanoid!(12, &alphabet));
        sqlx::query(&format!(r#"CREATE DATABASE "{name}""#)).execute(&admin).await.unwrap();
        let options: PgConnectOptions = url.parse::<PgConnectOptions>().unwrap().database(&name);
        let pool = PgPoolOptions::new().max_connections(5).connect_with(options).await.unwrap();
        // Same construction as Postgres consumers: `Arc<FutureAuth>` from a `PgPool`.
        let auth: Arc<FutureAuth> = common::auth(pool);
        auth.ensure_tables().await.unwrap();
        Some(Self { admin, name, auth })
    }

    async fn drop(self) {
        self.auth.pool.close().await;
        sqlx::query(&format!(r#"DROP DATABASE "{}" WITH (FORCE)"#, self.name))
            .execute(&self.admin)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn ensure_tables_is_idempotent() {
    let Some(db) = TestDb::new().await else { return };
    common::ensure_tables_twice(&*db.auth).await;
    // The standalone schema SQL is still the Postgres schema.
    sqlx::raw_sql(futureauth::migration_sql()).execute(&db.auth.pool).await.unwrap();
    db.drop().await;
}

#[tokio::test]
async fn otp_flow() {
    let Some(db) = TestDb::new().await else { return };
    common::otp_flow(&*db.auth).await;
    db.drop().await;
}

#[tokio::test]
async fn magic_link_flow() {
    let Some(db) = TestDb::new().await else { return };
    common::magic_link_flow(&*db.auth).await;
    db.drop().await;
}

#[tokio::test]
async fn session_flow() {
    let Some(db) = TestDb::new().await else { return };
    common::session_flow(&*db.auth).await;
    db.drop().await;
}

#[tokio::test]
async fn user_flow() {
    let Some(db) = TestDb::new().await else { return };
    common::user_flow(&*db.auth).await;
    db.drop().await;
}

#[tokio::test]
async fn metadata_flow() {
    let Some(db) = TestDb::new().await else { return };
    common::metadata_flow(&*db.auth).await;
    db.drop().await;
}

#[tokio::test]
async fn cleanup_flow() {
    let Some(db) = TestDb::new().await else { return };
    common::cleanup_flow(&*db.auth).await;
    db.drop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_wrong_guesses_are_capped() {
    let Some(db) = TestDb::new().await else { return };
    common::concurrent_wrong_guesses_are_capped(db.auth.clone()).await;
    db.drop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_correct_codes_are_single_use() {
    let Some(db) = TestDb::new().await else { return };
    common::concurrent_correct_codes_are_single_use(db.auth.clone()).await;
    db.drop().await;
}

#[cfg(feature = "axum-integration")]
#[tokio::test]
async fn delivery_flow() {
    let Some(db) = TestDb::new().await else { return };
    common::delivery_flow(db.auth.pool.clone()).await;
    db.drop().await;
}

#[cfg(feature = "axum-integration")]
#[tokio::test]
async fn axum_flow() {
    let Some(db) = TestDb::new().await else { return };
    common::axum_flow(db.auth.clone()).await;
    db.drop().await;
}
