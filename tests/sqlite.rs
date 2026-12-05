//! SQLite flow tests: every test runs against its own in-memory database.
#![cfg(feature = "sqlite")]

mod common;

use std::path::PathBuf;
use std::sync::Arc;

use common::TestBackend;
use futureauth::{FutureAuth, Sqlite};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;

impl TestBackend for Sqlite {
    async fn attempts(pool: &SqlitePool, identifier: &str) -> Option<i32> {
        sqlx::query_scalar("SELECT attempts FROM verification WHERE identifier = $1 AND kind = 'otp'")
            .bind(identifier)
            .fetch_optional(pool)
            .await
            .unwrap()
    }

    async fn insert_unverified_user(pool: &SqlitePool, id: &str, email: Option<&str>, phone: Option<&str>) {
        sqlx::query(r#"INSERT INTO "user" (id, email, phone_number) VALUES ($1, $2, $3)"#)
            .bind(id)
            .bind(email)
            .bind(phone)
            .execute(pool)
            .await
            .unwrap();
    }

    async fn log_attempt_updates(pool: &SqlitePool) {
        sqlx::raw_sql(
            "CREATE TABLE attempt_log (attempts INTEGER NOT NULL);
             CREATE TRIGGER log_attempt AFTER UPDATE OF attempts ON verification
             BEGIN INSERT INTO attempt_log VALUES (NEW.attempts); END;",
        )
        .execute(pool)
        .await
        .unwrap();
    }

    async fn attempt_updates(pool: &SqlitePool) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM attempt_log").fetch_one(pool).await.unwrap()
    }
}

/// A fresh in-memory database with the FutureAuth schema.
async fn memory_auth() -> Arc<FutureAuth<Sqlite>> {
    // One connection: every `sqlite::memory:` connection is its own database.
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let fa = common::auth(pool);
    fa.ensure_tables().await.unwrap();
    fa
}

/// A file-backed database shared by several connections, removed on drop.
struct TempDb(PathBuf);

impl TempDb {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("futureauth-test-{}.db", nanoid::nanoid!(12))))
    }

    async fn pool(&self, connections: u32) -> SqlitePool {
        SqlitePoolOptions::new()
            .max_connections(connections)
            .connect_with(SqliteConnectOptions::new().filename(&self.0).create_if_missing(true))
            .await
            .unwrap()
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        for suffix in ["", "-journal", "-wal", "-shm"] {
            let mut path = self.0.clone().into_os_string();
            path.push(suffix);
            let _ = std::fs::remove_file(path);
        }
    }
}

#[tokio::test]
async fn ensure_tables_is_idempotent() {
    common::ensure_tables_twice(&*memory_auth().await).await;
}

#[tokio::test]
async fn migration_sql_creates_the_schema() {
    let pool = SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
    sqlx::raw_sql(futureauth::sqlite_migration_sql()).execute(&pool).await.unwrap();
    sqlx::raw_sql(futureauth::sqlite_migration_sql()).execute(&pool).await.unwrap();
    futureauth::ensure_tables(&pool).await.unwrap();
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(tables, ["session", "user", "verification"]);
    let indexes: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND name LIKE 'idx_%' ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        indexes,
        [
            "idx_session_token_hash",
            "idx_session_user",
            "idx_user_email",
            "idx_user_phone",
            "idx_verification_code_hash",
            "idx_verification_identifier",
        ]
    );
}

#[tokio::test]
async fn otp_flow() {
    common::otp_flow(&*memory_auth().await).await;
}

#[tokio::test]
async fn magic_link_flow() {
    common::magic_link_flow(&*memory_auth().await).await;
}

#[tokio::test]
async fn session_flow() {
    common::session_flow(&*memory_auth().await).await;
}

#[tokio::test]
async fn user_flow() {
    common::user_flow(&*memory_auth().await).await;
}

#[tokio::test]
async fn metadata_flow() {
    common::metadata_flow(&*memory_auth().await).await;
}

#[tokio::test]
async fn cleanup_flow() {
    common::cleanup_flow(&*memory_auth().await).await;
}

#[cfg(feature = "axum-integration")]
#[tokio::test]
async fn delivery_flow() {
    common::delivery_flow(memory_auth().await.pool.clone()).await;
}

#[cfg(feature = "axum-integration")]
#[tokio::test]
async fn axum_flow() {
    common::axum_flow(memory_auth().await).await;
}

#[tokio::test]
async fn users_session_cascade_on_delete() {
    let fa = memory_auth().await;
    let user = futureauth::db::user::find_or_create_by_email(&fa.pool, "cascade@example.com").await.unwrap();
    let session = futureauth::db::session::create(&fa.pool, &user.id, std::time::Duration::from_secs(60), None, None)
        .await
        .unwrap();
    sqlx::query(r#"DELETE FROM "user" WHERE id = $1"#).bind(&user.id).execute(&fa.pool).await.unwrap();
    assert!(fa.get_session(&session.token).await.unwrap().is_none());
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM session").fetch_one(&fa.pool).await.unwrap();
    assert_eq!(left, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_find_or_create_converges_on_one_user() {
    let db = TempDb::new();
    let pool = db.pool(8).await;
    futureauth::ensure_tables(&pool).await.unwrap();

    let tasks: Vec<_> = (0..16)
        .map(|i| {
            let pool = pool.clone();
            tokio::spawn(async move {
                if i % 2 == 0 {
                    futureauth::db::user::find_or_create_by_email(&pool, "race@example.com").await.unwrap().id
                } else {
                    futureauth::db::user::find_or_create_by_phone(&pool, "+15550009999").await.unwrap().id
                }
            })
        })
        .collect();
    let mut email_ids = Vec::new();
    let mut phone_ids = Vec::new();
    for (i, task) in tasks.into_iter().enumerate() {
        let id = task.await.unwrap();
        if i % 2 == 0 { email_ids.push(id) } else { phone_ids.push(id) }
    }
    email_ids.dedup();
    phone_ids.dedup();
    assert_eq!(email_ids.len(), 1);
    assert_eq!(phone_ids.len(), 1);
    let users: i64 = sqlx::query_scalar(r#"SELECT COUNT(*) FROM "user""#).fetch_one(&pool).await.unwrap();
    assert_eq!(users, 2);
    pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_metadata_merges_do_not_lose_updates() {
    let db = TempDb::new();
    let pool = db.pool(8).await;
    let fa = common::auth(pool.clone());
    fa.ensure_tables().await.unwrap();
    let user = futureauth::db::user::find_or_create_by_email(&pool, "merge@example.com").await.unwrap();

    let tasks: Vec<_> = (0..20)
        .map(|i| {
            let fa = fa.clone();
            let id = user.id.clone();
            tokio::spawn(async move {
                fa.merge_user_metadata(&id, serde_json::json!({ format!("k{i}"): i })).await.unwrap();
            })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
    let metadata = fa.get_user(&user.id).await.unwrap().unwrap().metadata;
    let object = metadata.as_object().unwrap();
    assert_eq!(object.len(), 20);
    for i in 0..20 {
        assert_eq!(object[&format!("k{i}")], i);
    }
    pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_wrong_guesses_are_capped() {
    let db = TempDb::new();
    let pool = db.pool(8).await;
    let fa = common::auth(pool.clone());
    fa.ensure_tables().await.unwrap();
    common::concurrent_wrong_guesses_are_capped(fa).await;
    pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_correct_codes_are_single_use() {
    let db = TempDb::new();
    let pool = db.pool(8).await;
    let fa = common::auth(pool.clone());
    fa.ensure_tables().await.unwrap();
    common::concurrent_correct_codes_are_single_use(fa).await;
    pool.close().await;
}

#[tokio::test]
async fn timestamps_round_trip_through_chrono() {
    let fa = memory_auth().await;
    let before = chrono::Utc::now();
    let user = futureauth::db::user::find_or_create_by_email(&fa.pool, "time@example.com").await.unwrap();
    let session = futureauth::db::session::create(&fa.pool, &user.id, std::time::Duration::from_secs(3600), None, None)
        .await
        .unwrap();
    let after = chrono::Utc::now();
    assert!(before <= user.created_at && user.created_at <= after);
    let expected = before + chrono::Duration::seconds(3600);
    assert!(session.expires_at >= expected && session.expires_at <= after + chrono::Duration::seconds(3600));
    let (_, read_back) = fa.get_session(&session.token).await.unwrap().unwrap();
    assert_eq!(read_back.expires_at, session.expires_at);
    assert_eq!(read_back.created_at, session.created_at);

    // Rows inserted by hand with the schema defaults decode too.
    sqlx::query(r#"INSERT INTO "user" (id, email) VALUES ('manual', 'manual@example.com')"#)
        .execute(&fa.pool)
        .await
        .unwrap();
    let manual = fa.get_user("manual").await.unwrap().unwrap();
    assert!(manual.created_at >= before - chrono::Duration::seconds(1));
    assert_eq!(manual.metadata, serde_json::json!({}));
    assert!(!manual.email_verified);
}
