//! SQLite storage.
//!
//! Mirrors the Postgres backend with these representation choices:
//! - booleans are `BOOLEAN` columns holding `0`/`1`;
//! - `metadata` is TEXT holding a JSON document (`CHECK (json_valid(metadata))`);
//! - timestamps are TEXT in RFC 3339 (what sqlx writes for `DateTime<Utc>`), so they
//!   decode into `chrono::DateTime<Utc>`;
//! - "now" is bound from Rust instead of `NOW()`, and expiry comparisons go through
//!   `julianday()` so they compare instants, not strings.

use chrono::{DateTime, Utc};
use sqlx::{Sqlite, SqlitePool};

use super::backend::private::{Queries, VerificationKind};
use crate::error::Result;
use crate::models::{Session, User, Verification};

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS "user" (
    id TEXT PRIMARY KEY NOT NULL,
    email TEXT UNIQUE,
    phone_number TEXT UNIQUE,
    name TEXT NOT NULL DEFAULT '',
    email_verified BOOLEAN NOT NULL DEFAULT 0,
    phone_number_verified BOOLEAN NOT NULL DEFAULT 0,
    metadata TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(metadata)),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS session (
    id TEXT PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    ip_address TEXT,
    user_agent TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS verification (
    id TEXT PRIMARY KEY NOT NULL,
    identifier TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    kind TEXT NOT NULL DEFAULT 'otp'
);

CREATE INDEX IF NOT EXISTS idx_session_token_hash ON session(token_hash);
CREATE INDEX IF NOT EXISTS idx_session_user ON session(user_id);
CREATE INDEX IF NOT EXISTS idx_user_email ON "user"(email);
CREATE INDEX IF NOT EXISTS idx_user_phone ON "user"(phone_number);
CREATE INDEX IF NOT EXISTS idx_verification_identifier ON verification(identifier);
CREATE INDEX IF NOT EXISTS idx_verification_code_hash ON verification(code_hash);
"#;

fn kind_str(kind: VerificationKind) -> &'static str {
    match kind {
        VerificationKind::Otp => "otp",
        VerificationKind::MagicLink => "magic_link",
    }
}

/// Postgres `jsonb || jsonb`: two objects merge shallowly with the right side
/// winning (a `null` value is stored, not treated as a deletion); two arrays
/// concatenate; any other combination wraps each non-array side in a
/// one-element array and concatenates.
fn jsonb_concat(left: serde_json::Value, right: serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match (left, right) {
        (Value::Object(mut l), Value::Object(r)) => {
            l.extend(r);
            Value::Object(l)
        }
        (l, r) => {
            let mut out = match l {
                Value::Array(a) => a,
                other => vec![other],
            };
            match r {
                Value::Array(a) => out.extend(a),
                other => out.push(other),
            }
            Value::Array(out)
        }
    }
}

impl Queries for Sqlite {
    async fn ensure_tables(pool: &SqlitePool) -> Result<()> {
        sqlx::raw_sql(SCHEMA).execute(pool).await?;
        Ok(())
    }

    // ── user ────────────────────────────────────────────────────────────────

    async fn find_user_by_id(pool: &SqlitePool, id: &str) -> Result<Option<User>> {
        let user = sqlx::query_as::<_, User>(r#"SELECT * FROM "user" WHERE id = $1"#)
            .bind(id)
            .fetch_optional(pool)
            .await?;
        Ok(user)
    }

    async fn find_user_by_email(pool: &SqlitePool, email: &str) -> Result<Option<User>> {
        let user = sqlx::query_as::<_, User>(r#"SELECT * FROM "user" WHERE email = $1"#)
            .bind(email)
            .fetch_optional(pool)
            .await?;
        Ok(user)
    }

    async fn find_user_by_phone(pool: &SqlitePool, phone: &str) -> Result<Option<User>> {
        let user = sqlx::query_as::<_, User>(r#"SELECT * FROM "user" WHERE phone_number = $1"#)
            .bind(phone)
            .fetch_optional(pool)
            .await?;
        Ok(user)
    }

    // Race-free find-or-create: concurrent first sign-ins all insert-or-ignore,
    // then converge on the single row the unique constraint allowed.
    async fn find_or_create_user_by_email(pool: &SqlitePool, email: &str) -> Result<User> {
        let now = Utc::now();
        sqlx::query(
            r#"INSERT INTO "user" (id, email, name, email_verified, created_at, updated_at)
               VALUES ($1, $2, '', 1, $3, $3)
               ON CONFLICT DO NOTHING"#,
        )
        .bind(nanoid::nanoid!())
        .bind(email)
        .bind(now)
        .execute(pool)
        .await?;
        sqlx::query(r#"UPDATE "user" SET email_verified = 1, updated_at = $2 WHERE email = $1 AND email_verified = 0"#)
            .bind(email)
            .bind(now)
            .execute(pool)
            .await?;
        Self::find_user_by_email(pool, email)
            .await?
            .ok_or(crate::FutureAuthError::UserNotFound)
    }

    async fn find_or_create_user_by_phone(pool: &SqlitePool, phone: &str) -> Result<User> {
        let now = Utc::now();
        sqlx::query(
            r#"INSERT INTO "user" (id, phone_number, name, phone_number_verified, created_at, updated_at)
               VALUES ($1, $2, '', 1, $3, $3)
               ON CONFLICT DO NOTHING"#,
        )
        .bind(nanoid::nanoid!())
        .bind(phone)
        .bind(now)
        .execute(pool)
        .await?;
        sqlx::query(
            r#"UPDATE "user" SET phone_number_verified = 1, updated_at = $2
               WHERE phone_number = $1 AND phone_number_verified = 0"#,
        )
        .bind(phone)
        .bind(now)
        .execute(pool)
        .await?;
        Self::find_user_by_phone(pool, phone)
            .await?
            .ok_or(crate::FutureAuthError::UserNotFound)
    }

    async fn update_user_name(pool: &SqlitePool, user_id: &str, name: &str) -> Result<Option<User>> {
        let user = sqlx::query_as::<_, User>(
            r#"UPDATE "user" SET name = $2, updated_at = $3 WHERE id = $1 RETURNING *"#,
        )
        .bind(user_id)
        .bind(name)
        .bind(Utc::now())
        .fetch_optional(pool)
        .await?;
        Ok(user)
    }

    async fn set_user_metadata(
        pool: &SqlitePool,
        user_id: &str,
        metadata: serde_json::Value,
    ) -> Result<Option<User>> {
        let user = sqlx::query_as::<_, User>(
            r#"UPDATE "user" SET metadata = $2, updated_at = $3 WHERE id = $1 RETURNING *"#,
        )
        .bind(user_id)
        .bind(metadata)
        .bind(Utc::now())
        .fetch_optional(pool)
        .await?;
        Ok(user)
    }

    // SQLite's `json_patch` is RFC 7396 (nulls delete keys, objects merge
    // recursively), not `jsonb ||`, so the merge happens in Rust. The first
    // statement is a write, which takes the database write lock up front: the
    // read-modify-write below cannot interleave with another writer.
    async fn merge_user_metadata(
        pool: &SqlitePool,
        user_id: &str,
        patch: serde_json::Value,
    ) -> Result<Option<User>> {
        let now = Utc::now();
        let mut tx = pool.begin().await?;
        let touched = sqlx::query(r#"UPDATE "user" SET updated_at = $2 WHERE id = $1"#)
            .bind(user_id)
            .bind(now)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if touched == 0 {
            return Ok(None);
        }
        let current: serde_json::Value = sqlx::query_scalar(r#"SELECT metadata FROM "user" WHERE id = $1"#)
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await?;
        let user = sqlx::query_as::<_, User>(r#"UPDATE "user" SET metadata = $2 WHERE id = $1 RETURNING *"#)
            .bind(user_id)
            .bind(jsonb_concat(current, patch))
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Some(user))
    }

    // ── session ─────────────────────────────────────────────────────────────

    async fn insert_session(
        pool: &SqlitePool,
        id: &str,
        user_id: &str,
        token_hash: &str,
        expires_at: DateTime<Utc>,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<Session> {
        let session = sqlx::query_as::<_, Session>(
            "INSERT INTO session (id, user_id, token_hash, expires_at, ip_address, user_agent, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             RETURNING *",
        )
        .bind(id)
        .bind(user_id)
        .bind(token_hash)
        .bind(expires_at)
        .bind(ip_address)
        .bind(user_agent)
        .bind(Utc::now())
        .fetch_one(pool)
        .await?;
        Ok(session)
    }

    async fn find_live_session(pool: &SqlitePool, token_hash: &str) -> Result<Option<Session>> {
        let row = sqlx::query_as::<_, Session>(
            "SELECT * FROM session WHERE token_hash = $1 AND julianday(expires_at) > julianday($2)",
        )
        .bind(token_hash)
        .bind(Utc::now())
        .fetch_optional(pool)
        .await?;
        Ok(row)
    }

    async fn delete_session(pool: &SqlitePool, token_hash: &str) -> Result<()> {
        sqlx::query("DELETE FROM session WHERE token_hash = $1")
            .bind(token_hash)
            .execute(pool)
            .await?;
        Ok(())
    }

    async fn delete_user_sessions(pool: &SqlitePool, user_id: &str) -> Result<()> {
        sqlx::query("DELETE FROM session WHERE user_id = $1")
            .bind(user_id)
            .execute(pool)
            .await?;
        Ok(())
    }

    async fn delete_expired_sessions(pool: &SqlitePool) -> Result<u64> {
        let result = sqlx::query("DELETE FROM session WHERE julianday(expires_at) <= julianday($1)")
            .bind(Utc::now())
            .execute(pool)
            .await?;
        Ok(result.rows_affected())
    }

    // ── verification ────────────────────────────────────────────────────────

    async fn delete_verifications(pool: &SqlitePool, identifier: &str, kind: VerificationKind) -> Result<()> {
        sqlx::query("DELETE FROM verification WHERE identifier = $1 AND kind = $2")
            .bind(identifier)
            .bind(kind_str(kind))
            .execute(pool)
            .await?;
        Ok(())
    }

    async fn insert_verification(
        pool: &SqlitePool,
        id: &str,
        identifier: &str,
        code_hash: &str,
        expires_at: DateTime<Utc>,
        kind: VerificationKind,
    ) -> Result<Verification> {
        let v = sqlx::query_as::<_, Verification>(
            "INSERT INTO verification (id, identifier, code_hash, expires_at, kind, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             RETURNING *",
        )
        .bind(id)
        .bind(identifier)
        .bind(code_hash)
        .bind(expires_at)
        .bind(kind_str(kind))
        .bind(Utc::now())
        .fetch_one(pool)
        .await?;
        Ok(v)
    }

    async fn find_otp(pool: &SqlitePool, identifier: &str) -> Result<Option<Verification>> {
        let row = sqlx::query_as::<_, Verification>(
            "SELECT * FROM verification WHERE identifier = $1 AND kind = 'otp'",
        )
        .bind(identifier)
        .fetch_optional(pool)
        .await?;
        Ok(row)
    }

    async fn find_magic_link(pool: &SqlitePool, code_hash: &str) -> Result<Option<Verification>> {
        let row = sqlx::query_as::<_, Verification>(
            "SELECT * FROM verification WHERE code_hash = $1 AND kind = 'magic_link'",
        )
        .bind(code_hash)
        .fetch_optional(pool)
        .await?;
        Ok(row)
    }

    async fn delete_verification(pool: &SqlitePool, id: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM verification WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn claim_verification_attempt(pool: &SqlitePool, id: &str, max: i32) -> Result<Option<i32>> {
        let attempts = sqlx::query_scalar(
            "UPDATE verification SET attempts = attempts + 1 WHERE id = $1 AND attempts < $2 RETURNING attempts",
        )
        .bind(id)
        .bind(max)
        .fetch_optional(pool)
        .await?;
        Ok(attempts)
    }

    async fn delete_expired_verifications(pool: &SqlitePool) -> Result<u64> {
        let result = sqlx::query("DELETE FROM verification WHERE julianday(expires_at) <= julianday($1)")
            .bind(Utc::now())
            .execute(pool)
            .await?;
        Ok(result.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use super::jsonb_concat;
    use serde_json::json;

    // Expected values are what Postgres returns for `a::jsonb || b::jsonb`.
    #[test]
    fn jsonb_concat_matches_postgres() {
        assert_eq!(
            jsonb_concat(json!({"a": 1, "b": {"x": 1}}), json!({"b": {"y": 2}, "c": null})),
            json!({"a": 1, "b": {"y": 2}, "c": null})
        );
        assert_eq!(jsonb_concat(json!([1, 2]), json!([3])), json!([1, 2, 3]));
        assert_eq!(jsonb_concat(json!({"a": 1}), json!([2])), json!([{"a": 1}, 2]));
        assert_eq!(jsonb_concat(json!({"a": 1}), json!(null)), json!([{"a": 1}, null]));
        assert_eq!(jsonb_concat(json!(1), json!("s")), json!([1, "s"]));
        assert_eq!(jsonb_concat(json!({}), json!({})), json!({}));
    }
}
