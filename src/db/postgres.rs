//! Postgres storage. The SQL here is FutureAuth's original Postgres SQL, unchanged.

use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres};

use super::backend::private::{Queries, VerificationKind};
use crate::error::Result;
use crate::models::{Session, User, Verification};

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS "user" (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE,
    phone_number TEXT UNIQUE,
    name TEXT NOT NULL DEFAULT '',
    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    phone_number_verified BOOLEAN NOT NULL DEFAULT FALSE,
    metadata JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Backfill: add metadata column if table already exists (idempotent)
DO $$ BEGIN
    ALTER TABLE "user" ADD COLUMN metadata JSONB NOT NULL DEFAULT '{}';
EXCEPTION WHEN duplicate_column THEN NULL;
END $$;

CREATE TABLE IF NOT EXISTS session (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    ip_address TEXT,
    user_agent TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Backfill: add token_hash column on existing deployments and drop the legacy
-- plaintext `token` column. Existing rows cannot be hashed retroactively (we
-- don't have the plaintext), so we simply truncate the table — users will need
-- to sign in again on their next request. This is a one-time security upgrade.
DO $$ BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'session' AND column_name = 'token'
    ) THEN
        TRUNCATE TABLE session;
        ALTER TABLE session ADD COLUMN IF NOT EXISTS token_hash TEXT NOT NULL UNIQUE;
        ALTER TABLE session DROP COLUMN token;
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS verification (
    id TEXT PRIMARY KEY,
    identifier TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Backfill: add attempts column if table already exists (idempotent)
DO $$ BEGIN
    ALTER TABLE verification ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;
EXCEPTION WHEN duplicate_column THEN NULL;
END $$;

-- Backfill: add code_hash column and drop the legacy plaintext `code` column.
-- Same reasoning as sessions — pending OTP/magic-link codes get wiped, users
-- just request a new one.
DO $$ BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'verification' AND column_name = 'code'
    ) THEN
        TRUNCATE TABLE verification;
        ALTER TABLE verification ADD COLUMN IF NOT EXISTS code_hash TEXT NOT NULL;
        ALTER TABLE verification DROP COLUMN code;
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_session_token_hash ON session(token_hash);
CREATE INDEX IF NOT EXISTS idx_session_user ON session(user_id);
CREATE INDEX IF NOT EXISTS idx_user_email ON "user"(email);
CREATE INDEX IF NOT EXISTS idx_user_phone ON "user"(phone_number);
CREATE INDEX IF NOT EXISTS idx_verification_identifier ON verification(identifier);

-- Drop legacy plaintext-token index if it still exists
DROP INDEX IF EXISTS idx_session_token;
DROP INDEX IF EXISTS idx_verification_code;

-- Backfill: add kind column for magic link support (idempotent)
DO $$ BEGIN
    ALTER TABLE verification ADD COLUMN kind TEXT NOT NULL DEFAULT 'otp';
EXCEPTION WHEN duplicate_column THEN NULL;
END $$;

CREATE INDEX IF NOT EXISTS idx_verification_code_hash ON verification(code_hash);
"#;

impl Queries for Postgres {
    async fn ensure_tables(pool: &PgPool) -> Result<()> {
        sqlx::raw_sql(SCHEMA).execute(pool).await?;
        Ok(())
    }

    // ── user ────────────────────────────────────────────────────────────────

    async fn find_user_by_id(pool: &PgPool, id: &str) -> Result<Option<User>> {
        let user = sqlx::query_as::<_, User>(r#"SELECT * FROM "user" WHERE id = $1"#)
            .bind(id)
            .fetch_optional(pool)
            .await?;
        Ok(user)
    }

    async fn find_user_by_email(pool: &PgPool, email: &str) -> Result<Option<User>> {
        let user = sqlx::query_as::<_, User>(r#"SELECT * FROM "user" WHERE email = $1"#)
            .bind(email)
            .fetch_optional(pool)
            .await?;
        Ok(user)
    }

    async fn find_user_by_phone(pool: &PgPool, phone: &str) -> Result<Option<User>> {
        let user = sqlx::query_as::<_, User>(r#"SELECT * FROM "user" WHERE phone_number = $1"#)
            .bind(phone)
            .fetch_optional(pool)
            .await?;
        Ok(user)
    }

    async fn find_or_create_user_by_email(pool: &PgPool, email: &str) -> Result<User> {
        if let Some(user) = Self::find_user_by_email(pool, email).await? {
            if !user.email_verified {
                sqlx::query(r#"UPDATE "user" SET email_verified = TRUE, updated_at = NOW() WHERE id = $1"#)
                    .bind(&user.id)
                    .execute(pool)
                    .await?;
            }
            return Self::find_user_by_id(pool, &user.id).await.map(|u| u.unwrap());
        }

        let id = nanoid::nanoid!();
        let user = sqlx::query_as::<_, User>(
            r#"INSERT INTO "user" (id, email, name, email_verified)
           VALUES ($1, $2, '', TRUE)
           RETURNING *"#,
        )
        .bind(&id)
        .bind(email)
        .fetch_one(pool)
        .await?;
        Ok(user)
    }

    async fn find_or_create_user_by_phone(pool: &PgPool, phone: &str) -> Result<User> {
        if let Some(user) = Self::find_user_by_phone(pool, phone).await? {
            if !user.phone_number_verified {
                sqlx::query(r#"UPDATE "user" SET phone_number_verified = TRUE, updated_at = NOW() WHERE id = $1"#)
                    .bind(&user.id)
                    .execute(pool)
                    .await?;
            }
            return Self::find_user_by_id(pool, &user.id).await.map(|u| u.unwrap());
        }

        let id = nanoid::nanoid!();
        let user = sqlx::query_as::<_, User>(
            r#"INSERT INTO "user" (id, phone_number, name, phone_number_verified)
           VALUES ($1, $2, '', TRUE)
           RETURNING *"#,
        )
        .bind(&id)
        .bind(phone)
        .fetch_one(pool)
        .await?;
        Ok(user)
    }

    async fn update_user_name(pool: &PgPool, user_id: &str, name: &str) -> Result<Option<User>> {
        let user = sqlx::query_as::<_, User>(
            r#"UPDATE "user" SET name = $2, updated_at = NOW() WHERE id = $1 RETURNING *"#,
        )
        .bind(user_id)
        .bind(name)
        .fetch_optional(pool)
        .await?;
        Ok(user)
    }

    async fn set_user_metadata(pool: &PgPool, user_id: &str, metadata: serde_json::Value) -> Result<Option<User>> {
        let user = sqlx::query_as::<_, User>(
            r#"UPDATE "user" SET metadata = $2, updated_at = NOW() WHERE id = $1 RETURNING *"#,
        )
        .bind(user_id)
        .bind(metadata)
        .fetch_optional(pool)
        .await?;
        Ok(user)
    }

    async fn merge_user_metadata(pool: &PgPool, user_id: &str, patch: serde_json::Value) -> Result<Option<User>> {
        let user = sqlx::query_as::<_, User>(
            r#"UPDATE "user" SET metadata = metadata || $2, updated_at = NOW() WHERE id = $1 RETURNING *"#,
        )
        .bind(user_id)
        .bind(patch)
        .fetch_optional(pool)
        .await?;
        Ok(user)
    }

    // ── session ─────────────────────────────────────────────────────────────

    async fn insert_session(
        pool: &PgPool,
        id: &str,
        user_id: &str,
        token_hash: &str,
        expires_at: DateTime<Utc>,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<Session> {
        let session = sqlx::query_as::<_, Session>(
            "INSERT INTO session (id, user_id, token_hash, expires_at, ip_address, user_agent)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING *",
        )
        .bind(id)
        .bind(user_id)
        .bind(token_hash)
        .bind(expires_at)
        .bind(ip_address)
        .bind(user_agent)
        .fetch_one(pool)
        .await?;
        Ok(session)
    }

    async fn find_live_session(pool: &PgPool, token_hash: &str) -> Result<Option<Session>> {
        let row = sqlx::query_as::<_, Session>(
            "SELECT * FROM session WHERE token_hash = $1 AND expires_at > NOW()",
        )
        .bind(token_hash)
        .fetch_optional(pool)
        .await?;
        Ok(row)
    }

    async fn delete_session(pool: &PgPool, token_hash: &str) -> Result<()> {
        sqlx::query("DELETE FROM session WHERE token_hash = $1")
            .bind(token_hash)
            .execute(pool)
            .await?;
        Ok(())
    }

    async fn delete_user_sessions(pool: &PgPool, user_id: &str) -> Result<()> {
        sqlx::query("DELETE FROM session WHERE user_id = $1")
            .bind(user_id)
            .execute(pool)
            .await?;
        Ok(())
    }

    async fn delete_expired_sessions(pool: &PgPool) -> Result<u64> {
        let result = sqlx::query("DELETE FROM session WHERE expires_at <= NOW()")
            .execute(pool)
            .await?;
        Ok(result.rows_affected())
    }

    // ── verification ────────────────────────────────────────────────────────

    async fn delete_verifications(pool: &PgPool, identifier: &str, kind: VerificationKind) -> Result<()> {
        let sql = match kind {
            VerificationKind::Otp => "DELETE FROM verification WHERE identifier = $1 AND kind = 'otp'",
            VerificationKind::MagicLink => {
                "DELETE FROM verification WHERE identifier = $1 AND kind = 'magic_link'"
            }
        };
        sqlx::query(sql).bind(identifier).execute(pool).await?;
        Ok(())
    }

    async fn insert_verification(
        pool: &PgPool,
        id: &str,
        identifier: &str,
        code_hash: &str,
        expires_at: DateTime<Utc>,
        kind: VerificationKind,
    ) -> Result<Verification> {
        let sql = match kind {
            VerificationKind::Otp => {
                "INSERT INTO verification (id, identifier, code_hash, expires_at, kind)
         VALUES ($1, $2, $3, $4, 'otp')
         RETURNING *"
            }
            VerificationKind::MagicLink => {
                "INSERT INTO verification (id, identifier, code_hash, expires_at, kind)
         VALUES ($1, $2, $3, $4, 'magic_link')
         RETURNING *"
            }
        };
        let v = sqlx::query_as::<_, Verification>(sql)
            .bind(id)
            .bind(identifier)
            .bind(code_hash)
            .bind(expires_at)
            .fetch_one(pool)
            .await?;
        Ok(v)
    }

    async fn find_otp(pool: &PgPool, identifier: &str) -> Result<Option<Verification>> {
        let row = sqlx::query_as::<_, Verification>(
            "SELECT * FROM verification WHERE identifier = $1 AND kind = 'otp'",
        )
        .bind(identifier)
        .fetch_optional(pool)
        .await?;
        Ok(row)
    }

    async fn find_magic_link(pool: &PgPool, code_hash: &str) -> Result<Option<Verification>> {
        let row = sqlx::query_as::<_, Verification>(
            "SELECT * FROM verification WHERE code_hash = $1 AND kind = 'magic_link'",
        )
        .bind(code_hash)
        .fetch_optional(pool)
        .await?;
        Ok(row)
    }

    async fn delete_verification(pool: &PgPool, id: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM verification WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn claim_verification_attempt(pool: &PgPool, id: &str, max: i32) -> Result<Option<i32>> {
        let attempts = sqlx::query_scalar(
            "UPDATE verification SET attempts = attempts + 1 WHERE id = $1 AND attempts < $2 RETURNING attempts",
        )
        .bind(id)
        .bind(max)
        .fetch_optional(pool)
        .await?;
        Ok(attempts)
    }

    async fn delete_expired_verifications(pool: &PgPool) -> Result<u64> {
        let result = sqlx::query("DELETE FROM verification WHERE expires_at <= NOW()")
            .execute(pool)
            .await?;
        Ok(result.rows_affected())
    }
}
