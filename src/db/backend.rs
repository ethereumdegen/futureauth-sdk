//! Storage backend abstraction.
//!
//! Each supported database implements a crate-private set of storage queries.
//! The flows built on top of them (OTP verification, attempt counting, session
//! token generation, ...) live once in [`crate::db`] and are shared by every
//! backend.

/// A database FutureAuth can store its users, sessions and verification codes in.
///
/// Implemented for `sqlx::Postgres` (feature `postgres`, on by default) and
/// `sqlx::Sqlite` (feature `sqlite`). The trait is sealed: its query methods are
/// internal and it cannot be implemented outside this crate.
pub trait Backend: private::Queries {}

#[cfg(feature = "postgres")]
impl Backend for sqlx::Postgres {}

#[cfg(feature = "sqlite")]
impl Backend for sqlx::Sqlite {}

pub(crate) mod private {
    use std::future::Future;

    use chrono::{DateTime, Utc};
    use sqlx::Pool;

    use crate::error::Result;
    use crate::models::{Session, User, Verification};

    /// What a verification row is for. Stored in the `kind` column.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum VerificationKind {
        Otp,
        MagicLink,
    }

    /// Per-backend SQL. Every method maps to the statement(s) of one storage
    /// operation; flow logic stays in the generic `db::*` modules.
    pub trait Queries: sqlx::Database {
        fn ensure_tables(pool: &Pool<Self>) -> impl Future<Output = Result<()>> + Send;

        // ── user ────────────────────────────────────────────────────────────
        fn find_user_by_id(pool: &Pool<Self>, id: &str) -> impl Future<Output = Result<Option<User>>> + Send;
        fn find_user_by_email(pool: &Pool<Self>, email: &str) -> impl Future<Output = Result<Option<User>>> + Send;
        fn find_user_by_phone(pool: &Pool<Self>, phone: &str) -> impl Future<Output = Result<Option<User>>> + Send;
        /// Find the user with this email, marking it verified, or create a verified one.
        fn find_or_create_user_by_email(pool: &Pool<Self>, email: &str) -> impl Future<Output = Result<User>> + Send;
        /// Find the user with this phone number, marking it verified, or create a verified one.
        fn find_or_create_user_by_phone(pool: &Pool<Self>, phone: &str) -> impl Future<Output = Result<User>> + Send;
        fn update_user_name(pool: &Pool<Self>, user_id: &str, name: &str) -> impl Future<Output = Result<Option<User>>> + Send;
        fn set_user_metadata(
            pool: &Pool<Self>,
            user_id: &str,
            metadata: serde_json::Value,
        ) -> impl Future<Output = Result<Option<User>>> + Send;
        /// Shallow merge with Postgres `jsonb || jsonb` semantics.
        fn merge_user_metadata(
            pool: &Pool<Self>,
            user_id: &str,
            patch: serde_json::Value,
        ) -> impl Future<Output = Result<Option<User>>> + Send;

        // ── session ─────────────────────────────────────────────────────────
        fn insert_session(
            pool: &Pool<Self>,
            id: &str,
            user_id: &str,
            token_hash: &str,
            expires_at: DateTime<Utc>,
            ip_address: Option<&str>,
            user_agent: Option<&str>,
        ) -> impl Future<Output = Result<Session>> + Send;
        /// The session with this token hash, if it has not expired.
        fn find_live_session(pool: &Pool<Self>, token_hash: &str) -> impl Future<Output = Result<Option<Session>>> + Send;
        fn delete_session(pool: &Pool<Self>, token_hash: &str) -> impl Future<Output = Result<()>> + Send;
        fn delete_user_sessions(pool: &Pool<Self>, user_id: &str) -> impl Future<Output = Result<()>> + Send;
        fn delete_expired_sessions(pool: &Pool<Self>) -> impl Future<Output = Result<u64>> + Send;

        // ── verification ────────────────────────────────────────────────────
        fn delete_verifications(
            pool: &Pool<Self>,
            identifier: &str,
            kind: VerificationKind,
        ) -> impl Future<Output = Result<()>> + Send;
        fn insert_verification(
            pool: &Pool<Self>,
            id: &str,
            identifier: &str,
            code_hash: &str,
            expires_at: DateTime<Utc>,
            kind: VerificationKind,
        ) -> impl Future<Output = Result<Verification>> + Send;
        fn find_otp(pool: &Pool<Self>, identifier: &str) -> impl Future<Output = Result<Option<Verification>>> + Send;
        fn find_magic_link(pool: &Pool<Self>, code_hash: &str) -> impl Future<Output = Result<Option<Verification>>> + Send;
        /// Delete the row; `true` if this call deleted it (so a caller can consume it exactly once).
        fn delete_verification(pool: &Pool<Self>, id: &str) -> impl Future<Output = Result<bool>> + Send;
        /// Atomically add one attempt to the row if it has fewer than `max` attempts. Returns the new
        /// count, or `None` when the row is gone or already at `max`.
        fn claim_verification_attempt(pool: &Pool<Self>, id: &str, max: i32) -> impl Future<Output = Result<Option<i32>>> + Send;
        fn delete_expired_verifications(pool: &Pool<Self>) -> impl Future<Output = Result<u64>> + Send;
    }
}
