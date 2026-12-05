use chrono::Utc;
use sqlx::Pool;
use std::time::Duration;

use super::Backend;
use crate::error::Result;
use crate::hashing;
use crate::models::{Session, User};

pub async fn create<DB: Backend>(
    pool: &Pool<DB>,
    user_id: &str,
    ttl: Duration,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> Result<Session> {
    let id = nanoid::nanoid!();
    let token = format!("{}.{}", nanoid::nanoid!(32), nanoid::nanoid!(16));
    let token_hash = hashing::hash_secret(&token);
    let expires_at = Utc::now() + chrono::Duration::seconds(ttl.as_secs() as i64);

    let mut session =
        DB::insert_session(pool, &id, user_id, &token_hash, expires_at, ip_address, user_agent).await?;

    // Return the plaintext token to the caller so they can set it as a cookie.
    // It is never persisted in cleartext.
    session.token = token;
    Ok(session)
}

pub async fn find_by_token<DB: Backend>(pool: &Pool<DB>, token: &str) -> Result<Option<(User, Session)>> {
    let token_hash = hashing::hash_secret(token);

    let session = match DB::find_live_session(pool, &token_hash).await? {
        Some(s) => s,
        None => return Ok(None),
    };

    match DB::find_user_by_id(pool, &session.user_id).await? {
        Some(u) => Ok(Some((u, session))),
        None => Ok(None),
    }
}

pub async fn revoke<DB: Backend>(pool: &Pool<DB>, token: &str) -> Result<()> {
    let token_hash = hashing::hash_secret(token);
    DB::delete_session(pool, &token_hash).await
}

pub async fn revoke_all_for_user<DB: Backend>(pool: &Pool<DB>, user_id: &str) -> Result<()> {
    DB::delete_user_sessions(pool, user_id).await
}

pub async fn cleanup_expired<DB: Backend>(pool: &Pool<DB>) -> Result<u64> {
    DB::delete_expired_sessions(pool).await
}
