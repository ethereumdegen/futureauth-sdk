use sqlx::Pool;

use super::Backend;
use crate::error::Result;
use crate::models::User;

pub async fn find_by_id<DB: Backend>(pool: &Pool<DB>, id: &str) -> Result<Option<User>> {
    DB::find_user_by_id(pool, id).await
}

pub async fn find_by_email<DB: Backend>(pool: &Pool<DB>, email: &str) -> Result<Option<User>> {
    DB::find_user_by_email(pool, email).await
}

pub async fn find_by_phone<DB: Backend>(pool: &Pool<DB>, phone: &str) -> Result<Option<User>> {
    DB::find_user_by_phone(pool, phone).await
}

/// Find the user with this email (marking the email verified) or create one.
pub async fn find_or_create_by_email<DB: Backend>(pool: &Pool<DB>, email: &str) -> Result<User> {
    DB::find_or_create_user_by_email(pool, email).await
}

/// Find the user with this phone number (marking it verified) or create one.
pub async fn find_or_create_by_phone<DB: Backend>(pool: &Pool<DB>, phone: &str) -> Result<User> {
    DB::find_or_create_user_by_phone(pool, phone).await
}

pub async fn update_name<DB: Backend>(pool: &Pool<DB>, user_id: &str, name: &str) -> Result<User> {
    DB::update_user_name(pool, user_id, name)
        .await?
        .ok_or(crate::FutureAuthError::UserNotFound)
}

/// Replace the user's metadata entirely.
pub async fn set_metadata<DB: Backend>(
    pool: &Pool<DB>,
    user_id: &str,
    metadata: serde_json::Value,
) -> Result<User> {
    DB::set_user_metadata(pool, user_id, metadata)
        .await?
        .ok_or(crate::FutureAuthError::UserNotFound)
}

/// Shallow-merge `patch` into the user's metadata with Postgres `jsonb || jsonb`
/// semantics on every backend: for two objects, keys in `patch` override existing
/// keys and a `null` value is stored (not treated as a deletion).
pub async fn merge_metadata<DB: Backend>(
    pool: &Pool<DB>,
    user_id: &str,
    patch: serde_json::Value,
) -> Result<User> {
    DB::merge_user_metadata(pool, user_id, patch)
        .await?
        .ok_or(crate::FutureAuthError::UserNotFound)
}
