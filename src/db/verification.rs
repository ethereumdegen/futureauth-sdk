use chrono::Utc;
use sqlx::Pool;
use std::time::Duration;

use super::backend::private::VerificationKind;
use super::Backend;
use crate::error::{FutureAuthError, Result};
use crate::hashing;
use crate::models::Verification;

async fn replace<DB: Backend>(
    pool: &Pool<DB>,
    identifier: &str,
    secret: &str,
    ttl: Duration,
    kind: VerificationKind,
) -> Result<Verification> {
    // Delete any existing codes of this kind for this identifier
    DB::delete_verifications(pool, identifier, kind).await?;

    let id = nanoid::nanoid!();
    let code_hash = hashing::hash_secret(secret);
    let expires_at = Utc::now() + chrono::Duration::seconds(ttl.as_secs() as i64);

    DB::insert_verification(pool, &id, identifier, &code_hash, expires_at, kind).await
}

/// Store an OTP code (hashed) for `identifier`, replacing any previous OTP.
pub async fn create<DB: Backend>(
    pool: &Pool<DB>,
    identifier: &str,
    code: &str,
    ttl: Duration,
) -> Result<Verification> {
    replace(pool, identifier, code, ttl, VerificationKind::Otp).await
}

/// Maximum number of failed verification attempts before the code is invalidated.
const MAX_ATTEMPTS: i32 = 4;

pub async fn verify<DB: Backend>(pool: &Pool<DB>, identifier: &str, code: &str) -> Result<()> {
    // Look up the verification record by identifier (not code) so we can track attempts
    let v = DB::find_otp(pool, identifier)
        .await?
        .ok_or(FutureAuthError::InvalidOtp)?;

    if v.expires_at < Utc::now() {
        DB::delete_verification(pool, &v.id).await?;
        return Err(FutureAuthError::OtpExpired);
    }

    let provided_hash = hashing::hash_secret(code);
    if !hashing::constant_time_eq(v.code_hash.as_bytes(), provided_hash.as_bytes()) {
        let new_attempts = v.attempts + 1;
        if new_attempts >= MAX_ATTEMPTS {
            // Too many failed attempts — invalidate the code entirely
            DB::delete_verification(pool, &v.id).await?;
            return Err(FutureAuthError::OtpMaxAttempts);
        }
        // Increment attempt counter
        DB::set_verification_attempts(pool, &v.id, new_attempts).await?;
        return Err(FutureAuthError::InvalidOtp);
    }

    // Correct code — delete it (single-use)
    DB::delete_verification(pool, &v.id).await?;

    Ok(())
}

/// Store a magic-link token (hashed) for `identifier`, replacing any previous link.
pub async fn create_magic_link<DB: Backend>(
    pool: &Pool<DB>,
    identifier: &str,
    token: &str,
    ttl: Duration,
) -> Result<Verification> {
    replace(pool, identifier, token, ttl, VerificationKind::MagicLink).await
}

/// Verify a magic link token. Returns the identifier (email) on success.
pub async fn verify_magic_link<DB: Backend>(pool: &Pool<DB>, token: &str) -> Result<String> {
    let token_hash = hashing::hash_secret(token);

    let v = DB::find_magic_link(pool, &token_hash)
        .await?
        .ok_or(FutureAuthError::InvalidMagicLink)?;

    if v.expires_at < Utc::now() {
        DB::delete_verification(pool, &v.id).await?;
        return Err(FutureAuthError::MagicLinkExpired);
    }

    // Delete the token (single-use)
    DB::delete_verification(pool, &v.id).await?;

    Ok(v.identifier)
}

pub async fn cleanup_expired<DB: Backend>(pool: &Pool<DB>) -> Result<u64> {
    DB::delete_expired_verifications(pool).await
}
