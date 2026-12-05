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

/// Maximum number of verification attempts per code; the code is invalidated once they are used up.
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

    // Claim an attempt atomically *before* comparing, so concurrent guesses can't all
    // read the same count: at most MAX_ATTEMPTS comparisons ever run per code.
    let Some(attempts) = DB::claim_verification_attempt(pool, &v.id, MAX_ATTEMPTS).await? else {
        // Attempts used up (or the code was consumed meanwhile). Make sure it is gone.
        DB::delete_verification(pool, &v.id).await?;
        return Err(FutureAuthError::OtpMaxAttempts);
    };

    let provided_hash = hashing::hash_secret(code);
    if !hashing::constant_time_eq(v.code_hash.as_bytes(), provided_hash.as_bytes()) {
        if attempts >= MAX_ATTEMPTS {
            // Too many failed attempts — invalidate the code entirely
            DB::delete_verification(pool, &v.id).await?;
            return Err(FutureAuthError::OtpMaxAttempts);
        }
        return Err(FutureAuthError::InvalidOtp);
    }

    // Correct code — consume it. Only the request that deletes the row succeeds (single use).
    if !DB::delete_verification(pool, &v.id).await? {
        return Err(FutureAuthError::InvalidOtp);
    }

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

    // Consume the token: only the request that deletes the row succeeds (single use).
    if !DB::delete_verification(pool, &v.id).await? {
        return Err(FutureAuthError::InvalidMagicLink);
    }

    Ok(v.identifier)
}

pub async fn cleanup_expired<DB: Backend>(pool: &Pool<DB>) -> Result<u64> {
    DB::delete_expired_verifications(pool).await
}
