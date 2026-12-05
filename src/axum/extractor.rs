use std::marker::PhantomData;
use std::sync::Arc;

use ::axum::{
    extract::FromRequestParts,
    http::{StatusCode, request::Parts},
};

use crate::models::{Session, User};
use crate::{Backend, FutureAuth};

/// Axum extractor that validates the session cookie and provides the authenticated user.
///
/// Your state must implement `AsRef<Arc<FutureAuth<DB>>>`. `DB` defaults to
/// `Postgres`; SQLite apps use `AuthSession<Sqlite>`.
///
/// Usage:
/// ```rust,ignore
/// async fn my_handler(auth: AuthSession) -> impl IntoResponse {
///     Json(json!({ "user_id": auth.user.id }))
/// }
///
/// // SQLite (state implements `AsRef<Arc<FutureAuth<Sqlite>>>`):
/// async fn my_sqlite_handler(auth: AuthSession<Sqlite>) -> impl IntoResponse {
///     Json(json!({ "user_id": auth.user.id }))
/// }
/// ```
#[cfg(feature = "postgres")]
pub struct AuthSession<DB: Backend = sqlx::Postgres> {
    pub user: User,
    pub session: Session,
    _backend: PhantomData<fn() -> DB>,
}

/// Axum extractor that validates the session cookie and provides the authenticated user.
///
/// Your state must implement `AsRef<Arc<FutureAuth<Sqlite>>>`; extract it as
/// `AuthSession<Sqlite>`.
///
/// Usage:
/// ```rust,ignore
/// async fn my_handler(auth: AuthSession<Sqlite>) -> impl IntoResponse {
///     Json(json!({ "user_id": auth.user.id }))
/// }
/// ```
#[cfg(not(feature = "postgres"))]
pub struct AuthSession<DB: Backend> {
    pub user: User,
    pub session: Session,
    _backend: PhantomData<fn() -> DB>,
}

impl<S, DB> FromRequestParts<S> for AuthSession<DB>
where
    DB: Backend,
    S: Send + Sync + AsRef<Arc<FutureAuth<DB>>>,
{
    type Rejection = StatusCode;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let futureauth: &Arc<FutureAuth<DB>> = state.as_ref();

        let cookie_header = parts
            .headers
            .get("cookie")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");

        let cookie_name = &futureauth.config.cookie_name;
        let token = cookie_header
            .split(';')
            .filter_map(|c| {
                let c = c.trim();
                c.strip_prefix(&format!("{cookie_name}="))
            })
            .next()
            .ok_or(StatusCode::UNAUTHORIZED)?;

        let (user, session) = futureauth
            .get_session(token)
            .await
            .map_err(|e| {
                tracing::error!("Session lookup failed: {e}");
                StatusCode::INTERNAL_SERVER_ERROR
            })?
            .ok_or(StatusCode::UNAUTHORIZED)?;

        Ok(AuthSession {
            user,
            session,
            _backend: PhantomData,
        })
    }
}
