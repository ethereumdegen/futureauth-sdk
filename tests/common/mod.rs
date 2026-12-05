//! Flow tests shared by every backend. Each `tests/<backend>.rs` binary
//! implements [`TestBackend`] and runs these against a fresh database.
#![allow(dead_code)]

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use futureauth::{Backend, FutureAuth, FutureAuthConfig, FutureAuthError};
use serde_json::json;
use sqlx::Pool;

const MINUTE: Duration = Duration::from_secs(60);
/// `futureauth`'s per-code attempt limit (private there).
const MAX_ATTEMPTS: i64 = 4;

/// Raw-SQL helpers the public API deliberately doesn't expose.
pub trait TestBackend: Backend {
    fn attempts(pool: &Pool<Self>, identifier: &str) -> impl Future<Output = Option<i32>>;
    fn insert_unverified_user(pool: &Pool<Self>, id: &str, email: Option<&str>, phone: Option<&str>) -> impl Future<Output = ()>;
    /// Install a trigger that logs every `UPDATE` of `verification.attempts` into `attempt_log`.
    fn log_attempt_updates(pool: &Pool<Self>) -> impl Future<Output = ()>;
    /// Rows in `attempt_log`: how many guesses were counted (one per evaluated guess).
    fn attempt_updates(pool: &Pool<Self>) -> impl Future<Output = i64>;
}

pub fn auth<DB: Backend>(pool: Pool<DB>) -> Arc<FutureAuth<DB>> {
    auth_with_api(pool, "http://127.0.0.1:9".into())
}

pub fn auth_with_api<DB: Backend>(pool: Pool<DB>, api_url: String) -> Arc<FutureAuth<DB>> {
    FutureAuth::new(
        pool,
        FutureAuthConfig {
            api_url,
            secret_key: "vx_sec_test".into(),
            project_name: "Test Project".into(),
            ..Default::default()
        },
    )
}

/// Let `now` move strictly past an expiry set with a zero TTL.
async fn tick() {
    tokio::time::sleep(Duration::from_millis(20)).await;
}

pub async fn ensure_tables_twice<DB: Backend>(fa: &FutureAuth<DB>) {
    futureauth::ensure_tables(&fa.pool).await.unwrap();
    futureauth::ensure_tables(&fa.pool).await.unwrap();
    fa.ensure_tables().await.unwrap();
    // Tables are usable afterwards.
    let user = futureauth::db::user::find_or_create_by_email(&fa.pool, "twice@example.com").await.unwrap();
    fa.ensure_tables().await.unwrap();
    assert_eq!(fa.get_user(&user.id).await.unwrap().unwrap().id, user.id);
}

pub async fn otp_flow<DB: TestBackend>(fa: &FutureAuth<DB>) {
    let email = "otp@example.com";

    // Unknown identifier.
    assert!(matches!(fa.verify_otp(email, "123456", None, None).await, Err(FutureAuthError::InvalidOtp)));

    // Wrong code increments attempts; the right code still works below the limit.
    fa.store_otp(email, "123456", MINUTE).await.unwrap();
    assert_eq!(DB::attempts(&fa.pool, email).await, Some(0));
    for expected in 1..=3 {
        assert!(matches!(fa.verify_otp(email, "000000", None, None).await, Err(FutureAuthError::InvalidOtp)));
        assert_eq!(DB::attempts(&fa.pool, email).await, Some(expected));
    }
    let (user, session) = fa
        .verify_otp(email, "123456", Some("10.0.0.1"), Some("test-agent"))
        .await
        .unwrap();
    assert_eq!(user.email.as_deref(), Some(email));
    assert!(user.email_verified);
    assert!(!user.phone_number_verified);
    assert_eq!(user.metadata, json!({}));
    assert!(!session.token.is_empty());
    assert_eq!(session.user_id, user.id);
    assert_eq!(session.ip_address.as_deref(), Some("10.0.0.1"));
    assert_eq!(session.user_agent.as_deref(), Some("test-agent"));
    let (found_user, found_session) = fa.get_session(&session.token).await.unwrap().unwrap();
    assert_eq!(found_user.id, user.id);
    assert_eq!(found_session.id, session.id);

    // Single use: the code is gone after a successful verification.
    assert_eq!(DB::attempts(&fa.pool, email).await, None);
    assert!(matches!(fa.verify_otp(email, "123456", None, None).await, Err(FutureAuthError::InvalidOtp)));

    // Signing in again finds the same user.
    fa.store_otp(email, "654321", MINUTE).await.unwrap();
    let (again, _) = fa.verify_otp(email, "654321", None, None).await.unwrap();
    assert_eq!(again.id, user.id);

    // Max attempts: the 4th wrong guess deletes the code.
    fa.store_otp(email, "111111", MINUTE).await.unwrap();
    for _ in 0..3 {
        assert!(matches!(fa.verify_otp(email, "999999", None, None).await, Err(FutureAuthError::InvalidOtp)));
    }
    assert!(matches!(fa.verify_otp(email, "999999", None, None).await, Err(FutureAuthError::OtpMaxAttempts)));
    assert_eq!(DB::attempts(&fa.pool, email).await, None);
    assert!(matches!(fa.verify_otp(email, "111111", None, None).await, Err(FutureAuthError::InvalidOtp)));

    // A new code replaces the previous one (and resets attempts).
    fa.store_otp(email, "222222", MINUTE).await.unwrap();
    assert!(matches!(fa.verify_otp(email, "000000", None, None).await, Err(FutureAuthError::InvalidOtp)));
    fa.store_otp(email, "333333", MINUTE).await.unwrap();
    assert_eq!(DB::attempts(&fa.pool, email).await, Some(0));
    assert!(matches!(fa.verify_otp(email, "222222", None, None).await, Err(FutureAuthError::InvalidOtp)));
    fa.verify_otp(email, "333333", None, None).await.unwrap();

    // Expiry: an expired code is rejected and deleted.
    fa.store_otp(email, "444444", Duration::ZERO).await.unwrap();
    tick().await;
    assert!(matches!(fa.verify_otp(email, "444444", None, None).await, Err(FutureAuthError::OtpExpired)));
    assert_eq!(DB::attempts(&fa.pool, email).await, None);
    assert!(matches!(fa.verify_otp(email, "444444", None, None).await, Err(FutureAuthError::InvalidOtp)));

    // Phone identifiers create phone users.
    let phone = "+15550000001";
    fa.store_otp(phone, "555555", MINUTE).await.unwrap();
    let (phone_user, _) = fa.verify_otp(phone, "555555", None, None).await.unwrap();
    assert_eq!(phone_user.phone_number.as_deref(), Some(phone));
    assert!(phone_user.phone_number_verified);
    assert!(phone_user.email.is_none());
    assert_ne!(phone_user.id, user.id);
}

pub async fn magic_link_flow<DB: TestBackend>(fa: &FutureAuth<DB>) {
    let email = "magic@example.com";

    assert!(matches!(fa.verify_magic_link("nope", None, None).await, Err(FutureAuthError::InvalidMagicLink)));

    fa.store_magic_link(email, "token-1", MINUTE).await.unwrap();
    // A pending OTP for the same identifier is independent of the magic link.
    fa.store_otp(email, "123456", MINUTE).await.unwrap();
    let (user, session) = fa.verify_magic_link("token-1", Some("10.0.0.2"), None).await.unwrap();
    assert_eq!(user.email.as_deref(), Some(email));
    assert!(user.email_verified);
    assert_eq!(session.ip_address.as_deref(), Some("10.0.0.2"));
    assert_eq!(fa.get_session(&session.token).await.unwrap().unwrap().0.id, user.id);

    // Single use.
    assert!(matches!(fa.verify_magic_link("token-1", None, None).await, Err(FutureAuthError::InvalidMagicLink)));
    // The OTP survived and resolves to the same user.
    assert_eq!(fa.verify_otp(email, "123456", None, None).await.unwrap().0.id, user.id);

    // A new link replaces the previous one.
    fa.store_magic_link(email, "token-2", MINUTE).await.unwrap();
    fa.store_magic_link(email, "token-3", MINUTE).await.unwrap();
    assert!(matches!(fa.verify_magic_link("token-2", None, None).await, Err(FutureAuthError::InvalidMagicLink)));
    fa.verify_magic_link("token-3", None, None).await.unwrap();

    // Expiry.
    fa.store_magic_link(email, "token-4", Duration::ZERO).await.unwrap();
    tick().await;
    assert!(matches!(fa.verify_magic_link("token-4", None, None).await, Err(FutureAuthError::MagicLinkExpired)));
    assert!(matches!(fa.verify_magic_link("token-4", None, None).await, Err(FutureAuthError::InvalidMagicLink)));
}

/// Run `n` concurrent calls of `f` on separate tasks; results in spawn order.
async fn concurrently<DB, T, F, Fut>(fa: &Arc<FutureAuth<DB>>, n: usize, f: F) -> Vec<T>
where
    DB: Backend,
    T: Send + 'static,
    F: Fn(Arc<FutureAuth<DB>>) -> Fut,
    Fut: Future<Output = T> + Send + 'static,
{
    let tasks: Vec<_> = (0..n).map(|_| tokio::spawn(f(fa.clone()))).collect();
    let mut results = Vec::with_capacity(n);
    for task in tasks {
        results.push(task.await.unwrap());
    }
    results
}

/// 20 parallel wrong guesses: only `MAX_ATTEMPTS` are evaluated, then the code is gone.
pub async fn concurrent_wrong_guesses_are_capped<DB: TestBackend>(fa: Arc<FutureAuth<DB>>) {
    let email = "race@example.com";
    DB::log_attempt_updates(&fa.pool).await;
    fa.store_otp(email, "123456", MINUTE).await.unwrap();

    let results = concurrently(&fa, 20, |fa| async move { fa.verify_otp(email, "000000", None, None).await.map(|_| ()) }).await;
    for result in &results {
        assert!(
            matches!(result, Err(FutureAuthError::InvalidOtp | FutureAuthError::OtpMaxAttempts)),
            "{result:?}"
        );
    }
    assert_eq!(DB::attempt_updates(&fa.pool).await, MAX_ATTEMPTS);
    assert_eq!(DB::attempts(&fa.pool, email).await, None);
    // The limit is spent: even the right code is refused now.
    assert!(fa.verify_otp(email, "123456", None, None).await.is_err());
}

/// Parallel submissions of the right OTP / magic link: exactly one signs in.
pub async fn concurrent_correct_codes_are_single_use<DB: TestBackend>(fa: Arc<FutureAuth<DB>>) {
    let email = "once@example.com";
    fa.store_otp(email, "123456", MINUTE).await.unwrap();
    let otp = concurrently(&fa, 10, |fa| async move { fa.verify_otp(email, "123456", None, None).await.map(|_| ()) }).await;
    assert_eq!(otp.iter().filter(|r| r.is_ok()).count(), 1, "{otp:?}");

    fa.store_magic_link(email, "link-token", MINUTE).await.unwrap();
    let link = concurrently(&fa, 10, |fa| async move { fa.verify_magic_link("link-token", None, None).await.map(|_| ()) }).await;
    assert_eq!(link.iter().filter(|r| r.is_ok()).count(), 1, "{link:?}");
    assert!(link
        .iter()
        .all(|r| matches!(r, Ok(()) | Err(FutureAuthError::InvalidMagicLink))));
}

pub async fn session_flow<DB: TestBackend>(fa: &FutureAuth<DB>) {
    use futureauth::db::session;

    let user = futureauth::db::user::find_or_create_by_email(&fa.pool, "session@example.com").await.unwrap();
    let other = futureauth::db::user::find_or_create_by_email(&fa.pool, "other@example.com").await.unwrap();

    let s1 = session::create(&fa.pool, &user.id, MINUTE, Some("1.2.3.4"), Some("ua")).await.unwrap();
    assert!(!s1.token.is_empty());
    assert_eq!(s1.token_hash, futureauth::hashing::hash_secret(&s1.token));
    assert!(s1.expires_at > chrono::Utc::now());

    let (u, s) = fa.get_session(&s1.token).await.unwrap().unwrap();
    assert_eq!(u.id, user.id);
    assert_eq!(s.id, s1.id);
    assert_eq!(s.ip_address.as_deref(), Some("1.2.3.4"));
    assert_eq!(s.user_agent.as_deref(), Some("ua"));
    assert!(s.token.is_empty(), "the plaintext token is never read back");
    assert!(fa.get_session("not-a-token").await.unwrap().is_none());

    // Revoke one.
    fa.revoke_session(&s1.token).await.unwrap();
    assert!(fa.get_session(&s1.token).await.unwrap().is_none());

    // Revoke all for one user only.
    let s2 = session::create(&fa.pool, &user.id, MINUTE, None, None).await.unwrap();
    let s3 = session::create(&fa.pool, &user.id, MINUTE, None, None).await.unwrap();
    let theirs = session::create(&fa.pool, &other.id, MINUTE, None, None).await.unwrap();
    fa.revoke_all_sessions(&user.id).await.unwrap();
    assert!(fa.get_session(&s2.token).await.unwrap().is_none());
    assert!(fa.get_session(&s3.token).await.unwrap().is_none());
    assert!(fa.get_session(&theirs.token).await.unwrap().is_some());

    // Expiry.
    let expired = session::create(&fa.pool, &user.id, Duration::ZERO, None, None).await.unwrap();
    tick().await;
    assert!(fa.get_session(&expired.token).await.unwrap().is_none());
}

pub async fn user_flow<DB: TestBackend>(fa: &FutureAuth<DB>) {
    use futureauth::db::user;

    let a = user::find_or_create_by_email(&fa.pool, "user@example.com").await.unwrap();
    assert!(a.email_verified);
    assert_eq!(a.name, "");
    assert_eq!(user::find_or_create_by_email(&fa.pool, "user@example.com").await.unwrap().id, a.id);
    assert_eq!(fa.get_user_by_email("user@example.com").await.unwrap().unwrap().id, a.id);
    assert!(fa.get_user_by_email("missing@example.com").await.unwrap().is_none());

    let p = user::find_or_create_by_phone(&fa.pool, "+15550000002").await.unwrap();
    assert!(p.phone_number_verified);
    assert_eq!(user::find_or_create_by_phone(&fa.pool, "+15550000002").await.unwrap().id, p.id);
    assert_eq!(fa.get_user_by_phone("+15550000002").await.unwrap().unwrap().id, p.id);
    assert!(fa.get_user("missing").await.unwrap().is_none());

    // Existing unverified users are marked verified rather than duplicated.
    DB::insert_unverified_user(&fa.pool, "pre-email", Some("pre@example.com"), None).await;
    assert!(!fa.get_user("pre-email").await.unwrap().unwrap().email_verified);
    let pre = user::find_or_create_by_email(&fa.pool, "pre@example.com").await.unwrap();
    assert_eq!(pre.id, "pre-email");
    assert!(pre.email_verified);

    DB::insert_unverified_user(&fa.pool, "pre-phone", None, Some("+15550000003")).await;
    let pre = user::find_or_create_by_phone(&fa.pool, "+15550000003").await.unwrap();
    assert_eq!(pre.id, "pre-phone");
    assert!(pre.phone_number_verified);

    let renamed = fa.update_user_name(&a.id, "Ada").await.unwrap();
    assert_eq!(renamed.name, "Ada");
    assert_eq!(fa.get_user(&a.id).await.unwrap().unwrap().name, "Ada");
    assert!(matches!(fa.update_user_name("missing", "x").await, Err(FutureAuthError::UserNotFound)));
}

pub async fn metadata_flow<DB: Backend>(fa: &FutureAuth<DB>) {
    let u = futureauth::db::user::find_or_create_by_email(&fa.pool, "meta@example.com").await.unwrap();
    assert_eq!(u.metadata, json!({}));

    let set = fa.set_user_metadata(&u.id, json!({"a": 1, "b": {"x": 1}})).await.unwrap();
    assert_eq!(set.metadata, json!({"a": 1, "b": {"x": 1}}));

    // Shallow merge, right side wins, nulls are stored (Postgres `||`).
    let merged = fa.merge_user_metadata(&u.id, json!({"b": {"y": 2}, "c": null})).await.unwrap();
    assert_eq!(merged.metadata, json!({"a": 1, "b": {"y": 2}, "c": null}));
    assert_eq!(fa.get_user(&u.id).await.unwrap().unwrap().metadata, merged.metadata);

    let merged = fa.merge_user_metadata(&u.id, json!({})).await.unwrap();
    assert_eq!(merged.metadata, json!({"a": 1, "b": {"y": 2}, "c": null}));

    // Non-object operands follow `jsonb ||` array semantics.
    fa.set_user_metadata(&u.id, json!({"a": 1})).await.unwrap();
    let merged = fa.merge_user_metadata(&u.id, json!([2])).await.unwrap();
    assert_eq!(merged.metadata, json!([{"a": 1}, 2]));
    let merged = fa.merge_user_metadata(&u.id, json!({"x": 1})).await.unwrap();
    assert_eq!(merged.metadata, json!([{"a": 1}, 2, {"x": 1}]));

    // Replace entirely.
    let set = fa.set_user_metadata(&u.id, json!({"role": "admin"})).await.unwrap();
    assert_eq!(set.metadata, json!({"role": "admin"}));

    assert!(matches!(fa.set_user_metadata("missing", json!({})).await, Err(FutureAuthError::UserNotFound)));
    assert!(matches!(fa.merge_user_metadata("missing", json!({"a": 1})).await, Err(FutureAuthError::UserNotFound)));
}

pub async fn cleanup_flow<DB: Backend>(fa: &FutureAuth<DB>) {
    use futureauth::db::session;

    let user = futureauth::db::user::find_or_create_by_email(&fa.pool, "cleanup@example.com").await.unwrap();
    let live = session::create(&fa.pool, &user.id, MINUTE, None, None).await.unwrap();
    session::create(&fa.pool, &user.id, Duration::ZERO, None, None).await.unwrap();
    fa.store_otp("expired-1@example.com", "111111", Duration::ZERO).await.unwrap();
    fa.store_magic_link("expired-2@example.com", "expired-token", Duration::ZERO).await.unwrap();
    fa.store_otp("live@example.com", "222222", MINUTE).await.unwrap();
    tick().await;

    assert_eq!(fa.cleanup_expired().await.unwrap(), (1, 2));
    assert_eq!(fa.cleanup_expired().await.unwrap(), (0, 0));
    assert!(fa.get_session(&live.token).await.unwrap().is_some());
    fa.verify_otp("live@example.com", "222222", None, None).await.unwrap();
}

#[cfg(feature = "axum-integration")]
/// A stand-in for the FutureAuth delivery API: records each request.
pub async fn stub_delivery_api(status: axum::http::StatusCode) -> (String, tokio::sync::mpsc::UnboundedReceiver<serde_json::Value>) {
    use axum::{http::HeaderMap, routing::post, Json, Router};

    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let app = Router::new().route(
        "/api/v1/otp/send",
        post(move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
            let tx = tx.clone();
            async move {
                let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
                tx.send(json!({ "authorization": auth, "body": body })).unwrap();
                (status, "stub")
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, rx)
}

#[cfg(feature = "axum-integration")]
pub async fn delivery_flow<DB: Backend>(pool: Pool<DB>) {
    use axum::http::StatusCode;
    use futureauth::OtpChannel;

    let (url, mut sent) = stub_delivery_api(StatusCode::OK).await;
    let fa = auth_with_api(pool.clone(), url);

    fa.send_otp(OtpChannel::Email, "send@example.com").await.unwrap();
    let req = sent.recv().await.unwrap();
    assert_eq!(req["authorization"], "Bearer vx_sec_test");
    assert_eq!(req["body"]["channel"], "email");
    assert_eq!(req["body"]["destination"], "send@example.com");
    assert_eq!(req["body"]["project_name"], "Test Project");
    let code = req["body"]["code"].as_str().unwrap().to_owned();
    assert_eq!(code.len(), 6);
    let (user, _) = fa.verify_otp("send@example.com", &code, None, None).await.unwrap();
    assert_eq!(user.email.as_deref(), Some("send@example.com"));

    fa.send_otp(OtpChannel::Sms, "+15550000004").await.unwrap();
    let req = sent.recv().await.unwrap();
    assert_eq!(req["body"]["channel"], "sms");
    let code = req["body"]["code"].as_str().unwrap().to_owned();
    fa.verify_otp("+15550000004", &code, None, None).await.unwrap();

    fa.send_magic_link("link@example.com").await.unwrap();
    let req = sent.recv().await.unwrap();
    assert_eq!(req["body"]["channel"], "magic_link");
    let token = req["body"]["code"].as_str().unwrap().to_owned();
    let (user, _) = fa.verify_magic_link(&token, None, None).await.unwrap();
    assert_eq!(user.email.as_deref(), Some("link@example.com"));

    // Delivery failures surface as errors.
    let (url, _sent) = stub_delivery_api(StatusCode::BAD_GATEWAY).await;
    let failing = auth_with_api(pool, url);
    assert!(matches!(
        failing.send_otp(OtpChannel::Email, "send@example.com").await,
        Err(FutureAuthError::OtpDeliveryFailed(_))
    ));
    assert!(matches!(
        failing.send_magic_link("link@example.com").await,
        Err(FutureAuthError::MagicLinkDeliveryFailed(_))
    ));
}

#[cfg(feature = "axum-integration")]
/// App state as a downstream app would write it.
pub struct AppState<DB: Backend> {
    pub auth: Arc<FutureAuth<DB>>,
}

#[cfg(feature = "axum-integration")]
impl<DB: Backend> Clone for AppState<DB> {
    fn clone(&self) -> Self {
        Self { auth: self.auth.clone() }
    }
}

#[cfg(feature = "axum-integration")]
impl<DB: Backend> AsRef<Arc<FutureAuth<DB>>> for AppState<DB> {
    fn as_ref(&self) -> &Arc<FutureAuth<DB>> {
        &self.auth
    }
}

#[cfg(feature = "axum-integration")]
async fn whoami<DB: Backend>(session: futureauth::axum::AuthSession<DB>) -> String {
    session.user.id
}

#[cfg(feature = "axum-integration")]
pub async fn axum_flow<DB: Backend>(fa: Arc<FutureAuth<DB>>) {
    use axum::body::{to_bytes, Body};
    use axum::http::{header, Request, StatusCode};
    use axum::routing::get;
    use tower::ServiceExt;

    let app = axum::Router::new()
        .route("/me", get(whoami::<DB>))
        .merge(futureauth::axum::auth_router(fa.clone()))
        .with_state(AppState { auth: fa.clone() });

    let send = |req: Request<Body>| {
        let app = app.clone();
        async move {
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let cookie = resp
                .headers()
                .get(header::SET_COOKIE)
                .map(|v| v.to_str().unwrap().to_owned());
            let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            (status, cookie, String::from_utf8(body.to_vec()).unwrap())
        }
    };
    let get_with = |path: &str, cookie: &str| {
        Request::get(path).header(header::COOKIE, cookie).body(Body::empty()).unwrap()
    };

    assert_eq!(send(Request::get("/me").body(Body::empty()).unwrap()).await.0, StatusCode::UNAUTHORIZED);

    fa.store_otp("axum@example.com", "123456", MINUTE).await.unwrap();
    let verify = |code: &str| {
        Request::post("/api/auth/verify-otp")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "email": "axum@example.com", "code": code }).to_string()))
            .unwrap()
    };
    assert_eq!(send(verify("000000")).await.0, StatusCode::BAD_REQUEST);
    let (status, cookie, body) = send(verify("123456")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let cookie = cookie.unwrap();
    let pair = cookie.split(';').next().unwrap().to_owned();
    assert!(pair.starts_with("futureauth_session="));
    let user = fa.get_user_by_email("axum@example.com").await.unwrap().unwrap();

    let (status, _, body) = send(get_with("/me", &pair)).await;
    assert_eq!((status, body), (StatusCode::OK, user.id.clone()));
    let (status, _, body) = send(get_with("/api/auth/session", &pair)).await;
    assert_eq!(status, StatusCode::OK);
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["user"]["id"], json!(user.id));

    let sign_out = Request::post("/api/auth/sign-out").header(header::COOKIE, &pair).body(Body::empty()).unwrap();
    assert_eq!(send(sign_out).await.0, StatusCode::OK);
    assert_eq!(send(get_with("/me", &pair)).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(send(get_with("/api/auth/session", &pair)).await.0, StatusCode::UNAUTHORIZED);

    fa.store_magic_link("axum@example.com", "magic-token", MINUTE).await.unwrap();
    let verify_link = Request::post("/api/auth/verify-magic-link")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "token": "magic-token" }).to_string()))
        .unwrap();
    let (status, cookie, _) = send(verify_link).await;
    assert_eq!(status, StatusCode::OK);
    let pair = cookie.unwrap().split(';').next().unwrap().to_owned();
    assert_eq!(send(get_with("/me", &pair)).await.2, user.id);
}
