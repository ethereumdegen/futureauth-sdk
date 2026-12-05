# futureauth

OTP and magic-link authentication for Rust services. Users, sessions and verification
codes live in **your** database (Postgres or SQLite); the hosted
[FutureAuth](https://future-auth.com) API only delivers the codes (email / SMS / magic link).

- OTP codes, magic-link tokens and session tokens are stored as SHA-256 hashes.
- Four wrong OTP guesses invalidate a code; codes and links are single-use.
- Optional [axum](https://github.com/tokio-rs/axum) router and `AuthSession` extractor.

## Postgres (default)

```toml
[dependencies]
futureauth = { version = "0.6", features = ["axum-integration"] }
```

```rust,ignore
use std::sync::Arc;
use futureauth::{FutureAuth, FutureAuthConfig};

let pool = sqlx::PgPool::connect(&database_url).await?;
let auth: Arc<FutureAuth> = FutureAuth::new(pool, FutureAuthConfig {
    secret_key: std::env::var("FUTUREAUTH_SECRET_KEY")?,
    project_name: "My App".into(),
    ..Default::default()
});
auth.ensure_tables().await?; // idempotent; or use futureauth::migration_sql() in your migrations
```

## SQLite

Enable the `sqlite` feature. A SQLite-only app should turn off default features so the
Postgres driver is not compiled:

```toml
[dependencies]
futureauth = { version = "0.6", default-features = false, features = ["sqlite", "axum-integration"] }
sqlx = { version = "0.8", features = ["runtime-tokio", "sqlite"] }
```

The backend is inferred from the pool. Name the type `FutureAuth<Sqlite>` (and
`AuthSession<Sqlite>` for the extractor):

```rust,ignore
use std::sync::Arc;
use axum::{routing::get, Router};
use futureauth::{axum::AuthSession, FutureAuth, FutureAuthConfig, Sqlite};

#[derive(Clone)]
struct AppState {
    auth: Arc<FutureAuth<Sqlite>>,
}

impl AsRef<Arc<FutureAuth<Sqlite>>> for AppState {
    fn as_ref(&self) -> &Arc<FutureAuth<Sqlite>> {
        &self.auth
    }
}

async fn me(session: AuthSession<Sqlite>) -> String {
    session.user.id
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pool = sqlx::SqlitePool::connect("sqlite://app.db?mode=rwc").await?;
    let auth = FutureAuth::new(pool, FutureAuthConfig {
        secret_key: std::env::var("FUTUREAUTH_SECRET_KEY")?,
        project_name: "My App".into(),
        ..Default::default()
    });
    auth.ensure_tables().await?; // idempotent: CREATE TABLE / INDEX IF NOT EXISTS

    let app = Router::new()
        .route("/me", get(me))
        .merge(futureauth::axum::auth_router(auth.clone()))
        .with_state(AppState { auth });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

This program is [`examples/sqlite.rs`](examples/sqlite.rs):
`cargo run --example sqlite --no-default-features --features sqlite,axum-integration`.

Schema and behaviour notes:

- `futureauth::ensure_tables(&pool)` works with either pool; `futureauth::sqlite_migration_sql()`
  returns the SQLite schema if you manage migrations yourself (`migration_sql()` is the Postgres one).
- Same tables, columns, uniqueness constraints and indexes as Postgres. Booleans are `BOOLEAN`
  (`0`/`1`), `metadata` is JSON text, timestamps are RFC 3339 text that decodes into
  `chrono::DateTime<Utc>`.
- `merge_user_metadata` has Postgres `jsonb ||` semantics on both backends: shallow merge,
  right side wins, a `null` value is stored rather than deleting the key.
- `session.user_id` has `ON DELETE CASCADE`; sqlx enables `PRAGMA foreign_keys` by default.
- Needs SQLite 3.38+ (`RETURNING`, built-in JSON functions); sqlx's bundled SQLite is newer.

Both features may be enabled together; `FutureAuth` without a type parameter is then still
the Postgres client.

## Axum integration

`futureauth::axum::auth_router(auth)` mounts:

- `POST /api/auth/send-otp` `{ "email" | "phone" }`
- `POST /api/auth/verify-otp` `{ "email" | "phone", "code" }` (sets the session cookie)
- `POST /api/auth/send-magic-link` `{ "email" }`
- `POST /api/auth/verify-magic-link` `{ "token" }` (sets the session cookie)
- `GET  /api/auth/session`
- `POST /api/auth/sign-out`

`AuthSession` (`AuthSession<Sqlite>` on SQLite) extracts the signed-in user from the
session cookie; your state must implement `AsRef<Arc<FutureAuth<_>>>`.

## Testing

```sh
cargo test --all-features
# Postgres flow tests too (each test creates and drops its own database):
FUTUREAUTH_TEST_POSTGRES_URL='postgres:///postgres?host=/tmp' cargo test --all-features
```
