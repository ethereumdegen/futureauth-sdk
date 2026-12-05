//! Minimal SQLite app (the README example):
//! `cargo run --example sqlite --no-default-features --features sqlite,axum-integration`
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
