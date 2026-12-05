//! Storage layer. The functions in [`user`], [`session`] and [`verification`] work
//! with any [`Backend`] pool (`&PgPool` or `&SqlitePool`).

mod backend;
#[cfg(feature = "postgres")]
mod postgres;
#[cfg(feature = "sqlite")]
mod sqlite;

pub mod migrations;
pub mod user;
pub mod session;
pub mod verification;

pub use backend::Backend;
