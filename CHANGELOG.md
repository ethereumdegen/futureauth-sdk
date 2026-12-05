# Changelog

## 0.6.0

### Added

- SQLite storage backend behind the new `sqlite` feature. `FutureAuth::new(sqlite_pool, config)`
  returns an `Arc<FutureAuth<Sqlite>>`; the axum router and `AuthSession<Sqlite>` extractor work
  with it. SQLite-only apps can build without the Postgres driver:
  `default-features = false, features = ["sqlite", "axum-integration"]`.
- `futureauth::sqlite_migration_sql()`, the SQLite schema.
- `futureauth::Backend` (sealed trait), with `futureauth::Postgres` / `futureauth::Sqlite` re-exported.
- README and this changelog.

### Changed

- New `postgres` feature, on by default. Builds with `default-features = false` must now enable
  `postgres` or `sqlite`.
- `FutureAuth` is now `FutureAuth<DB = Postgres>`; `pool`/`pool()` are `Pool<DB>` (still `PgPool`
  for Postgres). `ensure_tables` and the `db::*` functions are generic over the pool's backend.
- `AuthSession` is now `AuthSession<DB = Postgres>` and has a private marker field, so it can no
  longer be built with a struct literal or destructured without `..`.
- `auth_router` accepts an `Arc<FutureAuth<_>>` of either backend and no longer requires the app
  state to implement `AsRef<Arc<FutureAuth>>` (the router carries its own state).

Postgres SQL and behaviour are unchanged; Postgres code compiles unchanged once the dependency is
bumped to `0.6`.

## 0.5.1

- rustls-only `reqwest`.
