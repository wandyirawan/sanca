pub mod auth;
pub mod console;
pub mod discovery;
pub mod end_session;
pub mod health;
pub mod jwks;
pub mod me;
pub mod oauth_authorize;
pub mod openapi;
pub mod rbac;
pub mod token;
pub mod userinfo;
pub mod users;

use axum::Router;

use crate::state::AppState;

/// Router API JSON: kesehatan, JWKS publik, endpoint auth, dan RBAC minimal.
///
/// Route users, apps, dan audit menyusul di phase berikutnya. Setiap route di
/// sini wajib terdaftar di `crate::rbac::registry`; middleware enforcement
/// menolak dengan 500 kalau ada yang terlewat.
pub fn router() -> Router<AppState> {
    Router::new()
        .merge(health::router())
        .merge(discovery::router())
        .merge(end_session::router())
        .merge(userinfo::router())
        .merge(jwks::router())
        .merge(auth::router())
        .merge(me::router())
        .merge(token::router())
        .merge(oauth_authorize::router())
        .merge(rbac::router())
        .merge(users::router())
        .merge(openapi::router())
        .merge(console::router())
}
