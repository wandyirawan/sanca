//! `GET /userinfo`: profil pemilik token dalam bentuk OIDC standar.
//!
//! Hanya butuh login (tanpa permission): isinya data milik pemegang token
//! sendiri. Route ini melengkapi id_token — client yang butuh nama dan email
//! mengambilnya di sini, bukan dari klaim access token.

use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};

use crate::auth::extractor::AuthUser;
use crate::db::users;
use crate::domain::sso;
use crate::error::AppError;
use crate::state::AppState;

/// Router userinfo. Dipasang di root, tanpa permission khusus.
pub fn router() -> Router<AppState> {
    Router::new().route("/userinfo", get(userinfo))
}

/// Klaim profil standar: `sub` stabil, sisanya tampilan.
async fn userinfo(
    state: axum::extract::State<AppState>,
    caller: AuthUser,
) -> Result<Json<Value>, AppError> {
    let id = sso::caller_id(&caller)?;

    let user = users::detail(&state.pool, id)
        .await?
        .ok_or(AppError::NotFound)?;

    Ok(Json(json!({
        "sub": user.id.to_string(),
        "email": user.email,
        "name": user.display_name,
    })))
}
