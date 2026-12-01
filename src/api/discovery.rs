//! Peta kemampuan server untuk verifier downstream.
//!
//! Hanya berisi endpoint yang benar-benar ada: `authorization_endpoint` untuk
//! flow browser (PKCE), `token_endpoint` untuk tiga grant yang didukung, dan
//! `jwks_uri` untuk verifikasi tanda tangan. Tidak mengklaim `userinfo` atau
//! grant lain yang belum diimplementasi, supaya klien tidak menebak.

use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};

use crate::state::AppState;

/// Router discovery. Dipasang di root, tanpa auth.
pub fn router() -> Router<AppState> {
    Router::new().route("/.well-known/openid-configuration", get(configuration))
}

/// Konfigurasi OpenID Provider dalam bentuk minimal yang jujur.
async fn configuration(axum::extract::State(state): axum::extract::State<AppState>) -> Json<Value> {
    let base = state.config.iam_public_url.trim_end_matches('/');

    Json(json!({
        "issuer": state.config.iam_public_url,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/api/oauth/token"),
        "jwks_uri": format!("{base}/.well-known/jwks.json"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }))
}
