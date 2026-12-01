//! `GET /oidc/end_session`: logout sentral OIDC (RP-Initiated Logout).
//!
//! Menghapus sesi SSO + mencabut semua sesi per-app user, membuang ketiga
//! cookie sesi, lalu redirect pulang. Tujuan redirect hanya dipakai kalau
//! terdaftar persis di salah satu app aktif; selain itu kembali ke login.
//!
//! Endpoint ini GET tanpa CSRF (standarnya OIDC begitu): yang dilindungi adalah
//! cookie HttpOnly yang tidak bisa dibaca situs lain, dan dampak terburuknya
//! hanyalah pengguna ter-logout — bukan aksi yang merugikan.

use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use serde::Deserialize;

use crate::db::apps;
use crate::domain::audit::{self, ActorType, Event};
use crate::domain::sso;
use crate::state::AppState;

/// Parameter OIDC logout. `client_id` diterima tetapi tidak wajib: validasi
/// hanya melihat URI yang terdaftar.
#[derive(Debug, Default, Deserialize)]
pub struct EndSessionQuery {
    #[serde(default)]
    pub post_logout_redirect_uri: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
}

/// Hapus cookie sesi di browser. Nilai statis, sama seperti console.
const CLEAR: &[&str] = &[
    "sanca_access=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax",
    "sanca_refresh=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax",
    "sanca_sso=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax",
];

/// Router end session. Publik seperti logout API: buktinya cookie SSO.
pub fn router() -> Router<AppState> {
    Router::new().route("/oidc/end_session", get(end_session))
}

async fn end_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<EndSessionQuery>,
) -> Response {
    let raw = cookie_value(headers.get(header::COOKIE), sso::SSO_COOKIE);

    let user_id = sso::end_session(&state, raw).await;
    if let Some(user_id) = user_id {
        let event = Event::new("core", "auth.logout", ActorType::User)
            .actor(Some(user_id))
            .request("GET", "/oidc/end_session", &headers)
            .status(303);
        audit::record(&state.pool, event);
    }

    // Tujuan pulang: URI terdaftar persis + state diteruskan apa adanya.
    let mut target = "/console/login".to_string();
    if let Some(uri) = query.post_logout_redirect_uri.as_deref()
        && apps::by_logout_uri(&state.pool, uri)
            .await
            .ok()
            .flatten()
            .is_some()
    {
        target = uri.to_string();
        if let Some(state_param) = query.state.as_deref() {
            target = crate::domain::oauth::append_query(&target, &[("state", state_param)]);
        }
    }

    let mut response = Redirect::to(&target).into_response();
    for line in CLEAR {
        if let Ok(value) = HeaderValue::from_str(line) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
}

/// Ambil satu cookie dari header mentah. Duplikat kecil dari helper console —
/// `api/` dan `console/` tidak saling impor, dan fungsinya hanya split string.
fn cookie_value<'a>(header: Option<&'a HeaderValue>, name: &str) -> Option<&'a str> {
    header?.to_str().ok()?.split(';').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key.trim() == name).then(|| value.trim())
    })
}
