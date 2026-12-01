//! Sesi SSO sentral: satu login browser menaungi sesi per-app.
//!
//! Alurnya: login console membuat baris `sso_sessions` + cookie `sanca_sso`.
//! `session_gate` menukar cookie itu menjadi access token core (tanpa password
//! ulang), `/oauth/authorize` menerbitkan kode per app dari sesi itu, dan
//! `end_session` menghapus baris induknya sehingga semua sesi turunan ikut
//! mati lewat `ON DELETE CASCADE` ditambah pencabutan eksplisit.

use rand::TryRngCore;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::auth::extractor::AuthUser;
use crate::auth::jwt::{Claims, sign_access};
use crate::db::users::User;
use crate::db::{apps as db_apps, rbac, sessions, sso, users};
use crate::error::AppError;
use crate::state::AppState;

/// Nama cookie pembawa token SSO mentah. HttpOnly, seperti cookie sesi lain.
pub const SSO_COOKIE: &str = "sanca_sso";

/// App yang menerbitkan token hasil pertukaran SSO: console (`core`).
const CORE_APP: &str = "core";

/// Panjang token SSO mentah, dalam byte, sebelum di-encode base64url.
const SSO_BYTES: usize = 32;

/// Buat sesi SSO baru; kembalikan (id, token mentah).
pub async fn create(
    state: &AppState,
    user_id: Uuid,
    ttl_secs: i64,
    user_agent: &str,
    ip: Option<&str>,
) -> Result<(Uuid, String), AppError> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

    let mut bytes = [0u8; SSO_BYTES];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .expect("RNG sistem harus selalu tersedia");
    let raw = URL_SAFE_NO_PAD.encode(bytes);
    let hash = hash_token(&raw);

    let expires_at = time::OffsetDateTime::now_utc() + time::Duration::seconds(ttl_secs);

    let id = sso::create(&state.pool, user_id, &hash, expires_at, user_agent, ip).await?;
    Ok((id, raw))
}

/// Verifikasi cookie SSO menjadi (sesi, user aktif).
///
/// User yang dinonaktifkan setelah login ditolak di sini, supaya sesi SSO
/// tidak menjadi pintu belakang setelah akun dimatikan.
pub async fn resume(state: &AppState, raw: &str) -> Result<(sso::SsoSession, User), AppError> {
    let session = sso::by_hash(&state.pool, &hash_token(raw))
        .await?
        .ok_or(AppError::Unauthorized)?;

    let user = users::by_id(&state.pool, session.user_id)
        .await?
        .filter(|user| user.status == users::UserStatus::Active)
        .ok_or(AppError::Unauthorized)?;

    Ok((session, user))
}

/// Logout sentral: hapus semua sesi SSO user + cabut semua sesi per-app.
///
/// Mengembalikan id user kalau cookie-nya sah (untuk audit), `None` kalau
/// cookie tidak dikenal — cookie tetap dibuang pemanggil dalam kedua kasus.
pub async fn end_session(state: &AppState, raw: Option<&str>) -> Option<Uuid> {
    let raw = raw.filter(|token| !token.is_empty())?;
    let session = sso::by_hash(&state.pool, &hash_token(raw)).await.ok()??;

    let user_id = session.user_id;
    if sso::delete_all_for_user(&state.pool, user_id)
        .await
        .is_err()
    {
        tracing::warn!("gagal menghapus sesi SSO saat logout sentral");
    }
    if sessions::revoke_all_for_user(&state.pool, user_id)
        .await
        .is_err()
    {
        tracing::warn!("gagal mencabut sesi per-app saat logout sentral");
    }

    Some(user_id)
}

/// Cari id SSO dari klaim `sid`.
///
/// Token hasil pertukaran SSO memakai id SSO sebagai `sid`; token login console
/// memakai id sesi core yang menaut ke SSO lewat `sessions.sso_id`. Keduanya
/// diselesaikan ke id SSO yang sama, atau `None` kalau tidak ada tautan.
pub async fn resolve_sso_id(state: &AppState, sid: Uuid) -> Result<Option<Uuid>, AppError> {
    if let Some(session) = sessions::by_id(&state.pool, sid).await? {
        return Ok(session.sso_id);
    }

    Ok(sso::by_id(&state.pool, sid).await?.map(|sso| sso.id))
}

/// Terbitkan access token core untuk user yang sudah lolos SSO.
///
/// Dipakai login console dan pertukaran SSO di `session_gate`: satu fungsi
/// supaya keduanya tidak pernah berbeda dalam menghitung role dan scope.
///
/// `sid` menentukan keterlacakan: login console memakai id sesi core-nya
/// (yang menaut ke SSO lewat `sessions.sso_id`), pertukaran SSO memakai id
/// SSO itu sendiri — keduanya diselesaikan `resolve_sso_id` ke id yang sama.
pub async fn issue_core_access(
    state: &AppState,
    user: &User,
    sid: Uuid,
) -> Result<(String, Claims), AppError> {
    let app = db_apps::by_slug(&state.pool, CORE_APP)
        .await?
        .filter(|app| app.is_active)
        .ok_or(AppError::Internal)?;

    let role = rbac::resolve_roles(&state.pool, user.id, app.id).await?;
    let scope = rbac::resolve_scope(&state.pool, user.id, app.id).await?;

    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let claims = Claims {
        iss: state.config.iam_public_url.clone(),
        sub: user.id.to_string(),
        aud: app.slug.clone(),
        azp: app.id.to_string(),
        sid: sid.to_string(),
        typ: "user".to_string(),
        role,
        scope,
        tv: user.token_version,
        jti: Uuid::now_v7().to_string(),
        iat: now,
        exp: now + app.access_ttl_secs as i64,
    };

    let token = sign_access(&state.signing, &claims).map_err(|err| {
        tracing::error!(error = %err, "gagal menandatangani access token SSO");
        AppError::Internal
    })?;

    Ok((token, claims))
}

/// Id user dari klaim, dipakai jalur milik-sendiri di userinfo.
pub fn caller_id(caller: &AuthUser) -> Result<Uuid, AppError> {
    Uuid::parse_str(&caller.claims.sub).map_err(|err| {
        tracing::error!(error = %err, sub = %caller.claims.sub, "sub token bukan uuid");
        AppError::Internal
    })
}

/// SHA-256 hex dari token. Sama seperti refresh token: yang disimpan hash-nya.
fn hash_token(raw: &str) -> String {
    let digest = Sha256::digest(raw.as_bytes());
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}
