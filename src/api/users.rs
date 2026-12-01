//! Endpoint CRUD user versi API: daftar, buat, detail, dan ubah sebagian.
//!
//! Handler di sini hanya urusan bentuk request dan bentuk respons. Keputusan
//! boleh/tidak dan pencabutan token ada di `domain::users`.

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::auth::extractor::AuthUser;
use crate::db::rbac;
use crate::db::users::{self, UserDetail, UserStatus};
use crate::domain::attributes as domain_attributes;
use crate::domain::rbac as domain_rbac;
use crate::domain::users::{self as domain_users, NewUser, UserChanges};
use crate::error::AppError;
use crate::state::AppState;

/// Batas jumlah baris per halaman; cukup untuk konsol dan tetap ramah memori.
const DEFAULT_LIMIT: i64 = 50;
const MAX_LIMIT: i64 = 200;
/// Batas panjang display name, sejalan dengan kolom teks biasa di konsol.
const MAX_DISPLAY_NAME: usize = 200;

/// Router endpoint user.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/users", get(list_users).post(create_user))
        // `/api/users/me` harus terdaftar sebelum `/api/users/{id}` supaya
        // dibaca manusia dengan benar; axum sendiri selalu menang mengutamakan
        // segmen statis ketimbang parameter di posisi yang sama.
        .route(
            "/api/users/me",
            get(get_own_profile)
                .patch(update_own_profile)
                .delete(deactivate_self),
        )
        .route("/api/users/me/password", post(change_own_password))
        .route(
            "/api/users/me/attributes",
            get(get_own_attributes).put(set_own_attributes),
        )
        .route(
            "/api/users/me/attributes/{key}",
            delete(delete_own_attribute),
        )
        .route("/api/users/{id}", get(get_user).patch(patch_user))
        .route(
            "/api/users/{id}/attributes",
            get(get_user_attributes).put(set_user_attributes),
        )
        .route(
            "/api/users/{id}/attributes/{key}",
            delete(delete_user_attribute),
        )
        .route("/api/users/{id}/roles", post(assign_role))
        .route("/api/users/{id}/roles/{role_id}", delete(unassign_role))
}

/// Parameter daftar: pencarian bebas, filter status, dan paging sederhana.
///
/// `status` opsional (`active`, `disabled`, `pending`); nilai asing dijawab 400.
#[derive(Debug, Deserialize, IntoParams, ToSchema)]
pub struct ListQuery {
    pub q: Option<String>,
    pub status: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// Bentuk user yang dikirim ke klien. Tidak ada `password_hash` dan tidak ada
/// `pepper_version`, jadi kebocoran kolom sensitif tidak mungkin lewat sini.
///
/// `attributes` hanya diisi endpoint detail dan profil sendiri; daftar
/// sengaja ramping supaya satu halaman tidak memicu N query atribut.
#[derive(Debug, Serialize, ToSchema)]
pub struct UserResponse {
    pub id: Uuid,
    pub email: String,
    pub display_name: String,
    pub status: &'static str,
    pub is_superadmin: bool,
    pub token_version: i32,
    /// Waktu dalam RFC 3339; format tuple bawaan `time` tidak enak dibaca klien.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub attributes: HashMap<String, Value>,
}

impl From<UserDetail> for UserResponse {
    fn from(user: UserDetail) -> Self {
        Self {
            id: user.id,
            email: user.email,
            display_name: user.display_name,
            status: status_name(user.status),
            is_superadmin: user.is_superadmin,
            token_version: user.token_version,
            created_at: user.created_at,
            updated_at: user.updated_at,
            attributes: HashMap::new(),
        }
    }
}

/// Body pembuatan user.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateUserRequest {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub is_superadmin: bool,
}

/// Body perubahan user; semua opsional tetapi minimal satu harus terisi.
///
/// `status` sengaja berupa string, bukan enum, supaya nilai asing dijawab 400
/// dengan pesan kita sendiri, bukan 422 bawaan hasil deserialisasi.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateUserRequest {
    pub display_name: Option<String>,
    pub status: Option<String>,
    pub password: Option<String>,
}

/// Daftar user, terurut email. `?status=pending` adalah antrean persetujuan.
#[utoipa::path(
    get,
    path = "/api/users",
    params(ListQuery),
    responses((status = 200, description = "OK", body = [UserResponse]))
)]
pub(crate) async fn list_users(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Vec<UserResponse>>, AppError> {
    let limit = query.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let offset = query.offset.unwrap_or(0).max(0);
    let status = query.status.as_deref().map(parse_status).transpose()?;

    let rows = users::list(&state.pool, query.q.as_deref(), limit, offset, status).await?;

    Ok(Json(rows.into_iter().map(UserResponse::from).collect()))
}

/// Detail satu user, lengkap dengan atributnya.
#[utoipa::path(
    get,
    path = "/api/users/{id}",
    responses((status = 200, description = "OK", body = UserResponse))
)]
pub(crate) async fn get_user(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<UserResponse>, AppError> {
    let user = users::detail(&state.pool, id)
        .await?
        .ok_or(AppError::NotFound)?;

    Ok(Json(with_attributes(&state, user).await?))
}

/// Profil sendiri: data user pemilik token, lengkap dengan atributnya.
async fn get_own_profile(
    State(state): State<AppState>,
    caller: AuthUser,
) -> Result<Json<UserResponse>, AppError> {
    let id = domain_rbac::caller_id(&caller)?;
    let user = users::detail(&state.pool, id)
        .await?
        .ok_or(AppError::NotFound)?;

    Ok(Json(with_attributes(&state, user).await?))
}

/// Body perubahan nama tampilan sendiri.
#[derive(Debug, Deserialize)]
pub struct UpdateOwnProfileRequest {
    pub display_name: String,
}

/// Ubah nama tampilan sendiri.
async fn update_own_profile(
    State(state): State<AppState>,
    caller: AuthUser,
    Json(body): Json<UpdateOwnProfileRequest>,
) -> Result<Json<UserResponse>, AppError> {
    let id = domain_rbac::caller_id(&caller)?;

    if body.display_name.chars().count() > MAX_DISPLAY_NAME {
        return Err(AppError::BadRequest(
            "display_name terlalu panjang".to_string(),
        ));
    }

    let user = domain_users::update_own_profile(&state, id, &body.display_name).await?;

    Ok(Json(with_attributes(&state, user).await?))
}

/// Body ganti password sendiri.
#[derive(Debug, Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

/// Ganti password sendiri. Password lama wajib benar; semua sesi dicabut
/// sehingga pengguna login ulang di mana-mana.
async fn change_own_password(
    State(state): State<AppState>,
    caller: AuthUser,
    Json(body): Json<ChangePasswordRequest>,
) -> Result<StatusCode, AppError> {
    let id = domain_rbac::caller_id(&caller)?;

    domain_users::change_own_password(&state, id, &body.current_password, &body.new_password)
        .await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Nonaktifkan akun sendiri. Tidak bisa dipakai untuk akun lain.
async fn deactivate_self(
    State(state): State<AppState>,
    caller: AuthUser,
) -> Result<StatusCode, AppError> {
    let id = domain_rbac::caller_id(&caller)?;

    domain_users::deactivate_self(&state, id).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Lengkapi respons dengan atribut milik user.
async fn with_attributes(state: &AppState, user: UserDetail) -> Result<UserResponse, AppError> {
    let attributes = domain_attributes::list_attributes(state, user.id).await?;
    let mut response = UserResponse::from(user);
    response.attributes = attributes;
    Ok(response)
}

/// Buat user baru. Password minimal 12 karakter dijaga lapisan domain.
#[utoipa::path(
    post,
    path = "/api/users",
    request_body = CreateUserRequest,
    responses((status = 201, description = "Created", body = UserResponse))
)]
pub(crate) async fn create_user(
    State(state): State<AppState>,
    caller: AuthUser,
    Json(body): Json<CreateUserRequest>,
) -> Result<(StatusCode, Json<UserResponse>), AppError> {
    if body.display_name.chars().count() > MAX_DISPLAY_NAME {
        return Err(AppError::BadRequest(
            "display_name terlalu panjang".to_string(),
        ));
    }

    let user = domain_users::create_user(
        &state,
        &caller,
        NewUser {
            email: body.email,
            password: body.password,
            display_name: body.display_name,
            is_superadmin: body.is_superadmin,
        },
    )
    .await?;

    Ok((StatusCode::CREATED, Json(UserResponse::from(user))))
}

/// Body pemberian role ke user.
#[derive(Debug, Deserialize, ToSchema)]
pub struct AssignRoleRequest {
    pub role_id: Uuid,
}

/// Ubah sebagian data user. Password dan status yang berubah mencabut token lama.
///
/// `caller` wajib ikut karena target yang punya role `superadmin` hanya boleh
/// diubah oleh superadmin lain; tanpa identitas pemanggil, pemegang `user:write`
/// bisa mengambil alih akun yang lebih tinggi.
#[utoipa::path(
    patch,
    path = "/api/users/{id}",
    request_body = UpdateUserRequest,
    responses((status = 200, description = "OK", body = UserResponse))
)]
pub(crate) async fn patch_user(
    State(state): State<AppState>,
    caller: AuthUser,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateUserRequest>,
) -> Result<Json<UserResponse>, AppError> {
    let status = match body.status.as_deref() {
        Some(raw) => Some(parse_status(raw)?),
        None => None,
    };

    if body.display_name.is_none() && status.is_none() && body.password.is_none() {
        return Err(AppError::BadRequest(
            "minimal satu field harus diisi".to_string(),
        ));
    }

    if body
        .display_name
        .as_ref()
        .is_some_and(|name| name.chars().count() > MAX_DISPLAY_NAME)
    {
        return Err(AppError::BadRequest(
            "display_name terlalu panjang".to_string(),
        ));
    }

    let user = domain_users::update_user(
        &state,
        &caller,
        id,
        UserChanges {
            display_name: body.display_name,
            status,
            password: body.password,
        },
    )
    .await?;

    Ok(Json(UserResponse::from(user)))
}

/// Beri satu role ke user. 204 kalau berhasil, juga kalau user sudah punya role itu.
#[utoipa::path(
    post,
    path = "/api/users/{id}/roles",
    request_body = AssignRoleRequest,
    responses((status = 204, description = "No Content"))
)]
pub(crate) async fn assign_role(
    State(state): State<AppState>,
    caller: AuthUser,
    Path(id): Path<Uuid>,
    Json(body): Json<AssignRoleRequest>,
) -> Result<StatusCode, AppError> {
    // User target harus ada lebih dulu, supaya id yang salah dijawab 404 dan
    // bukan 500 karena foreign key.
    users::detail(&state.pool, id)
        .await?
        .ok_or(AppError::NotFound)?;

    let role = domain_rbac::role_for_app(&state, caller.app.id, body.role_id).await?;

    domain_rbac::ensure_can_assign_role(&state, &caller, &role).await?;

    let granted_by = domain_rbac::caller_id(&caller)?;
    rbac::assign_role(&state.pool, id, role.id, granted_by).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Cabut satu role dari user.
#[utoipa::path(
    delete,
    path = "/api/users/{id}/roles/{role_id}",
    responses((status = 204, description = "No Content"))
)]
pub(crate) async fn unassign_role(
    State(state): State<AppState>,
    caller: AuthUser,
    Path((id, role_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, AppError> {
    let role = domain_rbac::role_for_app(&state, caller.app.id, role_id).await?;

    // Mencabut role sistem hanya boleh dilakukan superadmin: role itu penentu
    // seluruh akses, jadi keanggotaannya tidak diubah pemegang role:write biasa.
    domain_rbac::ensure_can_touch_membership(&caller, &role)?;

    rbac::unassign_role(&state.pool, id, role.id).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Atribut milik sendiri, untuk dibaca app sebagai konfigurasi personal.
async fn get_own_attributes(
    State(state): State<AppState>,
    caller: AuthUser,
) -> Result<Json<HashMap<String, Value>>, AppError> {
    let id = domain_rbac::caller_id(&caller)?;

    Ok(Json(domain_attributes::list_attributes(&state, id).await?))
}

/// Pasang atribut sendiri sekaligus. Atribut bukan jalur otorisasi — tidak ada
/// guard superadmin di sini, tetapi kunci `manager` tetap divalidasi domain
/// (harus user aktif lain, tanpa siklus).
async fn set_own_attributes(
    State(state): State<AppState>,
    caller: AuthUser,
    Json(body): Json<HashMap<String, Value>>,
) -> Result<StatusCode, AppError> {
    let id = domain_rbac::caller_id(&caller)?;

    domain_attributes::set_attributes(&state, id, body).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Cabut satu atribut sendiri. Idempoten seperti cabut role.
async fn delete_own_attribute(
    State(state): State<AppState>,
    caller: AuthUser,
    Path(key): Path<String>,
) -> Result<StatusCode, AppError> {
    let id = domain_rbac::caller_id(&caller)?;

    domain_attributes::delete_attribute(&state, id, &key).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Pastikan user sasaran ada; atribut tidak boleh menempel pada id asing
/// karena foreign key akan meledak menjadi 500.
async fn require_user(state: &AppState, id: Uuid) -> Result<(), AppError> {
    users::detail(&state.pool, id)
        .await?
        .map(|_| ())
        .ok_or(AppError::NotFound)
}

/// Atribut milik user lain, untuk admin.
async fn get_user_attributes(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<HashMap<String, Value>>, AppError> {
    require_user(&state, id).await?;

    Ok(Json(domain_attributes::list_attributes(&state, id).await?))
}

/// Pasang atribut milik user lain. Izin `user:write` dari registry.
async fn set_user_attributes(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<HashMap<String, Value>>,
) -> Result<StatusCode, AppError> {
    require_user(&state, id).await?;

    domain_attributes::set_attributes(&state, id, body).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Cabut satu atribut milik user lain.
async fn delete_user_attribute(
    State(state): State<AppState>,
    Path((id, key)): Path<(Uuid, String)>,
) -> Result<StatusCode, AppError> {
    require_user(&state, id).await?;

    domain_attributes::delete_attribute(&state, id, &key).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Nama status untuk JSON; sama dengan nilai enum Postgres.
fn status_name(status: UserStatus) -> &'static str {
    match status {
        UserStatus::Active => "active",
        UserStatus::Disabled => "disabled",
        UserStatus::Pending => "pending",
    }
}

/// Baca status dari body; nilai di luar enum ditolak sebagai 400.
fn parse_status(raw: &str) -> Result<UserStatus, AppError> {
    match raw.trim() {
        "active" => Ok(UserStatus::Active),
        "disabled" => Ok(UserStatus::Disabled),
        "pending" => Ok(UserStatus::Pending),
        lain => Err(AppError::BadRequest(format!(
            "status \"{lain}\" tidak dikenal"
        ))),
    }
}
