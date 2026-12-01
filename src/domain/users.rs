//! Aturan bisnis seputar user: siapa boleh membuat apa, dan kapan token dicabut.
//!
//! Lapisan ini sengaja tipis dan berbentuk fungsi async biasa. `db::users` tetap
//! hanya berisi SQL; keputusan seperti "hanya superadmin yang boleh membuat
//! superadmin" dan "ganti password berarti cabut token" tinggal di sini.

use uuid::Uuid;

use crate::auth::extractor::AuthUser;
use crate::auth::password::{PasswordError, hash_password, verify_password};
use crate::db::rbac;
use crate::db::users::{UserDetail, UserStatus};
use crate::db::{sessions, users};
use crate::error::AppError;
use crate::state::AppState;

/// Data yang dibutuhkan untuk membuat user baru.
pub struct NewUser {
    pub email: String,
    pub password: String,
    pub display_name: String,
    pub is_superadmin: bool,
}

/// Perubahan opsional pada satu user. Paling sedikit satu field harus terisi;
/// syarat itu diperiksa lapisan API karena bentuk request bukan urusan domain.
pub struct UserChanges {
    pub display_name: Option<String>,
    pub status: Option<UserStatus>,
    pub password: Option<String>,
}

/// Apakah pemanggil memegang klaim role `superadmin`?
///
/// Yang dipakai klaim token, bukan kolom `users.is_superadmin`: middleware
/// penegakan juga memakai klaim yang sama, jadi kedua tempat selalu sepakat.
pub fn is_superadmin(caller: &AuthUser) -> bool {
    caller.claims.role.iter().any(|role| role == "superadmin")
}

/// Bentuk email yang diterima: satu `@`, domain bertitik, tanpa spasi.
///
/// Sengaja ditulis tangan, bukan menarik dependensi validator, karena aturannya
/// hanya ini. Email yang lolos di sini tetap dinormalisasi case-insensitive
/// oleh kolom `citext` di database.
pub fn validate_email(email: &str) -> Result<String, AppError> {
    let bersih = email.trim();

    if bersih.is_empty() {
        return Err(AppError::BadRequest("email wajib diisi".to_string()));
    }

    if bersih.len() > 254 {
        return Err(AppError::BadRequest("email terlalu panjang".to_string()));
    }

    let valid = !bersih.chars().any(char::is_whitespace) && {
        let mut bagian = bersih.split('@');
        match (bagian.next(), bagian.next(), bagian.next()) {
            (Some(lokal), Some(domain), None) => {
                !lokal.is_empty() && !domain.starts_with('.') && domain.contains('.')
            }
            _ => false,
        }
    };

    if !valid {
        return Err(AppError::BadRequest("email tidak valid".to_string()));
    }

    Ok(bersih.to_string())
}

/// Buat user baru. Hanya superadmin yang boleh membuat superadmin lain.
pub async fn create_user(
    state: &AppState,
    caller: &AuthUser,
    input: NewUser,
) -> Result<UserDetail, AppError> {
    let email = validate_email(&input.email)?;

    if input.is_superadmin && !is_superadmin(caller) {
        return Err(AppError::Forbidden);
    }

    let password_hash = hash_password(&input.password, &state.config.argon2_pepper)
        .map_err(password_error_to_app)?;

    let display_name = input.display_name.trim();

    // Transaksi supaya user superadmin tidak pernah lahir tanpa role-nya.
    let mut tx = state.pool.begin().await?;

    let user = users::insert_with_flags(
        &mut *tx,
        &email,
        &password_hash,
        display_name,
        input.is_superadmin,
        state.config.argon2_pepper_version,
        UserStatus::Active,
    )
    .await
    .map_err(insert_error)?;

    if input.is_superadmin && !rbac::assign_system_superadmin(&mut tx, user.id).await? {
        tracing::error!(user_id = %user.id, "role superadmin tidak ada; pembuatan user dibatalkan");
        return Err(AppError::Internal);
    }

    tx.commit().await?;

    users::detail(&state.pool, user.id)
        .await?
        .ok_or(AppError::Internal)
}

/// Ubah profil, status, dan/atau password satu user.
///
/// `caller` wajib ikut bukan untuk formalitas: target yang memegang role
/// `superadmin` hanya boleh diubah superadmin lain. Tanpa guard ini pemegang
/// `user:write` bisa mengganti password akun yang lebih tinggi lalu memakai
/// akun itu — eskalasi hak akses penuh lewat jalur yang terlihat sah.
///
/// `token_version` naik setiap kali password atau status berubah, sehingga
/// token yang sudah terbit langsung tidak berlaku.
pub async fn update_user(
    state: &AppState,
    caller: &AuthUser,
    id: Uuid,
    changes: UserChanges,
) -> Result<UserDetail, AppError> {
    let current = users::detail(&state.pool, id)
        .await?
        .ok_or(AppError::NotFound)?;

    ensure_can_modify_target(state, caller, &current).await?;

    if let Some(password) = changes.password.as_deref() {
        let hash =
            hash_password(password, &state.config.argon2_pepper).map_err(password_error_to_app)?;
        users::set_password(&state.pool, id, &hash)
            .await?
            .ok_or(AppError::NotFound)?;
    }

    if let Some(status) = changes.status {
        let berubah = status != current.status;

        if status == UserStatus::Disabled && berubah {
            users::disable(&state.pool, id).await?;
        } else {
            users::update_profile(&state.pool, id, None, Some(status))
                .await?
                .ok_or(AppError::NotFound)?;

            // Akun yang diaktifkan kembali juga harus memaksa login ulang:
            // token dari masa sebelum penonaktifan tidak boleh hidup lagi.
            if berubah {
                users::bump_token_version(&state.pool, id).await?;
            }
        }
    }

    if let Some(display_name) = changes.display_name.as_deref() {
        users::update_profile(&state.pool, id, Some(display_name.trim()), None)
            .await?
            .ok_or(AppError::NotFound)?;
    }

    users::detail(&state.pool, id)
        .await?
        .ok_or(AppError::NotFound)
}

/// Pendaftaran mandiri: lahir `pending` tanpa role apa pun.
///
/// Akun tidak bisa login sebelum admin mengaktifkannya (lihat
/// `check_credentials` di API auth), jadi endpoint register publik ini adalah
/// antrean persetujuan, bukan pintu masuk. Tidak ada `caller` karena pendaftar
/// belum punya identitas di sistem.
pub async fn register(
    state: &AppState,
    email: &str,
    password: &str,
    display_name: &str,
) -> Result<UserDetail, AppError> {
    let email = validate_email(email)?;

    let password_hash =
        hash_password(password, &state.config.argon2_pepper).map_err(password_error_to_app)?;

    let user = users::insert_with_flags(
        &state.pool,
        &email,
        &password_hash,
        display_name.trim(),
        false,
        state.config.argon2_pepper_version,
        UserStatus::Pending,
    )
    .await
    .map_err(insert_error)?;

    users::detail(&state.pool, user.id)
        .await?
        .ok_or(AppError::Internal)
}

/// Ubah nama tampilan sendiri. Satu-satunya field profil yang boleh diubah
/// tanpa hak admin; status dan password punya jalurnya masing-masing.
pub async fn update_own_profile(
    state: &AppState,
    user_id: Uuid,
    display_name: &str,
) -> Result<UserDetail, AppError> {
    if display_name.trim().is_empty() {
        return Err(AppError::BadRequest("display_name wajib diisi".to_string()));
    }

    users::update_profile(&state.pool, user_id, Some(display_name.trim()), None)
        .await?
        .ok_or(AppError::NotFound)
}

/// Ganti password sendiri: password lama wajib benar, lalu semua sesi di semua
/// app dicabut sehingga pengguna login ulang di mana-mana.
pub async fn change_own_password(
    state: &AppState,
    user_id: Uuid,
    current_password: &str,
    new_password: &str,
) -> Result<(), AppError> {
    let user = users::by_id(&state.pool, user_id)
        .await?
        .ok_or(AppError::NotFound)?;

    let cocok = verify_password(
        current_password,
        &user.password_hash,
        user.pepper_version,
        &state.config.argon2_pepper,
    )
    .map_err(|_| AppError::Internal)?;

    if !cocok {
        return Err(AppError::BadRequest("password saat ini salah".to_string()));
    }

    let hash =
        hash_password(new_password, &state.config.argon2_pepper).map_err(password_error_to_app)?;
    users::set_password(&state.pool, user_id, &hash)
        .await?
        .ok_or(AppError::Internal)?;

    sessions::revoke_all_for_user(&state.pool, user_id).await?;
    Ok(())
}

/// Nonaktifkan akun sendiri: status `disabled`, token dinaikkan versinya, dan
/// seluruh sesi dicabut. Tidak bisa dipakai untuk akun lain.
pub async fn deactivate_self(state: &AppState, user_id: Uuid) -> Result<UserDetail, AppError> {
    users::detail(&state.pool, user_id)
        .await?
        .ok_or(AppError::NotFound)?;

    users::disable(&state.pool, user_id)
        .await?
        .ok_or(AppError::NotFound)?;

    sessions::revoke_all_for_user(&state.pool, user_id).await?;

    users::detail(&state.pool, user_id)
        .await?
        .ok_or(AppError::Internal)
}

/// Pastikan pemanggil boleh mengubah user sasaran.
///
/// Sasaran dianggap "superadmin" kalau kolom `is_superadmin` benar ATAU dia
/// memegang role `superadmin` di app pemanggil. Keduanya diperiksa karena flag
/// kolom dan keanggotaan role bisa berbeda pada data lama.
async fn ensure_can_modify_target(
    state: &AppState,
    caller: &AuthUser,
    target: &UserDetail,
) -> Result<(), AppError> {
    if is_superadmin(caller) {
        return Ok(());
    }

    // App pemanggil sudah ditentukan registry route (selalu `core` di sini),
    // jadi role yang relevan adalah role di app itu.
    let roles = rbac::resolve_roles(&state.pool, target.id, caller.app.id).await?;
    let target_superadmin = target.is_superadmin || roles.iter().any(|role| role == "superadmin");

    if target_superadmin {
        tracing::warn!(
            actor = %caller.claims.sub,
            target = %target.id,
            "perubahan user ditolak: sasaran memegang role superadmin"
        );
        return Err(AppError::Forbidden);
    }

    Ok(())
}

/// Terjemahkan error password menjadi 400 atau 500 sesuai penyebabnya.
fn password_error_to_app(err: PasswordError) -> AppError {
    match err {
        PasswordError::TooShort => AppError::BadRequest(err.to_string()),
        PasswordError::Rejected => AppError::BadRequest(err.to_string()),
        PasswordError::PepperUnavailable | PasswordError::UnsupportedPepperVersion(_) => {
            tracing::error!(error = %err, "pepper tidak bisa dipakai untuk hashing");
            AppError::Internal
        }
        PasswordError::InvalidHash => AppError::Internal,
    }
}

/// Email duplikat adalah konflik, bukan kesalahan server.
fn insert_error(err: sqlx::Error) -> AppError {
    if err
        .as_database_error()
        .is_some_and(|db| db.is_unique_violation())
    {
        return AppError::Conflict("user dengan email itu sudah ada".to_string());
    }

    tracing::error!(error = %err, "gagal menyimpan user baru");
    AppError::Internal
}
