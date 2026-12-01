//! Aturan atribut user: bentuk kunci, ukuran nilai, dan makna khusus `manager`.
//!
//! Atribut adalah data buram milik app — server tidak mengartikan isinya,
//! kecuali satu kunci: `manager` berisi id user atasan langsung. Di sinilah
//! hirarki organisasi dimodelkan tanpa tabel atau endpoint khusus: console
//! membaca kunci ini untuk menampilkan atasan dan bawahan, dan fungsi di sini
//! menolak nilai yang bukan user aktif, menunjuk diri sendiri, atau membentuk
//! siklus.

use std::collections::HashMap;

use serde_json::Value;
use uuid::Uuid;

use crate::db::{attributes, users};
use crate::error::AppError;
use crate::state::AppState;

/// Kunci yang dipahami server; nilainya id user atasan langsung.
pub const MANAGER_KEY: &str = "manager";
/// Panjang kunci maksimum, dalam karakter.
pub const MAX_KEY_LEN: usize = 64;
/// Jumlah atribut maksimum dalam satu request tulis.
pub const MAX_ENTRIES: usize = 100;
/// Ukuran satu nilai maksimum dalam byte setelah serialisasi JSON.
pub const MAX_VALUE_BYTES: usize = 8192;
/// Batas telusur rantai atasan; lewat dari ini dianggap siklus.
const MAX_CHAIN: u32 = 64;

/// Baca semua atribut milik user, terurut kunci.
pub async fn list_attributes(
    state: &AppState,
    user_id: Uuid,
) -> Result<HashMap<String, Value>, AppError> {
    Ok(attributes::list(&state.pool, user_id)
        .await?
        .into_iter()
        .map(|attr| (attr.key, attr.value))
        .collect())
}

/// Pasang banyak atribut sekaligus. Validasi dulu, tulis belakangan.
pub async fn set_attributes(
    state: &AppState,
    user_id: Uuid,
    entries: HashMap<String, Value>,
) -> Result<(), AppError> {
    if entries.is_empty() {
        return Err(AppError::BadRequest(
            "minimal satu atribut harus diisi".to_string(),
        ));
    }

    if entries.len() > MAX_ENTRIES {
        return Err(AppError::BadRequest(format!(
            "maksimal {MAX_ENTRIES} atribut per request"
        )));
    }

    for (key, value) in &entries {
        validate_key(key)?;
        validate_value(value)?;
    }

    if let Some(manager) = entries.get(MANAGER_KEY) {
        check_manager(state, user_id, manager).await?;
    }

    let pairs: Vec<(String, Value)> = entries.into_iter().collect();
    attributes::set(&state.pool, user_id, &pairs).await?;

    Ok(())
}

/// Cabut satu atribut. Idempoten: kunci yang tidak ada tetap 204.
pub async fn delete_attribute(state: &AppState, user_id: Uuid, key: &str) -> Result<(), AppError> {
    validate_key(key)?;
    attributes::delete(&state.pool, user_id, key).await?;
    Ok(())
}

/// Kunci boleh huruf, angka, dan pemisah umum; spasi dan karakter kontrol
/// ditolak supaya kunci aman dipakai sebagai nama kolom logis di app.
fn validate_key(key: &str) -> Result<(), AppError> {
    if key.is_empty() || key.chars().count() > MAX_KEY_LEN {
        return Err(AppError::BadRequest(format!(
            "kunci atribut harus 1-{MAX_KEY_LEN} karakter"
        )));
    }

    let aneh = key
        .chars()
        .any(|c| !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/')));
    if aneh {
        return Err(AppError::BadRequest(
            "kunci atribut hanya boleh huruf, angka, dan _-. :/".to_string(),
        ));
    }

    Ok(())
}

/// Nilai dibatasi ukurannya supaya satu user tidak bisa menimbun blob besar di
/// tabel yang ikut dibaca tiap login konsol.
fn validate_value(value: &Value) -> Result<(), AppError> {
    let ukuran = serde_json::to_vec(value)
        .map(|bytes| bytes.len())
        .unwrap_or(usize::MAX);

    if ukuran > MAX_VALUE_BYTES {
        return Err(AppError::BadRequest(format!(
            "nilai atribut maksimal {MAX_VALUE_BYTES} byte"
        )));
    }

    Ok(())
}

/// Pastikan nilai `manager` menunjuk ke user lain yang aktif dan tidak
/// membentuk siklus kembali ke user ini.
async fn check_manager(state: &AppState, user_id: Uuid, value: &Value) -> Result<(), AppError> {
    let rejected = || AppError::BadRequest("atribut manager harus berisi id user".to_string());

    let target: Uuid = value
        .as_str()
        .and_then(|text| text.parse().ok())
        .ok_or_else(rejected)?;

    if target == user_id {
        return Err(AppError::BadRequest(
            "user tidak bisa menjadi atasannya sendiri".to_string(),
        ));
    }

    let atasan = users::by_id(&state.pool, target)
        .await?
        .ok_or_else(rejected)?;

    if atasan.status != users::UserStatus::Active {
        return Err(AppError::BadRequest(
            "atasan harus user yang aktif".to_string(),
        ));
    }

    // Telusuri rantai ke atas; kalau bertemu user ini lagi, berarti siklus.
    let mut berjalan = target;
    for _ in 0..MAX_CHAIN {
        let Some(berikutnya) = attributes::manager_of(&state.pool, berjalan).await? else {
            return Ok(());
        };
        if berikutnya == user_id {
            return Err(AppError::BadRequest(
                "atribut manager membentuk siklus".to_string(),
            ));
        }
        berjalan = berikutnya;
    }

    Err(AppError::BadRequest(
        "rantai atasan terlalu dalam".to_string(),
    ))
}
