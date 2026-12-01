//! Query dasar tabel `sessions`. Rotasi token dan aturan TTL ada di domain.

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

/// Satu sesi refresh. `refresh_hash` adalah hash dari token, bukan token aslinya.
///
/// `sso_id` menautkan sesi browser ke induk SSO-nya; `None` berarti sesi
/// non-browser yang tidak ikut logout sentral.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Session {
    pub id: Uuid,
    pub user_id: Uuid,
    pub app_id: Uuid,
    pub refresh_hash: String,
    pub user_agent: String,
    pub expires_at: OffsetDateTime,
    pub sso_id: Option<Uuid>,
}

/// Satu sesi yang akan disimpan. `refresh_hash` adalah hash token, bukan
/// tokennya; `sso_id` menautkan sesi browser ke induk SSO-nya.
pub struct NewSession<'a> {
    pub user_id: Uuid,
    pub app_id: Uuid,
    pub refresh_hash: &'a str,
    pub expires_at: OffsetDateTime,
    pub user_agent: &'a str,
    pub ip: Option<&'a str>,
    pub sso_id: Option<Uuid>,
}

/// Catat sesi baru dan kembalikan id-nya (dipakai sebagai klaim `sid`).
/// Kolom `ip` bertipe `inet`, jadi teks dari header di-cast di SQL.
pub async fn insert(pool: &PgPool, session: &NewSession<'_>) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar!(
        r#"
        INSERT INTO sessions (id, user_id, app_id, refresh_hash, expires_at, user_agent, ip, sso_id)
        VALUES ($1, $2, $3, $4, $5, $6, $7::text::inet, $8)
        RETURNING id
        "#,
        Uuid::now_v7(),
        session.user_id,
        session.app_id,
        session.refresh_hash,
        session.expires_at,
        session.user_agent,
        session.ip,
        session.sso_id,
    )
    .fetch_one(pool)
    .await
}

/// Satu sesi lewat id-nya, atau `None` kalau tidak ada.
pub async fn by_id(pool: &PgPool, id: Uuid) -> Result<Option<Session>, sqlx::Error> {
    sqlx::query_as!(
        Session,
        r#"
        SELECT id, user_id, app_id, refresh_hash, user_agent, expires_at,
               sso_id
        FROM sessions
        WHERE id = $1
        "#,
        id,
    )
    .fetch_optional(pool)
    .await
}

/// Cari sesi yang masih boleh dipakai lewat hash refresh token.
///
/// Sesi yang sudah dicabut ATAU sudah lewat `expires_at` tidak dikembalikan, supaya
/// pemanggil tidak perlu ingat memeriksa kedaluwarsa sendiri.
pub async fn by_refresh_hash(pool: &PgPool, hash: &str) -> Result<Option<Session>, sqlx::Error> {
    sqlx::query_as!(
        Session,
        r#"
        SELECT id, user_id, app_id, refresh_hash, user_agent, expires_at,
               sso_id
        FROM sessions
        WHERE refresh_hash = $1
          AND revoked_at IS NULL
          AND expires_at > now()
        "#,
        hash,
    )
    .fetch_optional(pool)
    .await
}

/// Cabut satu sesi. Sesi yang sudah dicabut tidak diubah lagi.
///
/// Nilai `false` berarti tidak ada baris yang berubah — sesi sudah dicabut atau
/// tidak ada. Pemanggil yang butuh jaminan "hanya satu pemenang" (rotasi refresh)
/// memakai hasil ini untuk menolak request yang kalah balapan.
pub async fn revoke(pool: &PgPool, id: Uuid) -> Result<bool, sqlx::Error> {
    let result = sqlx::query!(
        r#"
        UPDATE sessions
        SET revoked_at = now()
        WHERE id = $1
          AND revoked_at IS NULL
        "#,
        id,
    )
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Cabut semua sesi hidup milik satu user di semua app.
///
/// Dipakai ganti password dan penonaktifan akun sendiri: setelah kredensial
/// berubah, tidak ada sesi lama yang boleh tersisa di app mana pun.
pub async fn revoke_all_for_user(pool: &PgPool, user_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query!(
        r#"
        UPDATE sessions
        SET revoked_at = now()
        WHERE user_id = $1
          AND revoked_at IS NULL
        "#,
        user_id,
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Cabut semua sesi hidup milik satu user di satu app (mis. setelah ganti password).
pub async fn revoke_all_for_user_app(
    pool: &PgPool,
    user_id: Uuid,
    app_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query!(
        r#"
        UPDATE sessions
        SET revoked_at = now()
        WHERE user_id = $1
          AND app_id = $2
          AND revoked_at IS NULL
        "#,
        user_id,
        app_id,
    )
    .execute(pool)
    .await?;
    Ok(())
}
