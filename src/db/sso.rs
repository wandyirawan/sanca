//! Sesi SSO sentral: satu baris per login browser di domain IAM.
//!
//! Baris ini adalah induk dari sesi-sesi per-app (`sessions.sso_id`) dan kode
//! otorisasi (`oauth_codes.sso_id`). Menghapusnya — itulah operasi logout
//! sentral — merambat lewat `ON DELETE CASCADE`, jadi tidak ada token turunan
//! yang tertinggal. Yang disimpan hanya hash token, seperti refresh token.

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

/// Satu sesi SSO yang masih hidup.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SsoSession {
    pub id: Uuid,
    pub user_id: Uuid,
    pub expires_at: OffsetDateTime,
    pub created_at: OffsetDateTime,
}

/// Buat sesi SSO baru; kembalikan id-nya. Token mentah tidak pernah disimpan.
pub async fn create(
    pool: &PgPool,
    user_id: Uuid,
    token_hash: &str,
    expires_at: OffsetDateTime,
    user_agent: &str,
    ip: Option<&str>,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar!(
        r#"
        INSERT INTO sso_sessions (id, user_id, token_hash, expires_at, user_agent, ip)
        VALUES ($1, $2, $3, $4, $5, $6::text::inet)
        RETURNING id
        "#,
        Uuid::now_v7(),
        user_id,
        token_hash,
        expires_at,
        user_agent,
        ip,
    )
    .fetch_one(pool)
    .await
}

/// Cari sesi SSO yang masih boleh dipakai lewat hash token.
///
/// Sesi kedaluwarsa tidak dikembalikan, supaya pemanggil tidak perlu ingat
/// memeriksa kedaluwarsa sendiri.
pub async fn by_hash(pool: &PgPool, token_hash: &str) -> Result<Option<SsoSession>, sqlx::Error> {
    sqlx::query_as!(
        SsoSession,
        r#"
        SELECT id, user_id, expires_at, created_at
        FROM sso_sessions
        WHERE token_hash = $1
          AND expires_at > now()
        "#,
        token_hash,
    )
    .fetch_optional(pool)
    .await
}

/// Satu sesi SSO lewat id-nya, hanya kalau belum kedaluwarsa.
pub async fn by_id(pool: &PgPool, id: Uuid) -> Result<Option<SsoSession>, sqlx::Error> {
    sqlx::query_as!(
        SsoSession,
        r#"
        SELECT id, user_id, expires_at, created_at
        FROM sso_sessions
        WHERE id = $1
          AND expires_at > now()
        "#,
        id,
    )
    .fetch_optional(pool)
    .await
}

/// Hapus satu sesi SSO. Sesi per-app dan kode yang menempel ikut terhapus
/// lewat `ON DELETE CASCADE` — inilah separuh dari logout sentral.
pub async fn delete(pool: &PgPool, id: Uuid) -> Result<bool, sqlx::Error> {
    let result = sqlx::query!(
        r#"
        DELETE FROM sso_sessions
        WHERE id = $1
        "#,
        id,
    )
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Hapus semua sesi SSO milik satu user. Dipakai `end_session` bersama
/// pencabutan sesi per-app, supaya login di perangkat lain ikut berakhir.
pub async fn delete_all_for_user(pool: &PgPool, user_id: Uuid) -> Result<u64, sqlx::Error> {
    let result = sqlx::query!(
        r#"
        DELETE FROM sso_sessions
        WHERE user_id = $1
        "#,
        user_id,
    )
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}
