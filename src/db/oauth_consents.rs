//! Persetujuan OAuth yang diingat: pasangan (user, app) yang tidak perlu
//! ditanya ulang selama scope yang diminta tercakup persetujuan lama.

use sqlx::PgPool;
use uuid::Uuid;

/// Scope yang pernah disetujui pasangan ini, atau `None` kalau belum pernah.
pub async fn find_scopes(
    pool: &PgPool,
    user_id: Uuid,
    app_id: Uuid,
) -> Result<Option<Vec<String>>, sqlx::Error> {
    sqlx::query_scalar!(
        r#"
        SELECT scope AS "scope: Vec<String>"
        FROM oauth_consents
        WHERE user_id = $1
          AND app_id = $2
        "#,
        user_id,
        app_id,
    )
    .fetch_optional(pool)
    .await
}

/// Simpan persetujuan sebagai gabungan scope lama dan baru.
///
/// Gabungan (bukan timpa) supaya izin yang pernah diberikan tidak hilang hanya
/// karena satu kunjungan meminta lebih sedikit.
pub async fn remember(
    pool: &PgPool,
    user_id: Uuid,
    app_id: Uuid,
    scope: &[String],
) -> Result<(), sqlx::Error> {
    sqlx::query!(
        r#"
        INSERT INTO oauth_consents (user_id, app_id, scope)
        VALUES ($1, $2, $3)
        ON CONFLICT (user_id, app_id)
        DO UPDATE SET scope = (
            SELECT array_agg(DISTINCT item)
            FROM unnest(oauth_consents.scope || EXCLUDED.scope) AS item
        ), granted_at = now()
        "#,
        user_id,
        app_id,
        scope,
    )
    .execute(pool)
    .await?;
    Ok(())
}
