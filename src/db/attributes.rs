//! Atribut bebas per user: pasangan kunci–nilai JSON untuk kebutuhan app.
//!
//! Kolomnya `jsonb`, jadi nilainya bisa string, angka, boolean, array, atau
//! objek — bukan teks datar seperti di Mangosteen. Server hanya memahami satu
//! kunci: `manager`, yang isinya id user atasan langsung. Kunci lain buram
//! bagi server: disimpan, dibaca, dihapus, tidak pernah diartikan.

use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

/// Satu baris atribut milik user.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Attribute {
    pub user_id: Uuid,
    pub key: String,
    pub value: Value,
}

/// User ringkas untuk tampilan hirarki (atasan/bawahan di console).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UserBrief {
    pub id: Uuid,
    pub email: String,
    pub display_name: String,
}

/// Semua atribut milik user, terurut kunci.
pub async fn list(pool: &PgPool, user_id: Uuid) -> Result<Vec<Attribute>, sqlx::Error> {
    sqlx::query_as!(
        Attribute,
        r#"
        SELECT user_id, key, value AS "value: Value"
        FROM user_attributes
        WHERE user_id = $1
        ORDER BY key
        "#,
        user_id,
    )
    .fetch_all(pool)
    .await
}

/// Satu atribut, atau `None` kalau kunci itu tidak dipasang.
pub async fn get(
    pool: &PgPool,
    user_id: Uuid,
    key: &str,
) -> Result<Option<Attribute>, sqlx::Error> {
    sqlx::query_as!(
        Attribute,
        r#"
        SELECT user_id, key, value AS "value: Value"
        FROM user_attributes
        WHERE user_id = $1
          AND key = $2
        "#,
        user_id,
        key,
    )
    .fetch_optional(pool)
    .await
}

/// Pasang banyak atribut sekaligus. Kunci yang sudah ada ditimpa nilainya.
///
/// Satu transaksi supaya tulisan sebagian tidak pernah terlihat: pemanggil yang
/// memvalidasi dulu (lapisan domain), fungsi ini hanya menjamin atomiknya.
pub async fn set(
    pool: &PgPool,
    user_id: Uuid,
    entries: &[(String, Value)],
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    for (key, value) in entries {
        sqlx::query!(
            r#"
            INSERT INTO user_attributes (user_id, key, value)
            VALUES ($1, $2, $3)
            ON CONFLICT (user_id, key)
            DO UPDATE SET value = EXCLUDED.value, updated_at = now()
            "#,
            user_id,
            key,
            value,
        )
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Cabut satu atribut. `false` berarti kunci itu memang tidak ada.
pub async fn delete(pool: &PgPool, user_id: Uuid, key: &str) -> Result<bool, sqlx::Error> {
    let result = sqlx::query!(
        r#"
        DELETE FROM user_attributes
        WHERE user_id = $1
          AND key = $2
        "#,
        user_id,
        key,
    )
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Id atasan langsung dari atribut `manager`.
///
/// Nilai yang bukan string UUID valid dianggap tidak ada, bukan error: data
/// lama yang bentuknya menyimpang tidak boleh merusak pembacaan hirarki.
pub async fn manager_of(pool: &PgPool, user_id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    let raw: Option<Value> = sqlx::query_scalar!(
        r#"
        SELECT value
        FROM user_attributes
        WHERE user_id = $1
          AND key = 'manager'
        "#,
        user_id,
    )
    .fetch_optional(pool)
    .await?;

    Ok(raw
        .as_ref()
        .and_then(Value::as_str)
        .and_then(|text| Uuid::parse_str(text).ok()))
}

/// Bawahan langsung: user yang atribut `manager`-nya menunjuk ke id ini.
pub async fn direct_reports(
    pool: &PgPool,
    manager_id: Uuid,
) -> Result<Vec<UserBrief>, sqlx::Error> {
    sqlx::query_as!(
        UserBrief,
        r#"
        SELECT u.id, u.email::text AS "email!", u.display_name
        FROM users u
        JOIN user_attributes a ON a.user_id = u.id
        WHERE a.key = 'manager'
          AND a.value #>> '{}' = $1
        ORDER BY u.email
        "#,
        manager_id.to_string(),
    )
    .fetch_all(pool)
    .await
}
