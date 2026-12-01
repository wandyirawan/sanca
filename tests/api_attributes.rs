//! Test atribut user: baca/tulis/hapus milik sendiri dan milik user lain,
//! validasi kunci dan nilai, serta aturan khusus kunci `manager` (hierarki).
//!
//! Semua test memakai database sementara `#[sqlx::test]` dan router hasil
//! `build_app`, jadi middleware registry ikut berjalan seperti di produksi.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::BodyExt;
use sanca::auth::keys::SigningKey;
use sanca::auth::password::hash_password;
use sanca::config::{Config, Environment, LogFormat};
use sanca::db::users;
use sanca::rbac::sync as rbac_sync;
use sanca::startup::build_app;
use sanca::state::AppState;
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

/// Id app `core` dari migrasi seed.
const CORE_APP_ID: &str = "0192f3a4-5b6c-7d8e-9f01-234567890abc";
/// Password fixture, cukup panjang untuk kebijakan hashing.
const PASSWORD: &str = "password-uji-yang-panjang";

/// Pepper uji 32 byte, sama untuk config dan hashing.
fn pepper() -> String {
    STANDARD.encode([7u8; 32])
}

/// Config dev minimal untuk test; tidak menyentuh filesystem.
fn test_config() -> Config {
    Config {
        iam_bind: "127.0.0.1:0".into(),
        environment: Environment::Dev,
        log_format: LogFormat::Pretty,
        iam_public_url: "https://iam.test".into(),
        jwt_kid: "test-kid".into(),
        jwt_private_key_pem: None,
        jwt_private_key_path: None,
        sanca_key_dir: None,
        argon2_pepper: SecretString::from(pepper()),
        argon2_pepper_version: 1,
        client_secret_pepper: SecretString::from(STANDARD.encode([9u8; 32])),
        log_dir: std::env::temp_dir(),
    }
}

/// State test dengan signing key di memori.
fn test_state(pool: PgPool) -> AppState {
    let config = test_config();
    let signing = SigningKey::load_or_generate(&config).expect("gagal membuat signing key test");
    AppState::new(pool, config, signing)
}

/// Isi tabel permission dari registry, seperti yang dilakukan startup.
async fn sync_permissions(pool: &PgPool) {
    rbac_sync::sync(pool)
        .await
        .expect("sync permission gagal di fixture");
}

/// Buat user aktif dengan satu role di app core dan permission yang diminta.
async fn fixture_user(pool: &PgPool, email: &str, role_key: &str, permissions: &[&str]) -> Uuid {
    let hash = hash_password(PASSWORD, &SecretString::from(pepper())).expect("hash password gagal");
    let user = users::insert(pool, email, &hash, "Penguji")
        .await
        .expect("gagal membuat user fixture");

    let core_app = Uuid::parse_str(CORE_APP_ID).unwrap();
    let role_id = Uuid::now_v7();

    sqlx::query("INSERT INTO roles (id, app_id, key, name) VALUES ($1, $2, $3, $4)")
        .bind(role_id)
        .bind(core_app)
        .bind(role_key)
        .bind(format!("Role {role_key}"))
        .execute(pool)
        .await
        .expect("gagal membuat role fixture");

    for key in permissions {
        let permission_id: Uuid =
            sqlx::query_scalar("SELECT id FROM permissions WHERE app_id = $1 AND key = $2")
                .bind(core_app)
                .bind(key)
                .fetch_one(pool)
                .await
                .unwrap_or_else(|err| panic!("permission {key} harus ada dari sync: {err}"));

        sqlx::query("INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)")
            .bind(role_id)
            .bind(permission_id)
            .execute(pool)
            .await
            .expect("gagal menghubungkan role dan permission");
    }

    sqlx::query("INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)")
        .bind(user.id)
        .bind(role_id)
        .execute(pool)
        .await
        .expect("gagal memberi role ke user");

    user.id
}

/// Beri user role sistem `superadmin` milik app core.
async fn give_superadmin(pool: &PgPool, user_id: Uuid) {
    let role_id: Uuid =
        sqlx::query_scalar("SELECT id FROM roles WHERE app_id = $1 AND key = 'superadmin'")
            .bind(Uuid::parse_str(CORE_APP_ID).unwrap())
            .fetch_one(pool)
            .await
            .expect("role superadmin harus ada dari seed");

    sqlx::query("INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)")
        .bind(user_id)
        .bind(role_id)
        .execute(pool)
        .await
        .expect("gagal memberi role superadmin");
}

/// User superadmin siap pakai; mengembalikan email-nya.
async fn superadmin_fixture(pool: &PgPool) -> String {
    let email = "admin-uji@example.com";
    let id = fixture_user(pool, email, "admin-uji", &[]).await;
    give_superadmin(pool, id).await;
    email.to_string()
}

/// Request JSON; token opsional.
fn json_request(method: &str, uri: &str, body: Value, token: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");

    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }

    builder.body(Body::from(body.to_string())).unwrap()
}

/// Kirim request dan kembalikan status serta body JSON.
async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();

    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };

    (status, body)
}

/// Login dan kembalikan access token, atau panik kalau login gagal.
async fn login(app: &Router, email: &str, password: &str) -> String {
    let (status, body) = send(
        app,
        json_request(
            "POST",
            "/api/auth/login",
            json!({ "email": email, "password": password, "app_slug": "core" }),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login fixture harus 200: {body}");
    body["access_token"]
        .as_str()
        .expect("access_token ada")
        .to_string()
}

/// Buat user biasa lewat API admin, kembalikan id-nya.
async fn create_user(app: &Router, token: &str, email: &str) -> String {
    let (status, body) = send(
        app,
        json_request(
            "POST",
            "/api/users",
            json!({ "email": email, "password": PASSWORD, "display_name": "Target" }),
            Some(token),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "pembuatan user harus 201: {body}"
    );
    body["id"].as_str().expect("id ada").to_string()
}

#[sqlx::test]
async fn admin_bisa_kelola_atribut_user_lain(pool: PgPool) {
    sync_permissions(&pool).await;
    let admin = superadmin_fixture(&pool).await;
    let app = build_app(test_state(pool));
    let token = login(&app, &admin, PASSWORD).await;
    let target = create_user(&app, &token, "target@example.com").await;

    let (status, _) = send(
        &app,
        json_request(
            "PUT",
            &format!("/api/users/{target}/attributes"),
            json!({ "departemen": "gudang", "lantai": 2 }),
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "PUT atribut harus 204");

    let (status, body) = send(
        &app,
        json_request(
            "GET",
            &format!("/api/users/{target}/attributes"),
            Value::Null,
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "GET atribut harus 200: {body}");
    assert_eq!(body["departemen"], "gudang");
    assert_eq!(body["lantai"], 2);

    let (status, _) = send(
        &app,
        json_request(
            "DELETE",
            &format!("/api/users/{target}/attributes/lantai"),
            Value::Null,
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "DELETE atribut harus 204");

    let (status, body) = send(
        &app,
        json_request(
            "GET",
            &format!("/api/users/{target}/attributes"),
            Value::Null,
            Some(&token),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "GET setelah hapus harus 200: {body}"
    );
    assert!(
        body.get("lantai").is_none(),
        "kunci yang dihapus hilang: {body}"
    );
    assert_eq!(body["departemen"], "gudang");
}

#[sqlx::test]
async fn atribut_sendiri_tidak_butuh_permission(pool: PgPool) {
    sync_permissions(&pool).await;
    // Role tanpa permission apa pun: semua route admin harus 403, route milik
    // sendiri tetap 200 karena hanya butuh login.
    fixture_user(&pool, "mandiri@example.com", "mandiri", &[]).await;
    let app = build_app(test_state(pool));
    let token = login(&app, "mandiri@example.com", PASSWORD).await;

    let (status, _) = send(
        &app,
        json_request(
            "PUT",
            "/api/users/me/attributes",
            json!({ "zona": "wib", "notifikasi": true }),
            Some(&token),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "PUT milik sendiri harus 204"
    );

    let (status, body) = send(
        &app,
        json_request("GET", "/api/users/me/attributes", Value::Null, Some(&token)),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "GET milik sendiri harus 200: {body}"
    );
    assert_eq!(body["zona"], "wib");
    assert_eq!(body["notifikasi"], true);

    let (status, body) = send(
        &app,
        json_request("GET", "/api/users/me", Value::Null, Some(&token)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "profil sendiri harus 200: {body}");
    assert_eq!(body["attributes"]["zona"], "wib");
}

#[sqlx::test]
async fn kunci_buruk_dan_nilai_raksasa_ditolak_400(pool: PgPool) {
    sync_permissions(&pool).await;
    fixture_user(&pool, "mandiri@example.com", "mandiri", &[]).await;
    let app = build_app(test_state(pool));
    let token = login(&app, "mandiri@example.com", PASSWORD).await;

    for kunci in ["", "kunci dengan spasi", &"k".repeat(65)] {
        let (status, _) = send(
            &app,
            json_request(
                "PUT",
                "/api/users/me/attributes",
                json!({ kunci: "nilai" }),
                Some(&token),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "kunci {kunci:?} harus 400");
    }

    let besar = "x".repeat(9000);
    let (status, _) = send(
        &app,
        json_request(
            "PUT",
            "/api/users/me/attributes",
            json!({ "blob": besar }),
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "nilai 9KB harus 400");
}

#[sqlx::test]
async fn manager_harus_user_aktif_lain_dan_tanpa_siklus(pool: PgPool) {
    sync_permissions(&pool).await;
    let admin = superadmin_fixture(&pool).await;
    let app = build_app(test_state(pool));
    let token = login(&app, &admin, PASSWORD).await;
    let a = create_user(&app, &token, "a@example.com").await;
    let b = create_user(&app, &token, "b@example.com").await;
    let asing = Uuid::now_v7().to_string();

    // Menunjuk diri sendiri ditolak.
    let (status, _) = send(
        &app,
        json_request(
            "PUT",
            &format!("/api/users/{a}/attributes"),
            json!({ "manager": a }),
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "manager diri sendiri 400");

    // User yang tidak ada ditolak.
    let (status, _) = send(
        &app,
        json_request(
            "PUT",
            &format!("/api/users/{a}/attributes"),
            json!({ "manager": asing }),
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "manager asing 400");

    // Bukan string ditolak.
    let (status, _) = send(
        &app,
        json_request(
            "PUT",
            &format!("/api/users/{a}/attributes"),
            json!({ "manager": 42 }),
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "manager angka 400");

    // Rantai sah: A melapor ke B.
    let (status, _) = send(
        &app,
        json_request(
            "PUT",
            &format!("/api/users/{a}/attributes"),
            json!({ "manager": b }),
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "manager sah 204");

    // Siklus: B melapor ke A ditolak karena A sudah melapor ke B.
    let (status, _) = send(
        &app,
        json_request(
            "PUT",
            &format!("/api/users/{b}/attributes"),
            json!({ "manager": a }),
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "siklus manager 400");

    // Detail admin memuat atribut manager apa adanya (id user B).
    let (status, body) = send(
        &app,
        json_request("GET", &format!("/api/users/{a}"), Value::Null, Some(&token)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "detail harus 200: {body}");
    assert_eq!(body["attributes"]["manager"], b);
}

#[sqlx::test]
async fn manager_nonaktif_ditolak(pool: PgPool) {
    sync_permissions(&pool).await;
    let admin = superadmin_fixture(&pool).await;
    let app = build_app(test_state(pool));
    let token = login(&app, &admin, PASSWORD).await;
    let atasan = create_user(&app, &token, "atasan@example.com").await;
    let bawahan = create_user(&app, &token, "bawahan@example.com").await;

    let (status, _) = send(
        &app,
        json_request(
            "PATCH",
            &format!("/api/users/{atasan}"),
            json!({ "status": "disabled" }),
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "nonaktifkan atasan dulu: 200");

    let (status, _) = send(
        &app,
        json_request(
            "PUT",
            &format!("/api/users/{bawahan}/attributes"),
            json!({ "manager": atasan }),
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "manager nonaktif 400");
}

#[sqlx::test]
async fn atribut_tanpa_token_401_tanpa_permission_403(pool: PgPool) {
    sync_permissions(&pool).await;
    fixture_user(&pool, "mandiri@example.com", "mandiri", &[]).await;
    let target = fixture_user(&pool, "target@example.com", "target", &[]).await;
    let app = build_app(test_state(pool));
    let token = login(&app, "mandiri@example.com", PASSWORD).await;

    let (status, _) = send(
        &app,
        json_request("GET", "/api/users/me/attributes", Value::Null, None),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "tanpa token 401");

    let (status, _) = send(
        &app,
        json_request(
            "GET",
            &format!("/api/users/{target}/attributes"),
            Value::Null,
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "tanpa user:read 403");

    let (status, _) = send(
        &app,
        json_request(
            "GET",
            &format!("/api/users/{}/attributes", Uuid::now_v7()),
            Value::Null,
            Some(&token),
        ),
    )
    .await;
    // Registry menolak lebih dulu (403) sebelum handler sempat menjawab 404.
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "id asing tanpa permission tetap 403"
    );
}
