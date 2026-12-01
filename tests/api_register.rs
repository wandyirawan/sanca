//! Test pendaftaran mandiri: lahir `pending`, antrean persetujuan admin,
//! duplikat, validasi, dan batas per IP.
//!
//! Register adalah satu-satunya endpoint tulis publik selain login/refresh:
//! setiap perilaku di sini diuji karena permukaannya terbuka ke internet.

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

/// Daftar lewat endpoint publik.
async fn register(app: &Router, email: &str, password: &str) -> (StatusCode, Value) {
    send(
        app,
        json_request(
            "POST",
            "/api/auth/register",
            json!({ "email": email, "password": password }),
            None,
        ),
    )
    .await
}

/// Login dan kembalikan statusnya saja.
async fn login_status(app: &Router, email: &str, password: &str) -> StatusCode {
    let (status, _) = send(
        app,
        json_request(
            "POST",
            "/api/auth/login",
            json!({ "email": email, "password": password, "app_slug": "core" }),
            None,
        ),
    )
    .await;
    status
}

/// User superadmin siap pakai; mengembalikan access token-nya.
async fn admin_token(app: &Router, pool: &PgPool) -> String {
    let hash = hash_password(PASSWORD, &SecretString::from(pepper())).expect("hash password gagal");
    let user = users::insert(pool, "admin-uji@example.com", &hash, "Admin")
        .await
        .expect("gagal membuat admin fixture");

    let role_id: Uuid =
        sqlx::query_scalar("SELECT id FROM roles WHERE app_id = $1 AND key = 'superadmin'")
            .bind(Uuid::parse_str(CORE_APP_ID).unwrap())
            .fetch_one(pool)
            .await
            .expect("role superadmin harus ada dari seed");
    sqlx::query("INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)")
        .bind(user.id)
        .bind(role_id)
        .execute(pool)
        .await
        .expect("gagal memberi role superadmin");

    let (status, body) = send(
        app,
        json_request(
            "POST",
            "/api/auth/login",
            json!({ "email": "admin-uji@example.com", "password": PASSWORD, "app_slug": "core" }),
            None,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "login admin fixture harus 200: {body}"
    );
    body["access_token"]
        .as_str()
        .expect("access_token ada")
        .to_string()
}

#[sqlx::test]
async fn register_lahir_pending_dan_belum_bisa_login(pool: PgPool) {
    sync_permissions(&pool).await;
    let app = build_app(test_state(pool));

    let (status, body) = register(&app, "pendaftar@example.com", PASSWORD).await;
    assert_eq!(status, StatusCode::CREATED, "register harus 201: {body}");
    assert_eq!(body["email"], "pendaftar@example.com");
    assert_eq!(body["status"], "pending");
    assert!(
        body.get("password_hash").is_none(),
        "respons register tidak boleh memuat hash: {body}"
    );

    let status = login_status(&app, "pendaftar@example.com", PASSWORD).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "akun pending belum boleh login"
    );
}

#[sqlx::test]
async fn aktivasi_admin_membuka_login_tanpa_role(pool: PgPool) {
    sync_permissions(&pool).await;
    let app = build_app(test_state(pool.clone()));
    let admin = admin_token(&app, &pool).await;

    let (status, body) = register(&app, "disetujui@example.com", PASSWORD).await;
    assert_eq!(status, StatusCode::CREATED, "register harus 201: {body}");
    let id = body["id"].as_str().expect("id ada");

    // Antrean persetujuan: admin melihat pendaftar di filter pending.
    let (status, daftar) = send(
        &app,
        json_request(
            "GET",
            "/api/users?status=pending",
            Value::Null,
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "daftar pending harus 200: {daftar}");
    let email_terdaftar = daftar
        .as_array()
        .expect("daftar harus array")
        .iter()
        .any(|user| user["email"] == "disetujui@example.com");
    assert!(email_terdaftar, "pendaftar ada di antrean: {daftar}");

    // Persetujuan = aktifkan status lewat endpoint admin biasa.
    let (status, body) = send(
        &app,
        json_request(
            "PATCH",
            &format!("/api/users/{id}"),
            json!({ "status": "active" }),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "aktivasi harus 200: {body}");
    assert_eq!(body["status"], "active");

    // Setelah disetujui, login berhasil dengan scope kosong (belum ada role).
    let (status, body) = send(
        &app,
        json_request(
            "POST",
            "/api/auth/login",
            json!({ "email": "disetujui@example.com", "password": PASSWORD, "app_slug": "core" }),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login setelah aktivasi 200: {body}");
}

#[sqlx::test]
async fn register_duplikat_409_dan_email_buruk_400(pool: PgPool) {
    sync_permissions(&pool).await;
    let app = build_app(test_state(pool));

    let (status, _) = register(&app, "ganda@example.com", PASSWORD).await;
    assert_eq!(status, StatusCode::CREATED, "pendaftaran pertama 201");

    let (status, body) = register(&app, "GANDA@example.com", PASSWORD).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "email sama beda kapital tetap konflik (citext): {body}"
    );

    for email in [
        "bukan-email",
        "tanpa-domain@",
        "@tanpa-lokal.id",
        "ada spasi@x.id",
        "",
    ] {
        let (status, _) = register(&app, email, PASSWORD).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "email {email:?} harus 400");
    }

    let (status, _) = register(&app, "baru@example.com", "pendek").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "password pendek 400");
}

#[sqlx::test]
async fn register_dibatasi_lima_kali_per_ip(pool: PgPool) {
    sync_permissions(&pool).await;
    let app = build_app(test_state(pool));

    for nomor in 0..5 {
        let (status, _) = register(&app, &format!("massal{nomor}@example.com"), PASSWORD).await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "pendaftaran ke-{nomor} masih 201"
        );
    }

    let (status, _) = register(&app, "massal5@example.com", PASSWORD).await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "pendaftaran ke-6 dari IP sama harus 429"
    );
}

#[sqlx::test]
async fn register_body_rusak_ditolak(pool: PgPool) {
    let app = build_app(test_state(pool));

    // Bukan JSON sama sekali: sintaks rusak dijawab 400 oleh ekstraktor axum.
    let request = Request::builder()
        .method("POST")
        .uri("/api/auth/register")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("bukan json"))
        .unwrap();
    let (status, _) = send(&app, request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "sintaks rusak 400");

    // JSON valid tetapi bentuknya salah: 422.
    let (status, _) = send(
        &app,
        json_request("POST", "/api/auth/register", json!({"email": 1}), None),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "bentuk salah 422");
}
