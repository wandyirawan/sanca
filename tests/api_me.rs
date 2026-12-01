//! Test akun sendiri: profil, ubah nama, ganti password, dan penonaktifan.
//!
//! Jalur ini tidak memakai permission apa pun — cukup login — tetapi hanya
//! boleh menyentuh milik pemegang token.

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

/// Password fixture, cukup panjang untuk kebijakan hashing.
const PASSWORD: &str = "password-uji-yang-panjang";
/// Password baru yang juga lolos kebijakan.
const PASSWORD_BARU: &str = "password-baru-yang-panjang";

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

/// Buat user aktif tanpa role apa pun; mengembalikan email-nya.
async fn plain_user(pool: &PgPool, email: &str) -> String {
    let hash = hash_password(PASSWORD, &SecretString::from(pepper())).expect("hash password gagal");
    users::insert(pool, email, &hash, "Penguji")
        .await
        .expect("gagal membuat user fixture");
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

/// Login penuh: status, access token, dan refresh token.
async fn login_full(app: &Router, email: &str, password: &str) -> (StatusCode, String, String) {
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
    let access = body["access_token"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let refresh = body["refresh_token"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    (status, access, refresh)
}

#[sqlx::test]
async fn profil_sendiri_bisa_dibaca_dan_nama_bisa_diubah(pool: PgPool) {
    sync_permissions(&pool).await;
    plain_user(&pool, "mandiri@example.com").await;
    let app = build_app(test_state(pool));
    let (status, token, _) = login_full(&app, "mandiri@example.com", PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "login fixture harus 200");

    let (status, body) = send(
        &app,
        json_request("GET", "/api/users/me", Value::Null, Some(&token)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "GET /me harus 200: {body}");
    assert_eq!(body["email"], "mandiri@example.com");
    assert_eq!(body["status"], "active");
    assert!(
        body.get("attributes").is_none(),
        "tanpa atribut, field-nya dihilangkan: {body}"
    );

    let (status, body) = send(
        &app,
        json_request(
            "PATCH",
            "/api/users/me",
            json!({ "display_name": "Nama Baru" }),
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "PATCH /me harus 200: {body}");
    assert_eq!(body["display_name"], "Nama Baru");

    let (status, _) = send(
        &app,
        json_request(
            "PATCH",
            "/api/users/me",
            json!({ "display_name": "   " }),
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "nama kosong 400");
}

#[sqlx::test]
async fn ganti_password_salah_ditolak_benar_mencabut_sesi(pool: PgPool) {
    sync_permissions(&pool).await;
    plain_user(&pool, "mandiri@example.com").await;
    let app = build_app(test_state(pool));
    let (status, token, refresh) = login_full(&app, "mandiri@example.com", PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "login fixture harus 200");

    let (status, _) = send(
        &app,
        json_request(
            "POST",
            "/api/users/me/password",
            json!({ "current_password": "salah-tapi-panjang", "new_password": PASSWORD_BARU }),
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "password lama salah 400");

    let (status, _) = send(
        &app,
        json_request(
            "POST",
            "/api/users/me/password",
            json!({ "current_password": PASSWORD, "new_password": "pendek" }),
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "password baru pendek 400");

    let (status, _) = send(
        &app,
        json_request(
            "POST",
            "/api/users/me/password",
            json!({ "current_password": PASSWORD, "new_password": PASSWORD_BARU }),
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "ganti password harus 204");

    // Sesi lama (refresh token) sudah dicabut.
    let (status, _) = send(
        &app,
        json_request(
            "POST",
            "/api/auth/refresh",
            json!({ "refresh_token": refresh }),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "refresh lama harus 401");

    // Login dengan password baru berhasil, yang lama ditolak.
    let (status, _, _) = login_full(&app, "mandiri@example.com", PASSWORD).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "password lama harus 401");
    let (status, _, _) = login_full(&app, "mandiri@example.com", PASSWORD_BARU).await;
    assert_eq!(status, StatusCode::OK, "password baru bisa login");
}

#[sqlx::test]
async fn nonaktifkan_sendiri_menutup_login_dan_refresh(pool: PgPool) {
    sync_permissions(&pool).await;
    plain_user(&pool, "mandiri@example.com").await;
    let app = build_app(test_state(pool));
    let (status, token, refresh) = login_full(&app, "mandiri@example.com", PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "login fixture harus 200");

    let (status, _) = send(
        &app,
        json_request("DELETE", "/api/users/me", Value::Null, Some(&token)),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "DELETE /me harus 204");

    let (status, body) = send(
        &app,
        json_request("GET", "/api/users/me", Value::Null, Some(&token)),
    )
    .await;
    // Token lama masih sah sampai exp ( tradeoff yang didokumentasikan), tetapi
    // datanya jujur: status sudah disabled.
    assert_eq!(
        status,
        StatusCode::OK,
        "token lama masih lolos sampai exp: {body}"
    );
    assert_eq!(body["status"], "disabled");

    let (status, _, _) = login_full(&app, "mandiri@example.com", PASSWORD).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "login setelah nonaktif 401"
    );

    let (status, _) = send(
        &app,
        json_request(
            "POST",
            "/api/auth/refresh",
            json!({ "refresh_token": refresh }),
            None,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "refresh setelah nonaktif 401"
    );
}

#[sqlx::test]
async fn akun_sendiri_tanpa_token_401(pool: PgPool) {
    sync_permissions(&pool).await;
    plain_user(&pool, "mandiri@example.com").await;
    let app = build_app(test_state(pool));

    for (method, uri) in [
        ("GET", "/api/users/me"),
        ("PATCH", "/api/users/me"),
        ("DELETE", "/api/users/me"),
        ("POST", "/api/users/me/password"),
        ("GET", "/api/users/me/attributes"),
    ] {
        let (status, _) = send(&app, json_request(method, uri, Value::Null, None)).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{method} {uri} tanpa token 401"
        );
    }
}
