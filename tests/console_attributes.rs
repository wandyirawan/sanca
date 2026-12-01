//! Test console untuk atribut dan antrean persetujuan: modal detail memuat
//! atribut, atasan, dan bawahan; filter `?status=pending` menampilkan pendaftar.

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
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

/// App `core` dari migrasi seed.
const CORE_APP_ID: &str = "0192f3a4-5b6c-7d8e-9f01-234567890abc";
/// Password fixture yang dipakai juga saat membuat user baru.
const PASSWORD: &str = "password-uji-yang-panjang";

fn pepper() -> String {
    STANDARD.encode([7u8; 32])
}

fn config_with(environment: Environment) -> Config {
    Config {
        iam_bind: "127.0.0.1:0".into(),
        environment,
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

fn test_state(pool: PgPool) -> AppState {
    let config = config_with(Environment::Dev);
    let signing = SigningKey::load_or_generate(&config).expect("gagal membuat signing key test");
    AppState::new(pool, config, signing)
}

fn app(pool: PgPool) -> Router {
    build_app(test_state(pool))
}

/// Isi tabel permission dari registry, seperti yang dilakukan startup.
async fn sync_permissions(pool: &PgPool) {
    rbac_sync::sync(pool)
        .await
        .expect("sync permission gagal di fixture");
}

/// Buat user aktif dengan satu role di app core berisi permission yang diminta.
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

/// Access token lewat API, supaya test ini fokus pada layar console.
async fn access_token(app: &Router, email: &str) -> String {
    let login = Request::builder()
        .method("POST")
        .uri("/api/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({ "email": email, "password": PASSWORD, "app_slug": "core" })
                .to_string(),
        ))
        .unwrap();

    let response = app.clone().oneshot(login).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "login fixture harus berhasil"
    );

    let json: serde_json::Value =
        serde_json::from_str(&body_text(response).await).expect("respons login harus JSON");
    json["access_token"]
        .as_str()
        .expect("access_token ada")
        .to_string()
}

/// Cookie sesi console untuk satu user.
fn session_cookie(access: &str) -> String {
    format!("sanca_access={access}")
}

async fn body_text(response: axum::response::Response) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&bytes).to_string()
}

/// GET satu path console dengan cookie sesi; kembalikan status dan HTML.
async fn get_console(app: &Router, uri: &str, access: &str) -> (StatusCode, String) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(uri)
                .header(header::COOKIE, session_cookie(access))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let status = response.status();
    (status, body_text(response).await)
}

/// PUT atribut lewat API dengan token admin.
async fn put_attributes(
    app: &Router,
    token: &str,
    user_id: &Uuid,
    body: serde_json::Value,
) -> StatusCode {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/api/users/{user_id}/attributes"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    response.status()
}

#[sqlx::test]
async fn detail_menampilkan_atribut_atasan_dan_bawahan(pool: PgPool) {
    sync_permissions(&pool).await;
    let atasan = fixture_user(
        &pool,
        "atasan@example.com",
        "kelola",
        &["user:read", "user:write"],
    )
    .await;
    let bawahan = fixture_user(&pool, "bawahan@example.com", "staf", &[]).await;
    let app = app(pool);
    let token = access_token(&app, "atasan@example.com").await;

    assert_eq!(
        put_attributes(
            &app,
            &token,
            &atasan,
            serde_json::json!({ "departemen": "gudang" })
        )
        .await,
        StatusCode::NO_CONTENT,
        "pasang atribut atasan"
    );
    assert_eq!(
        put_attributes(
            &app,
            &token,
            &bawahan,
            serde_json::json!({ "manager": atasan.to_string() })
        )
        .await,
        StatusCode::NO_CONTENT,
        "pasang manager bawahan"
    );

    // Nama tampilan dibedakan supaya test tidak lolos karena kebetulan sama.
    for (id, nama) in [(&atasan, "Atasan Hebat"), (&bawahan, "Bawahan Rajin")] {
        let respons = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/users/{id}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::from(
                        serde_json::json!({ "display_name": nama }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(respons.status(), StatusCode::OK, "ubah nama {nama}");
    }

    let (status, html) = get_console(&app, &format!("/console/users/{bawahan}"), &token).await;
    assert_eq!(status, StatusCode::OK, "detail bawahan 200");
    assert!(
        html.contains("Atasan Hebat"),
        "detail bawahan memuat nama atasan: {html}"
    );

    let (status, html) = get_console(&app, &format!("/console/users/{atasan}"), &token).await;
    assert_eq!(status, StatusCode::OK, "detail atasan 200");
    assert!(
        html.contains("departemen") && html.contains("gudang"),
        "detail atasan memuat atributnya: {html}"
    );
    assert!(
        html.contains("Bawahan Rajin"),
        "detail atasan memuat bawahan: {html}"
    );
}

#[sqlx::test]
async fn filter_pending_menampilkan_antrean_persetujuan(pool: PgPool) {
    sync_permissions(&pool).await;
    fixture_user(
        &pool,
        "admin@example.com",
        "kelola",
        &["user:read", "user:write"],
    )
    .await;
    let app = app(pool);
    let token = access_token(&app, "admin@example.com").await;

    // Satu pendaftar lewat jalur publik.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "email": "antre@example.com", "password": PASSWORD })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED, "register 201");

    // Email admin tampil juga di navbar layout, jadi yang dihitung adalah baris
    // data tabel: 1 header + N user.
    let baris = |html: &str| html.matches("<tr>").count();

    let (status, html) = get_console(&app, "/console/users?status=pending", &token).await;
    assert_eq!(status, StatusCode::OK, "filter pending 200");
    assert!(
        html.contains("antre@example.com"),
        "pendaftar ada di antrean: {html}"
    );
    assert_eq!(
        baris(&html),
        2,
        "filter pending hanya memuat 1 baris pendaftar: {html}"
    );
    assert!(
        html.contains("Menunggu"),
        "chip filter Menunggu dirender: {html}"
    );

    let (status, html) = get_console(&app, "/console/users?status=active", &token).await;
    assert_eq!(status, StatusCode::OK, "filter active 200");
    assert_eq!(
        baris(&html),
        2,
        "filter active hanya memuat 1 baris admin: {html}"
    );
    assert!(
        !html.contains("antre@example.com"),
        "pendaftar tidak bocor ke filter active"
    );

    let (status, html) = get_console(&app, "/console/users?status=usil", &token).await;
    assert_eq!(status, StatusCode::OK, "status asing jatuh ke semua: 200");
    assert!(
        html.contains("antre@example.com"),
        "status asing menampilkan semua: {html}"
    );
}
