//! Test registrasi app `lengkeng` dari seed migrasi 0006.
//!
//! Yang dibuktikan di sini adalah sisi sanca dari wandyirawan/sanca#2:
//! app `lengkeng` ada sebagai app service aktif, katalog role/permission
//! lengkeng ter-seed, dan login dengan `app_slug=lengkeng` menerbitkan
//! token beraud lengkeng yang membawa role admin/superadmin beserta
//! permission mutasi kandidat `lengkeng.master.write`. Gate mutasi di
//! layanan lengkeng sendiri adalah milik wandyirawan/lengkeng#2; test ini
//! berhenti pada bentuk token yang gate itu periksa.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::BodyExt;
use sanca::auth::jwt::verify_access;
use sanca::auth::keys::SigningKey;
use sanca::auth::password::hash_password;
use sanca::config::{Config, Environment, LogFormat};
use sanca::db::{apps, rbac, users};
use sanca::startup::build_app;
use sanca::state::AppState;
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

/// Slug app yang di-seed migrasi 0006.
const LENGKENG: &str = "lengkeng";
/// Permission mutasi kandidat dari wandyirawan/lengkeng#2.
const MASTER_WRITE: &str = "lengkeng.master.write";
/// Password fixture, memenuhi kebijakan hashing seperti di api_auth.
const PASSWORD: &str = "password-uji-yang-panjang";

/// Pepper uji 32 byte, sama untuk config dan hashing (pola api_auth).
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

/// Rakit state test: key dev dibuat di memori, penghitung rate limit kosong.
fn test_state(pool: PgPool) -> AppState {
    let config = test_config();
    let signing = SigningKey::load_or_generate(&config).expect("gagal membuat signing key test");
    AppState::new(pool, config, signing)
}

/// User aktif fixture; role lengkeng diberikan terpisah per test.
async fn fixture_user(pool: &PgPool, email: &str) -> Uuid {
    let hash = hash_password(PASSWORD, &SecretString::from(pepper())).expect("hash password gagal");
    users::insert(pool, email, &hash, "Operator Lengkeng")
        .await
        .expect("gagal membuat user fixture")
        .id
}

/// Id role lengkeng berdasarkan key; seed 0006 yang wajib membuatnya ada.
/// Query runtime (bukan macro `query_scalar!`) supaya cache `.sqlx/` tidak
/// perlu berubah hanya demi test ini, sama seperti fixture test lain.
async fn lengkeng_role_id(pool: &PgPool, key: &str) -> Uuid {
    sqlx::query_scalar::<_, Uuid>(
        "SELECT r.id FROM roles r JOIN apps a ON a.id = r.app_id \
         WHERE a.slug = 'lengkeng' AND r.key = $1",
    )
    .bind(key)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|_| panic!("role {key} lengkeng harus ada dari seed 0006"))
}

/// Beri user satu role lengkeng. Pemberian lewat SQL di test karena
/// API/console RBAC sanca memang terkunci di app core (lihat runbook).
async fn beri_role_lengkeng(pool: &PgPool, user_id: Uuid, key: &str) {
    let role_id = lengkeng_role_id(pool, key).await;
    rbac::assign_role(pool, user_id, role_id, user_id)
        .await
        .expect("gagal memberi role lengkeng");
}

/// Request JSON; token opsional.
fn json_request(method: &str, uri: &str, body: Value, token: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::USER_AGENT, "test-agent");

    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }

    builder.body(Body::from(body.to_string())).unwrap()
}

/// Kirim request ke router dan kembalikan status + body JSON.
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

/// Login ke app lengkeng lalu kembalikan status + body.
async fn login_lengkeng(app: &Router, email: &str) -> (StatusCode, Value) {
    send(
        app,
        json_request(
            "POST",
            "/api/auth/login",
            json!({ "email": email, "password": PASSWORD, "app_slug": LENGKENG }),
            None,
        ),
    )
    .await
}

#[sqlx::test]
async fn seed_lengkeng_membuat_app_role_dan_permission(pool: PgPool) {
    let app = apps::by_slug(&pool, LENGKENG)
        .await
        .expect("query app lengkeng gagal")
        .expect("app lengkeng harus ada dari seed 0006");
    assert!(app.is_active, "app lengkeng harus aktif sejak seed");

    let kind: String = sqlx::query_scalar("SELECT kind::text FROM apps WHERE slug = 'lengkeng'")
        .fetch_one(&pool)
        .await
        .expect("query kind lengkeng gagal");
    assert_eq!(
        kind, "service",
        "lengkeng mengikuti preseden salak: service"
    );

    let admin_system: bool = sqlx::query_scalar(
        "SELECT r.is_system FROM roles r JOIN apps a ON a.id = r.app_id \
         WHERE a.slug = 'lengkeng' AND r.key = 'admin'",
    )
    .fetch_one(&pool)
    .await
    .expect("query is_system role admin lengkeng gagal");
    assert!(!admin_system, "role admin lengkeng bukan role sistem");

    let superadmin_system: bool = sqlx::query_scalar(
        "SELECT r.is_system FROM roles r JOIN apps a ON a.id = r.app_id \
         WHERE a.slug = 'lengkeng' AND r.key = 'superadmin'",
    )
    .fetch_one(&pool)
    .await
    .expect("query is_system role superadmin lengkeng gagal");
    assert!(superadmin_system, "role superadmin lengkeng harus sistem");

    for key in ["admin", "superadmin"] {
        let role_id = lengkeng_role_id(&pool, key).await;
        let keys = rbac::permissions_of_role(&pool, role_id)
            .await
            .expect("query permission role lengkeng gagal");
        assert_eq!(
            keys,
            vec![MASTER_WRITE.to_string()],
            "role {key} lengkeng harus memegang permission mutasi kandidat"
        );
    }

    // Kredensial client tidak ikut ter-seed: secret harus lahir dari
    // `sanca app rotate-secret lengkeng`, bukan dari SQL statis.
    let kredensial: i64 =
        sqlx::query_scalar("SELECT count(*) FROM app_credentials WHERE app_id = $1")
            .bind(app.id)
            .fetch_one(&pool)
            .await
            .expect("query kredensial lengkeng gagal");
    assert_eq!(kredensial, 0, "seed tidak boleh menerbitkan kredensial");
}

#[sqlx::test]
async fn login_admin_lengkeng_membawa_role_dan_scope_mutasi(pool: PgPool) {
    let user_id = fixture_user(&pool, "admin-lengkeng@example.com").await;
    beri_role_lengkeng(&pool, user_id, "admin").await;
    let lengkeng_app = apps::by_slug(&pool, LENGKENG)
        .await
        .expect("query app lengkeng gagal")
        .expect("app lengkeng harus ada dari seed 0006");

    let state = test_state(pool);
    let config = state.config.clone();
    let signing = state.signing.clone();
    let app = build_app(state);

    let (status, body) = login_lengkeng(&app, "admin-lengkeng@example.com").await;
    assert_eq!(status, StatusCode::OK, "login lengkeng harus 200: {body}");

    let access = body["access_token"].as_str().expect("access_token ada");
    let claims =
        verify_access(&config, &signing, access, LENGKENG).expect("token harus lolos verifikasi");

    assert_eq!(claims.aud, LENGKENG);
    assert_eq!(claims.azp, lengkeng_app.id.to_string());
    assert_eq!(claims.typ, "user");
    assert_eq!(claims.role, vec!["admin".to_string()]);
    assert!(
        claims.scope.iter().any(|scope| scope == MASTER_WRITE),
        "scope harus memuat {MASTER_WRITE}: {:?}",
        claims.scope
    );
    assert!(!claims.sid.is_empty(), "token user harus punya sesi");
}

#[sqlx::test]
async fn login_superadmin_lengkeng_membawa_role_superadmin(pool: PgPool) {
    let user_id = fixture_user(&pool, "super-lengkeng@example.com").await;
    beri_role_lengkeng(&pool, user_id, "superadmin").await;

    let state = test_state(pool);
    let config = state.config.clone();
    let signing = state.signing.clone();
    let app = build_app(state);

    let (status, body) = login_lengkeng(&app, "super-lengkeng@example.com").await;
    assert_eq!(status, StatusCode::OK, "login lengkeng harus 200: {body}");

    let access = body["access_token"].as_str().expect("access_token ada");
    let claims =
        verify_access(&config, &signing, access, LENGKENG).expect("token harus lolos verifikasi");
    assert_eq!(claims.role, vec!["superadmin".to_string()]);
    assert!(
        claims.scope.iter().any(|scope| scope == MASTER_WRITE),
        "scope superadmin lengkeng harus memuat {MASTER_WRITE}: {:?}",
        claims.scope
    );
}

#[sqlx::test]
async fn token_lengkeng_ditolak_401_di_route_core(pool: PgPool) {
    let user_id = fixture_user(&pool, "lintas-app@example.com").await;
    beri_role_lengkeng(&pool, user_id, "admin").await;

    let app = build_app(test_state(pool));

    let (status, body) = login_lengkeng(&app, "lintas-app@example.com").await;
    assert_eq!(status, StatusCode::OK, "login lengkeng harus 200: {body}");
    let access = body["access_token"].as_str().unwrap();

    // /api/auth/me adalah route app core: token beraud lengkeng tidak cocok.
    let (status_me, body_me) = send(
        &app,
        json_request("GET", "/api/auth/me", Value::Null, Some(access)),
    )
    .await;
    assert_eq!(
        status_me,
        StatusCode::UNAUTHORIZED,
        "token aud=lengkeng di route core harus 401: {body_me}"
    );
}

#[sqlx::test]
async fn user_tanpa_role_lengkeng_login_dengan_scope_kosong(pool: PgPool) {
    fixture_user(&pool, "tanpa-role@example.com").await;

    let state = test_state(pool);
    let config = state.config.clone();
    let signing = state.signing.clone();
    let app = build_app(state);

    let (status, body) = login_lengkeng(&app, "tanpa-role@example.com").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "login tetap boleh, izinnya yang kosong: {body}"
    );

    let access = body["access_token"].as_str().expect("access_token ada");
    let claims =
        verify_access(&config, &signing, access, LENGKENG).expect("token harus lolos verifikasi");
    assert!(
        claims.role.is_empty(),
        "tanpa role lengkeng: {:?}",
        claims.role
    );
    assert!(
        claims.scope.is_empty(),
        "tanpa role lengkeng scope harus kosong (gate lengkeng akan 403): {:?}",
        claims.scope
    );
}
