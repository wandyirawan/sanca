//! Test route kesehatan. `build_app` sekarang butuh state, jadi test ini memakai
//! database sementara dan signing key dev seperti test transport lainnya.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::BodyExt;
use sanca::auth::keys::SigningKey;
use sanca::config::{Config, Environment, LogFormat};
use sanca::startup::build_app;
use sanca::state::AppState;
use secrecy::SecretString;
use sqlx::PgPool;
use tower::ServiceExt;

fn test_state(pool: PgPool) -> AppState {
    let config = Config {
        iam_bind: "127.0.0.1:0".into(),
        environment: Environment::Dev,
        log_format: LogFormat::Pretty,
        iam_public_url: "https://iam.test".into(),
        jwt_kid: "test-kid".into(),
        jwt_private_key_pem: None,
        jwt_private_key_path: None,
        sanca_key_dir: None,
        argon2_pepper: SecretString::from(STANDARD.encode([7u8; 32])),
        argon2_pepper_version: 1,
        client_secret_pepper: SecretString::from(base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            [9u8; 32],
        )),
        log_dir: std::env::temp_dir(),
    };
    let signing = SigningKey::load_or_generate(&config).expect("gagal membuat signing key test");
    AppState::new(pool, config, signing)
}

/// GET satu path dan kembalikan status plus body string.
async fn get_text(app: &axum::Router, uri: &str) -> (axum::http::StatusCode, String) {
    use axum::http::StatusCode;
    let response = app
        .clone()
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();

    let status: StatusCode = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).to_string())
}

#[sqlx::test]
async fn readyz_200_kalau_database_menjawab(pool: PgPool) {
    let app = build_app(test_state(pool));

    let (status, body) = get_text(&app, "/readyz").await;
    assert_eq!(status, StatusCode::OK, "readyz harus 200: {body}");

    let json: serde_json::Value = serde_json::from_str(&body).expect("readyz harus JSON");
    assert_eq!(json["status"], "ready");
    assert_eq!(json["database"], "ok");
}

#[sqlx::test]
async fn metrics_memuat_version_uptime_dan_pool(pool: PgPool) {
    let app = build_app(test_state(pool));

    let (status, body) = get_text(&app, "/api/health/metrics").await;
    assert_eq!(status, StatusCode::OK, "metrics harus 200: {body}");

    let json: serde_json::Value = serde_json::from_str(&body).expect("metrics harus JSON");
    assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
    assert!(
        json["uptime_secs"].as_u64().is_some(),
        "uptime_secs angka: {json}"
    );
    assert!(
        json["database"]["pool_size"].as_u64().unwrap_or(0) > 0,
        "pool_size positif: {json}"
    );
    assert!(json.get("time").is_some(), "metrics memuat waktu: {json}");
}

#[sqlx::test]
async fn openid_configuration_hanya_memuat_yang_ada(pool: PgPool) {
    let app = build_app(test_state(pool));

    let (status, body) = get_text(&app, "/.well-known/openid-configuration").await;
    assert_eq!(status, StatusCode::OK, "discovery harus 200: {body}");

    let json: serde_json::Value = serde_json::from_str(&body).expect("discovery harus JSON");
    assert_eq!(json["issuer"], "https://iam.test");
    assert_eq!(json["token_endpoint"], "https://iam.test/api/oauth/token");
    assert_eq!(json["jwks_uri"], "https://iam.test/.well-known/jwks.json");
    let grants = json["grant_types_supported"]
        .as_array()
        .expect("grant types array");
    assert!(
        grants.contains(&serde_json::json!("authorization_code")),
        "authorization_code didukung: {json}"
    );
    assert!(
        json.get("userinfo_endpoint").is_none(),
        "yang belum ada tidak boleh diklaim: {json}"
    );
}

#[sqlx::test]
async fn healthz_returns_200_ok(pool: PgPool) {
    let app = build_app(test_state(pool));

    let response = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "ok");
}
