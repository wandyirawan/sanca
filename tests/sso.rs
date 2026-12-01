//! Test SSO sentral: sekali login console, masuk ke banyak app tanpa password.
//!
//! Alur yang diuji lewat HTTP sungguhan: cookie `sanca_sso` dari login form,
//! pertukaran SSO di `session_gate`, `prompt=none`, consent yang diingat,
//! id_token + userinfo, dan `end_session` yang mencabut semuanya.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::BodyExt;
use sanca::auth::keys::SigningKey;
use sanca::auth::password::hash_password;
use sanca::config::{Config, Environment, LogFormat};
use sanca::db::apps::{self, AppKind};
use sanca::db::users;
use sanca::domain::apps as domain_apps;
use sanca::rbac::sync as rbac_sync;
use sanca::startup::build_app;
use sanca::state::AppState;
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const PASSWORD: &str = "password-uji-yang-panjang";
const CALLBACK: &str = "http://localhost:9000/cb";
/// `code_verifier` uji: karakter unreserved, panjang di dalam batas RFC 7636.
const VERIFIER: &str = "verifier-uji-yang-cukup-panjang-untuk-rfc-7636";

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

async fn sync_permissions(pool: &PgPool) {
    rbac_sync::sync(pool)
        .await
        .expect("sync permission gagal di fixture");
}

/// User aktif tanpa role apa pun.
async fn fixture_user(pool: &PgPool, email: &str) -> Uuid {
    let hash = hash_password(PASSWORD, &SecretString::from(pepper())).expect("hash password gagal");
    users::insert(pool, email, &hash, "Penguji")
        .await
        .expect("gagal membuat user fixture")
        .id
}

/// App tujuan (spa, tanpa secret): hanya `client_id` yang dipakai test.
struct Fixture {
    client_id: String,
}

async fn fixture_app(pool: &PgPool, slug: &str) -> Fixture {
    let app = apps::insert(pool, slug, &format!("App {slug}"), AppKind::Spa, "")
        .await
        .expect("gagal membuat app fixture");

    sqlx::query("UPDATE apps SET redirect_uris = ARRAY[$2]::text[] WHERE id = $1")
        .bind(app.id)
        .bind(CALLBACK)
        .execute(pool)
        .await
        .expect("gagal mengisi redirect_uris");

    let issued = domain_apps::rotate_secret(pool, &config_with(Environment::Dev), app.id)
        .await
        .expect("gagal menerbitkan kredensial fixture");

    Fixture {
        client_id: issued.client_id,
    }
}

/// Percent-encode ala RFC 3986 untuk satu nilai query/form.
fn enc(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(*byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn challenge(verifier: &str) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Semua `Set-Cookie` sebagai pasangan `nama=nilai` mentah.
fn set_cookies(response: &axum::response::Response) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|raw| raw.split(';').next())
        .map(str::to_string)
        .collect()
}

/// Nilai satu cookie dari daftar `Set-Cookie`.
fn cookie(cookies: &[String], name: &str) -> Option<String> {
    cookies.iter().find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key.trim() == name).then(|| value.trim().to_string())
    })
}

fn cookie_header(cookies: &[String]) -> String {
    cookies.join("; ")
}

async fn body_text(response: axum::response::Response) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&bytes).to_string()
}

/// Ambil token CSRF dari form HTML (`name="_csrf" value="..."`).
fn csrf_token(html: &str) -> String {
    let pos = html.find("name=\"_csrf\"").expect("field csrf ada");
    let rest = &html[pos..];
    let start = rest.find("value=\"").expect("value csrf ada") + 7;
    let end = rest[start..].find('"').expect("tutup value");
    rest[start..start + end].to_string()
}

/// Login lewat form console; kembalikan semua cookie yang dipasang.
async fn console_login(app: &Router, email: &str, password: &str) -> Vec<String> {
    let halaman = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/console/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(halaman.status(), StatusCode::OK, "form login 200");
    let csrf_cookies = set_cookies(&halaman);
    let html = body_text(halaman).await;

    let csrf_cookie = cookie(&csrf_cookies, "sanca_csrf").expect("cookie csrf ada");
    let body = format!(
        "_csrf={}&email={}&password={}",
        enc(&csrf_token(&html)),
        enc(email),
        enc(password),
    );
    let masuk = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/console/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, format!("sanca_csrf={csrf_cookie}"))
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(masuk.status(), StatusCode::SEE_OTHER, "login console 303");
    set_cookies(&masuk)
}

/// Query authorize untuk app fixture; `extra` untuk `&prompt=none` dsb.
fn authorize_uri(client_id: &str, extra: &str) -> String {
    format!(
        "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=&state=uji-state&code_challenge={}&code_challenge_method=S256{}",
        enc(client_id),
        enc(CALLBACK),
        enc(&challenge(VERIFIER)),
        extra,
    )
}

async fn get_authorize(app: &Router, uri: &str, cookies: &[String]) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .uri(uri)
                .header(header::COOKIE, cookie_header(cookies))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

/// Location dari respons redirect.
fn location(response: &axum::response::Response) -> String {
    response
        .headers()
        .get(header::LOCATION)
        .expect("redirect punya Location")
        .to_str()
        .expect("location valid")
        .to_string()
}

/// Ambil parameter dari query URL redirect.
fn query_param(location: &str, key: &str) -> Option<String> {
    location
        .split('?')
        .nth(1)
        .unwrap_or_default()
        .split('&')
        .find_map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (k == key).then(|| v.to_string())
        })
}

/// Payload JWT tanpa verifikasi (untuk id_token di test).
fn payload(token: &str) -> serde_json::Value {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let part = token.split('.').nth(1).expect("jwt tiga bagian");
    let bytes = URL_SAFE_NO_PAD.decode(part).expect("payload base64");
    serde_json::from_slice(&bytes).expect("payload json")
}

/// Tukar code menjadi token (grant authorization_code, client publik).
async fn exchange(app: &Router, client_id: &str, code: &str) -> (StatusCode, serde_json::Value) {
    let body = format!(
        "grant_type=authorization_code&client_id={}&code={}&redirect_uri={}&code_verifier={}",
        enc(client_id),
        enc(code),
        enc(CALLBACK),
        enc(VERIFIER),
    );
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
    (status, json)
}

/// Hanya cookie bernama itu: simulasi access kedaluwarsa.
fn only(cookies: &[String], name: &str) -> Vec<String> {
    cookies
        .iter()
        .filter(|pair| pair.starts_with(&format!("{name}=")))
        .cloned()
        .collect()
}

/// Izinkan app lewat form consent; kembalikan kode dari redirect.
async fn allow(app: &Router, fixture: &Fixture, cookies: &[String]) -> String {
    let halaman = get_authorize(app, &authorize_uri(&fixture.client_id, ""), cookies).await;
    assert_eq!(
        halaman.status(),
        StatusCode::OK,
        "consent pertama tampil sebagai halaman"
    );
    let csrf_cookies = set_cookies(&halaman);
    let html = body_text(halaman).await;

    let csrf_cookie = cookie(&csrf_cookies, "sanca_csrf").expect("cookie csrf consent ada");
    let mut kirim = only(cookies, "sanca_access");
    kirim.extend(only(cookies, "sanca_sso"));
    kirim.push(format!("sanca_csrf={csrf_cookie}"));

    let body = format!(
        "_csrf={}&response_type=code&client_id={}&redirect_uri={}&scope=&state=uji-state&code_challenge={}&code_challenge_method=S256&nonce=&decision=allow",
        enc(&csrf_token(&html)),
        enc(&fixture.client_id),
        enc(CALLBACK),
        enc(&challenge(VERIFIER)),
    );
    let putusan = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, cookie_header(&kirim))
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(putusan.status(), StatusCode::SEE_OTHER, "allow 303");
    let target = location(&putusan);
    query_param(&target, "code").expect("redirect membawa code")
}

#[sqlx::test]
async fn sso_cookie_masuk_authorize_tanpa_password(pool: PgPool) {
    sync_permissions(&pool).await;
    fixture_user(&pool, "sso@example.com").await;
    let fixture = fixture_app(&pool, "uji-sso-a").await;
    let app = build_app(test_state(pool));
    let cookies = console_login(&app, "sso@example.com", PASSWORD).await;

    assert!(
        cookie(&cookies, "sanca_sso").is_some(),
        "login console menerbitkan cookie SSO"
    );

    // Access dibuang: hanya SSO yang dibawa, tetap lolos ke halaman consent.
    let sso_saja = only(&cookies, "sanca_sso");
    let response = get_authorize(&app, &authorize_uri(&fixture.client_id, ""), &sso_saja).await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "SSO saja cukup untuk consent: {}",
        body_text(response).await
    );
}

#[sqlx::test]
async fn prompt_none_tanpa_sesi_menjawab_login_required(pool: PgPool) {
    sync_permissions(&pool).await;
    fixture_user(&pool, "sso@example.com").await;
    let fixture = fixture_app(&pool, "uji-sso-b").await;
    let app = build_app(test_state(pool));

    let response = get_authorize(
        &app,
        &authorize_uri(&fixture.client_id, "&prompt=none"),
        &[],
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER, "prompt=none 303");
    let target = location(&response);
    assert!(
        target.starts_with(CALLBACK),
        "error kembali ke redirect_uri terdaftar: {target}"
    );
    assert_eq!(
        query_param(&target, "error").as_deref(),
        Some("login_required")
    );
    assert_eq!(query_param(&target, "state").as_deref(), Some("uji-state"));
}

#[sqlx::test]
async fn prompt_none_tanpa_consent_menjawab_consent_required(pool: PgPool) {
    sync_permissions(&pool).await;
    fixture_user(&pool, "sso@example.com").await;
    let fixture = fixture_app(&pool, "uji-sso-c").await;
    let app = build_app(test_state(pool));
    let cookies = console_login(&app, "sso@example.com", PASSWORD).await;

    // Sesi sah tetapi belum pernah consent: tidak boleh ada UI.
    let response = get_authorize(
        &app,
        &authorize_uri(&fixture.client_id, "&prompt=none"),
        &cookies,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER, "prompt=none 303");
    let target = location(&response);
    assert_eq!(
        query_param(&target, "error").as_deref(),
        Some("consent_required"),
        "tanpa consent: {target}"
    );
}

#[sqlx::test]
async fn consent_disingat_lalu_prompt_none_langsung_kode(pool: PgPool) {
    sync_permissions(&pool).await;
    fixture_user(&pool, "sso@example.com").await;
    let fixture = fixture_app(&pool, "uji-sso-d").await;
    let app = build_app(test_state(pool));
    let cookies = console_login(&app, "sso@example.com", PASSWORD).await;

    // Kunjungan interaktif pertama: halaman consent, lalu allow.
    let kode_pertama = allow(&app, &fixture, &cookies).await;
    assert!(!kode_pertama.is_empty(), "kode pertama terbit");

    // Kunjungan interaktif kedua: consent diingat, langsung kode tanpa halaman.
    let response = get_authorize(&app, &authorize_uri(&fixture.client_id, ""), &cookies).await;
    assert_eq!(
        response.status(),
        StatusCode::SEE_OTHER,
        "kunjungan kedua 303"
    );
    let target = location(&response);
    let kode_kedua = query_param(&target, "code").expect("kode kedua ada");
    assert_ne!(kode_kedua, kode_pertama, "setiap kunjungan kode baru");

    // Mode diam setelah consent: kode tanpa UI apa pun.
    let response = get_authorize(
        &app,
        &authorize_uri(&fixture.client_id, "&prompt=none"),
        &cookies,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER, "prompt=none 303");
    let target = location(&response);
    assert!(
        query_param(&target, "code").is_some(),
        "prompt=none berbuah kode: {target}"
    );
    assert!(
        query_param(&target, "error").is_none(),
        "tanpa error: {target}"
    );
}

#[sqlx::test]
async fn end_to_end_kode_menjadi_token_id_token_dan_userinfo(pool: PgPool) {
    sync_permissions(&pool).await;
    let user_id = fixture_user(&pool, "sso@example.com").await;
    let fixture = fixture_app(&pool, "uji-sso-e").await;
    let app = build_app(test_state(pool));
    let cookies = console_login(&app, "sso@example.com", PASSWORD).await;

    let code = allow(&app, &fixture, &cookies).await;
    let (status, body) = exchange(&app, &fixture.client_id, &code).await;
    assert_eq!(status, StatusCode::OK, "tukar kode 200: {body}");

    let access = body["access_token"].as_str().expect("access_token ada");
    let id_token = body["id_token"].as_str().expect("id_token ada");
    assert_eq!(body["token_type"], "Bearer");

    // Access token tetap per-app seperti biasa.
    let klaim = payload(access);
    assert_eq!(klaim["aud"], "uji-sso-e");
    assert_eq!(klaim["sub"], user_id.to_string());

    // id_token: aud sama, auth_time terisi, tanpa nonce (tidak dikirim).
    let identitas = payload(id_token);
    assert_eq!(identitas["iss"], "https://iam.test");
    assert_eq!(identitas["aud"], "uji-sso-e");
    assert_eq!(identitas["sub"], user_id.to_string());
    assert!(
        identitas["auth_time"].as_i64().unwrap_or(0) > 0,
        "auth_time terisi: {identitas}"
    );
    assert!(
        identitas.get("nonce").is_none(),
        "tanpa nonce yang dikirim: {identitas}"
    );

    // Userinfo melengkapi profil.
    let profil = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {access}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(profil.status(), StatusCode::OK, "userinfo 200");
    let badan = body_text(profil).await;
    let json: serde_json::Value = serde_json::from_str(&badan).expect("userinfo json");
    assert_eq!(json["sub"], user_id.to_string());
    assert_eq!(json["email"], "sso@example.com");
}

#[sqlx::test]
async fn end_session_mencabut_semua_lalu_prompt_none_gagal(pool: PgPool) {
    sync_permissions(&pool).await;
    fixture_user(&pool, "sso@example.com").await;
    let fixture = fixture_app(&pool, "uji-sso-f").await;
    let app = build_app(test_state(pool));
    let cookies = console_login(&app, "sso@example.com", PASSWORD).await;

    let code = allow(&app, &fixture, &cookies).await;
    let (status, body) = exchange(&app, &fixture.client_id, &code).await;
    assert_eq!(status, StatusCode::OK, "tukar kode 200: {body}");
    let refresh = body["refresh_token"]
        .as_str()
        .expect("refresh ada")
        .to_string();

    // Logout sentral lewat browser.
    let keluar = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oidc/end_session")
                .header(header::COOKIE, cookie_header(&cookies))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(keluar.status(), StatusCode::SEE_OTHER, "end_session 303");
    let dihapus = set_cookies(&keluar);
    assert!(
        cookie(&dihapus, "sanca_sso").is_some(),
        "cookie SSO dibuang: {dihapus:?}"
    );
    let tujuan = location(&keluar);
    assert_eq!(
        tujuan, "/console/login",
        "tanpa URI pulang kembali ke login"
    );

    // SSO mati: mode diam kembali login_required.
    let response = get_authorize(
        &app,
        &authorize_uri(&fixture.client_id, "&prompt=none"),
        &only(&cookies, "sanca_sso"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let target = location(&response);
    assert_eq!(
        query_param(&target, "error").as_deref(),
        Some("login_required"),
        "setelah end_session: {target}"
    );

    // Refresh per-app ikut mati.
    let body = format!(
        "grant_type=refresh_token&client_id={}&refresh_token={}",
        enc(&fixture.client_id),
        enc(&refresh),
    );
    let putar = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        putar.status(),
        StatusCode::BAD_REQUEST,
        "refresh setelah logout sentral ditolak"
    );
}

/// Alur SSO murni: access cookie kedaluwarsa/hilang, hanya cookie SSO yang
/// dibawa. `sid` klaim adalah id SSO (bukan baris `sessions`), jadi penerbitan
/// kode lewat jalur ini membuktikan kolom `session_id` tidak terikat FK sempit.
#[sqlx::test]
async fn sso_tanpa_access_tetap_bisa_terbitkan_kode(pool: PgPool) {
    sync_permissions(&pool).await;
    fixture_user(&pool, "sso@example.com").await;
    let fixture = fixture_app(&pool, "uji-sso-h").await;
    let app = build_app(test_state(pool));
    let cookies = console_login(&app, "sso@example.com", PASSWORD).await;
    let sso_saja = only(&cookies, "sanca_sso");

    let code = allow(&app, &fixture, &sso_saja).await;
    let (status, body) = exchange(&app, &fixture.client_id, &code).await;
    assert_eq!(status, StatusCode::OK, "tukar kode SSO-murni 200: {body}");
    assert!(body["id_token"].as_str().is_some(), "id_token ada: {body}");
}

#[sqlx::test]
async fn prompt_tidak_dikenal_ditolak_400(pool: PgPool) {
    sync_permissions(&pool).await;
    fixture_user(&pool, "sso@example.com").await;
    let fixture = fixture_app(&pool, "uji-sso-g").await;
    let app = build_app(test_state(pool));
    let cookies = console_login(&app, "sso@example.com", PASSWORD).await;

    let response = get_authorize(
        &app,
        &authorize_uri(&fixture.client_id, "&prompt=select_account"),
        &cookies,
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "prompt asing 400"
    );
}
