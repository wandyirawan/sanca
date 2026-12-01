//! Router HTML console: halaman login, sesi berbasis cookie, dan dashboard.
//!
//! Console tidak memakai `Authorization: Bearer` di browser karena token tidak
//! boleh mendarat di URL, riwayat, atau body HTML. Yang dipakai cookie
//! `httpOnly`. Middleware `session_gate` membaca cookie itu, memverifikasinya
//! dengan aturan yang sama seperti API (aud `core`), lalu menyerahkan token ke
//! penegakan registry lewat header Authorization sintetis supaya hanya ada satu
//! jalur verifikasi yang dipakai bersama API.
//!
//! Verifikasi terjadi dua kali per request (gate + registry) dan itu disengaja:
//! harga satu verifikasi RSA jauh lebih murah daripada memfork aturan otorisasi.

pub mod apps;
pub mod audit;
pub mod helpers;
pub mod rbac;
pub mod users;
pub mod views;

use askama::Template;
use axum::Extension;
use axum::Form;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use serde::Deserialize;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::auth::jwt::{Claims, verify_access};
use crate::auth::password::verify_password;
use crate::console::helpers::hash_refresh_token;
use crate::console::views::{DashboardPage, ErrorPage, LoginPage};
use crate::db::apps as db_apps;
use crate::db::sessions;
use crate::db::users as db_users;
use crate::db::users::UserStatus;
use crate::domain::sso;
use crate::error::AppError;
use crate::middleware::csrf;
use crate::middleware::ratelimit::{PeerAddr, client_ip};
use crate::state::AppState;

/// Cookie pembawa access token. `httpOnly` supaya tidak bisa dibaca skrip.
pub const ACCESS_COOKIE: &str = "sanca_access";

/// Cookie pembawa refresh token; hanya dipakai untuk mencabut sesi saat logout.
pub const REFRESH_COOKIE: &str = "sanca_refresh";

/// App pemilik console. Semua token console wajib ber-aud ini.
const CONSOLE_APP: &str = "core";

/// Batas panjang user-agent yang disimpan di baris sesi.
const MAX_USER_AGENT: usize = 512;

/// Panjang refresh token mentah, dalam byte, sebelum di-encode base64url.
const REFRESH_BYTES: usize = 32;

/// Hapus cookie sesi. Nilainya statis supaya tidak ada yang perlu di-escape.
const CLEAR_ACCESS: &str = "sanca_access=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax";
const CLEAR_REFRESH: &str = "sanca_refresh=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax";
const CLEAR_SSO: &str = "sanca_sso=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax";

/// Identitas hasil verifikasi cookie, ditempel `session_gate` ke extensions.
#[derive(Debug, Clone)]
pub struct ConsoleSession {
    pub claims: Claims,
}

/// Router console. Route-nya terdaftar di `rbac::registry`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/console/login", get(login_page).post(login_submit))
        .route("/console/logout", post(logout))
        .route("/console", get(dashboard))
        .merge(users::router())
        .merge(apps::router())
        .merge(rbac::router())
        .merge(audit::router())
}

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    pub email: String,
    pub password: String,
    /// Kosong kalau form tidak membawanya; itu urusan pemeriksaan CSRF, bukan
    /// urusan parsing. Tanpa `default`, request tanpa token dijawab 422 oleh
    /// ekstraktor sebelum handler sempat menolaknya dengan 403.
    #[serde(default)]
    pub _csrf: String,
    /// Tujuan setelah login berhasil, mis. halaman consent OAuth. Hanya path
    /// lokal yang diterima (lihat `safe_next`).
    #[serde(default)]
    pub next: String,
}

#[derive(Debug, Deserialize)]
pub struct LogoutForm {
    #[serde(default)]
    pub _csrf: String,
}

/// Middleware sesi console: jalan sebelum penegakan registry, hanya untuk path
/// `/console` yang memang butuh login.
///
/// Tanpa cookie atau dengan token yang tidak sah, pengguna dikirim ke halaman
/// login (303), bukan dijawab JSON 401 — di browser, 401 adalah jalan buntu.
pub async fn session_gate(
    State(state): State<AppState>,
    mut request: axum::extract::Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_string();
    // Halaman consent OAuth hidup di luar `/console`, tetapi memakai sesi yang
    // sama. Gate ini yang membuat `GET /oauth/authorize` mengirim pengguna ke
    // form login alih-alih menjawab 401 JSON di browser.
    let is_authorize = path == "/oauth/authorize";
    if !path.starts_with("/console") && !is_authorize {
        return next.run(request).await;
    }

    // Halaman login dan logout sengaja publik: keduanya justru dipakai saat
    // sesi belum ada atau sudah mau dibuang.
    if path == "/console/login" || path == "/console/logout" {
        return next.run(request).await;
    }

    let cookie_header = request
        .headers()
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok());

    // 1. Cookie access masih sah: jalur cepat tanpa database.
    let access = helpers::cookie_value(cookie_header, ACCESS_COOKIE).unwrap_or_default();
    let mut bearer = verify_access(&state.config, &state.signing, access, CONSOLE_APP)
        .ok()
        .map(|claims| (access.to_string(), claims));

    // 2. Cookie SSO: login sekali, masuk ke semua app tanpa password ulang.
    //    Token SSO ditukar menjadi access token core di sini, jadi penegakan
    //    registry di bawah tidak tahu bedanya dengan login baru.
    if bearer.is_none() {
        let raw = helpers::cookie_value(cookie_header, sso::SSO_COOKIE).unwrap_or_default();
        if !raw.is_empty() {
            // Gagal resume (SSO kedaluwarsa, dicabut, atau user nonaktif)
            // bukan error: jatuh ke percabangan tanpa sesi di bawah.
            if let Ok((sso_session, user)) = sso::resume(&state, raw).await
                && let Ok((fresh, claims)) =
                    sso::issue_core_access(&state, &user, sso_session.id).await
            {
                bearer = Some((fresh, claims));
            }
        }
    }

    let Some((token, claims)) = bearer else {
        // `prompt=none` tidak boleh dialihkan ke halaman login: spec OIDC
        // mewajibkan jawaban berupa redirect error ke client.
        if is_authorize && request.method() == Method::GET && has_prompt_none(request.uri()) {
            return prompt_none_rejected(&state, request.uri()).await;
        }
        // Hanya GET yang membawa `next`: body POST tidak bisa diputar ulang
        // lewat redirect, jadi permintaan consent yang belum login cukup
        // dikembalikan ke form login.
        let next_path = (is_authorize && request.method() == Method::GET)
            .then(|| {
                request
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str().to_string())
            })
            .flatten();
        return redirect_to_login(next_path.as_deref(), true, state.config.is_prod());
    };

    // Salinan token ke header Authorization: penegakan registry yang sudah ada
    // yang memutuskan boleh atau tidak, jadi tidak ada aturan kedua yang bisa
    // menyimpang dari API.
    if let Ok(value) = format!("Bearer {token}").parse() {
        request.headers_mut().insert(header::AUTHORIZATION, value);
    }
    request.extensions_mut().insert(ConsoleSession { claims });

    next.run(request).await
}

/// Apakah query URI meminta `prompt=none` (mode diam OIDC).
fn has_prompt_none(uri: &axum::http::Uri) -> bool {
    uri.query().is_some_and(|query| {
        query.split('&').any(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            key == "prompt" && crate::domain::oauth::decode_component(value) == "none"
        })
    })
}

/// Jawaban `prompt=none` tanpa sesi: redirect `login_required` ke client.
///
/// `redirect_uri` dipakai hanya kalau `client_id` dikenal DAN URI-nya terdaftar
/// persis; selain itu dijawab 400 supaya URI asing tidak jadi kendaraan error.
async fn prompt_none_rejected(state: &AppState, uri: &axum::http::Uri) -> Response {
    let mut client_id = String::new();
    let mut redirect_uri = String::new();
    let mut error_state = String::new();
    if let Some(query) = uri.query() {
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let value = crate::domain::oauth::decode_component(value);
            match key {
                "client_id" => client_id = value,
                "redirect_uri" => redirect_uri = value,
                "state" => error_state = value,
                _ => {}
            }
        }
    }

    let Some(target) =
        crate::domain::oauth::validated_error_target(&state.pool, &client_id, &redirect_uri).await
    else {
        let page = ErrorPage {
            title: "Permintaan otorisasi ditolak",
            message: "Sesi berakhir dan permintaan diam tidak bisa dilanjutkan. \
                      Buka aplikasi sekali lagi untuk masuk."
                .to_string(),
        };
        return match page.render() {
            Ok(body) => (StatusCode::BAD_REQUEST, Html(body)).into_response(),
            Err(_) => AppError::Internal.into_response(),
        };
    };

    let mut params = vec![("error", "login_required")];
    if !error_state.is_empty() {
        params.push(("state", error_state.as_str()));
    }
    let target = crate::domain::oauth::append_query(&target, &params);
    Redirect::to(&target).into_response()
}

/// Query halaman login: hanya tujuan setelah berhasil masuk.
#[derive(Debug, Default, Deserialize)]
pub struct LoginQuery {
    #[serde(default)]
    pub next: Option<String>,
}

/// GET /console/login — form biasa (tanpa HTMX) dengan token CSRF.
async fn login_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<LoginQuery>,
) -> Response {
    let (token, _) = csrf::token(&jar);
    let page = LoginPage {
        csrf: token.clone(),
        email: String::new(),
        error: None,
        next: query
            .next
            .as_deref()
            .and_then(safe_next)
            .unwrap_or_default(),
    };

    match render(page) {
        Ok(body) => (jar.add(csrf::cookie(token, state.config.is_prod())), body).into_response(),
        Err(err) => err.into_response(),
    }
}

/// POST /console/login — tukar email + password dengan cookie sesi.
///
/// Alurnya sama dengan `POST /api/auth/login` (app core, user aktif, verifikasi
/// Argon2id, lalu sesi + access token). Yang berbeda hanya cara membawa token:
/// ke browser lewat cookie, bukan JSON.
async fn login_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    peer: PeerAddr,
    Form(form): Form<LoginForm>,
) -> Response {
    if !csrf::matches(&jar, &form._csrf) {
        return csrf_rejected(jar);
    }

    let ip = client_ip(&headers, peer.0);

    if state.login_limiter.is_blocked(&form.email, &ip) {
        return login_error(
            &state,
            jar,
            &form.email,
            &form.next,
            StatusCode::TOO_MANY_REQUESTS,
            "Terlalu banyak percobaan. Tunggu beberapa menit lalu coba lagi.",
        );
    }

    let Some(issued) = issue_console_session(&state, &form, &headers, &ip).await else {
        state.login_limiter.record_failure(&form.email, &ip);
        return login_error(
            &state,
            jar,
            &form.email,
            &form.next,
            StatusCode::UNAUTHORIZED,
            "Email atau password tidak cocok.",
        );
    };

    state.login_limiter.clear(&form.email, &ip);

    let secure = state.config.is_prod();
    let access = Cookie::build((ACCESS_COOKIE, issued.access_token))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure)
        .max_age(time::Duration::seconds(issued.access_ttl))
        .build();
    let refresh = Cookie::build((REFRESH_COOKIE, issued.refresh_token))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure)
        .max_age(time::Duration::seconds(issued.refresh_ttl))
        .build();
    // Cookie SSO: inilah yang membuat login ini berlaku ke semua app. Umurnya
    // mengikuti refresh TTL supaya sesi sentral selama sesi console-nya.
    let sso = Cookie::build((sso::SSO_COOKIE, issued.sso_token))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure)
        .max_age(time::Duration::seconds(issued.refresh_ttl))
        .build();

    // Kembali ke tujuan semula kalau ada (mis. halaman consent OAuth), selain
    // itu ke dashboard. `safe_next` memastikan tujuannya tetap path lokal.
    let target = safe_next(&form.next).unwrap_or_else(|| "/console".to_string());

    // Cookie CSRF ikut dipertahankan supaya form berikutnya (logout) tetap sah.
    (jar.add(access).add(refresh).add(sso), Redirect::to(&target)).into_response()
}

/// POST /console/logout — cabut sesi console DAN sesi SSO.
///
/// Mencabut SSO berarti logout sentral: semua sesi per-app yang lahir dari
/// login ini ikut mati lewat cascade + pencabutan eksplisit.
async fn logout(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<LogoutForm>,
) -> Response {
    if !csrf::matches(&jar, &form._csrf) {
        return csrf_rejected(jar);
    }

    if let Some(token) = jar.get(REFRESH_COOKIE) {
        let hash = hash_refresh_token(token.value());
        match sessions::by_refresh_hash(&state.pool, &hash).await {
            Ok(Some(session)) => {
                if let Err(err) = sessions::revoke(&state.pool, session.id).await {
                    // Sesi gagal dicabut tetap membuat cookie dibuang; pengguna
                    // harus login ulang, dan sesi itu kedaluwarsa sendiri.
                    tracing::warn!(error = %err, "gagal mencabut sesi console");
                }
            }
            Ok(None) => {}
            Err(err) => tracing::warn!(error = %err, "gagal mencari sesi console"),
        }
    }

    let sso_user = sso::end_session(
        &state,
        jar.get(sso::SSO_COOKIE).map(|cookie| cookie.value()),
    )
    .await;
    if let Some(user_id) = sso_user {
        let event = crate::domain::audit::Event::new(
            "core",
            "auth.logout",
            crate::domain::audit::ActorType::User,
        )
        .actor(Some(user_id))
        .request("POST", "/console/logout", &HeaderMap::new())
        .status(303);
        crate::domain::audit::record(&state.pool, event);
    }

    let mut response = Redirect::to("/console/login").into_response();
    clear_session_cookies(&mut response, state.config.is_prod());
    response
}

/// GET /console — dashboard sederhana: angka katalog + tombol keluar.
async fn dashboard(
    State(state): State<AppState>,
    Extension(session): Extension<ConsoleSession>,
    jar: CookieJar,
) -> Response {
    let user_id = match Uuid::parse_str(&session.claims.sub) {
        Ok(id) => id,
        Err(_) => return redirect_to_login(None, true, state.config.is_prod()),
    };

    let Ok(Some(user)) = db_users::detail(&state.pool, user_id).await else {
        return redirect_to_login(None, true, state.config.is_prod());
    };

    let counts = sqlx::query!(
        r#"
        SELECT (SELECT count(*) FROM users WHERE status = 'active') AS "users_active!",
               (SELECT count(*) FROM apps) AS "apps_count!",
               (SELECT count(*) FROM roles) AS "roles_count!",
               (SELECT count(*) FROM permissions) AS "permissions_count!",
               (SELECT count(*) FROM sessions
                WHERE revoked_at IS NULL AND expires_at > now()) AS "sessions_active!",
               (SELECT count(*) FROM audit_events
                WHERE occurred_at > now() - interval '24 hours') AS "audit_24h!"
        "#
    )
    .fetch_one(&state.pool)
    .await;

    let counts = match counts {
        Ok(counts) => counts,
        Err(err) => {
            tracing::error!(error = %err, "gagal menghitung ringkasan dashboard");
            return AppError::Internal.into_response();
        }
    };

    let (token, _) = csrf::token(&jar);
    let page = DashboardPage {
        csrf: token.clone(),
        user_name: user.display_name,
        user_email: user.email,
        users_active: counts.users_active,
        apps_count: counts.apps_count,
        roles_count: counts.roles_count,
        permissions_count: counts.permissions_count,
        sessions_active: counts.sessions_active,
        audit_24h: counts.audit_24h,
        roles: session.claims.role.clone(),
        scope: session.claims.scope.clone(),
    };

    match render(page) {
        Ok(body) => (jar.add(csrf::cookie(token, state.config.is_prod())), body).into_response(),
        Err(err) => err.into_response(),
    }
}

/// Hasil login yang sudah lolos verifikasi kredensial.
struct IssuedSession {
    access_token: String,
    refresh_token: String,
    sso_token: String,
    access_ttl: i64,
    refresh_ttl: i64,
}

/// Verifikasi kredensial lalu terbitkan sesi console + sesi SSO + access token.
///
/// Sesi SSO adalah induk yang membuat login ini berlaku ke semua app: cookie
/// `sanca_sso` dipakai `session_gate` untuk masuk tanpa password ulang, dan
/// dihapus `end_session` bersama semua sesi turunannya.
async fn issue_console_session(
    state: &AppState,
    form: &LoginForm,
    headers: &HeaderMap,
    ip: &str,
) -> Option<IssuedSession> {
    let app = db_apps::by_slug(&state.pool, CONSOLE_APP)
        .await
        .ok()?
        .filter(|app| app.is_active)?;

    let user = db_users::by_email(&state.pool, &form.email).await.ok()??;
    if user.status != UserStatus::Active {
        return None;
    }

    let password_ok = verify_password(
        &form.password,
        &user.password_hash,
        state.config.argon2_pepper_version,
        &state.config.argon2_pepper,
    )
    .unwrap_or(false);
    if !password_ok {
        return None;
    }

    let (refresh_token, refresh_hash) = new_refresh_token();
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.chars().take(MAX_USER_AGENT).collect::<String>())
        .unwrap_or_default();
    let ip = if ip == "unknown" { None } else { Some(ip) };
    let expires_at =
        OffsetDateTime::now_utc() + time::Duration::seconds(app.refresh_ttl_secs as i64);

    let (sso_id, sso_token) =
        sso::create(state, user.id, app.refresh_ttl_secs as i64, &user_agent, ip)
            .await
            .ok()?;

    let session_id = sessions::insert(
        &state.pool,
        &sessions::NewSession {
            user_id: user.id,
            app_id: app.id,
            refresh_hash: &refresh_hash,
            expires_at,
            user_agent: &user_agent,
            ip,
            sso_id: Some(sso_id),
        },
    )
    .await
    .ok()?;

    // Perhitungan role/scope terpusat di domain supaya login console dan
    // pertukaran SSO tidak pernah berbeda.
    let access_ttl = app.access_ttl_secs as i64;
    let (access_token, _) = sso::issue_core_access(state, &user, session_id)
        .await
        .ok()?;

    Some(IssuedSession {
        access_token,
        refresh_token,
        sso_token,
        access_ttl,
        refresh_ttl: app.refresh_ttl_secs as i64,
    })
}

/// Render template askama jadi respons HTML. Kegagalan render = 500, bukan
/// halaman setengah jadi.
fn render<T: Template>(template: T) -> Result<Html<String>, AppError> {
    template.render().map(Html).map_err(|err| {
        tracing::error!(error = %err, "gagal merender template console");
        AppError::Internal
    })
}

/// Halaman login dengan pesan error, status sesuai jenis kegagalan.
fn login_error(
    state: &AppState,
    jar: CookieJar,
    email: &str,
    next: &str,
    status: StatusCode,
    message: &str,
) -> Response {
    let (token, _) = csrf::token(&jar);
    let page = LoginPage {
        csrf: token.clone(),
        email: email.to_string(),
        error: Some(message.to_string()),
        next: safe_next(next).unwrap_or_default(),
    };

    match render(page) {
        Ok(body) => (
            status,
            jar.add(csrf::cookie(token, state.config.is_prod())),
            body,
        )
            .into_response(),
        Err(err) => err.into_response(),
    }
}

/// Terima hanya path lokal sebagai tujuan redirect.
///
/// Path absolut (`//evil.test`) dan skema apa pun ditolak: tanpa ini, parameter
/// `next` menjadi open redirect yang bisa dipakai memancing pengguna ke situs
/// lain tepat setelah mereka memasukkan password.
fn safe_next(raw: &str) -> Option<String> {
    let path = raw.trim();
    if !path.starts_with('/') || path.starts_with("//") || path.len() > 2048 {
        return None;
    }
    Some(path.to_string())
}

/// 403 untuk token CSRF yang tidak cocok.
fn csrf_rejected(jar: CookieJar) -> Response {
    let page = ErrorPage {
        title: "Permintaan ditolak",
        message: "Token keamanan form tidak cocok atau sudah kedaluwarsa. \
                  Muat ulang halaman lalu coba lagi."
            .to_string(),
    };

    match render(page) {
        Ok(body) => (StatusCode::FORBIDDEN, jar, body).into_response(),
        Err(err) => err.into_response(),
    }
}

/// 303 ke halaman login, sekaligus membuang cookie yang sudah tidak sah.
///
/// `next` dibawa sebagai query supaya pengguna yang terlempar dari halaman
/// consent OAuth kembali ke permintaan semula setelah berhasil masuk.
fn redirect_to_login(next: Option<&str>, clear_cookies: bool, secure: bool) -> Response {
    let target = match next.and_then(safe_next) {
        Some(path) => format!(
            "/console/login?next={}",
            crate::domain::oauth::encode_component(&path)
        ),
        None => "/console/login".to_string(),
    };

    let mut response = Redirect::to(&target).into_response();
    if clear_cookies {
        clear_session_cookies(&mut response, secure);
    }
    response
}

/// Tambahkan dua header `Set-Cookie` yang menghapus sesi di browser.
///
/// `Secure` mengikuti lingkungan: cookie yang dipasang dengan `Secure` di
/// produksi sebaiknya dihapus lewat respons ber-flag sama, supaya perilakunya
/// konsisten di semua browser yang ketat soal atribut cookie.
fn clear_session_cookies(response: &mut Response, secure: bool) {
    let suffix = if secure { "; Secure" } else { "" };
    for value in [CLEAR_ACCESS, CLEAR_REFRESH, CLEAR_SSO] {
        let line = format!("{value}{suffix}");
        if let Ok(header) = header::HeaderValue::from_str(&line) {
            response.headers_mut().append(header::SET_COOKIE, header);
        }
    }
}

/// Buat refresh token acak; yang disimpan di database hanya hash-nya.
fn new_refresh_token() -> (String, String) {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use rand::TryRngCore;

    let mut bytes = [0u8; REFRESH_BYTES];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .expect("RNG sistem harus selalu tersedia");

    let token = URL_SAFE_NO_PAD.encode(bytes);
    let hash = hash_refresh_token(&token);
    (token, hash)
}
