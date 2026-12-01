-- SSO sentral: satu login di domain IAM menaungi sesi per-app.
--
-- `sso_sessions` adalah induknya: satu baris per login browser, hidup lebih
-- lama dari access token (mengikuti refresh TTL) tetapi lebih pendek dari
-- sesi per-app yang menempel padanya. Menghapus baris ini (logout sentral)
-- merambat lewat ON DELETE CASCADE ke `sessions` dan `oauth_codes`, jadi
-- tidak ada token turunan yang tertinggal hidup.
CREATE TABLE sso_sessions (
    id            uuid PRIMARY KEY,
    user_id       uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash    text NOT NULL UNIQUE,
    user_agent    text NOT NULL DEFAULT '',
    ip            inet,
    expires_at    timestamptz NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON sso_sessions (user_id);
CREATE INDEX ON sso_sessions (expires_at);

-- Tautan sesi per-app ke induk SSO-nya. NULL berarti sesi non-browser
-- (login API langsung, client_credentials) yang tidak ikut SSO.
ALTER TABLE sessions
    ADD COLUMN sso_id uuid REFERENCES sso_sessions(id) ON DELETE CASCADE;

-- Persetujuan yang diingat: pasangan (user, app) yang consents-nya masih
-- berlaku tidak ditanya ulang. Scope disimpan supaya permintaan izin baru
-- yang lebih luas tetap memunculkan halaman consent.
CREATE TABLE oauth_consents (
    user_id    uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    app_id     uuid NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    scope      text[] NOT NULL DEFAULT '{}',
    granted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, app_id)
);

-- Kode otorisasi mengingat SSO yang mengesahkannya (untuk auth_time id_token)
-- dan nonce OIDC kalau client mengirimnya.
ALTER TABLE oauth_codes
    ADD COLUMN sso_id uuid REFERENCES sso_sessions(id) ON DELETE CASCADE,
    ADD COLUMN nonce text;

-- Tujuan logout yang sah per app. Dipakai `end_session` untuk redirect pulang;
-- exact match seperti `redirect_uris`, bukan prefix.
ALTER TABLE apps
    ADD COLUMN post_logout_redirect_uris text[] NOT NULL DEFAULT '{}';
