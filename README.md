# Sanca

[![Powered by Rust](https://img.shields.io/badge/powered%20by-Rust-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)

IAM service ringan — alternatif kecil untuk Keycloak — ditulis ulang di Rust dengan
PostgreSQL. Satu binary, dua muka: REST API JSON untuk service lain, dan console admin
HTML server-rendered (askama + HTMX + daisyUI, tanpa langkah build CSS).

Nama `sanca` (ular sanca): penjaga gerbang yang senyap.

## Kenapa ada, bukan cuma Keycloak lagi

1. **App sebagai entitas first-class.** Setiap token terikat ke satu app (`aud` + `azp`),
   jadi downstream tahu persis request ini milik app/microservice mana.
2. **RBAC per app.** Role dan permission di-scope `app_id`. `admin` di app Salak berbeda
   dari `admin` di app Kelapa.
3. **Route-gated permission.** Setiap route API punya permission wajib yang dideklarasikan
   di satu registry. Tidak ada permission di `scope` → route tidak bisa di-hit, dan menu
   di console tidak dirender.
4. **Jejak pemanggil.** `audit_events.app_id` + `sessions.app_id` mencatat siapa (user
   atau service), dari app mana, route apa, kapan, status berapa.

## Pembeda dari Mangosteen (bukan cuma bahasanya)

Sanca adalah penerus semangat [Mangosteen](https://github.com/wandyirawan/mangosteen)
(IAM Go). Pilihan Rust di sini cuma dieksekusi — desainnya yang benar-benar beda:

| | Mangosteen | Sanca |
|---|---|---|
| Model tenant | satu tenant global | **multi-app first-class**: tiap token terikat satu app (`aud` + `azp`) |
| Role | string tunggal, global | **`Vec<String>` per app** — `admin` di app A ≠ `admin` di app B |
| Hak akses | cek role saja | **route-gated registry, fail-closed**: route tanpa permission deklarasi → tertutup, menu console ikut tidak dirender |
| Jejak | log aplikasi saja | **tabel audit per app**: siapa, dari app mana, route apa, kapan, status |
| Cache eksternal | wajib Valkey | tidak perlu (MVP) |
| Fallback token | HS256 | RS256 saja, fail-fast — kesalahan konfigurasi langsung kentara |
| Bootstrap admin | via env | CLI `sanca user create` — secret tidak lewat env |
| Kontrak standar | — | OIDC discovery, OpenAPI, OAuth2 `client_credentials` + PKCE |
| Konsol admin | web terpisah (crown) | satu binary: console HTML server-rendered (askama + HTMX + daisyUI) |

Sengaja tidak ditiru dari Mangosteen: worker upload log ke S3 (diganti
Alloy → Loki) dan cache Valkey (tidak perlu di MVP).

## Status project

Inti IAM selesai dan teruji (23 file test integrasi hijau): login/logout/refresh
dengan rotasi, JWT RS256 + JWKS + rotasi key, RBAC per app dengan registry route
fail-closed, console admin (users + filter status, apps, matriks RBAC, audit),
OAuth2 authorize + PKCE + `client_credentials`, registrasi publik yang lahir
`pending` (disetujui admin via console), self-service (`/api/users/me`,
ganti password, atribut), dan hirarki ringan lewat atribut `manager`.

| Bagian | Status |
|---|---|
| Crate Rust (axum 0.8, edition 2024), `/healthz` + `/readyz`, tracing, request-id | selesai |
| Skema PostgreSQL 18 (users, apps, sessions, rbac, audit, signing_keys, oauth) | selesai |
| Query inti: users, apps + credential, sessions, audit, signing keys, `resolve_scope` | selesai |
| Login/logout/refresh, JWT + JWKS + `key rotate`/`retire` | selesai |
| App registry + M2M token (`client_credentials`) | selesai |
| RBAC enforcement middleware + registry route | selesai |
| Console admin (login, users + atribut + filter, apps, RBAC matrix, audit) | selesai |
| OAuth2 authorize + PKCE | selesai |
| Register publik + persetujuan + self-service + user attributes | selesai |
| Discovery OpenID, metrics JSON, graceful shutdown | selesai |
| Metrik Prometheus, OpenAPI, CI, image Docker teruji | belum |

Yang sengaja tidak ditiru dari Mangosteen: worker upload log ke S3 (diganti
Alloy → Loki), cache Valkey (tidak perlu di MVP), fallback HS256 (fail-fast
lebih aman), dan bootstrap admin via env (diganti `sanca user create`).

Rencana lengkap per phase, invariant, model data, dan keputusan desain ada di
[`AGENTS.md`](AGENTS.md) — dokumen itu sumber kebenaran, bukan README ini.

## Stack

Rust 1.100.1 (edition 2024) · axum 0.8.9 · tokio 1.54 · sqlx 0.9 (macro, bukan ORM) ·
PostgreSQL 18 · argon2id · jsonwebtoken RS256 · askama 0.16 · HTMX 2 · daisyUI 5
(CSS di-vendor, nol build) · tracing + Grafana Alloy → Loki.

Mold dipakai sebagai linker (lihat `~/.cargo/config.toml`), bukan bagian repo.

## Jalan lokal

```bash
# 1. database
make db

# 2. migrasi
make migrate

# 3. server di 127.0.0.1:8080 dengan auto-reload
make dev

# 4. cek
curl -s localhost:8080/healthz      # {"status":"ok"}

# 5. login (console)
curl -s -c /tmp/sanca.cookies -X POST localhost:8080/api/auth/login \
  -H 'content-type: application/json' \
  -d '{"email":"admin@contoh.id","password":"...","app_slug":"core"}'
```

Kalau `make dev` bilang `cargo-watch` tidak ada:

```bash
cargo install cargo-watch sqlx-cli --no-default-features -F postgres,rustls --locked
```

### Test

```bash
export DATABASE_URL=postgres://sanca:sanca@localhost:5433/sanca_dev
cargo test        # #[sqlx::test] bikin database sementara sendiri
```

### Build tanpa database

`.sqlx/` di-commit, jadi build di CI tidak perlu DB hidup:

```bash
SQLX_OFFLINE=true cargo build
```

## Struktur singkat

```
src/
  main.rs        parse CLI, panggil startup
  startup.rs     build_app() -> Router (dipakai main DAN test) + serve
  telemetry.rs   init tracing (pretty di dev, JSON di prod)
  config.rs      env -> Config, fail-fast
  cli.rs         subcommand: healthcheck, serve
  api/           transport JSON (sekarang baru health)
  db/            SQL bertipe lewat macro sqlx; tanpa aturan bisnis
migrations/      SQL saja, dijalankan `sqlx migrate run`
tests/           integrasi, termasuk skema & resolve_scope terhadap Postgres nyata
deploy/          konfigurasi loki, alloy, grafana (profil obs)
```

Arah dependency yang wajib dijaga: `api/` → `domain/` → `db/`. `db/` tidak boleh
mengimpor `api/`, dan `api/` tidak merender HTML.

## Konfigurasi

Dibaca dari environment, nama variabelnya saja ada di [`.env.example`](.env.example).
Secret tidak pernah masuk `Cargo.toml`, config file, argumen CLI, atau log.

| Variabel | Default | Keterangan |
|---|---|---|
| `DATABASE_URL` | — | Postgres DSN |
| `IAM_BIND` | `127.0.0.1:8080` | alamat listen |
| `SANCA_ENV` | `dev` | `dev` atau `prod` |
| `SANCA_LOG_FORMAT` | `pretty` | `pretty` atau `json` |
| `SANCA_LOG_DIR` | `/var/log/sanca` | folder file log, rotasi harian, di-tail Alloy |
| `RUST_LOG` | `info` | filter tracing |

## Lisensi

[Apache-2.0](LICENSE) — sama seperti Keycloak. Bebas dipakai, dimodifikasi,
didistribusikan (termasuk komersial), dengan patent grant eksplisit. Perangkat
lunak disediakan **AS IS tanpa garansi** — risiko penggunaan (termasuk celah
keamanan) ada pada pengguna, bukan pembuatnya.
