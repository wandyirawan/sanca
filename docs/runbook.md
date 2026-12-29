# Runbook operasional Sanca

Prosedur yang dijalankan operator di luar kode: registrasi app tetap,
penerbitan kredensial, pemberian role lintas-app, dan smoke.

Aturan yang tetap berlaku: migrasi hanya lewat `sqlx migrate`
(`make migrate`), secret tidak pernah lewat argumen CLI atau SQL statis,
dan migrasi yang sudah terapan tidak pernah diedit — perubahan data katalog
selalu lewat migrasi baru.

## Registrasi app `lengkeng`

Konteks: wandyirawan/sanca#2 untuk rumah minimum ERP Tumbuh
(wandyirawan/rumman#12). Hasil akhirnya: login dengan
`{"app_slug":"lengkeng"}` menerbitkan token beraud `lengkeng` yang membawa
role `admin`/`superadmin` lengkeng dan permission mutasi di klaim `scope`.

### Mekanisme: seed migration, bukan runtime

App umum lain di sanca lahir runtime: CLI `sanca app create --slug <slug>
--name <nama> --kind service`, console admin, atau pola yang sama di test
(preseden salak). Jalur itu cukup untuk app yang hanya butuh kredensial
client (`aud` + `client_credentials`).

Lengkeng berbeda: ia app tetap pada topologi deployment, sama seperti
`core`, dan ia butuh katalog role/permission sendiri supaya token user-nya
membawa `scope` untuk gate lengkeng. Jalur runtime tidak bisa membuat
katalog itu: `create_app` hanya membuat app + kredensial pertama, dan
API/console RBAC sanca terkunci di app `core`. Karena itu app, role
`admin`/`superadmin`, dan permission kandidatnya di-seed oleh migrasi
`0006_seed_lengkeng_app.sql`, mengikuti preseden seed `core` di `0002`.

Yang **tidak** di-seed, disengaja:

- **Kredensial client.** Secret lahir saat runtime dan hanya hash
  pepper-nya yang disimpan; SQL statis tidak bisa menirunya. Login user
  tidak membutuhkannya.
- **Keanggotaan user.** Siapa operator lengkeng adalah data deployment,
  bukan katalog. Diberikan manual pada langkah 3.

### Langkah

1. **Terapkan migrasi.** Pada deployment yang sudah jalan, `0006` menambah
   app lengkeng tanpa menyentuh app/role lain:

   ```bash
   make migrate   # sqlx migrate run
   ```

   Bila DB itu ternyata sudah punya app slug `lengkeng` dari pembuatan
   runtime sebelumnya, migrasi gagal pada unique slug — berhenti dan
   rekonsiliasi manual (rename/hapus baris runtime itu), jangan edit
   `0006`. Di DB yang bersih dari lengkeng runtime, tidak ada bentrok.

2. **Kredensial client pertama** — hanya bila lengkeng membutuhkan token
   `client_credentials` (M2M). App hasil seed belum punya kredensial, dan
   `rotate-secret` memang bisa jadi penerbit pertama (pencabutan bekerja
   pada nol kredensial hidup):

   ```bash
   cargo run --bin sanca -- app rotate-secret lengkeng
   ```

   Simpan `client_id`/`client_secret` dari output itu ke env layanan
   lengkeng sekarang juga; secret tidak bisa ditampilkan ulang.

3. **Beri role lengkeng ke operator.** Tidak ada permukaan API/console
   untuk role non-core, jadi pemberian dicatat sebagai satu SQL data
   eksplisit (bukan DDL). `granted_by` diisi NULL untuk pemberian manual
   operator; ganti dengan id pemberi bila ingin jejak aktornya tertulis:

   ```sql
   INSERT INTO user_roles (user_id, role_id, granted_by)
   SELECT u.id, r.id, NULL
   FROM users u
   JOIN roles r ON r.key = 'admin'          -- atau 'superadmin'
   JOIN apps a ON a.id = r.app_id AND a.slug = 'lengkeng'
   WHERE u.email = 'operator@contoh.id'
   ON CONFLICT DO NOTHING;
   ```

   Cabut role dengan DELETE pada join yang sama (`u.email` + `r.key`).

4. **Smoke.** Login sebagai operator yang sudah diberi role lengkeng:

   ```bash
   curl -s -X POST localhost:8080/api/auth/login \
     -H 'content-type: application/json' \
     -d '{"email":"operator@contoh.id","password":"...","app_slug":"lengkeng"}'
   ```

   Dekode payload access token (segmen kedua JWT):

   ```bash
   python3 -c 'import sys,base64,json; s=sys.stdin.read().strip().split(".")[1]; print(json.dumps(json.loads(base64.urlsafe_b64decode(s+"==")),indent=2))'
   ```

   Ekspektasi: `aud` = `lengkeng`, `role` memuat `admin` (atau
   `superadmin`), `scope` memuat `lengkeng.master.write`. Gate mutasi di
   layanan lengkeng membaca `scope` itu (detailnya wandyirawan/lengkeng#2).

   Negatif yang wajib ikut diperiksa:

   - Token yang sama ke route app core (`GET /api/auth/me` dengan header
     `Authorization: Bearer <token>`) → **401**: aud tidak cocok, bukan 403.
   - User tanpa role lengkeng: login tetap 200, tetapi `role` dan `scope`
     kosong — gate lengkeng harus menjawabnya 403.

   Smoke otomatis yang setara dengan langkah di atas terpasang di
   `tests/lengkeng_app.rs`:

   ```bash
   export DATABASE_URL=postgres://sanca:sanca@localhost:5433/sanca_dev
   cargo test --test lengkeng_app
   ```

### Permission: kandidat, milik registry lengkeng

`lengkeng.master.write` adalah nama kandidat dari wandyirawan/lengkeng#2.
Sumber kebenaran nama final dan daftar route pemakaiannya adalah registry
lengkeng (pomace), bukan registry sanca; sanca hanya membuat baris katalog
ini tersedia untuk resolusi `scope`. Formatnya mengikuti konvensi
lengkeng (titik), bukan format `resource:action` milik registry sanca —
sanca tidak menafsirkan string ini di route mana pun.

Kalau lengkeng#2 memutuskan nama lain, ganti key lewat migrasi baru
(`UPDATE permissions` + `role_permissions` ikut lewat FK), jangan edit
`0006`. Role `superadmin` lengkeng sengaja ikut memegang permission ini
supaya tokennya lolos baik di gate yang menghormati klaim role
`superadmin` maupun gate yang hanya memeriksa `scope`.

### Nonaktifkan lengkeng

Jangan hapus baris seed. Nonaktifkan app-nya; login `app_slug=lengkeng`
langsung ditolak dan token lama tetap mati di verifikasi `aud`/app aktif
pada layanan downstream:

```sql
UPDATE apps SET is_active = false WHERE slug = 'lengkeng';
```
