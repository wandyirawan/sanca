-- Seed app `lengkeng`: kamar master ERP Tumbuh (wandyirawan/rumman#12).
-- UUID ditulis literal (v7, versi dan varian valid) supaya id stabil di semua
-- environment, sama seperti seed `core` di 0002.
--
-- Kenapa seed migration, bukan runtime `sanca app create`:
-- App tetap yang wajib ada di setiap deployment mengikuti preseden `core`.
-- Jalur runtime (CLI/console `create_app`) hanya membuat app + kredensial;
-- ia tidak membuat role/permission, dan API/console RBAC terkunci di app
-- `core`, jadi katalog role lengkeng tidak punya jalur reproduksibel lain.
-- Kredensial client lengkeng sengaja TIDAK di-seed: secret dibuat saat
-- runtime dan hanya hash pepper-nya yang disimpan. Terbitkan kredensial
-- pertama dengan `sanca app rotate-secret lengkeng` setelah migrasi jalan
-- (langkah lengkap di docs/runbook.md).
--
-- Permission `lengkeng.master.write` adalah kandidat dari
-- wandyirawan/lengkeng#2: nama final dan daftar route pemakaiannya adalah
-- milik registry lengkeng, bukan registry sanca. Baris ini hanya membuat
-- key-nya bisa masuk ke klaim `scope` token `aud=lengkeng`. Kalau nama
-- final lengkeng#2 berbeda, ganti key lewat migrasi baru, bukan edit di sini.

INSERT INTO apps (id, slug, name, description, kind, is_active)
VALUES (
    '0192f3a4-5b6c-7d8e-9f01-234567890b10',
    'lengkeng',
    'Lengkeng',
    'Master produk/varian/SKU ERP Tumbuh; token user beraud lengkeng lahir dari login app_slug=lengkeng.',
    'service',
    true
);

INSERT INTO roles (id, app_id, key, name, description, is_system)
VALUES (
    '0192f3a4-5b6c-7d8e-9f01-234567890b11',
    '0192f3a4-5b6c-7d8e-9f01-234567890b10',
    'admin',
    'Admin',
    'Role lengkeng biasa untuk operator master data.',
    false
);

INSERT INTO roles (id, app_id, key, name, description, is_system)
VALUES (
    '0192f3a4-5b6c-7d8e-9f01-234567890b12',
    '0192f3a4-5b6c-7d8e-9f01-234567890b10',
    'superadmin',
    'Superadmin',
    'Role sistem lengkeng; isinya beku seperti superadmin core.',
    true
);

INSERT INTO permissions (id, app_id, key, name, description, is_system)
VALUES (
    '0192f3a4-5b6c-7d8e-9f01-234567890b13',
    '0192f3a4-5b6c-7d8e-9f01-234567890b10',
    'lengkeng.master.write',
    'lengkeng.master.write',
    'Gate mutasi master lengkeng (kandidat wandyirawan/lengkeng#2).',
    true
);

-- Superadmin sengaja ikut memegang permission ini di scope-nya: gate
-- downstream adalah kode lengkeng, bukan enforce sanca sendiri, jadi token
-- superadmin lengkeng harus lolos baik pada gate yang menghormati klaim
-- role `superadmin` maupun gate yang hanya memeriksa scope.
INSERT INTO role_permissions (role_id, permission_id)
VALUES
    ('0192f3a4-5b6c-7d8e-9f01-234567890b11', '0192f3a4-5b6c-7d8e-9f01-234567890b13'),
    ('0192f3a4-5b6c-7d8e-9f01-234567890b12', '0192f3a4-5b6c-7d8e-9f01-234567890b13');
