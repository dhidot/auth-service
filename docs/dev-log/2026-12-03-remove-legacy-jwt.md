# Hapus token login lama (ADR 0001, tahap D)

**Tanggal:** 3 Desember 2026
**Branch:** `feat/remove-legacy-jwt`

## Waktu merge

Token lama terakhir habis sekitar 4 Desember 2026, 16.29 WIB. Pemilik produk
memutuskan tidak menunggu karena produk belum dirilis ke publik. Akibatnya,
user yang masih memakai token lama harus login ulang. Data tidak terpengaruh.

## Yang dihapus

- Pemeriksaan token HS256, HS384, dan HS512. Sekarang hanya RS256.
- Pencarian user lewat username di dalam token. Sekarang hanya lewat UUID.
- Pengaturan `JWT_SECRET` di kode, contoh compose, README, dan CI.

`JWT_SECRET` yang masih tersisa di server diabaikan, jadi Auth tetap bisa menyala.

## Urutan di server

1. Merge, lalu tunggu versi baru terpasang.
2. Hapus `JWT_SECRET` dari `compose.auth.yaml`.
3. Jalankan ulang Auth dan pastikan login normal.
4. Hapus `JWT_SECRET` dari `.env`.

## Kalau harus kembali ke versi lama

Versi lama tetap bisa menyala tanpa `JWT_SECRET` selama compose tidak mewajibkannya.
