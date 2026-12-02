# API admin untuk mengelola user (CMS tahap 1)

**Tanggal:** 2 Desember 2026
**Branch:** `feat/admin-users`

## Yang bisa dilakukan admin

| Alamat | Gunanya | Izin |
|---|---|---|
| `GET /api/admin/users` | Cari dan saring user | `ADMIN_USER_READ` |
| `GET /api/admin/users/{id}` | Detail user | `ADMIN_USER_READ` |
| `POST /api/admin/users/{id}/suspend` | Blokir, wajib alasan | `ADMIN_USER_UPDATE_STATUS` |
| `POST /api/admin/users/{id}/reactivate` | Aktifkan lagi, wajib alasan | `ADMIN_USER_UPDATE_STATUS` |
| `POST /api/admin/users/{id}/revoke-sessions` | Keluarkan dari semua perangkat | `ADMIN_SESSION_REVOKE` |
| `GET /api/admin/audit` | Riwayat tindakan | `ADMIN_AUDIT_READ` |

## Cara kerja

- Perubahan dan catatan riwayat ada dalam satu transaksi. Kalau catatan gagal disimpan, perubahan dibatalkan.
- Baris user dikunci saat diubah, supaya dua admin tidak mengubahnya bersamaan.
- Blokir menaikkan `tokenVersion`, mencabut refresh token, dan menulis `token_revocations`.
- Akun ADMIN tidak bisa diubah lewat API ini.
- Akun yang emailnya belum diverifikasi tidak bisa diaktifkan admin.
- Riwayat tidak memakai foreign key, jadi tetap ada kalau akunnya dihapus.

## Admin pertama

Mati secara bawaan. Hanya jalan kalau `ADMIN_BOOTSTRAP_ENABLED=true`, memakai `ADMIN_USERNAME`, `ADMIN_EMAIL`, dan `ADMIN_PASSWORD` (16 sampai 72 karakter). Tidak pernah mengubah akun yang sudah ada. Matikan lagi setelah berhasil.

## Batasan

Login atau refresh yang sedang diproses tepat saat user diblokir bisa menghasilkan access token yang masih diterima gateway, paling lama 15 menit. Auth tetap menolaknya.

## Verifikasi

`mvnw clean verify`: 195 test lulus, 13 di antaranya baru.
