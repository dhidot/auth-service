# Hapus akun dan ekspor data akun

**Tanggal:** 9 Desember 2026
**Branch:** `feat/account-delete`

User sekarang bisa mengunduh salinan data akunnya dan menghapus akunnya sendiri. Data karier dihapus oleh career-service (PR `feat/account-data`). Tombolnya ada di frontend (PR terpisah).

## Endpoint baru

| Method | Path | Isi | Jawaban |
| --- | --- | --- | --- |
| GET | `/api/auth/account/export` | (login) | Data akun |
| POST | `/api/auth/account/delete` | `{"password"}` | 200 kalau terhapus |

## Isi ekspor akun

- id, username, email, status verifikasi, status akun, role, tanggal daftar
- versi Terms yang disetujui dan kapan
- sesi login yang masih aktif: perangkat, IP, waktu masuk, terakhir dipakai, kapan habis

Hash password dan token tidak pernah ikut.

## Urutan hapus akun

1. **Cek password.** Setiap salah ketik dihitung seperti gagal login. Setelah 10 kali salah dalam 15 menit, permintaan ditolak (429). Jadi orang yang mencuri sesi tidak bisa menebak password lewat tombol ini.
2. **Akun admin ditolak.** CMS butuh admin, jadi menghapus admin adalah keputusan operator, bukan tombol di web.
3. **Minta career-service menghapus data karier.**
   - Auth meneruskan access token milik user itu sendiri. Career hanya bisa menghapus data pemilik token.
   - Kalau career gagal, proses **berhenti** dan akun tetap utuh (503). User bisa mencoba lagi. Menghapus data karier dua kali tetap aman.
4. **Dalam satu transaksi:**
   - cabut semua access token user (masuk daftar cabut);
   - ganti nama user di riwayat admin menjadi `[deleted user]`;
   - hapus baris user. Sesi, token verifikasi, token reset, role, dan 2FA ikut terhapus otomatis (`ON DELETE CASCADE`).

## Migrasi V21

- `refresh_tokens` dan `email_verification_tokens` sekarang ikut terhapus bersama user. Sebelumnya database menolak menghapus user yang masih punya sesi.
- `token_revocations` **tidak lagi** terhubung ke `users`. Sebelumnya baris cabut ikut terhapus bersama user. Akibatnya gateway berhenti menolak token lama, dan token itu masih bisa dipakai sampai 15 menit. Sekarang baris itu tetap ada sampai masa berlakunya habis, lalu dibersihkan seperti biasa.

## Teknis

- Hapus user memakai SQL langsung (`DELETE FROM users`), supaya penghapusan berantai dikerjakan oleh database, bukan Hibernate.
- `HttpCareerDataClient` memanggil `DELETE {CAREER_SERVICE_URL}/api/career/account`, dengan batas waktu 15 detik. Alamatnya harus HTTPS, atau HTTP ke localhost atau ke nama service Docker.
- Kalau career gagal, log hanya mencatat `userId`, tanpa isi error, karena isi error bisa memuat alamat atau header.
- `DeleteAccountRequest.toString()` disensor, supaya password tidak pernah tercetak.
- Env baru: `CAREER_SERVICE_URL` (default `http://localhost:8083`).

## Verifikasi

- `mvnw test`: 262 tes lulus (sebelumnya 252).
- `AccountDeletionIntegrationTest` (7 tes, Postgres asli):
  - ekspor tanpa rahasia;
  - hapus lengkap: user, sesi, token, role hilang; baris cabut tetap ada; nama di riwayat admin diganti; token lama dan login ditolak; user lain utuh;
  - password salah tidak menghapus apa pun;
  - 10 kali salah lalu diblokir;
  - career gagal, akun tetap ada dan bisa login;
  - admin ditolak;
  - tanpa login atau tanpa password ditolak.
- `HttpCareerDataClientTest`: memanggil DELETE dengan token user, meneruskan error, menolak alamat HTTP publik.

## Deploy

1. Deploy career-service dulu.
2. Tambahkan `CAREER_SERVICE_URL=http://career:8083` di `.env.auth.notification` di server.
3. Deploy auth. V21 berjalan otomatis.
4. Deploy frontend.
