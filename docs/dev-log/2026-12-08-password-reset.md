# Forgot password

**Tanggal:** 8 Desember 2026
**Branch:** `feat/password-reset`

User yang lupa password sekarang bisa membuat password baru lewat link di email. Email-nya dikirim oleh notification-service (PR `feat/password-reset-email`).

## Endpoint baru

| Method | Path | Isi | Jawaban |
| --- | --- | --- | --- |
| POST | `/api/auth/forgot-password` | `{"email"}` | Selalu 200: "If an account exists for this email, we sent a link to reset the password." |
| POST | `/api/auth/reset-password` | `{"token", "newPassword"}` | 200 kalau berhasil. 400 kalau link tidak berlaku atau password ditolak. |

## Alurnya

1. User mengisi email di halaman "Forgot password".
2. Auth membuat token acak 32 byte. Yang disimpan di database hanya hash SHA-256-nya, berlaku 30 menit.
3. Setelah data tersimpan, auth meminta notification-service mengirim email berisi link `.../reset-password#token=...`.
4. User membuka link dan mengisi password baru.
5. Auth mengecek token, mengganti password, menghapus token, lalu mengeluarkan akun dari semua perangkat.

## Keamanan

- **Jawaban selalu sama.** Email terdaftar atau tidak, jawabannya sama persis. Orang lain tidak bisa memakai halaman ini untuk mengecek email siapa yang terdaftar.
- **Hanya hash yang disimpan.** Kalau database bocor, link reset tidak bisa dibuat dari isinya.
- **Token ada setelah `#` di link.** Browser tidak pernah mengirim bagian itu ke server, jadi token tidak masuk log server mana pun.
- **Sekali pakai, dan hanya link terbaru yang berlaku.** Meminta link baru menghapus link lama. Setelah dipakai, semua token user itu dihapus.
- **Aman dari klik ganda.** Baris token dikunci (`SELECT ... FOR UPDATE`). Kalau link yang sama dikirim dua kali bersamaan, hanya satu yang berhasil.
- **Password baru dicek dengan aturan yang sama seperti saat daftar:** minimal 8 karakter, ada huruf besar, huruf kecil, dan angka, bukan password umum, dan tidak memuat username atau email. Kalau ditolak, link masih bisa dipakai lagi.
- **Keluar dari semua perangkat.** Caranya sama dengan "logout-all": `token_version` naik, semua refresh token dicabut, dan semua access token masuk daftar cabut. Siapa pun yang tahu password lama langsung keluar.
- **Login yang terkunci dibuka lagi.** Hitungan salah password (`login_attempts`) dihapus, jadi user bisa langsung login dengan password baru.
- **Batas 3 email per alamat per jam.** Permintaan berikutnya diabaikan diam-diam, dengan jawaban yang sama. Ini mencegah orang membanjiri inbox orang lain. Batas per IP dipasang di gateway (PR terpisah).
- **Akun yang tidak aktif tidak dikirimi email.** Akun yang belum verifikasi, di-suspend, atau dinonaktifkan tidak bisa login, jadi password baru tidak berguna. Link lama juga ditolak kalau akunnya di-suspend sesudah link dikirim.

## Teknis

- Migrasi `V20__create_password_reset.sql`:
  - `password_reset_tokens`: `user_id`, `token_hash` (unik), `expires_at`. Ikut terhapus kalau user dihapus (`ON DELETE CASCADE`).
  - `password_reset_requests`: hitungan per hash email, dengan pola yang sama seperti `login_attempts`.
- `PasswordResetService` memakai `JdbcClient`, sama seperti `LoginAttemptService`. Tidak perlu entity JPA baru.
- Hitungan permintaan memakai satu `INSERT ... ON CONFLICT ... RETURNING`, jadi permintaan bersamaan tetap terhitung dengan benar.
- Email dikirim lewat event `PasswordResetRequested` dan listener `AFTER_COMMIT`. Ini pola yang sama dengan email verifikasi. Kalau pengiriman gagal, yang dicatat di log hanya `userId`, tanpa email dan token.
- `toString()` pada event, payload, dan request disensor, supaya token dan password tidak pernah tercetak di log.
- Tugas terjadwal (setiap 10 menit) menghapus token kedaluwarsa dan hitungan lama.
- Env baru: `RESET_PASSWORD_PAGE_URL` (default `http://localhost:3000/reset-password`).

**Catatan jujur:** email dikirim di thread yang sama sebelum jawaban dikembalikan. Jadi waktu jawaban untuk email terdaftar sedikit lebih lama. Ini belum ditutup, karena halaman daftar memang sudah memberi tahu "Email already registered". Kalau nanti itu diubah, pengiriman email sebaiknya dibuat async.

## Verifikasi

- `mvnw test`: 252 tes lulus (sebelumnya 232).
- `PasswordResetIntegrationTest` (12 tes, Postgres asli lewat Testcontainers):
  - alur lengkap;
  - sekali pakai;
  - link lama diganti link baru;
  - link kedaluwarsa;
  - token asal-asalan;
  - password ditolak tapi link tetap bisa dipakai;
  - email tidak terdaftar atau belum verifikasi;
  - batas 3 per jam;
  - akun di-suspend;
  - login yang terkunci terbuka;
  - 4 permintaan bersamaan, hanya 1 yang berhasil;
  - hanya hash yang tersimpan, dan pembersihan data lama.
- Unit test untuk client HTTP dan listener.

## Deploy

1. Deploy notification-service dulu.
2. Tambahkan `RESET_PASSWORD_PAGE_URL=https://careertrack.dev/reset-password` di file env auth di server, di tempat yang sama dengan `VERIFICATION_PAGE_URL`.
3. Deploy auth. Migrasi V20 berjalan otomatis.
4. Deploy gateway, lalu frontend.
