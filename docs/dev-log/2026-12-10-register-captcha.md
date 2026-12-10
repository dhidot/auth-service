# CAPTCHA di halaman daftar (Cloudflare Turnstile)

**Tanggal:** 10 Desember 2026
**Branch:** `feat/register-captcha`

## Kenapa

Setiap pendaftaran mengirim email verifikasi. Bot bisa mendaftar dengan ribuan alamat palsu. Kalau banyak email memantul (bounce), AWS SES bisa menghentikan pengiriman email kita, sehingga user asli tidak bisa verifikasi.

Halaman daftar adalah satu-satunya tempat yang mengirim email ke alamat yang belum terdaftar. Forgot password hanya mengirim ke akun yang sudah ada. Jadi cukup halaman daftar yang dijaga.

## Cara kerja

1. Browser menampilkan kotak Turnstile. Kebanyakan orang langsung lolos tanpa melakukan apa-apa.
2. Turnstile memberi browser sebuah token. Token itu ikut dikirim bersama data pendaftaran (`captchaToken`).
3. Auth bertanya ke Cloudflare apakah token itu asli. Ini dilakukan **sebelum** ada yang disimpan atau email dikirim.
4. Kalau token ditolak, jawabannya 400 "Please confirm you are human, then try again."

Pengecekan dilakukan di auth, bukan di frontend. Alasannya, endpoint `/api/auth/register` juga bisa dipanggil langsung dari internet tanpa lewat website.

## Aturan

- Token hanya bisa dipakai sekali dan berlaku 5 menit.
- Token harus dibuat untuk aksi `register`. Token dari form lain ditolak.
- Kalau `TURNSTILE_HOSTNAME` diisi, token dari situs lain juga ditolak.
- **Kalau Cloudflare tidak bisa dihubungi, pendaftaran ditolak (503).** Ini disebut "fail closed". Kalau dibuat sebaliknya, bot bisa mendaftar bebas setiap kali Cloudflare bermasalah.
- Kalau `TURNSTILE_SECRET_KEY` kosong, pengecekan dimatikan dan log menulis peringatan saat aplikasi start. Ini supaya tes dan laptop tetap bisa jalan.

## Teknis

- `captcha/CaptchaVerifier` (interface) dan `captcha/TurnstileCaptchaVerifier` memanggil `https://challenges.cloudflare.com/turnstile/v0/siteverify`. Batas waktunya 3 detik untuk tersambung dan 5 detik untuk menunggu jawaban.
- `RegisterRequest` mendapat field baru `captchaToken` (maksimal 2048 karakter).
- `RegisterRequest.toString()` sekarang disensor. Sebelumnya fungsi bawaan record mencetak password, kalau objeknya pernah masuk log.
- Env baru: `TURNSTILE_SECRET_KEY` dan `TURNSTILE_HOSTNAME`.

## Verifikasi

- `mvnw test`: 271 tes lulus (sebelumnya 262).
- `TurnstileCaptchaVerifierTest` (6 tes, dengan server tiruan):
  - token valid diterima, dan secret ikut terkirim;
  - tanpa secret, pengecekan mati dan Cloudflare tidak dipanggil;
  - token kosong atau terlalu panjang ditolak tanpa memanggil Cloudflare;
  - token yang ditolak Cloudflare ditolak juga;
  - token dari aksi lain atau situs lain ditolak;
  - kalau Cloudflare error atau mati, hasilnya 503.
- `RegistrationCaptchaIntegrationTest` (3 tes, Postgres asli):
  - token ditolak berarti tidak ada user tersimpan;
  - Cloudflare mati berarti 503 dan tidak ada user tersimpan;
  - token baik membuat akun, dan tokennya diteruskan ke pengecekan.

## Deploy (urutan penting)

1. Deploy auth **tanpa** `TURNSTILE_SECRET_KEY`. Pengecekan masih mati, jadi pendaftaran tetap jalan.
2. Isi `NEXT_PUBLIC_TURNSTILE_SITE_KEY` di Vercel, lalu deploy frontend. Kotak Turnstile mulai muncul dan token mulai dikirim.
3. Tambahkan `TURNSTILE_SECRET_KEY` dan `TURNSTILE_HOSTNAME=careertrack.dev` di `.env.auth.notification` di server, lalu `dc up -d --no-deps auth`. Mulai saat ini pengecekan aktif.

Kalau urutan 2 dan 3 terbalik, semua pendaftaran akan ditolak, karena frontend belum mengirim token.
