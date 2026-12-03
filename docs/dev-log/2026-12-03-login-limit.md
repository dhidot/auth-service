# Batas salah password per akun

**Tanggal:** 3 Desember 2026
**Branch:** `feat/login-limit`

## Masalah

Gateway membatasi percobaan login per alamat internet (IP). Penyerang bisa
memakai banyak alamat untuk menebak password satu akun.

## Aturan baru

- Satu email boleh mencoba 10 kali dalam 15 menit.
- Setelah itu, login untuk email itu ditolak (429) sampai 15 menit selesai.
- Login yang berhasil menghapus hitungan.
- Email yang tidak terdaftar dihitung sama, supaya penyerang tidak tahu akun mana yang ada.
- Percobaan dihitung sebelum password diperiksa, jadi tebakan bersamaan tidak lolos.

Database hanya menyimpan hash email, di tabel `login_attempts` (V18).

## Kekurangan

Orang lain bisa sengaja salah password supaya pemilik akun tidak bisa login
sementara. Sesi yang sudah login tidak terganggu.
