Cara Pakai GitHub Actions dari HP (Versi Super Simpel)
​Jadi, ini di-upload ke GitHub atau gimana?
​Betul, persis begitu! Cara kerjanya gampang banget:
​1. Kamu cuma perlu menaruh 2 file (shield_native.cpp dan .github/workflows/build_native.yml) ke akun GitHub kamu — bisa langsung copas (salin-tempel) di website GitHub tanpa perlu simpan file dulu di HP.
​2. Begitu 2 file itu masuk, komputer gratis milik GitHub otomatis langsung mengompilasi kode C++ tersebut menjadi 4 file .so (arm64-v8a, armeabi-v7a, x86_64, x86).
​3. Setelah ±30 detik, kamu tinggal download file .zip hasilnya lalu taruh ke folder proyek APKShield di HP-mu.
​Tips Wajib Sebelum Mulai (Khusus Browser HP / Chrome)
​Tampilan GitHub versi HP kadang menyembunyikan tombol Add file. Biar semua tombolnya kelihatan jelas:
​Buka github.com di Google Chrome HP.
​Ketuk titik tiga (⋮) di pojok kanan atas Chrome → centang Situs desktop (Desktop site).
​Langkah 1 — Buat "Folder Proyek" Baru (Repository) di GitHub
​1. Login ke akun GitHub kamu (kalau belum punya, daftar gratis dulu pakai email).
​2. Ketuk tombol + di kanan atas → pilih New repository.
​3. Pada Repository name, ketik bebas, misalnya: apkshield-cpp.
​4. Pilih Private (biar cuma kamu yang bisa lihat).
​5. Centang Add a README file, lalu ketuk tombol hijau Create repository.
​Langkah 2 — Taruh File ke-1 (shield_native.cpp) via Copas
