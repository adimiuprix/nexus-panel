# Panduan Instalasi Lokal — NEXUS Panel

Panduan ini menjelaskan cara menginstal, mem-build, dan menjalankan **NEXUS Panel** secara lokal menggunakan **frontend React (Vite)** dan **backend Go (`nexus-server`)** dengan database **SQLite** tunggal di `nodus-panel/db/nexus-panel.sqlite`.

---

## 1. Prasyarat Sistem

- **Sistem Operasi:** Linux (Ubuntu / Debian / VPS atau WSL2 Linux).
  > Catatan: Fitur sistem seperti PTY Terminal, `systemd`, UFW Firewall, Nginx, `certbot`, `cron`, serta pembacaan metrik `/proc` memerlukan lingkungan Linux. Untuk akses penuh ke kontrol layanan sistem (`ufw`, `systemctl`, `/etc/nginx`, `/etc/cron.d`), jalankan binary dengan hak akses `root` / `sudo`.
- **Go:** versi **`1.22` atau lebih baru** (terverifikasi berjalan baik pada Go `1.22+` hingga `1.27.x`).
- **Node.js & npm:** Node.js **`18+` / `20+`** (hanya dibutuhkan saat *build time* untuk mengompilasi frontend Vite ke `dist/`).
- **Utilitas Linux Opsional** *(tergantung fitur panel yang ingin digunakan)*:
  - `git` (Git Deployment Engine)
  - `nginx`, `php-fpm` (Websites & PHP Runtimes)
  - `ufw`, `fail2ban` (Firewall & Intrusion Prevention)
  - `certbot`, `openssl` (SSL / TLS)
  - `mysql` / `mariadb` / `postgresql` (Database Provisioning & Backup)

---

## 2. Struktur Direktori Penting

```text
.
├── nodus-panel/
│   ├── bin/nexus-server           # Hasil compile binary server Go
│   ├── cmd/nexus-server/main.go   # Entry point HTTP server Go
│   ├── db/nexus-panel.sqlite      # Database SQLite tunggal (otomatis dibuat saat pertama jalan)
│   └── internal/db/schema.sql     # Skema SQLite tertanam (embedded) di binary Go
├── src/                           # Source code React + TypeScript + Tailwind
├── dist/                          # Hasil build statis yang dilayani oleh server Go
├── index.html                     # Entry HTML Vite
├── vite.config.ts                 # Konfigurasi build Vite
├── tsconfig.json                  # Konfigurasi TypeScript frontend
├── .env.example                   # Contoh variabel lingkungan
└── package.json                   # Skrip build, lint, start, dan dev
```

---

## 3. Langkah Instalasi Lokal

### Langkah 1: Masuk ke direktori proyek
```bash
cd /path/ke/nexus-panel
```

### Langkah 2: Instal dependensi Frontend (Node.js)
```bash
npm install
```

### Langkah 3: Siapkan dependensi Backend (Go)
```bash
go -C nodus-panel mod download
```
*(Opsional)* Jalankan unit test dan static check Go untuk memastikan lingkungan siap:
```bash
go -C nodus-panel test ./...
go -C nodus-panel vet ./...
```

### Langkah 4: Konfigurasi Environment (`.env`)
Salin `.env.example` menjadi `.env` di root proyek:
```bash
cp .env.example .env
```

Lalu sesuaikan isinya di `.env`:
```env
# Port HTTP server Go (default: 3000)
PORT=3000

# Rahasia HMAC-SHA256 untuk Access JWT.
# Sangat disarankan diisi string acak panjang agar sesi login tetap valid saat server restart.
NEXUS_JWT_SECRET=ganti-dengan-secret-acak-minimal-32-karakter

# Opsional: Path custom untuk file SQLite (default otomatis ke nodus-panel/db/nexus-panel.sqlite)
NEXUS_DB_PATH=

# Opsional: Passcode admin tetap via environment (jika diisi, initial setup UI akan dinonaktifkan)
NEXUS_ADMIN_PASSCODE=

# Opsional: API key Gemini untuk fitur AI Diagnostics (/api/ai/diagnose)
GEMINI_API_KEY=
```
> Anda bisa membuat `NEXUS_JWT_SECRET` acak secara cepat dengan perintah:
> `openssl rand -hex 32`

### Langkah 5: Build Frontend & Backend Go
Jalankan satu perintah berikut dari root proyek:
```bash
npm run build
```
Perintah tersebut akan otomatis menjalankan:
1. `vite build` → menghasilkan bundle statis di `dist/`.
2. `CGO_ENABLED=0 go -C nodus-panel build -o bin/nexus-server ./cmd/nexus-server` → menghasilkan binary tunggal statis di `nodus-panel/bin/nexus-server`.

---

## 4. Menjalankan Aplikasi

### Cara A: Menggunakan npm script (dari root proyek)
Untuk langsung menjalankan binary hasil build:
```bash
npm run start
```
Atau jika ingin otomatis build ulang frontend + Go binary setiap kali dijalankan:
```bash
npm run dev
```

### Cara B: Menjalankan binary Go secara langsung (tanpa Node.js)
Setelah `npm run build` selesai, aplikasi tidak lagi bergantung pada Node.js saat runtime. Anda bisa langsung menjalankan binary-nya:
```bash
./nodus-panel/bin/nexus-server
```
Atau jika dijalankan dari dalam folder `nodus-panel/`:
```bash
cd nodus-panel
./bin/nexus-server
```
*(Server otomatis membaca `.env` di direktori saat ini atau parent directory, serta mencari `dist/` dan `nodus-panel/db/nexus-panel.sqlite` secara otomatis.)*

Jika perlu akses penuh ke sistem Linux lokal (UFW, systemd, `/etc/nginx`, `/etc/cron.d`, PTY root):
```bash
sudo ./nodus-panel/bin/nexus-server
```

---

## 5. Akses & Setup Awal

1. Buka browser dan kunjungi:
   **`http://localhost:3000`**
2. Pada penggunaan pertama kali (ketika database masih baru dan `NEXUS_ADMIN_PASSCODE` tidak diset), panel akan menampilkan halaman **Initial Admin Setup**.
3. Gunakan email default `admin@nexuspanel.io` (atau ubah sesuai kebutuhan) dan buat kata sandi administrator baru.
4. Setelah login, Access JWT disimpan di memori browser dan sesi diperbarui otomatis melalui cookie `HttpOnly` (`nexus_refresh`).

---

## 6. Perintah Pengembangan & Pemeliharaan

| Perintah | Fungsi |
|---|---|
| `npm run build` | Build frontend (`dist/`) + binary Go (`nodus-panel/bin/nexus-server`) |
| `npm run start` | Menjalankan `./nodus-panel/bin/nexus-server` di port `3000` |
| `npm run dev` | Build ulang frontend + binary Go lalu langsung menjalankan server |
| `npm run lint` | Cek TypeScript frontend (`tsc --noEmit`) + `go vet ./...` |
| `npm run clean` | Menghapus hasil build (`dist/`) |
| `go -C nodus-panel test -v ./...` | Menjalankan seluruh unit test backend Go |

---

## 7. Menjalankan sebagai Service `systemd` (Opsional)

Jika ingin NEXUS Panel berjalan otomatis di latar belakang pada mesin Linux lokal/VPS, buat file `/etc/systemd/system/nexus-panel.service`:

```ini
[Unit]
Description=NEXUS Panel (Go Backend + SQLite)
After=network.target

[Service]
Type=simple
WorkingDirectory=/path/ke/nexus-panel
ExecStart=/path/ke/nexus-panel/nodus-panel/bin/nexus-server
Restart=always
RestartSec=3
Environment=PORT=3000

[Install]
WantedBy=multi-user.target
```

Aktifkan dan jalankan service:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now nexus-panel
sudo systemctl status nexus-panel
```

---

## 8. Troubleshooting Singkat

- **Port `3000` sudah terpakai:** Ubah `PORT=8080` (atau port lain) di `.env`, lalu jalankan ulang `./nodus-panel/bin/nexus-server`.
- **`Frontend bundle not built` saat membuka browser:** Pastikan Anda sudah menjalankan `npm run build` sebelum menjalankan binary Go, sehingga folder `dist/index.html` tersedia.
- **Permission denied saat mengontrol Nginx / UFW / systemd / cron:** Jalankan binary dengan `sudo ./nodus-panel/bin/nexus-server`.
- **Reset database ke kondisi awal:** Hentikan server, hapus file `nodus-panel/db/nexus-panel.sqlite`, lalu jalankan ulang server — SQLite akan dibuat ulang otomatis dari skema tertanam.
