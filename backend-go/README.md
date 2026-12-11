# NEXUS Panel — Go Backend (`backend-go`)

Implementasi backend **NEXUS Control Panel** sepenuhnya dalam bahasa **Go (`>= 1.22`)** dengan paritas penuh terhadap API REST & SSE, skema SQLite, otentikasi JWT/scrypt, serta seluruh integrasi Linux OS (menggantikan implementasi Express.js sebelumnya yang telah dihapus).

> **Catatan Deployment / Preview**: Backend Go (`backend-go/bin/nexus-server`) sekarang menjadi server tunggal yang melayani API (`/api/*`), SSE, serta static frontend (`frontend/dist/`) pada port `3000` baik melalui `npm run dev` maupun `npm run start`.

---

## Fitur & Paritas Arsitektur

- **HTTP Router & Middleware (`internal/httpapi/`)**
  - Menggunakan `net/http` `http.ServeMux` (Go 1.22 method + path parameters) tanpa ketergantungan framework eksternal.
  - RBAC penuh: `RequireAuth`, `RequireWrite` (memblokir peran `Read Only`), dan `RequireAdmin` (`Super Administrator` / `Administrator`).
  - Proteksi CSRF pada rute cookie (`/api/auth/refresh`, `/api/auth/logout`): mewajibkan header `X-Requested-With: XMLHttpRequest` dan kecocokan `Origin` terhadap `X-Forwarded-Host` / `Host`.
  - Pengaturan cookie `nexus_refresh` (`HttpOnly; Max-Age=604800; Path=/api/auth` dengan `Secure; SameSite=None; Partitioned` di HTTPS atau `SameSite=Lax` di HTTP).
  - Pemblokiran akses langsung ke `/db/`, `/server/`, `/backend-go/`, `.sqlite`, `.db`, dan `.sql`.
  - Menyajikan static SPA hasil build (`dist/` atau `frontend/dist/`) sebagai fallback selain `/api/*`.

- **Autentikasi & Kriptografi (`internal/db/crypto.go`, `internal/services/auth.go`)**
  - **`scrypt`** (`N=16384, r=8, p=1, keyLen=64`) berformat `<saltHex>:<derivedHex>` — **100% kompatibel** dengan hash password yang tersimpan di `backend-go/db/nexus-panel.sqlite`.
  - **`HS256` JWT** (`accessToken` 15 menit) dan **Rotating Refresh Session** tersimpan sebagai digest `SHA-256` di tabel `sessions`.

- **SQLite Store (`internal/db/db.go`)**
  - Menggunakan driver pure-Go **`modernc.org/sqlite`** (tanpa CGO, mudah di-cross-compile).
  - Membaca `backend-go/db/nexus-panel.sqlite` (atau `./db/nexus-panel.sqlite` jika dijalankan dari `backend-go/`, atau `NEXUS_DB_PATH`) menggunakan skema tunggal tertanam `internal/db/schema.sql`, lengkap dengan migrasi skema otomatis dan seed user admin awal.

- **Integrasi Real Linux OS (`internal/linux/`, `internal/services/`)**
  - **Telemetry & Metrik (`/proc/*`, `statfs`)**: CPU delta, load average, RAM/Swap, partisi disk & I/O, serta antarmuka jaringan dengan kolektor latar belakang 2 detik.
  - **UFW Firewall & Fail2ban**: pembacaan status/aturan bernomor & queued rules, toggle firewall, proteksi lockout SSH/panel port, jail parsing, dan unban IP via `fail2ban-client`.
  - **Systemd & SysVinit Services**: daftar unit/proses, start/stop/restart/reload/toggle-boot, pembuatan unit `.service` kustom (tervalidasi), dan penghapusan unit kustom.
  - **Cron Scheduler & Backups**: membaca multi-sumber cron (`/etc/cron.d`, crontab user, `cron.{hourly,daily,weekly,monthly}`), toggle pause/resume, delete, arsip `.tar.gz` terverifikasi SHA-256.
  - **Nginx Websites, PHP-FPM, Runtimes & Database**: generator & validator sintaks vhost Nginx, manajemen ekstensi/pool `php-fpm`, proses runtime, serta provisioning MySQL/MariaDB/PostgreSQL + `mysqldump`/`pg_dump`.
  - **SSL / TLS**: provisioning Let's Encrypt (`certbot`) dengan fallback `openssl` self-signed, sinkronisasi ke `/etc/nginx/ssl/<slug>/`, renewal, dan update vhost Nginx otomatis.
  - **POSIX File Manager**: browse, tree, search, edit text (<= 2 MB, anti-biner), upload/download (`X-Content-Type-Options: nosniff`), chmod, compress/extract `.zip`/`.tar.gz` (anti zip-slip & symlink), serta `.trash` + restore.
  - **Git Deployment Engine**: validasi URL repo, branch/ref, target path, parser perintah berantai `&&` (allowlist binary tanpa `sh -c`), sinkronisasi `.env` (`0600`), riwayat commit, rollback `git reset --hard`, serta SSE log streaming real-time.
  - **Terminal PTY Linux Native**: menggunakan **`github.com/creack/pty`** langsung dari Go (tidak lagi membutuhkan `python3 server/linuxPtyBridge.py`), environment tersanitasi (tanpa kebocoran secret backend), pelacakan CWD live via `/proc/<pid>/cwd`, ring buffer replay 64 KB, resize TTY, pengiriman sinyal (`SIGINT`/`SIGTERM`/`SIGHUP`), serta idle reaper 30 menit.
  - **Diagnostik**: memanggil Gemini REST API (`gemini-2.5-flash` via header `x-goog-api-key`) jika `GEMINI_API_KEY` tersedia, atau fallback diagnostik berbasis aturan Linux host.

---

## Cara Build & Menjalankan (di Host Linux / VPS)

Pastikan Go `1.22+` terpasang di sistem target:

```bash
cd backend-go

# 1. Unduh dependensi & hasilkan go.sum
go mod tidy

# 2. Jalankan unit test
go test ./...

# 3. Build binary tunggal statis (pure Go, tanpa CGO)
CGO_ENABLED=0 go build -o bin/nexus-server ./cmd/nexus-server

# 4. Jalankan server (otomatis membaca ../.env atau .env dan ./db/nexus-panel.sqlite)
./bin/nexus-server
```

---

## Variabel Lingkungan (`.env`)

Server otomatis memuat `.env` dari direktori kerja atau parent directory (`../.env`):

| Variabel | Default | Keterangan |
|---|---|---|
| `PORT` | `3000` | Port HTTP server Go |
| `NEXUS_DB_PATH` | `backend-go/db/nexus-panel.sqlite` | Lokasi file database SQLite |
| `NEXUS_JWT_SECRET` | Ephemeral CSPRNG 32-byte | Rahasia HMAC-SHA256 untuk Access JWT (wajib diisi konsisten di produksi) |
| `NEXUS_ADMIN_PASSCODE` | Kosong | Opsional; passcode override admin via environment |
| `NEXUS_BACKUP_DIR` | `/var/backups/nexus-panel` (atau `/tmp/nexus-backups`) | Direktori penyimpanan file backup |
| `GEMINI_API_KEY` | Kosong | Opsional; mengaktifkan AI root-cause diagnostics pada `/api/ai/diagnose` |

---

## Contoh Service `systemd` Produksi

Sebelum menyalakan binary Go di port `3000`, pastikan frontend dan binary Go sudah di-build (`npm run build` di root proyek):

```ini
[Unit]
Description=NEXUS VPS Control Panel (Go Backend)
After=network.target

[Service]
Type=simple
WorkingDirectory=/app/applet
ExecStart=/app/applet/backend-go/bin/nexus-server
Restart=always
RestartSec=3
Environment=PORT=3000

[Install]
WantedBy=multi-user.target
```
