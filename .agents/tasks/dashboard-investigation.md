# Nexus Panel — Dashboard Frontend Investigation Report

## Summary

Nexus Panel adalah **VPS web hosting control panel** berbasis React (Vite + TypeScript) yang dirancang untuk mengelola satu atau banyak server Linux. Dashboard terdiri dari satu layout utama (`PanelLayout`) yang menampung 11 panel view berbeda, diakses melalui sidebar navigasi. Semua state global dikelola lewat satu React Context (`NexusContext`) yang mengambil data dari satu endpoint monolitik (`GET /api/state`) dan me-refresh telemetri setiap 5 detik.

---

## 1. Struktur File & Hierarki Komponen

```
App.tsx                          ← Router root, membungkus semua dengan <NexusProvider>
└── layouts/PanelLayout.tsx      ← Shell utama: Sidebar + TopBar + <Outlet>
    ├── components/Sidebar.tsx   ← Navigasi kiri (grouped nav, collapse, mobile drawer)
    ├── components/TopBar.tsx    ← Header atas (server info, breadcrumb, theme toggle)
    ├── components/CommandPalette.tsx ← Ctrl+K spotlight search
    └── <Outlet>                 ← Halaman aktif (pages/)
        └── pages/[X]Page.tsx    ← Thin wrapper: ambil data dari NexusContext, teruskan ke View
            └── components/views/[X]View.tsx ← Semua UI & form logic
```

**pages/** hanya wrapper tipis tanpa UI sendiri. Seluruh logika tampilan ada di **components/views/**:

| Page File | View File | Mode / Route |
|-----------|-----------|--------------|
| `DashboardPage.tsx` | `DashboardView.tsx` | `/`, `/dashboard` |
| `InfrastructurePage.tsx` | `InfrastructureView.tsx` | `/notifications`, `/servers`, `/server-groups`, `/monitoring` |
| `WebsitesPage.tsx` | `WebsitesView.tsx` | `/websites` |
| `RuntimePage.tsx` | `RuntimeView.tsx` | `/runtime`, `/runtime/:slug` |
| `DatabasePage.tsx` | `DatabaseView.tsx` | `/databases` |
| `FileManagerPage.tsx` | `FileManagerView.tsx` | `/files` |
| `SecurityPage.tsx` | `SecurityView.tsx` | `/firewall`, `/ssl`, `/security-audit` |
| `DeploymentPage.tsx` | `DeploymentView.tsx` | `/deployments` |
| `SystemPage.tsx` | `SystemView.tsx` | `/services`, `/cron`, `/terminal` |
| `BackupPage.tsx` | `BackupView.tsx` | `/backups` |
| `SettingsPage.tsx` | `SettingsView.tsx` | `/settings`, `/audit-logs` |

**Komponen UI reusable** (`components/ui/`):
- `DataTable.tsx` — tabel generik dengan column renderer
- `PanelCard.tsx` — card container dengan header/subtitle
- `StatCard.tsx` — metric card dengan sparkline
- `PageHeader.tsx` — judul halaman + action buttons
- `StatusBadge.tsx` — pill badge warna (success/warning/danger/neutral/teal)
- `ActionButton.tsx`, `IconActionButton.tsx` — tombol
- `FormFields.tsx` — `TextInput`, `SelectInput`, `CheckboxField`
- `SegmentedTabs.tsx` — tab switcher
- `SearchInput.tsx`
- `CodePanels.tsx` — `CodeEditorPanel`, `LogViewerPanel`
- `BannerAlert.tsx`, `CopyableSnippet.tsx`

---

## 2. Routing

**File:** `frontend/src/App.tsx`

Router menggunakan **react-router v7** (`BrowserRouter`). Semua route panel bersarang di dalam `<Route path="/" element={<PanelLayout />}>`:

```
/login                   → LoginPage (unauthenticated)
/                        → redirect ke DashboardPage
/dashboard               → DashboardPage

/notifications           → InfrastructurePage mode="notifications"
/servers                 → InfrastructurePage mode="servers"
/server-groups           → InfrastructurePage mode="server-groups"
/monitoring              → InfrastructurePage mode="monitoring"

/websites                → WebsitesPage
/runtime                 → RuntimePage (index: daftar PHP versi)
/runtime/:slug           → RuntimePage (detail: misal /runtime/php-8.4)
/databases               → DatabasePage
/files                   → FileManagerPage

/firewall                → SecurityPage mode="firewall"
/ssl                     → SecurityPage mode="ssl"
/security-audit          → SecurityPage mode="security-audit"

/deployments             → DeploymentPage
/services                → SystemPage mode="services"
/cron                    → SystemPage mode="cron"
/terminal                → SystemPage mode="terminal"
/backups                 → BackupPage

/settings                → SettingsPage mode="settings"
/audit-logs              → SettingsPage mode="audit-logs"

*                        → redirect ke /
```

**Navigasi:**
- Klik item di `Sidebar` → `navigate(getSectionPath(id))` via `PanelLayout.handleNavigate`
- Route terakhir disimpan di `sessionStorage` (key `nexus-last-route`) untuk restore setelah login
- Ctrl+K membuka `CommandPalette` yang bisa navigate ke semua section
- `/runtime/:slug` menggunakan slug format `php-8.4` untuk memilih versi PHP

---

## 3. Setiap View & Panel

### 3.1 Dashboard (`/dashboard`)
**File:** `components/views/DashboardView.tsx`

**Fungsi:** Halaman overview VPS hosting — ringkasan cepat server yang dipilih.

**Data yang ditampilkan:**
- 3 `StatCard`: Hosted Websites count/SSL aktif, CPU usage & load average, RAM & disk usage
- Grid 2×2 website cards (4 website terbaru): domain, web stack, SSL expiry, req/min
- `TelemetryChart`: CPU, RAM, Disk I/O realtime
- Service Status: 5 service teratas (dengan quick restart button)
- Deployments & Backups: 3 deployment terbaru + 2 alert terbaru + latest backup size
- DataTable "Recent Activities": audit logs terfilter (search + severity filter, max 8 baris)

**API yang diakses:** Semua data dari `NexusContext.state` (sudah di-fetch via `GET /api/state`). Telemetri dari `GET /api/telemetry?serverId=&range=`.

---

### 3.2 Infrastructure — Servers (`/servers`, `/server-groups`)
**File:** `components/views/InfrastructureView.tsx`, mode `servers` / `server-groups`

**Fungsi:** Daftar server VPS yang terdaftar, registrasi server baru, enrolling agent.

**Data:**
- DataTable server: nama, IP, OS/arch, CPU%, RAM%, Disk%, status badge, tombol aksi
- Form tambah server: label, FQDN, IP, OS, region, group
- Setelah server ditambahkan: tampil enrollment token + curl command untuk install agent
- System Spec card (hostname, CPU model, agent version, uptime, processes)
- Disk Partitions & Network Interfaces card

**API calls:**
- `POST /api/servers` — tambah server
- `POST /api/servers/:id/enroll` — verifikasi mTLS agent
- `POST /api/servers/:id/health` — health check
- `POST /api/servers/:id/toggle-connection` — toggle koneksi agent
- `DELETE /api/servers/:id` — hapus server

---

### 3.3 Infrastructure — Notifications (`/notifications`)
**File:** `components/views/InfrastructureView.tsx`, mode `notifications`

**Fungsi:** Antrian alert threshold (CPU, RAM, disk, SSL expiry, service).

**Data:** List alert events dengan severity badge (critical/warning), detail, timestamp, tombol Acknowledge.

**API calls:**
- `POST /api/alerts/:id/acknowledge` — acknowledge alert

---

### 3.4 Infrastructure — Monitoring (`/monitoring`)
**File:** `components/views/InfrastructureView.tsx`, mode `monitoring`

**Fungsi:** Monitor hardware VPS secara realtime.

**Data:**
- 2 `TelemetryChart`: CPU & Load Average, Memory & Disk I/O
- 1 `TelemetryChart`: Network throughput (ingress/egress)
- `AiDiagnosticsPanel`: AI-assisted diagnostics dengan 3 preset prompt

**API calls:**
- `GET /api/telemetry?serverId=&range=` (via NexusContext, interval 5 detik)
- `POST /api/ai/diagnose` — AI diagnostics (via AiDiagnosticsPanel)

---

### 3.5 Websites (`/websites`)
**File:** `components/views/WebsitesView.tsx`

**Fungsi:** Manajemen virtual host Nginx — create, configure, suspend, delete website.

**Data:**
- Filter tab: All / PHP / Node.js / Go
- Search bar
- DataTable website: domain + aliases + doc root, stack/runtime, SSL status, status badge, tombol aksi
- Form create website (multi-step):
  - Runtime language selector (PHP / Node.js / Go) dengan tab UI
  - Domain input (multi-domain, wildcard support), SSL toggle
  - PHP/Node.js/Go version selector
  - App preset (Standard Web, Laravel/Symfony, WordPress, SPA, Reverse Proxy, dll)
  - Proxy upstream URL
  - FTP account creation (optional)
  - Database creation (MySQL/MariaDB/PostgreSQL, optional)
- CodeEditorPanel: edit vhost config Nginx langsung
- LogViewerPanel: access/error logs website
- Tombol suspend/activate, delete dengan ConfirmDangerModal

**API calls:**
- `POST /api/websites` — create website
- `PATCH /api/websites/:id` — update vhost config, language, status, redirect
- `DELETE /api/websites/:id` — delete website

---

### 3.6 PHP Manager / Runtime (`/runtime`, `/runtime/:slug`)
**File:** `components/views/RuntimeView.tsx`

**Fungsi:** Kelola PHP-FPM dan application processes (Node.js, Python).

**Level 1 (index `/runtime`):**
- DataTable PHP versions: versi, FPM pool settings, jumlah extension enabled, FPM status
- Tombol Stop/Start FPM dan Manage per versi
- DataTable runtime processes: nama, runtime, port, PID, memory, CPU, status, Start/Stop/Restart

**Level 2 (detail `/runtime/php-8.4`):**
- Overview card: FPM status, extensions count, pool mode, memory limit, upload max
- Tab "Extensions": grid card setiap extension dengan toggle switch on/off, search, filter kategori & status
- Tab "php.ini & FPM Pool": form FPM pool limits (memory, upload, exec time, pm mode, max_children) + CodeEditorPanel php.ini directives

**API calls:**
- `POST /api/runtimes/php` — install/remove/toggle-fpm/reload-fpm, toggle extension, update FPM settings, save php.ini
- `POST /api/runtimes/process/:id/action` — start/stop/restart process

---

### 3.7 Databases (`/databases`)
**File:** `components/views/DatabaseView.tsx`

**Fungsi:** Provision dan manage database MySQL/MariaDB/PostgreSQL.

**Data:**
- Form create database: nama, engine, username, password
- DataTable database: nama, engine+version, size, last backup, tombol Connection/Backup/Delete
- Connection Endpoint panel: tampil connection string (PostgreSQL/MySQL format) dengan CopyableSnippet
- Database Users & Privilege Matrix: list user dengan host scope, engine, privileges

**API calls:**
- `POST /api/databases` — create database
- `POST /api/databases/:id/backup` — backup database
- `DELETE /api/databases/:id` — drop database

---

### 3.8 File Manager (`/files`)
**File:** `components/views/FileManagerView.tsx`

**Fungsi:** Browser file server dengan full CRUD, editor, compress/extract, upload/download.

**Data:**
- Directory tree panel kiri (expandable)
- File listing kanan: nama, type, size, permissions, owner, modified date
- Right-click context menu
- Modals: CodeEditor, HtmlEditor, Upload, Create (file/dir), Rename, Delete, Compress, Extract, Transfer (move/copy), Permissions, Settings

**API calls (direct, tidak melalui NexusContext):**
- `GET /api/files?path=` — list directory
- `GET /api/files/tree?path=&expanded=` — directory tree
- `GET /api/files/read?path=` — baca isi file
- `GET /api/files/download?path=` — download file (blob)
- `GET /api/files/search?q=&scope=&path=` — search file
- `POST /api/files/mutate` — semua mutasi (create, rename, delete, copy, move, compress, extract, upload, chmod)

---

### 3.9 Firewall (`/firewall`)
**File:** `components/views/SecurityView.tsx`, mode `firewall`

**Fungsi:** Kelola UFW rules dan Fail2ban jail.

**Data:**
- Tombol toggle UFW (enable/disable) dengan ConfirmDangerModal
- Form tambah rule: action, port/range, protocol, source IP/CIDR, comment
- DataTable firewall rules: port/proto, action badge, source IP, comment, tombol remove
- Fail2ban jails: per jail info (maxRetry, banTime, failed 24h), list banned IP dengan tombol Unban
- SSH lockout prevention: rule yang berisiko memicu ConfirmDangerModal tambahan

**API calls:**
- `POST /api/firewall/:serverId/toggle` — toggle UFW
- `POST /api/firewall/rules` — tambah rule
- `DELETE /api/firewall/rules/:id` — hapus rule
- `POST /api/fail2ban/:jailId/unban` — unban IP

---

### 3.10 SSL (`/ssl`)
**File:** `components/views/SecurityView.tsx`, mode `ssl`

**Fungsi:** Kelola sertifikat Let's Encrypt.

**Data:**
- Form issue certificate: domain, key algorithm (ECDSA P-256 / RSA 2048 / RSA 4096)
- DataTable sertifikat: domain, issuer+key type, valid until, days remaining badge, Renew/Delete

**API calls:**
- `POST /api/ssl` — issue sertifikat
- `POST /api/ssl/:id/renew` — renew
- `DELETE /api/ssl/:id` — delete

---

### 3.11 Security Audit (`/security-audit`)
**File:** `components/views/SecurityView.tsx`, mode `security-audit`

**Fungsi:** Audit postur keamanan server dengan AI assistance.

**Data:**
- 3 StatCard: SSH hardening summary, UFW policy, Fail2ban banned IPs
- `AiDiagnosticsPanel` dengan focus `security_hardening` dan 3 preset prompt

**API calls:**
- `POST /api/ai/diagnose` (focus: `security_hardening`)

---

### 3.12 Git Deployment (`/deployments`)
**File:** `components/views/DeploymentView.tsx`

**Fungsi:** CI/CD pipeline dari Git repository.

**Data:**
- Form create pipeline: app name, framework (Next.js/Laravel/Node.js/PHP/Python), repo URL, branch, build command, deploy command
- Card per deployment: app name, framework, branch, commit hash, status, tombol Pull & Deploy / Rollback / Inspect Logs
- LogViewerPanel: deployment console logs + environment variables list

**API calls:**
- `POST /api/deployments` — create pipeline
- `POST /api/deployments/:id/trigger` — trigger deploy
- `POST /api/deployments/:id/rollback` — rollback

---

### 3.13 Service Manager (`/services`)
**File:** `components/views/SystemView.tsx`, mode `services`

**Fungsi:** Kelola systemd services.

**Data:**
- DataTable services: nama unit, status (active/inactive + uptime), boot policy, resources (MB/CPU%), tombol Logs/Restart/Stop/Start
- LogViewerPanel journald output per service
- SSH stop protection: ConfirmDangerModal khusus untuk ssh.service

**API calls:**
- `POST /api/services/:name/:action` (action: start/stop/restart/reload/toggle-boot)

---

### 3.14 Cron Jobs (`/cron`)
**File:** `components/views/SystemView.tsx`, mode `cron`

**Fungsi:** Jadwal cron job Linux.

**Data:**
- Preset buttons (Every Minute, Hourly, Daily, Weekly, Monthly)
- Form: label, expression, system user, command
- DataTable jobs: nama, schedule (expression + human readable), command, status, Pause/Enable/Delete

**API calls:**
- `POST /api/cron` — create cron
- `POST /api/cron/:id/toggle` — pause/enable
- `DELETE /api/cron/:id` — delete

---

### 3.15 Terminal (`/terminal`)
**File:** `components/views/SystemView.tsx`, mode `terminal`

**Fungsi:** Web terminal multi-session dengan command allowlisting.

**Data:**
- Tabs per session (bisa buka session baru)
- Input command, output ditampilkan seperti terminal (dark bg, monospace)
- History command dalam session

**API calls (direct, bukan lewat NexusContext):**
- `POST /api/terminal/exec` — eksekusi command (`{ serverId, command }`)

---

### 3.16 Backups (`/backups`)
**File:** `components/views/BackupView.tsx`

**Fungsi:** Backup dan disaster recovery.

**Data:**
- Form: backup scope (Full Server / Website / Database), target storage (S3-Compatible / SFTP Remote / Local)
- DataTable archives: nama, scope, storage, size, security badge (AES-256 Verified), Restore/Delete
- Confirm modal untuk restore dan delete

**API calls:**
- `POST /api/backups` — create backup
- `POST /api/backups/:id/restore` — restore
- `DELETE /api/backups/:id` — delete

---

### 3.17 Settings (`/settings`)
**File:** `components/views/SettingsView.tsx`, mode `settings`

**Fungsi:** RBAC, 2FA, API tokens, alert thresholds.

**Data:**
- User list dengan role, 2FA status (dari `state.users`)
- Toggle 2FA untuk current user
- Form alert thresholds: CPU%, RAM%, Disk%, SSL expiry days
- API Token list: prefix, role, expiry, tombol Revoke
- Form issue API token: label + role (Operator/Administrator/Read Only)
- Issued token ditampilkan sekali (one-time display)

**API calls:**
- `POST /api/auth/2fa` — toggle 2FA
- `PATCH /api/alerts/thresholds` — save thresholds
- `POST /api/tokens` — issue token
- `DELETE /api/tokens/:id` — revoke token

---

### 3.18 Audit Logs (`/audit-logs`)
**File:** `components/views/SettingsView.tsx`, mode `audit-logs`

**Fungsi:** Immutable log semua aksi administrative.

**Data:**
- Filter: search text, server selector, severity (info/warning/high-risk)
- DataTable: timestamp, actor email, server, action+resource (color-coded per severity), details

**Data sumber:** `state.auditLogs` dari `/api/state`.

---

## 4. State Management

**File utama:** `frontend/src/context/NexusContext.tsx`

### Pola umum

Semua state aplikasi ada dalam satu React Context (`NexusContext`) yang di-provide oleh `NexusProvider` di root App:

```
AppStatePayload (state)
├── currentUser: UserAccount | null
├── servers: ServerNode[]
├── websites: Website[]
├── phpVersions: PhpVersionEntry[]
├── runtimeProcesses: RuntimeProcess[]
├── databases: DatabaseInstance[]
├── databaseUsers: DatabaseUser[]
├── firewallRules: FirewallRule[]
├── firewallEnabled: Record<string, boolean>
├── fail2banJails: Fail2banJail[]
├── sslCertificates: SslCertificate[]
├── deployments: DeploymentRecord[]
├── services: SystemService[]
├── cronJobs: CronJob[]
├── backups: BackupArchive[]
├── alerts: AlertEvent[]
├── alertThresholds: AlertRuleThresholds
├── users: UserAccount[]
├── apiTokens: ApiToken[]
└── auditLogs: AuditLogEntry[]
```

**State tambahan di context (bukan dari API state):**
- `selectedServerId: string` — server yang sedang dipilih di dropdown
- `selectedServer: ServerNode` — computed dari servers[] + selectedServerId
- `range: TimeRange` — range telemetri ('5m' | '15m' | '1h' | '24h' | '7d')
- `telemetrySeries: MetricSample[]` — data chart, di-refresh setiap 5 detik
- `theme: 'light' | 'dark'` — persisted ke localStorage
- `toasts: ToastMessage[]` — notifikasi popup temporary (3.6 detik)
- `authLoading: boolean`, `stateLoading: boolean`
- `authStatus: AuthStatusResponse` — setup required, 2FA, default email

### Alur data

1. **Init:** `NexusProvider` mount → `refreshAuthStatus(true)` dipanggil
2. **Auth restore:** Cek localStorage token → jika valid, `fetchAppStateApi()` → `setState(data)`
3. **Fallback:** Jika token expired, coba cookie refresh via `POST /api/auth/refresh`
4. **Action pattern:** Setiap action handler di context:
   - Panggil API function dari `nexusApi.ts`
   - Jika error → `pushToast(error, 'err')`
   - Jika sukses → `await fetchState()` (refetch semua state dari `/api/state`) → `pushToast(sukses)`
5. **Telemetri:** `useEffect` yang bergantung pada `currentUserId`, `selectedServerId`, `range` → set interval 5 detik untuk `fetchTelemetryApi`
6. **Unauthorized:** Global handler yang clear state jika 401 (token expired dan refresh gagal)

### Pola passing props

Page → View menggunakan **prop drilling** sederhana. Page file mengambil dari `useNexus()` lalu meneruskan ke View component. View component tidak mengakses Context secara langsung (kecuali `FileManagerView` yang memanggil API langsung tanpa Context).

---

## 5. UI/UX

### Layout

```
┌─────────────────────────────────────────────────────────┐
│ Sidebar (kiri, collapsible, mobile drawer)              │
│  - Logo                                                  │
│  - Search (Ctrl+K)                                       │
│  - Nav groups dengan icons + badge count (alerts)        │
│  - Logout button                                         │
│                                                          │
│  ┌─────────────────────────────────────────────────────┐ │
│  │ TopBar                                              │ │
│  │  - Back/Forward nav, breadcrumb section title        │ │
│  │  - Server selector (selected server + status)        │ │
│  │  - Alert bell (unread count badge)                   │ │
│  │  - Theme toggle (dark/light)                         │ │
│  │  - User avatar + logout                              │ │
│  ├─────────────────────────────────────────────────────┤ │
│  │ Main content (max-w-[1440px], padding 4/6/8)        │ │
│  │  <Outlet /> — halaman aktif                          │ │
│  └─────────────────────────────────────────────────────┘ │
│  Toast notifications (bottom-right, fixed)               │
└─────────────────────────────────────────────────────────┘
```

### Styling

- **Tailwind CSS** — utility-first, semua styling inline di JSX
- **Dark mode** via `dark:` prefix, toggle disimpan ke localStorage (`nexus-theme`)
- **Background colors:** Light `#F7F6F3`, Dark `#0C0C0D` (hampir hitam)
- **Accent color:** `#EA4C18` (orange-red) untuk primary buttons, active states, dan icons penting
- **Card/border:** Rounded `rounded-xl` / `rounded-2xl`, border subtle `border-stone-200 dark:border-white/[0.08]`
- **Font mono:** Digunakan untuk IP, hostname, kode, metric numbers

### Font Awesome Icons

Semua icon menggunakan `<FaIcon>` wrapper yang men-support solid icons (`icon="globe"`) dan brand icons (`icon={['fab', 'php']}`).

### Responsive

- Mobile: sidebar jadi drawer, DataTable ada `mobileRender` prop
- Breakpoints: `sm:`, `lg:`, `xl:` untuk grid layout
- Max width content: `max-w-[1440px]`

### Command Palette

`CommandPalette` (Ctrl+K) — spotlight-style search untuk navigasi cepat ke semua section dan website.

---

## 6. API Calls — Mapping Lengkap

**Base URL:** Semua ke `/api/...` (relative, proxy ke backend via Vite dev server)

**Auth header:** `Authorization: Bearer <token>` (token dari localStorage `nexus-access-token`)

**Auto-refresh:** Jika 401, coba `POST /api/auth/refresh` sekali, jika gagal clear state.

| Endpoint | Method | Dipakai di | Fungsi |
|----------|--------|-----------|--------|
| `/api/auth/status` | GET | App init | Cek setup required |
| `/api/auth/setup` | POST | LoginView | Setup admin pertama kali |
| `/api/auth/login` | POST | LoginView | Login |
| `/api/auth/logout` | POST | PanelLayout | Logout |
| `/api/auth/refresh` | POST | Auto (401) | Refresh session via cookie |
| `/api/auth/2fa` | POST | SettingsView | Toggle 2FA |
| `/api/state` | GET | NexusContext | Ambil semua state (server, websites, dbs, dll) |
| `/api/telemetry` | GET | NexusContext (5s interval) | Metric samples CPU/RAM/Net/Disk |
| `/api/servers` | POST | InfrastructureView | Tambah server |
| `/api/servers/:id/enroll` | POST | InfrastructureView | Enroll agent mTLS |
| `/api/servers/:id/health` | POST | InfrastructureView | Health check |
| `/api/servers/:id/toggle-connection` | POST | InfrastructureView | Toggle koneksi agent |
| `/api/servers/:id` | DELETE | InfrastructureView | Hapus server |
| `/api/alerts/:id/acknowledge` | POST | InfrastructureView | Acknowledge alert |
| `/api/alerts/thresholds` | PATCH | SettingsView | Update threshold |
| `/api/services/:name/:action` | POST | SystemView, DashboardView | Service action |
| `/api/websites` | POST | WebsitesView | Create website |
| `/api/websites/:id` | PATCH | WebsitesView | Update vhost/status |
| `/api/websites/:id` | DELETE | WebsitesView | Hapus website |
| `/api/runtimes/php` | POST | RuntimeView | PHP action (toggle ext, FPM, php.ini) |
| `/api/runtimes/process/:id/action` | POST | RuntimeView | Process start/stop/restart |
| `/api/databases` | POST | DatabaseView | Create database |
| `/api/databases/:id/backup` | POST | DatabaseView | Backup database |
| `/api/databases/:id` | DELETE | DatabaseView | Drop database |
| `/api/firewall/:serverId/toggle` | POST | SecurityView | Toggle UFW |
| `/api/firewall/rules` | POST | SecurityView | Tambah firewall rule |
| `/api/firewall/rules/:id` | DELETE | SecurityView | Hapus rule |
| `/api/fail2ban/:jailId/unban` | POST | SecurityView | Unban IP |
| `/api/ssl` | POST | SecurityView | Issue SSL cert |
| `/api/ssl/:id/renew` | POST | SecurityView | Renew cert |
| `/api/ssl/:id` | DELETE | SecurityView | Hapus cert |
| `/api/deployments` | POST | DeploymentView | Create pipeline |
| `/api/deployments/:id/trigger` | POST | DeploymentView | Pull & deploy |
| `/api/deployments/:id/rollback` | POST | DeploymentView | Rollback |
| `/api/cron` | POST | SystemView | Create cron job |
| `/api/cron/:id/toggle` | POST | SystemView | Pause/enable cron |
| `/api/cron/:id` | DELETE | SystemView | Hapus cron |
| `/api/backups` | POST | BackupView | Buat backup |
| `/api/backups/:id/restore` | POST | BackupView | Restore backup |
| `/api/backups/:id` | DELETE | BackupView | Hapus backup |
| `/api/tokens` | POST | SettingsView | Issue API token |
| `/api/tokens/:id` | DELETE | SettingsView | Revoke token |
| `/api/files` | GET | FileManagerView | List directory |
| `/api/files/tree` | GET | FileManagerView | Directory tree |
| `/api/files/read` | GET | FileManagerView | Baca file |
| `/api/files/download` | GET | FileManagerView | Download file |
| `/api/files/search` | GET | FileManagerView | Search file |
| `/api/files/mutate` | POST | FileManagerView | Semua mutasi file |
| `/api/terminal/exec` | POST | SystemView (terminal) | Eksekusi command |
| `/api/ai/diagnose` | POST | AiDiagnosticsPanel | AI analysis |

---

## 7. Kesimpulan & Rekomendasi

### Hal yang berjalan dengan baik

1. **Arsitektur bersih** — Page/View separation membuat halaman mudah ditest secara independen.
2. **Single context** — Satu `/api/state` mengurangi waterfall request saat init.
3. **Type safety** — Semua data punya TypeScript interface lengkap di `types/nexus.ts`.
4. **UX defensive** — `ConfirmDangerModal` pada semua aksi destruktif (drop DB, hapus server, stop SSH).
5. **Session restore** — `sessionStorage` menyimpan route terakhir, navigasi tidak terputus setelah refresh.

### Potensi masalah & rekomendasi

1. **`GET /api/state` terlalu lebar** — Satu endpoint mengembalikan seluruh state (servers, websites, databases, deployments, audit logs, dll). Jika data banyak, payload bisa besar. Rekomendasi: pertimbangkan pagination atau lazy-load per section saat user navigasi ke section tersebut.

2. **`fetchState()` dipanggil setelah setiap mutasi** — Semua handler di NexusContext memanggil `fetchState()` setelah action berhasil, yang berarti `/api/state` dipanggil ulang sepenuhnya. Rekomendasi: optimistic update atau partial refetch untuk aksi kecil.

3. **FileManagerView akses API langsung** — Tidak melalui NexusContext, sehingga error handling dan auth token management terpisah dari pola global. Ini sudah benar untuk file operations (tidak butuh state global), tapi pastikan `downloadFileApi` menangani 401 dengan benar (sudah ada, tapi manual).

4. **`didInitialRouteRestore`** — Variabel module-level (bukan state/ref), berarti di hot-reload dev server ia tidak di-reset. Tidak masalah di production, tapi bisa mengejutkan saat development.

5. **Terminal command allowlisting** — Implementasi frontend mengirim command ke `POST /api/terminal/exec` tanpa validasi di sisi client. Keamanan bergantung sepenuhnya pada backend allowlist. Tambahkan hint/autocomplete allowlisted commands di UI agar UX lebih jelas.

6. **`AiDiagnosticsPanel`** — Memanggil `POST /api/ai/diagnose` langsung tanpa melalui NexusContext, sama seperti FileManager. Ini acceptable karena AI response tidak perlu masuk ke global state.

7. **`state.auditLogs`** — Dashboard menampilkan 8 audit log terbaru, semua data logs diambil sekaligus via `/api/state`. Jika audit logs banyak (ribuan entry), ini bisa jadi beban. Rekomendasi: pisahkan endpoint `/api/audit-logs` dengan pagination.
