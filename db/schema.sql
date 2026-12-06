-- NEXUS Panel Relational SQLite Schema
-- Compatible with SQLite 3 / Node.js node:sqlite (DatabaseSync)
-- Every table uses an auto-incrementing INTEGER PRIMARY KEY (`id`).

PRAGMA foreign_keys = ON;

-- 1. Single Panel Administrator Account (enforced single-row + auto-increment integer ID)
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  role TEXT NOT NULL CHECK (role IN ('Super Administrator', 'Administrator', 'Operator', 'Read Only')),
  status TEXT NOT NULL DEFAULT 'Active' CHECK (status IN ('Active', 'Suspended')),
  two_factor_enabled INTEGER NOT NULL DEFAULT 0 CHECK (two_factor_enabled IN (0, 1)),
  password_hash TEXT,
  last_login_at TEXT NOT NULL,
  avatar_url TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TRIGGER IF NOT EXISTS enforce_single_user
BEFORE INSERT ON users
WHEN (SELECT COUNT(*) FROM users) >= 1
BEGIN
  SELECT RAISE(ABORT, 'Only one panel user account is allowed.');
END;

-- 2. Authenticated Control Plane Sessions (stores SHA-256 digest of refresh token)
CREATE TABLE IF NOT EXISTS sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token_hash TEXT NOT NULL UNIQUE,
  user_id INTEGER NOT NULL,
  ip_address TEXT NOT NULL DEFAULT '127.0.0.1',
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

-- 3. Managed VPS / Server Nodes
CREATE TABLE IF NOT EXISTS servers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  hostname TEXT NOT NULL,
  ip_address TEXT NOT NULL,
  public_ip TEXT NOT NULL,
  os TEXT NOT NULL,
  kernel_version TEXT NOT NULL,
  architecture TEXT NOT NULL,
  cpu_model TEXT NOT NULL,
  cpu_cores INTEGER NOT NULL,
  ram_total_gb REAL NOT NULL,
  ram_used_gb REAL NOT NULL,
  swap_total_gb REAL NOT NULL,
  swap_used_gb REAL NOT NULL,
  disk_total_gb REAL NOT NULL,
  disk_used_gb REAL NOT NULL,
  cpu_usage REAL NOT NULL,
  load_avg_1 REAL NOT NULL DEFAULT 0,
  load_avg_5 REAL NOT NULL DEFAULT 0,
  load_avg_15 REAL NOT NULL DEFAULT 0,
  network_in_mbps REAL NOT NULL DEFAULT 0,
  network_out_mbps REAL NOT NULL DEFAULT 0,
  uptime_seconds INTEGER NOT NULL DEFAULT 0,
  process_count INTEGER NOT NULL DEFAULT 0,
  temperature_celsius REAL,
  status TEXT NOT NULL CHECK (status IN ('online', 'warning', 'offline', 'enrolling')),
  agent_status TEXT NOT NULL CHECK (agent_status IN ('connected', 'pending', 'disconnected')),
  agent_version TEXT NOT NULL,
  enrollment_token TEXT,
  server_group TEXT NOT NULL,
  tags_json TEXT NOT NULL DEFAULT '[]',
  region TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  is_live_host INTEGER NOT NULL DEFAULT 0 CHECK (is_live_host IN (0, 1)),
  partitions_json TEXT NOT NULL DEFAULT '[]',
  interfaces_json TEXT NOT NULL DEFAULT '[]',
  sort_order INTEGER NOT NULL DEFAULT 0
);

-- 4. Websites / Virtual Hosts (supports PHP, Node.js, and Go)
CREATE TABLE IF NOT EXISTS websites (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER NOT NULL,
  domain TEXT NOT NULL,
  aliases_json TEXT NOT NULL DEFAULT '[]',
  ports_json TEXT NOT NULL DEFAULT '[80]',
  document_root TEXT NOT NULL,
  description TEXT,
  web_server TEXT NOT NULL CHECK (web_server IN ('Nginx', 'Apache', 'OpenResty')),
  language TEXT NOT NULL DEFAULT 'php' CHECK (language IN ('php', 'nodejs', 'go')),
  runtime_version TEXT,
  app_port INTEGER,
  start_command TEXT,
  php_version TEXT NOT NULL,
  site_preset TEXT,
  proxy_target TEXT,
  ssl_enabled INTEGER NOT NULL DEFAULT 0 CHECK (ssl_enabled IN (0, 1)),
  ssl_expiry_days INTEGER,
  ftp_account_json TEXT,
  database_name TEXT,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  requests_per_min INTEGER NOT NULL DEFAULT 0,
  bandwidth_mb_today REAL NOT NULL DEFAULT 0,
  vhost_config TEXT NOT NULL,
  redirects_json TEXT NOT NULL DEFAULT '[]',
  access_logs_json TEXT NOT NULL DEFAULT '[]',
  error_logs_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_websites_server_id ON websites(server_id);
CREATE INDEX IF NOT EXISTS idx_websites_domain ON websites(domain);
CREATE INDEX IF NOT EXISTS idx_websites_language ON websites(language);

-- 5. PHP Runtime Versions & FPM Pools
CREATE TABLE IF NOT EXISTS php_versions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  version TEXT NOT NULL UNIQUE,
  installed INTEGER NOT NULL DEFAULT 1 CHECK (installed IN (0, 1)),
  is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
  fpm_status TEXT NOT NULL CHECK (fpm_status IN ('running', 'stopped')),
  memory_limit TEXT NOT NULL,
  max_execution_time INTEGER NOT NULL,
  upload_max_filesize TEXT NOT NULL,
  pm_mode TEXT NOT NULL CHECK (pm_mode IN ('dynamic', 'ondemand', 'static')),
  pm_max_children INTEGER NOT NULL,
  extensions_json TEXT NOT NULL DEFAULT '[]',
  php_ini_snippet TEXT NOT NULL
);

-- 6. Managed Application Runtime Processes (Node.js, Python, PHP-FPM, Go)
CREATE TABLE IF NOT EXISTS runtime_processes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  runtime TEXT NOT NULL CHECK (runtime IN ('Node.js', 'Python', 'PHP-FPM', 'Go')),
  version TEXT NOT NULL,
  port INTEGER NOT NULL,
  pid INTEGER NOT NULL,
  memory_mb REAL NOT NULL,
  cpu_percent REAL NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('running', 'stopped', 'restarting')),
  entry_command TEXT NOT NULL,
  FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_runtime_processes_server_id ON runtime_processes(server_id);

-- 7. Managed Database Instances
CREATE TABLE IF NOT EXISTS databases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  engine TEXT NOT NULL CHECK (engine IN ('MySQL', 'MariaDB', 'PostgreSQL')),
  version TEXT NOT NULL,
  size_mb REAL NOT NULL DEFAULT 0,
  tables_count INTEGER NOT NULL DEFAULT 0,
  charset TEXT NOT NULL,
  port INTEGER NOT NULL,
  host TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('running', 'stopped')),
  last_backup_at TEXT,
  FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_databases_server_id ON databases(server_id);

-- 8. Database Users & Credentials (salted scrypt hash stored on server)
CREATE TABLE IF NOT EXISTS database_users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER NOT NULL,
  username TEXT NOT NULL,
  engine TEXT NOT NULL CHECK (engine IN ('MySQL', 'MariaDB', 'PostgreSQL')),
  host_scope TEXT NOT NULL,
  password_hash TEXT,
  privileges_json TEXT NOT NULL DEFAULT '[]',
  databases_json TEXT NOT NULL DEFAULT '[]',
  FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_database_users_server_id ON database_users(server_id);

-- 9. Virtual File Manager Filesystem Entries
CREATE TABLE IF NOT EXISTS files (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  path TEXT NOT NULL UNIQUE,
  parent_dir TEXT NOT NULL,
  name TEXT NOT NULL,
  type TEXT NOT NULL CHECK (type IN ('dir', 'file', 'archive')),
  size_bytes INTEGER NOT NULL DEFAULT 0,
  permissions TEXT NOT NULL DEFAULT '0644',
  owner TEXT NOT NULL DEFAULT 'www-data:www-data',
  modified_at TEXT NOT NULL,
  content TEXT,
  original_dir TEXT
);
CREATE INDEX IF NOT EXISTS idx_files_parent_dir ON files(parent_dir);
CREATE INDEX IF NOT EXISTS idx_files_type ON files(type);

-- 10. UFW Firewall Toggle State per Server
CREATE TABLE IF NOT EXISTS firewall_states (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER NOT NULL UNIQUE,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);

-- 11. UFW Firewall Rules
CREATE TABLE IF NOT EXISTS firewall_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER NOT NULL,
  port TEXT NOT NULL,
  protocol TEXT NOT NULL CHECK (protocol IN ('TCP', 'UDP', 'ANY')),
  action TEXT NOT NULL CHECK (action IN ('ALLOW', 'DENY')),
  source_ip TEXT NOT NULL,
  comment TEXT NOT NULL,
  protected INTEGER NOT NULL DEFAULT 0 CHECK (protected IN (0, 1)),
  FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_firewall_rules_server_id ON firewall_rules(server_id);

-- 12. Fail2ban Jails & Banned IPs
CREATE TABLE IF NOT EXISTS fail2ban_jails (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER NOT NULL,
  jail TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'inactive')),
  failed_attempts_24h INTEGER NOT NULL DEFAULT 0,
  banned_ips_json TEXT NOT NULL DEFAULT '[]',
  max_retry INTEGER NOT NULL DEFAULT 5,
  ban_time_minutes INTEGER NOT NULL DEFAULT 60,
  FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_fail2ban_server_id ON fail2ban_jails(server_id);

-- 13. SSL / TLS Certificates
CREATE TABLE IF NOT EXISTS ssl_certificates (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER NOT NULL,
  domain TEXT NOT NULL,
  issuer TEXT NOT NULL,
  valid_from TEXT NOT NULL,
  valid_until TEXT NOT NULL,
  days_remaining INTEGER NOT NULL,
  auto_renew INTEGER NOT NULL DEFAULT 1 CHECK (auto_renew IN (0, 1)),
  status TEXT NOT NULL CHECK (status IN ('valid', 'expiring', 'expired')),
  key_type TEXT NOT NULL,
  FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_ssl_server_id ON ssl_certificates(server_id);

-- 14. Git Application Deployments
CREATE TABLE IF NOT EXISTS deployments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER NOT NULL,
  website_id INTEGER NOT NULL,
  app_name TEXT NOT NULL,
  framework TEXT NOT NULL CHECK (framework IN ('Laravel', 'Next.js', 'Node.js', 'PHP', 'Python', 'Go')),
  repository TEXT NOT NULL,
  branch TEXT NOT NULL,
  commit_hash TEXT NOT NULL,
  build_command TEXT NOT NULL,
  deploy_command TEXT NOT NULL,
  env_vars_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL CHECK (status IN ('succeeded', 'running', 'failed', 'rolled_back')),
  duration_sec INTEGER NOT NULL DEFAULT 0,
  deployed_at TEXT NOT NULL,
  log_lines_json TEXT NOT NULL DEFAULT '[]',
  FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_deployments_server_id ON deployments(server_id);

-- 15. Systemd Services
CREATE TABLE IF NOT EXISTS services (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  display_name TEXT NOT NULL,
  category TEXT NOT NULL CHECK (category IN ('Web', 'Database', 'Cache', 'Container', 'Security', 'System')),
  status TEXT NOT NULL CHECK (status IN ('active', 'inactive', 'failed')),
  enabled_on_boot INTEGER NOT NULL DEFAULT 1 CHECK (enabled_on_boot IN (0, 1)),
  memory_mb REAL NOT NULL DEFAULT 0,
  cpu_percent REAL NOT NULL DEFAULT 0,
  uptime TEXT NOT NULL,
  recent_logs_json TEXT NOT NULL DEFAULT '[]',
  UNIQUE (server_id, name),
  FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);

-- 16. Scheduled Cron Jobs
CREATE TABLE IF NOT EXISTS cron_jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  expression TEXT NOT NULL,
  human_schedule TEXT NOT NULL,
  command TEXT NOT NULL,
  sys_user TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  last_run_at TEXT NOT NULL,
  last_exit_code INTEGER NOT NULL DEFAULT 0,
  next_run_at TEXT NOT NULL,
  FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_cron_jobs_server_id ON cron_jobs(server_id);

-- 17. Backup Archives
CREATE TABLE IF NOT EXISTS backups (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  backup_type TEXT NOT NULL CHECK (backup_type IN ('Full Server', 'Website', 'Database')),
  storage_location TEXT NOT NULL CHECK (storage_location IN ('Local Storage', 'S3-Compatible', 'SFTP Remote')),
  size_gb REAL NOT NULL,
  encrypted INTEGER NOT NULL DEFAULT 1 CHECK (encrypted IN (0, 1)),
  checksum_verified INTEGER NOT NULL DEFAULT 1 CHECK (checksum_verified IN (0, 1)),
  status TEXT NOT NULL CHECK (status IN ('completed', 'running', 'failed')),
  created_at TEXT NOT NULL,
  FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_backups_server_id ON backups(server_id);

-- 18. Infrastructure & Security Alerts
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER NOT NULL,
  server_name TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('critical', 'warning', 'info')),
  category TEXT NOT NULL CHECK (category IN ('Resource', 'Service', 'Security', 'SSL', 'Backup')),
  title TEXT NOT NULL,
  detail TEXT NOT NULL,
  acknowledged INTEGER NOT NULL DEFAULT 0 CHECK (acknowledged IN (0, 1)),
  created_at TEXT NOT NULL,
  FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_alerts_server_id ON alerts(server_id);
CREATE INDEX IF NOT EXISTS idx_alerts_acknowledged ON alerts(acknowledged);

-- 19. Global Alert Thresholds (singleton row id = 1)
CREATE TABLE IF NOT EXISTS alert_thresholds (
  id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (id = 1),
  cpu_percent INTEGER NOT NULL,
  ram_percent INTEGER NOT NULL,
  disk_percent INTEGER NOT NULL,
  ssl_expiry_days INTEGER NOT NULL,
  email_enabled INTEGER NOT NULL DEFAULT 1 CHECK (email_enabled IN (0, 1)),
  telegram_enabled INTEGER NOT NULL DEFAULT 1 CHECK (telegram_enabled IN (0, 1)),
  in_app_enabled INTEGER NOT NULL DEFAULT 1 CHECK (in_app_enabled IN (0, 1))
);

-- 20. API Tokens (stores SHA-256 digest of raw token; prefix only shown in UI)
CREATE TABLE IF NOT EXISTS api_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  prefix TEXT NOT NULL,
  token_hash TEXT,
  role TEXT NOT NULL CHECK (role IN ('Super Administrator', 'Administrator', 'Operator', 'Read Only')),
  last_used_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- 21. Immutable Control Plane Audit Trail
CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER,
  user_email TEXT NOT NULL,
  server_id INTEGER NOT NULL,
  server_name TEXT NOT NULL,
  action TEXT NOT NULL,
  resource TEXT NOT NULL,
  details TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'high-risk')),
  ip_address TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_server_id ON audit_logs(server_id);
