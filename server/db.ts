import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  INITIAL_ALERTS,
  INITIAL_AUDIT_LOGS,
  INITIAL_BACKUPS,
  INITIAL_CRONS,
  INITIAL_DATABASES,
  INITIAL_DB_USERS,
  INITIAL_DEPLOYMENTS,
  INITIAL_FAIL2BAN,
  INITIAL_FILES,
  INITIAL_FIREWALL_RULES,
  INITIAL_PHP_VERSIONS,
  INITIAL_RUNTIME_PROCESSES,
  INITIAL_SERVERS,
  INITIAL_SERVICES,
  INITIAL_SSL_CERTS,
  INITIAL_THRESHOLDS,
  INITIAL_TOKENS,
  INITIAL_USERS,
  INITIAL_WEBSITES,
} from '../src/data/seedData.ts';
import type {
  AlertEvent,
  AlertRuleThresholds,
  ApiToken,
  AuditLogEntry,
  BackupArchive,
  CronJob,
  DatabaseInstance,
  DatabaseUser,
  DeploymentRecord,
  DiskPartition,
  Fail2banJail,
  FileEntry,
  FirewallRule,
  NetworkInterface,
  PhpExtension,
  PhpVersionEntry,
  RuntimeProcess,
  ServerNode,
  SslCertificate,
  SystemService,
  UserAccount,
  Website,
  WebsiteLanguage,
  WebsiteRedirect,
} from '../src/types/nexus.ts';
import { generateNginxVhostConfig } from '../src/utils/nexusRules.ts';

const DB_PATH = process.env.NEXUS_DB_PATH
  ? path.resolve(process.env.NEXUS_DB_PATH)
  : path.resolve(process.cwd(), 'db', 'nexus-panel.sqlite');

const LEGACY_DB_PATH = path.resolve(process.cwd(), 'nexus-panel.db');
const SCHEMA_PATH = path.resolve(process.cwd(), 'db', 'schema.sql');

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });

if (!process.env.NEXUS_DB_PATH && !fs.existsSync(DB_PATH) && fs.existsSync(LEGACY_DB_PATH)) {
  const legacyDb = new DatabaseSync(LEGACY_DB_PATH);
  try {
    legacyDb.exec('PRAGMA wal_checkpoint(TRUNCATE);');
    legacyDb.exec('PRAGMA journal_mode = DELETE;');
  } finally {
    legacyDb.close();
  }
  fs.renameSync(LEGACY_DB_PATH, DB_PATH);
  fs.rmSync(`${LEGACY_DB_PATH}-wal`, { force: true });
  fs.rmSync(`${LEGACY_DB_PATH}-shm`, { force: true });
}

export const db = new DatabaseSync(DB_PATH);
db.exec('PRAGMA journal_mode = DELETE;');
db.exec('PRAGMA synchronous = NORMAL;');
db.exec('PRAGMA busy_timeout = 5000;');
db.exec('PRAGMA foreign_keys = ON;');

type ColumnInfo = { name: string; type: string; pk: number };
type RawRow = Record<string, unknown>;

function tableExists(name: string): boolean {
  const row = db
    .prepare("SELECT 1 AS found FROM sqlite_master WHERE type = 'table' AND name = ? LIMIT 1")
    .get(name) as { found?: number } | undefined;
  return Boolean(row?.found);
}

function getColumns(tableName: string): ColumnInfo[] {
  if (!tableExists(tableName)) return [];
  return db.prepare(`PRAGMA table_info(${tableName});`).all() as ColumnInfo[];
}

function hasIntegerPrimaryKey(tableName: string): boolean {
  const cols = getColumns(tableName);
  if (cols.length === 0) return true;
  const idCol = cols.find((c) => c.name === 'id');
  return Boolean(idCol && idCol.type.toUpperCase() === 'INTEGER' && idCol.pk === 1);
}

function hasColumn(tableName: string, colName: string): boolean {
  return getColumns(tableName).some((c) => c.name === colName);
}

function readAllRows(tableName: string, orderBy = 'rowid ASC'): RawRow[] {
  if (!tableExists(tableName)) return [];
  return db.prepare(`SELECT * FROM ${tableName} ORDER BY ${orderBy}`).all() as RawRow[];
}

function inferWebsiteLanguage(phpVersion: string, explicitLang?: unknown): WebsiteLanguage {
  if (explicitLang === 'php' || explicitLang === 'nodejs' || explicitLang === 'go') {
    return explicitLang;
  }
  const lower = phpVersion.toLowerCase();
  if (lower.includes('go')) return 'go';
  if (lower.startsWith('none') || lower.includes('node')) return 'nodejs';
  return 'php';
}

function extractPortFromProxyTarget(proxyTarget: unknown): number | null {
  if (typeof proxyTarget !== 'string' || !proxyTarget.trim()) return null;
  const m = /:(\d{1,5})(?:\/|$)/.exec(proxyTarget.trim());
  if (!m) return null;
  const port = Number(m[1]);
  return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null;
}

const ALL_MANAGED_TABLES = [
  'audit_logs',
  'api_tokens',
  'alert_thresholds',
  'alerts',
  'backups',
  'cron_jobs',
  'services',
  'deployments',
  'ssl_certificates',
  'fail2ban_jails',
  'firewall_rules',
  'firewall_states',
  'files',
  'database_users',
  'databases',
  'runtime_processes',
  'php_versions',
  'websites',
  'servers',
  'sessions',
  'users',
] as const;

function migrateSchemaToAllAutoIncrement(): void {
  const anyTableExists = ALL_MANAGED_TABLES.some((t) => tableExists(t));
  if (!anyTableExists) return;

  const allHaveAutoInc = ALL_MANAGED_TABLES.every((t) => hasIntegerPrimaryKey(t));
  const websitesHasLanguage = !tableExists('websites') || hasColumn('websites', 'language');
  const userCount = tableExists('users')
    ? (db.prepare('SELECT COUNT(*) AS count FROM users').get() as { count: number }).count
    : 0;

  if (allHaveAutoInc && websitesHasLanguage && userCount <= 1) {
    return;
  }

  const schemaSql = fs.readFileSync(SCHEMA_PATH, 'utf8');

  const oldUsers = tableExists('users')
    ? (db
        .prepare(
          `SELECT * FROM users
           ORDER BY (password_hash IS NOT NULL) DESC, (role = 'Super Administrator') DESC, rowid ASC
           LIMIT 1`,
        )
        .all() as RawRow[])
    : [];
  const oldSessions = readAllRows('sessions');
  const oldServers = tableExists('servers')
    ? (db.prepare('SELECT * FROM servers ORDER BY sort_order ASC, rowid ASC').all() as RawRow[])
    : [];
  const oldWebsites = readAllRows('websites');
  const oldPhpVersions = readAllRows('php_versions');
  const oldRuntimeProcesses = readAllRows('runtime_processes');
  const oldDatabases = readAllRows('databases');
  const oldDbUsers = readAllRows('database_users');
  const oldFiles = readAllRows('files');
  const oldFirewallStates = readAllRows('firewall_states');
  const oldFirewallRules = readAllRows('firewall_rules');
  const oldFail2ban = readAllRows('fail2ban_jails');
  const oldSslCerts = readAllRows('ssl_certificates');
  const oldDeployments = readAllRows('deployments');
  const oldServices = readAllRows('services');
  const oldCronJobs = readAllRows('cron_jobs');
  const oldBackups = readAllRows('backups');
  const oldAlerts = readAllRows('alerts');
  const oldThresholds = readAllRows('alert_thresholds');
  const oldTokens = readAllRows('api_tokens');
  const oldAuditLogs = readAllRows('audit_logs');

  db.exec('PRAGMA foreign_keys = OFF;');
  db.exec('BEGIN IMMEDIATE;');
  try {
    db.exec('DROP TRIGGER IF EXISTS enforce_single_user;');
    for (const table of ALL_MANAGED_TABLES) {
      db.exec(`DROP TABLE IF EXISTS ${table};`);
    }

    db.exec(schemaSql);

    // 1. Users (single admin row)
    const userIdMap = new Map<string, number>();
    let primaryUserId: number | null = null;
    if (oldUsers.length > 0) {
      const u = oldUsers[0];
      const res = db
        .prepare(`
          INSERT INTO users (
            name, email, role, status, two_factor_enabled, password_hash, last_login_at, avatar_url, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, COALESCE(?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now')))
        `)
        .run(
          String(u.name),
          String(u.email),
          String(u.role),
          String(u.status ?? 'Active'),
          Number(u.two_factor_enabled ? 1 : 0),
          u.password_hash ? String(u.password_hash) : null,
          String(u.last_login_at ?? new Date().toISOString()),
          u.avatar_url ? String(u.avatar_url) : null,
          u.created_at ? String(u.created_at) : null,
        );
      primaryUserId = Number(res.lastInsertRowid);
      userIdMap.set(String(u.id), primaryUserId);
    }

    // 2. Sessions
    if (primaryUserId !== null) {
      const insertSess = db.prepare(`
        INSERT OR IGNORE INTO sessions (token_hash, user_id, ip_address, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?)
      `);
      for (const s of oldSessions) {
        insertSess.run(
          String(s.token_hash),
          userIdMap.get(String(s.user_id)) ?? primaryUserId,
          String(s.ip_address ?? '127.0.0.1'),
          String(s.expires_at),
          String(s.created_at ?? new Date().toISOString()),
        );
      }
    }

    // 3. Servers
    const serverIdMap = new Map<string, number>();
    const insertServer = db.prepare(`
      INSERT INTO servers (
        name, hostname, ip_address, public_ip, os, kernel_version, architecture,
        cpu_model, cpu_cores, ram_total_gb, ram_used_gb, swap_total_gb, swap_used_gb,
        disk_total_gb, disk_used_gb, cpu_usage, load_avg_1, load_avg_5, load_avg_15,
        network_in_mbps, network_out_mbps, uptime_seconds, process_count, temperature_celsius,
        status, agent_status, agent_version, enrollment_token, server_group, tags_json,
        region, last_seen_at, is_live_host, partitions_json, interfaces_json, sort_order
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    let fallbackServerId = 1;
    oldServers.forEach((s, idx) => {
      const res = insertServer.run(
        String(s.name),
        String(s.hostname),
        String(s.ip_address),
        String(s.public_ip),
        String(s.os),
        String(s.kernel_version),
        String(s.architecture),
        String(s.cpu_model),
        Number(s.cpu_cores),
        Number(s.ram_total_gb),
        Number(s.ram_used_gb),
        Number(s.swap_total_gb),
        Number(s.swap_used_gb),
        Number(s.disk_total_gb),
        Number(s.disk_used_gb),
        Number(s.cpu_usage),
        Number(s.load_avg_1 ?? 0),
        Number(s.load_avg_5 ?? 0),
        Number(s.load_avg_15 ?? 0),
        Number(s.network_in_mbps ?? 0),
        Number(s.network_out_mbps ?? 0),
        Number(s.uptime_seconds ?? 0),
        Number(s.process_count ?? 0),
        s.temperature_celsius === null || s.temperature_celsius === undefined
          ? null
          : Number(s.temperature_celsius),
        String(s.status),
        String(s.agent_status),
        String(s.agent_version),
        s.enrollment_token ? String(s.enrollment_token) : null,
        String(s.server_group),
        String(s.tags_json ?? '[]'),
        String(s.region),
        String(s.last_seen_at),
        Number(s.is_live_host ? 1 : 0),
        String(s.partitions_json ?? '[]'),
        String(s.interfaces_json ?? '[]'),
        Number(s.sort_order ?? idx),
      );
      const numericId = Number(res.lastInsertRowid);
      serverIdMap.set(String(s.id), numericId);
      if (idx === 0) fallbackServerId = numericId;
    });

    const resolveMappedServerId = (oldId: unknown): number => {
      const key = String(oldId ?? '');
      if (serverIdMap.has(key)) return serverIdMap.get(key)!;
      return fallbackServerId;
    };

    // 4. Websites
    const websiteIdMap = new Map<string, number>();
    const insertWebsite = db.prepare(`
      INSERT INTO websites (
        server_id, domain, aliases_json, ports_json, document_root, description,
        web_server, language, runtime_version, app_port, start_command, php_version,
        site_preset, proxy_target, ssl_enabled, ssl_expiry_days, ftp_account_json,
        database_name, status, requests_per_min, bandwidth_mb_today, vhost_config,
        redirects_json, access_logs_json, error_logs_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    let hasGoWebsite = false;
    let fallbackWebsiteId = 1;
    oldWebsites.forEach((w, idx) => {
      const phpVer = String(w.php_version ?? '8.4');
      const lang = inferWebsiteLanguage(phpVer, w.language);
      if (lang === 'go') hasGoWebsite = true;

      const defaultRuntimeVer =
        lang === 'nodejs' ? '22 LTS' : lang === 'go' ? '1.24' : phpVer;
      const runtimeVer =
        w.runtime_version && String(w.runtime_version).trim()
          ? String(w.runtime_version)
          : defaultRuntimeVer;

      const proxyTarget =
        w.proxy_target && String(w.proxy_target).trim()
          ? String(w.proxy_target)
          : lang === 'nodejs'
            ? 'http://127.0.0.1:3001'
            : lang === 'go'
              ? 'http://127.0.0.1:8080'
              : null;

      const appPort =
        w.app_port !== null && w.app_port !== undefined
          ? Number(w.app_port)
          : extractPortFromProxyTarget(proxyTarget) ??
            (lang === 'nodejs' ? 3001 : lang === 'go' ? 8080 : null);

      const startCommand =
        w.start_command && String(w.start_command).trim()
          ? String(w.start_command)
          : lang === 'nodejs'
            ? 'node dist/server.js --cluster'
            : lang === 'go'
              ? './bin/app'
              : null;

      const sitePreset =
        w.site_preset && String(w.site_preset).trim()
          ? String(w.site_preset)
          : lang === 'nodejs'
            ? 'Express / Fastify'
            : lang === 'go'
              ? 'Go Gin / Fiber'
              : 'Standard Web';

      const res = insertWebsite.run(
        resolveMappedServerId(w.server_id),
        String(w.domain),
        String(w.aliases_json ?? '[]'),
        String(w.ports_json ?? '[80]'),
        String(w.document_root),
        w.description ? String(w.description) : null,
        String(w.web_server ?? 'Nginx'),
        lang,
        runtimeVer,
        appPort,
        startCommand,
        phpVer,
        sitePreset,
        proxyTarget,
        Number(w.ssl_enabled ? 1 : 0),
        w.ssl_expiry_days === null || w.ssl_expiry_days === undefined
          ? null
          : Number(w.ssl_expiry_days),
        w.ftp_account_json ? String(w.ftp_account_json) : null,
        w.database_name ? String(w.database_name) : null,
        String(w.status ?? 'active'),
        Number(w.requests_per_min ?? 0),
        Number(w.bandwidth_mb_today ?? 0),
        String(w.vhost_config),
        String(w.redirects_json ?? '[]'),
        String(w.access_logs_json ?? '[]'),
        String(w.error_logs_json ?? '[]'),
        String(w.created_at ?? new Date().toISOString().slice(0, 10)),
      );
      const numericId = Number(res.lastInsertRowid);
      websiteIdMap.set(String(w.id), numericId);
      if (idx === 0) fallbackWebsiteId = numericId;
    });

    // Ensure at least one Go demo website exists when upgrading from legacy PHP/Node schema
    if (!websitesHasLanguage && !hasGoWebsite && oldServers.length > 0) {
      const goSeed = INITIAL_WEBSITES.find((site) => site.language === 'go');
      if (goSeed) {
        insertWebsite.run(
          resolveMappedServerId(goSeed.serverId),
          goSeed.domain,
          JSON.stringify(goSeed.aliases),
          JSON.stringify(goSeed.ports ?? [80]),
          goSeed.documentRoot,
          goSeed.description ?? null,
          goSeed.webServer,
          goSeed.language,
          goSeed.runtimeVersion ?? '1.24',
          goSeed.appPort ?? 8080,
          goSeed.startCommand ?? './bin/edge-api --port 8080',
          goSeed.phpVersion,
          goSeed.sitePreset ?? 'Go Gin / Fiber',
          goSeed.proxyTarget ?? 'http://127.0.0.1:8080',
          goSeed.sslEnabled ? 1 : 0,
          goSeed.sslExpiryDays,
          null,
          null,
          goSeed.status,
          goSeed.requestsPerMin,
          goSeed.bandwidthMbToday,
          goSeed.vhostConfig,
          JSON.stringify(goSeed.redirects),
          JSON.stringify(goSeed.accessLogs),
          JSON.stringify(goSeed.errorLogs),
          goSeed.createdAt,
        );
      }
    }

    // 5. PHP Versions
    const insertPhp = db.prepare(`
      INSERT INTO php_versions (
        version, installed, is_default, fpm_status, memory_limit, max_execution_time,
        upload_max_filesize, pm_mode, pm_max_children, extensions_json, php_ini_snippet
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const p of oldPhpVersions) {
      insertPhp.run(
        String(p.version),
        Number(p.installed ? 1 : 0),
        Number(p.is_default ? 1 : 0),
        String(p.fpm_status),
        String(p.memory_limit),
        Number(p.max_execution_time),
        String(p.upload_max_filesize),
        String(p.pm_mode),
        Number(p.pm_max_children),
        String(p.extensions_json ?? '[]'),
        String(p.php_ini_snippet ?? ''),
      );
    }

    // 6. Runtime Processes
    const insertProc = db.prepare(`
      INSERT INTO runtime_processes (server_id, name, runtime, version, port, pid, memory_mb, cpu_percent, status, entry_command)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const proc of oldRuntimeProcesses) {
      insertProc.run(
        resolveMappedServerId(proc.server_id),
        String(proc.name),
        String(proc.runtime),
        String(proc.version),
        Number(proc.port),
        Number(proc.pid),
        Number(proc.memory_mb),
        Number(proc.cpu_percent),
        String(proc.status),
        String(proc.entry_command),
      );
    }

    // 7. Databases
    const insertDb = db.prepare(`
      INSERT INTO databases (server_id, name, engine, version, size_mb, tables_count, charset, port, host, status, last_backup_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const d of oldDatabases) {
      insertDb.run(
        resolveMappedServerId(d.server_id),
        String(d.name),
        String(d.engine),
        String(d.version),
        Number(d.size_mb ?? 0),
        Number(d.tables_count ?? 0),
        String(d.charset),
        Number(d.port),
        String(d.host),
        String(d.status),
        d.last_backup_at ? String(d.last_backup_at) : null,
      );
    }

    // 8. Database Users
    const insertDbUser = db.prepare(`
      INSERT INTO database_users (server_id, username, engine, host_scope, password_hash, privileges_json, databases_json)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `);
    for (const du of oldDbUsers) {
      insertDbUser.run(
        resolveMappedServerId(du.server_id),
        String(du.username),
        String(du.engine),
        String(du.host_scope),
        du.password_hash ? String(du.password_hash) : null,
        String(du.privileges_json ?? '[]'),
        String(du.databases_json ?? '[]'),
      );
    }

    // 9. Files
    const insertFile = db.prepare(`
      INSERT OR REPLACE INTO files (path, parent_dir, name, type, size_bytes, permissions, owner, modified_at, content, original_dir)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const f of oldFiles) {
      insertFile.run(
        String(f.path),
        String(f.parent_dir),
        String(f.name),
        String(f.type),
        Number(f.size_bytes ?? 0),
        String(f.permissions ?? '0644'),
        String(f.owner ?? 'www-data:www-data'),
        String(f.modified_at),
        f.content === null || f.content === undefined ? null : String(f.content),
        f.original_dir ? String(f.original_dir) : null,
      );
    }

    // 10. Firewall States
    const insertFwState = db.prepare(`
      INSERT OR REPLACE INTO firewall_states (server_id, enabled) VALUES (?, ?)
    `);
    for (const fw of oldFirewallStates) {
      insertFwState.run(resolveMappedServerId(fw.server_id), Number(fw.enabled ? 1 : 0));
    }

    // 11. Firewall Rules
    const insertFwRule = db.prepare(`
      INSERT INTO firewall_rules (server_id, port, protocol, action, source_ip, comment, protected)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `);
    for (const r of oldFirewallRules) {
      insertFwRule.run(
        resolveMappedServerId(r.server_id),
        String(r.port),
        String(r.protocol),
        String(r.action),
        String(r.source_ip),
        String(r.comment),
        Number(r.protected ? 1 : 0),
      );
    }

    // 12. Fail2ban Jails
    const insertF2b = db.prepare(`
      INSERT INTO fail2ban_jails (server_id, jail, status, failed_attempts_24h, banned_ips_json, max_retry, ban_time_minutes)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `);
    for (const j of oldFail2ban) {
      insertF2b.run(
        resolveMappedServerId(j.server_id),
        String(j.jail),
        String(j.status),
        Number(j.failed_attempts_24h ?? 0),
        String(j.banned_ips_json ?? '[]'),
        Number(j.max_retry ?? 5),
        Number(j.ban_time_minutes ?? 60),
      );
    }

    // 13. SSL Certificates
    const insertSsl = db.prepare(`
      INSERT INTO ssl_certificates (server_id, domain, issuer, valid_from, valid_until, days_remaining, auto_renew, status, key_type)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const c of oldSslCerts) {
      insertSsl.run(
        resolveMappedServerId(c.server_id),
        String(c.domain),
        String(c.issuer),
        String(c.valid_from),
        String(c.valid_until),
        Number(c.days_remaining),
        Number(c.auto_renew ? 1 : 0),
        String(c.status),
        String(c.key_type),
      );
    }

    // 14. Deployments
    const insertDep = db.prepare(`
      INSERT INTO deployments (server_id, website_id, app_name, framework, repository, branch, commit_hash, build_command, deploy_command, env_vars_json, status, duration_sec, deployed_at, log_lines_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const dep of oldDeployments) {
      const mappedSiteId = websiteIdMap.get(String(dep.website_id ?? '')) ?? fallbackWebsiteId;
      insertDep.run(
        resolveMappedServerId(dep.server_id),
        mappedSiteId,
        String(dep.app_name),
        String(dep.framework),
        String(dep.repository),
        String(dep.branch),
        String(dep.commit_hash),
        String(dep.build_command),
        String(dep.deploy_command),
        String(dep.env_vars_json ?? '[]'),
        String(dep.status),
        Number(dep.duration_sec ?? 0),
        String(dep.deployed_at),
        String(dep.log_lines_json ?? '[]'),
      );
    }

    // 15. Services
    const insertService = db.prepare(`
      INSERT INTO services (server_id, name, display_name, category, status, enabled_on_boot, memory_mb, cpu_percent, uptime, recent_logs_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const svc of oldServices) {
      insertService.run(
        resolveMappedServerId(svc.server_id),
        String(svc.name),
        String(svc.display_name),
        String(svc.category),
        String(svc.status),
        Number(svc.enabled_on_boot ? 1 : 0),
        Number(svc.memory_mb ?? 0),
        Number(svc.cpu_percent ?? 0),
        String(svc.uptime ?? '0d 0h'),
        String(svc.recent_logs_json ?? '[]'),
      );
    }

    // 16. Cron Jobs
    const insertCron = db.prepare(`
      INSERT INTO cron_jobs (server_id, name, expression, human_schedule, command, sys_user, enabled, last_run_at, last_exit_code, next_run_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const c of oldCronJobs) {
      insertCron.run(
        resolveMappedServerId(c.server_id),
        String(c.name),
        String(c.expression),
        String(c.human_schedule),
        String(c.command),
        String(c.sys_user),
        Number(c.enabled ? 1 : 0),
        String(c.last_run_at),
        Number(c.last_exit_code ?? 0),
        String(c.next_run_at),
      );
    }

    // 17. Backups
    const insertBackup = db.prepare(`
      INSERT INTO backups (server_id, name, backup_type, storage_location, size_gb, encrypted, checksum_verified, status, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const b of oldBackups) {
      insertBackup.run(
        resolveMappedServerId(b.server_id),
        String(b.name),
        String(b.backup_type),
        String(b.storage_location),
        Number(b.size_gb ?? 0),
        Number(b.encrypted ? 1 : 0),
        Number(b.checksum_verified ? 1 : 0),
        String(b.status),
        String(b.created_at),
      );
    }

    // 18. Alerts
    const insertAlert = db.prepare(`
      INSERT INTO alerts (server_id, server_name, severity, category, title, detail, acknowledged, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const a of oldAlerts) {
      insertAlert.run(
        resolveMappedServerId(a.server_id),
        String(a.server_name),
        String(a.severity),
        String(a.category),
        String(a.title),
        String(a.detail),
        Number(a.acknowledged ? 1 : 0),
        String(a.created_at),
      );
    }

    // 19. Alert Thresholds (singleton id = 1)
    if (oldThresholds.length > 0) {
      const t = oldThresholds[0];
      db.prepare(`
        INSERT INTO alert_thresholds (id, cpu_percent, ram_percent, disk_percent, ssl_expiry_days, email_enabled, telegram_enabled, in_app_enabled)
        VALUES (1, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        Number(t.cpu_percent),
        Number(t.ram_percent),
        Number(t.disk_percent),
        Number(t.ssl_expiry_days),
        Number(t.email_enabled ? 1 : 0),
        Number(t.telegram_enabled ? 1 : 0),
        Number(t.in_app_enabled ? 1 : 0),
      );
    }

    // 20. API Tokens
    const insertToken = db.prepare(`
      INSERT INTO api_tokens (name, prefix, token_hash, role, last_used_at, expires_at, created_at)
      VALUES (?, ?, ?, ?, ?, ?, COALESCE(?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now')))
    `);
    for (const tok of oldTokens) {
      insertToken.run(
        String(tok.name),
        String(tok.prefix),
        tok.token_hash ? String(tok.token_hash) : null,
        String(tok.role),
        String(tok.last_used_at),
        String(tok.expires_at),
        tok.created_at ? String(tok.created_at) : null,
      );
    }

    // 21. Audit Logs
    const insertAudit = db.prepare(`
      INSERT INTO audit_logs (user_id, user_email, server_id, server_name, action, resource, details, severity, ip_address, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const log of oldAuditLogs) {
      const rawUid = log.user_id === null || log.user_id === undefined ? 'system' : String(log.user_id);
      const numericUserId =
        rawUid === 'system'
          ? null
          : userIdMap.get(rawUid) ??
            (/^\d+$/.test(rawUid) ? Number(rawUid) : primaryUserId);
      insertAudit.run(
        numericUserId,
        String(log.user_email),
        resolveMappedServerId(log.server_id),
        String(log.server_name),
        String(log.action),
        String(log.resource),
        String(log.details),
        String(log.severity),
        String(log.ip_address),
        String(log.created_at),
      );
    }

    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  } finally {
    db.exec('PRAGMA foreign_keys = ON;');
  }
}

migrateSchemaToAllAutoIncrement();

const schemaSql = fs.readFileSync(SCHEMA_PATH, 'utf8');
db.exec(schemaSql);

export function hashSecret(secret: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(secret, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifySecret(secret: string, storedHash: string | null | undefined): boolean {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, expectedHex] = storedHash.split(':');
  if (!salt || !expectedHex) return false;
  const actualBuf = crypto.scryptSync(secret, salt, 64);
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  if (actualBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

export function timingSafeStringMatch(input: string, expected: string): boolean {
  const a = crypto.createHash('sha256').update(input, 'utf8').digest();
  const b = crypto.createHash('sha256').update(expected, 'utf8').digest();
  return crypto.timingSafeEqual(a, b);
}

export function digestToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function seedDatabaseIfEmpty(): void {
  const userCountRow = db.prepare('SELECT COUNT(*) AS count FROM users').get() as { count: number };
  const serverCountRow = db.prepare('SELECT COUNT(*) AS count FROM servers').get() as { count: number };
  if (userCountRow.count > 0 || serverCountRow.count > 0) {
    return;
  }

  db.exec('BEGIN IMMEDIATE;');
  try {
    let primaryUserId = 1;
    const insertUser = db.prepare(`
      INSERT INTO users (name, email, role, status, two_factor_enabled, password_hash, last_login_at, avatar_url)
      VALUES (?, ?, ?, ?, ?, NULL, ?, ?)
    `);
    for (const u of INITIAL_USERS.slice(0, 1)) {
      const res = insertUser.run(
        u.name,
        u.email,
        u.role,
        u.status,
        u.twoFactorEnabled ? 1 : 0,
        u.lastLoginAt,
        u.avatarUrl ?? null,
      );
      primaryUserId = Number(res.lastInsertRowid);
    }

    const serverIdMap = new Map<string, number>();
    let firstServerId = 1;
    const insertServer = db.prepare(`
      INSERT INTO servers (
        name, hostname, ip_address, public_ip, os, kernel_version, architecture,
        cpu_model, cpu_cores, ram_total_gb, ram_used_gb, swap_total_gb, swap_used_gb,
        disk_total_gb, disk_used_gb, cpu_usage, load_avg_1, load_avg_5, load_avg_15,
        network_in_mbps, network_out_mbps, uptime_seconds, process_count, temperature_celsius,
        status, agent_status, agent_version, enrollment_token, server_group, tags_json,
        region, last_seen_at, is_live_host, partitions_json, interfaces_json, sort_order
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    INITIAL_SERVERS.forEach((s, idx) => {
      const res = insertServer.run(
        s.name,
        s.hostname,
        s.ipAddress,
        s.publicIp,
        s.os,
        s.kernelVersion,
        s.architecture,
        s.cpuModel,
        s.cpuCores,
        s.ramTotalGb,
        s.ramUsedGb,
        s.swapTotalGb,
        s.swapUsedGb,
        s.diskTotalGb,
        s.diskUsedGb,
        s.cpuUsage,
        s.loadAverage[0],
        s.loadAverage[1],
        s.loadAverage[2],
        s.networkInMbps,
        s.networkOutMbps,
        s.uptimeSeconds,
        s.processCount,
        s.temperatureCelsius ?? null,
        s.status,
        s.agentStatus,
        s.agentVersion,
        s.enrollmentToken ?? null,
        s.group,
        JSON.stringify(s.tags),
        s.region,
        s.lastSeenAt,
        s.isLiveHost ? 1 : 0,
        JSON.stringify(s.partitions),
        JSON.stringify(s.interfaces),
        idx,
      );
      const numericId = Number(res.lastInsertRowid);
      serverIdMap.set(s.id, numericId);
      if (idx === 0) firstServerId = numericId;
    });

    const mapSrvId = (seedServerId: string): number => serverIdMap.get(seedServerId) ?? firstServerId;

    const insertFwState = db.prepare(`
      INSERT INTO firewall_states (server_id, enabled) VALUES (?, ?)
    `);
    const initialFwMap: Record<string, boolean> = {
      'srv-prod-01': true,
      'srv-api-02': true,
      'srv-db-03': true,
      'srv-stg-04': false,
    };
    for (const s of INITIAL_SERVERS) {
      insertFwState.run(mapSrvId(s.id), initialFwMap[s.id] ? 1 : 0);
    }

    const websiteIdMap = new Map<string, number>();
    let firstWebsiteId = 1;
    const insertWebsite = db.prepare(`
      INSERT INTO websites (
        server_id, domain, aliases_json, ports_json, document_root, description,
        web_server, language, runtime_version, app_port, start_command, php_version,
        site_preset, proxy_target, ssl_enabled, ssl_expiry_days, ftp_account_json,
        database_name, status, requests_per_min, bandwidth_mb_today, vhost_config,
        redirects_json, access_logs_json, error_logs_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    INITIAL_WEBSITES.forEach((w, idx) => {
      const res = insertWebsite.run(
        mapSrvId(w.serverId),
        w.domain,
        JSON.stringify(w.aliases),
        JSON.stringify(w.ports ?? [80]),
        w.documentRoot,
        w.description ?? null,
        w.webServer,
        w.language,
        w.runtimeVersion ?? w.phpVersion,
        w.appPort ?? null,
        w.startCommand ?? null,
        w.phpVersion,
        w.sitePreset ?? null,
        w.proxyTarget ?? null,
        w.sslEnabled ? 1 : 0,
        w.sslExpiryDays,
        w.ftpAccount ? JSON.stringify(w.ftpAccount) : null,
        w.databaseName ?? null,
        w.status,
        w.requestsPerMin,
        w.bandwidthMbToday,
        w.vhostConfig ||
          generateNginxVhostConfig({
            domain: w.domain,
            aliases: w.aliases,
            ports: w.ports,
            documentRoot: w.documentRoot,
            language: w.language,
            phpVersion: w.phpVersion,
            sitePreset: w.sitePreset,
            proxyTarget: w.proxyTarget,
            sslEnabled: w.sslEnabled,
          }),
        JSON.stringify(w.redirects),
        JSON.stringify(w.accessLogs),
        JSON.stringify(w.errorLogs),
        w.createdAt,
      );
      const numericId = Number(res.lastInsertRowid);
      websiteIdMap.set(w.id, numericId);
      if (idx === 0) firstWebsiteId = numericId;
    });

    const insertPhp = db.prepare(`
      INSERT INTO php_versions (
        version, installed, is_default, fpm_status, memory_limit, max_execution_time,
        upload_max_filesize, pm_mode, pm_max_children, extensions_json, php_ini_snippet
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const p of INITIAL_PHP_VERSIONS) {
      insertPhp.run(
        p.version,
        p.installed ? 1 : 0,
        p.isDefault ? 1 : 0,
        p.fpmStatus,
        p.memoryLimit,
        p.maxExecutionTime,
        p.uploadMaxFilesize,
        p.pmMode,
        p.pmMaxChildren,
        JSON.stringify(p.extensions),
        p.phpIniSnippet,
      );
    }

    const insertProc = db.prepare(`
      INSERT INTO runtime_processes (server_id, name, runtime, version, port, pid, memory_mb, cpu_percent, status, entry_command)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const proc of INITIAL_RUNTIME_PROCESSES) {
      insertProc.run(
        mapSrvId(proc.serverId),
        proc.name,
        proc.runtime,
        proc.version,
        proc.port,
        proc.pid,
        proc.memoryMb,
        proc.cpuPercent,
        proc.status,
        proc.entryCommand,
      );
    }

    const insertDb = db.prepare(`
      INSERT INTO databases (server_id, name, engine, version, size_mb, tables_count, charset, port, host, status, last_backup_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const d of INITIAL_DATABASES) {
      insertDb.run(
        mapSrvId(d.serverId),
        d.name,
        d.engine,
        d.version,
        d.sizeMb,
        d.tablesCount,
        d.charset,
        d.port,
        d.host,
        d.status,
        d.lastBackupAt,
      );
    }

    const insertDbUser = db.prepare(`
      INSERT INTO database_users (server_id, username, engine, host_scope, password_hash, privileges_json, databases_json)
      VALUES (?, ?, ?, ?, NULL, ?, ?)
    `);
    for (const du of INITIAL_DB_USERS) {
      insertDbUser.run(
        mapSrvId(du.serverId),
        du.username,
        du.engine,
        du.hostScope,
        JSON.stringify(du.privileges),
        JSON.stringify(du.databases),
      );
    }

    const insertFile = db.prepare(`
      INSERT OR REPLACE INTO files (path, parent_dir, name, type, size_bytes, permissions, owner, modified_at, content, original_dir)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const [parentDir, entries] of Object.entries(INITIAL_FILES)) {
      for (const entry of entries) {
        insertFile.run(
          entry.path,
          parentDir,
          entry.name,
          entry.type,
          entry.sizeBytes,
          entry.permissions,
          entry.owner,
          entry.modifiedAt,
          entry.content ?? null,
          entry.originalDir ?? null,
        );
      }
    }

    const insertFwRule = db.prepare(`
      INSERT INTO firewall_rules (server_id, port, protocol, action, source_ip, comment, protected)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `);
    for (const r of INITIAL_FIREWALL_RULES) {
      insertFwRule.run(
        mapSrvId(r.serverId),
        r.port,
        r.protocol,
        r.action,
        r.sourceIp,
        r.comment,
        r.protected ? 1 : 0,
      );
    }

    const insertF2b = db.prepare(`
      INSERT INTO fail2ban_jails (server_id, jail, status, failed_attempts_24h, banned_ips_json, max_retry, ban_time_minutes)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `);
    for (const j of INITIAL_FAIL2BAN) {
      insertF2b.run(
        mapSrvId(j.serverId),
        j.jail,
        j.status,
        j.failedAttempts24h,
        JSON.stringify(j.bannedIps),
        j.maxRetry,
        j.banTimeMinutes,
      );
    }

    const insertSsl = db.prepare(`
      INSERT INTO ssl_certificates (server_id, domain, issuer, valid_from, valid_until, days_remaining, auto_renew, status, key_type)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const c of INITIAL_SSL_CERTS) {
      insertSsl.run(
        mapSrvId(c.serverId),
        c.domain,
        c.issuer,
        c.validFrom,
        c.validUntil,
        c.daysRemaining,
        c.autoRenew ? 1 : 0,
        c.status,
        c.keyType,
      );
    }

    const insertDeployment = db.prepare(`
      INSERT INTO deployments (server_id, website_id, app_name, framework, repository, branch, commit_hash, build_command, deploy_command, env_vars_json, status, duration_sec, deployed_at, log_lines_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const dep of INITIAL_DEPLOYMENTS) {
      insertDeployment.run(
        mapSrvId(dep.serverId),
        websiteIdMap.get(dep.websiteId) ?? firstWebsiteId,
        dep.appName,
        dep.framework,
        dep.repository,
        dep.branch,
        dep.commitHash,
        dep.buildCommand,
        dep.deployCommand,
        JSON.stringify(dep.envVars),
        dep.status,
        dep.durationSec,
        dep.deployedAt,
        JSON.stringify(dep.logLines),
      );
    }

    const insertService = db.prepare(`
      INSERT INTO services (server_id, name, display_name, category, status, enabled_on_boot, memory_mb, cpu_percent, uptime, recent_logs_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const svc of INITIAL_SERVICES) {
      insertService.run(
        mapSrvId(svc.serverId),
        svc.name,
        svc.displayName,
        svc.category,
        svc.status,
        svc.enabledOnBoot ? 1 : 0,
        svc.memoryMb,
        svc.cpuPercent,
        svc.uptime,
        JSON.stringify(svc.recentLogs),
      );
    }

    const insertCron = db.prepare(`
      INSERT INTO cron_jobs (server_id, name, expression, human_schedule, command, sys_user, enabled, last_run_at, last_exit_code, next_run_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const c of INITIAL_CRONS) {
      insertCron.run(
        mapSrvId(c.serverId),
        c.name,
        c.expression,
        c.humanSchedule,
        c.command,
        c.user,
        c.enabled ? 1 : 0,
        c.lastRunAt,
        c.lastExitCode,
        c.nextRunAt,
      );
    }

    const insertBackup = db.prepare(`
      INSERT INTO backups (server_id, name, backup_type, storage_location, size_gb, encrypted, checksum_verified, status, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const b of INITIAL_BACKUPS) {
      insertBackup.run(
        mapSrvId(b.serverId),
        b.name,
        b.backupType,
        b.storageLocation,
        b.sizeGb,
        b.encrypted ? 1 : 0,
        b.checksumVerified ? 1 : 0,
        b.status,
        b.createdAt,
      );
    }

    const insertAlert = db.prepare(`
      INSERT INTO alerts (server_id, server_name, severity, category, title, detail, acknowledged, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const a of INITIAL_ALERTS) {
      insertAlert.run(
        mapSrvId(a.serverId),
        a.serverName,
        a.severity,
        a.category,
        a.title,
        a.detail,
        a.acknowledged ? 1 : 0,
        a.createdAt,
      );
    }

    db.prepare(`
      INSERT INTO alert_thresholds (id, cpu_percent, ram_percent, disk_percent, ssl_expiry_days, email_enabled, telegram_enabled, in_app_enabled)
      VALUES (1, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      INITIAL_THRESHOLDS.cpuPercent,
      INITIAL_THRESHOLDS.ramPercent,
      INITIAL_THRESHOLDS.diskPercent,
      INITIAL_THRESHOLDS.sslExpiryDays,
      INITIAL_THRESHOLDS.emailEnabled ? 1 : 0,
      INITIAL_THRESHOLDS.telegramEnabled ? 1 : 0,
      INITIAL_THRESHOLDS.inAppEnabled ? 1 : 0,
    );

    const insertToken = db.prepare(`
      INSERT INTO api_tokens (name, prefix, token_hash, role, last_used_at, expires_at)
      VALUES (?, ?, NULL, ?, ?, ?)
    `);
    for (const t of INITIAL_TOKENS) {
      insertToken.run(t.name, t.prefix, t.role, t.lastUsedAt, t.expiresAt);
    }

    const insertAudit = db.prepare(`
      INSERT INTO audit_logs (user_id, user_email, server_id, server_name, action, resource, details, severity, ip_address, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const log of INITIAL_AUDIT_LOGS) {
      insertAudit.run(
        log.userId === 'system' ? null : primaryUserId,
        log.userEmail,
        mapSrvId(log.serverId),
        log.serverName,
        log.action,
        log.resource,
        log.details,
        log.severity,
        log.ipAddress,
        log.createdAt,
      );
    }

    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }
}

seedDatabaseIfEmpty();

/* --- Row Mappers --- */
type DbRow = Record<string, unknown>;

export function mapUserRow(row: DbRow): UserAccount {
  return {
    id: Number(row.id),
    name: String(row.name),
    email: String(row.email),
    role: row.role as UserAccount['role'],
    status: row.status as UserAccount['status'],
    twoFactorEnabled: Boolean(row.two_factor_enabled),
    lastLoginAt: String(row.last_login_at),
    avatarUrl: row.avatar_url ? String(row.avatar_url) : undefined,
  };
}

export function mapServerRow(row: DbRow): ServerNode {
  return {
    id: String(row.id),
    name: String(row.name),
    hostname: String(row.hostname),
    ipAddress: String(row.ip_address),
    publicIp: String(row.public_ip),
    os: String(row.os),
    kernelVersion: String(row.kernel_version),
    architecture: String(row.architecture),
    cpuModel: String(row.cpu_model),
    cpuCores: Number(row.cpu_cores),
    ramTotalGb: Number(row.ram_total_gb),
    ramUsedGb: Number(row.ram_used_gb),
    swapTotalGb: Number(row.swap_total_gb),
    swapUsedGb: Number(row.swap_used_gb),
    diskTotalGb: Number(row.disk_total_gb),
    diskUsedGb: Number(row.disk_used_gb),
    cpuUsage: Number(row.cpu_usage),
    loadAverage: [
      Number(row.load_avg_1),
      Number(row.load_avg_5),
      Number(row.load_avg_15),
    ],
    networkInMbps: Number(row.network_in_mbps),
    networkOutMbps: Number(row.network_out_mbps),
    uptimeSeconds: Number(row.uptime_seconds),
    processCount: Number(row.process_count),
    temperatureCelsius:
      row.temperature_celsius === null || row.temperature_celsius === undefined
        ? undefined
        : Number(row.temperature_celsius),
    status: row.status as ServerNode['status'],
    agentStatus: row.agent_status as ServerNode['agentStatus'],
    agentVersion: String(row.agent_version),
    enrollmentToken: row.enrollment_token ? String(row.enrollment_token) : undefined,
    group: String(row.server_group),
    tags: safeJsonParse<string[]>(row.tags_json as string, []),
    region: String(row.region),
    lastSeenAt: String(row.last_seen_at),
    isLiveHost: Boolean(row.is_live_host),
    partitions: safeJsonParse<DiskPartition[]>(row.partitions_json as string, []),
    interfaces: safeJsonParse<NetworkInterface[]>(row.interfaces_json as string, []),
  };
}

export function mapWebsiteRow(row: DbRow): Website {
  const phpVersion = String(row.php_version ?? '8.4');
  const language = inferWebsiteLanguage(phpVersion, row.language);
  const runtimeVersion =
    row.runtime_version && String(row.runtime_version).trim()
      ? String(row.runtime_version)
      : language === 'nodejs'
        ? '22 LTS'
        : language === 'go'
          ? '1.24'
          : phpVersion;
  return {
    id: String(row.id),
    serverId: String(row.server_id),
    domain: String(row.domain),
    aliases: safeJsonParse<string[]>(row.aliases_json as string, []),
    ports: safeJsonParse<number[]>(row.ports_json as string, [80]),
    documentRoot: String(row.document_root),
    description: row.description ? String(row.description) : undefined,
    webServer: row.web_server as Website['webServer'],
    language,
    runtimeVersion,
    appPort:
      row.app_port === null || row.app_port === undefined ? null : Number(row.app_port),
    startCommand: row.start_command ? String(row.start_command) : null,
    phpVersion,
    sitePreset: row.site_preset ? (String(row.site_preset) as Website['sitePreset']) : undefined,
    proxyTarget: row.proxy_target ? String(row.proxy_target) : undefined,
    sslEnabled: Boolean(row.ssl_enabled),
    sslExpiryDays:
      row.ssl_expiry_days === null || row.ssl_expiry_days === undefined
        ? null
        : Number(row.ssl_expiry_days),
    ftpAccount: safeJsonParse<{ username: string; path: string } | null>(
      row.ftp_account_json as string | null,
      null,
    ),
    databaseName: row.database_name ? String(row.database_name) : null,
    status: row.status as Website['status'],
    requestsPerMin: Number(row.requests_per_min),
    bandwidthMbToday: Number(row.bandwidth_mb_today),
    vhostConfig: String(row.vhost_config),
    redirects: safeJsonParse<WebsiteRedirect[]>(row.redirects_json as string, []),
    accessLogs: safeJsonParse<string[]>(row.access_logs_json as string, []),
    errorLogs: safeJsonParse<string[]>(row.error_logs_json as string, []),
    createdAt: String(row.created_at),
  };
}

export function mapPhpVersionRow(row: DbRow): PhpVersionEntry {
  return {
    version: String(row.version),
    installed: Boolean(row.installed),
    isDefault: Boolean(row.is_default),
    fpmStatus: row.fpm_status as PhpVersionEntry['fpmStatus'],
    memoryLimit: String(row.memory_limit),
    maxExecutionTime: Number(row.max_execution_time),
    uploadMaxFilesize: String(row.upload_max_filesize),
    pmMode: row.pm_mode as PhpVersionEntry['pmMode'],
    pmMaxChildren: Number(row.pm_max_children),
    extensions: safeJsonParse<PhpExtension[]>(row.extensions_json as string, []),
    phpIniSnippet: String(row.php_ini_snippet),
  };
}

export function mapRuntimeProcessRow(row: DbRow): RuntimeProcess {
  return {
    id: String(row.id),
    serverId: String(row.server_id),
    name: String(row.name),
    runtime: row.runtime as RuntimeProcess['runtime'],
    version: String(row.version),
    port: Number(row.port),
    pid: Number(row.pid),
    memoryMb: Number(row.memory_mb),
    cpuPercent: Number(row.cpu_percent),
    status: row.status as RuntimeProcess['status'],
    entryCommand: String(row.entry_command),
  };
}

export function mapDatabaseRow(row: DbRow): DatabaseInstance {
  return {
    id: String(row.id),
    serverId: String(row.server_id),
    name: String(row.name),
    engine: row.engine as DatabaseInstance['engine'],
    version: String(row.version),
    sizeMb: Number(row.size_mb),
    tablesCount: Number(row.tables_count),
    charset: String(row.charset),
    port: Number(row.port),
    host: String(row.host),
    status: row.status as DatabaseInstance['status'],
    lastBackupAt: row.last_backup_at ? String(row.last_backup_at) : null,
  };
}

export function mapDatabaseUserRow(row: DbRow): DatabaseUser {
  return {
    id: String(row.id),
    serverId: String(row.server_id),
    username: String(row.username),
    engine: row.engine as DatabaseUser['engine'],
    hostScope: String(row.host_scope),
    privileges: safeJsonParse<string[]>(row.privileges_json as string, []),
    databases: safeJsonParse<string[]>(row.databases_json as string, []),
  };
}

export function mapFileRow(row: DbRow): FileEntry {
  return {
    name: String(row.name),
    path: String(row.path),
    type: row.type as FileEntry['type'],
    sizeBytes: Number(row.size_bytes),
    permissions: String(row.permissions),
    owner: String(row.owner),
    modifiedAt: String(row.modified_at),
    content: row.content === null || row.content === undefined ? undefined : String(row.content),
    originalDir: row.original_dir ? String(row.original_dir) : undefined,
  };
}

export function mapFirewallRuleRow(row: DbRow): FirewallRule {
  return {
    id: String(row.id),
    serverId: String(row.server_id),
    port: String(row.port),
    protocol: row.protocol as FirewallRule['protocol'],
    action: row.action as FirewallRule['action'],
    sourceIp: String(row.source_ip),
    comment: String(row.comment),
    protected: Boolean(row.protected),
  };
}

export function mapFail2banRow(row: DbRow): Fail2banJail {
  return {
    id: String(row.id),
    serverId: String(row.server_id),
    jail: String(row.jail),
    status: row.status as Fail2banJail['status'],
    failedAttempts24h: Number(row.failed_attempts_24h),
    bannedIps: safeJsonParse<string[]>(row.banned_ips_json as string, []),
    maxRetry: Number(row.max_retry),
    banTimeMinutes: Number(row.ban_time_minutes),
  };
}

export function mapSslCertRow(row: DbRow): SslCertificate {
  return {
    id: String(row.id),
    serverId: String(row.server_id),
    domain: String(row.domain),
    issuer: String(row.issuer),
    validFrom: String(row.valid_from),
    validUntil: String(row.valid_until),
    daysRemaining: Number(row.days_remaining),
    autoRenew: Boolean(row.auto_renew),
    status: row.status as SslCertificate['status'],
    keyType: String(row.key_type),
  };
}

export function mapDeploymentRow(row: DbRow): DeploymentRecord {
  return {
    id: String(row.id),
    serverId: String(row.server_id),
    websiteId: String(row.website_id),
    appName: String(row.app_name),
    framework: row.framework as DeploymentRecord['framework'],
    repository: String(row.repository),
    branch: String(row.branch),
    commitHash: String(row.commit_hash),
    buildCommand: String(row.build_command),
    deployCommand: String(row.deploy_command),
    envVars: safeJsonParse<DeploymentRecord['envVars']>(row.env_vars_json as string, []),
    status: row.status as DeploymentRecord['status'],
    durationSec: Number(row.duration_sec),
    deployedAt: String(row.deployed_at),
    logLines: safeJsonParse<string[]>(row.log_lines_json as string, []),
  };
}

export function mapServiceRow(row: DbRow): SystemService {
  return {
    name: String(row.name),
    serverId: String(row.server_id),
    displayName: String(row.display_name),
    category: row.category as SystemService['category'],
    status: row.status as SystemService['status'],
    enabledOnBoot: Boolean(row.enabled_on_boot),
    memoryMb: Number(row.memory_mb),
    cpuPercent: Number(row.cpu_percent),
    uptime: String(row.uptime),
    recentLogs: safeJsonParse<string[]>(row.recent_logs_json as string, []),
  };
}

export function mapCronJobRow(row: DbRow): CronJob {
  return {
    id: String(row.id),
    serverId: String(row.server_id),
    name: String(row.name),
    expression: String(row.expression),
    humanSchedule: String(row.human_schedule),
    command: String(row.command),
    user: String(row.sys_user),
    enabled: Boolean(row.enabled),
    lastRunAt: String(row.last_run_at),
    lastExitCode: Number(row.last_exit_code),
    nextRunAt: String(row.next_run_at),
  };
}

export function mapBackupRow(row: DbRow): BackupArchive {
  return {
    id: String(row.id),
    serverId: String(row.server_id),
    name: String(row.name),
    backupType: row.backup_type as BackupArchive['backupType'],
    storageLocation: row.storage_location as BackupArchive['storageLocation'],
    sizeGb: Number(row.size_gb),
    encrypted: Boolean(row.encrypted),
    checksumVerified: Boolean(row.checksum_verified),
    status: row.status as BackupArchive['status'],
    createdAt: String(row.created_at),
  };
}

export function mapAlertRow(row: DbRow): AlertEvent {
  return {
    id: String(row.id),
    serverId: String(row.server_id),
    serverName: String(row.server_name),
    severity: row.severity as AlertEvent['severity'],
    category: row.category as AlertEvent['category'],
    title: String(row.title),
    detail: String(row.detail),
    acknowledged: Boolean(row.acknowledged),
    createdAt: String(row.created_at),
  };
}

export function mapThresholdsRow(row: DbRow | undefined): AlertRuleThresholds {
  if (!row) return { ...INITIAL_THRESHOLDS };
  return {
    cpuPercent: Number(row.cpu_percent),
    ramPercent: Number(row.ram_percent),
    diskPercent: Number(row.disk_percent),
    sslExpiryDays: Number(row.ssl_expiry_days),
    emailEnabled: Boolean(row.email_enabled),
    telegramEnabled: Boolean(row.telegram_enabled),
    inAppEnabled: Boolean(row.in_app_enabled),
  };
}

export function mapApiTokenRow(row: DbRow): ApiToken {
  return {
    id: String(row.id),
    name: String(row.name),
    prefix: String(row.prefix),
    role: row.role as ApiToken['role'],
    lastUsedAt: String(row.last_used_at),
    expiresAt: String(row.expires_at),
  };
}

export function mapAuditLogRow(row: DbRow): AuditLogEntry {
  return {
    id: String(row.id),
    userId: row.user_id === null || row.user_id === undefined ? 'system' : String(row.user_id),
    userEmail: String(row.user_email),
    serverId: String(row.server_id),
    serverName: String(row.server_name),
    action: String(row.action),
    resource: String(row.resource),
    details: String(row.details),
    severity: row.severity as AuditLogEntry['severity'],
    ipAddress: String(row.ip_address),
    createdAt: String(row.created_at),
  };
}
