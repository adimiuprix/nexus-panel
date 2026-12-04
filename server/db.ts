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
  WebsiteRedirect,
} from '../src/types/nexus.ts';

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

function migrateUsersTableToSingleAutoIncrement(): void {
  const userCols = db.prepare('PRAGMA table_info(users);').all() as Array<{
    name: string;
    type: string;
    pk: number;
  }>;
  if (userCols.length === 0) return;

  const idCol = userCols.find((c) => c.name === 'id');
  const userCount = (db.prepare('SELECT COUNT(*) AS count FROM users').get() as { count: number })
    .count;
  const needsAutoIncMigration =
    !idCol || idCol.type.toUpperCase() !== 'INTEGER' || idCol.pk !== 1;

  if (!needsAutoIncMigration && userCount <= 1) return;

  const primaryRow = db
    .prepare(
      `SELECT * FROM users
       ORDER BY (password_hash IS NOT NULL) DESC, (role = 'Super Administrator') DESC, rowid ASC
       LIMIT 1`,
    )
    .get() as Record<string, unknown> | undefined;

  if (!needsAutoIncMigration) {
    if (primaryRow) {
      db.prepare('DELETE FROM users WHERE id != ?').run(Number(primaryRow.id));
    }
    return;
  }

  db.exec('PRAGMA foreign_keys = OFF;');
  db.exec('BEGIN IMMEDIATE;');
  try {
    db.exec('DROP TRIGGER IF EXISTS enforce_single_user;');
    db.exec(`
      CREATE TABLE users_new (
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
    `);

    let newUserId: number | null = null;
    let oldUserIdStr: string | null = null;
    if (primaryRow) {
      oldUserIdStr = String(primaryRow.id);
      const inserted = db
        .prepare(`
          INSERT INTO users_new (
            name, email, role, status, two_factor_enabled, password_hash, last_login_at, avatar_url, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, COALESCE(?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now')))
        `)
        .run(
          String(primaryRow.name),
          String(primaryRow.email),
          String(primaryRow.role),
          String(primaryRow.status),
          Number(primaryRow.two_factor_enabled ? 1 : 0),
          primaryRow.password_hash ? String(primaryRow.password_hash) : null,
          String(primaryRow.last_login_at),
          primaryRow.avatar_url ? String(primaryRow.avatar_url) : null,
          primaryRow.created_at ? String(primaryRow.created_at) : null,
        );
      newUserId = Number(inserted.lastInsertRowid);
    }

    const sessionCols = db.prepare('PRAGMA table_info(sessions);').all() as Array<{ name: string }>;
    db.exec(`
      CREATE TABLE sessions_new (
        token_hash TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        ip_address TEXT NOT NULL DEFAULT '127.0.0.1',
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );
    `);

    if (sessionCols.length > 0 && newUserId !== null && oldUserIdStr !== null) {
      const oldSessions = db
        .prepare('SELECT token_hash, ip_address, expires_at, created_at FROM sessions WHERE CAST(user_id AS TEXT) = ?')
        .all(oldUserIdStr) as Array<Record<string, unknown>>;
      const insertSess = db.prepare(`
        INSERT INTO sessions_new (token_hash, user_id, ip_address, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?)
      `);
      for (const s of oldSessions) {
        insertSess.run(
          String(s.token_hash),
          newUserId,
          String(s.ip_address ?? '127.0.0.1'),
          String(s.expires_at),
          String(s.created_at),
        );
      }
    }

    db.exec('DROP TABLE IF EXISTS sessions;');
    db.exec('DROP TABLE users;');
    db.exec('ALTER TABLE users_new RENAME TO users;');
    db.exec('ALTER TABLE sessions_new RENAME TO sessions;');

    if (newUserId !== null && oldUserIdStr !== null) {
      db.prepare('UPDATE audit_logs SET user_id = ? WHERE user_id = ?').run(
        String(newUserId),
        oldUserIdStr,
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

migrateUsersTableToSingleAutoIncrement();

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
    const insertUser = db.prepare(`
      INSERT INTO users (name, email, role, status, two_factor_enabled, password_hash, last_login_at, avatar_url)
      VALUES (?, ?, ?, ?, ?, NULL, ?, ?)
    `);
    for (const u of INITIAL_USERS.slice(0, 1)) {
      insertUser.run(
        u.name,
        u.email,
        u.role,
        u.status,
        u.twoFactorEnabled ? 1 : 0,
        u.lastLoginAt,
        u.avatarUrl ?? null,
      );
    }

    const insertServer = db.prepare(`
      INSERT INTO servers (
        id, name, hostname, ip_address, public_ip, os, kernel_version, architecture,
        cpu_model, cpu_cores, ram_total_gb, ram_used_gb, swap_total_gb, swap_used_gb,
        disk_total_gb, disk_used_gb, cpu_usage, load_avg_1, load_avg_5, load_avg_15,
        network_in_mbps, network_out_mbps, uptime_seconds, process_count, temperature_celsius,
        status, agent_status, agent_version, enrollment_token, server_group, tags_json,
        region, last_seen_at, is_live_host, partitions_json, interfaces_json, sort_order
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    INITIAL_SERVERS.forEach((s, idx) => {
      insertServer.run(
        s.id,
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
    });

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
      insertFwState.run(s.id, initialFwMap[s.id] ? 1 : 0);
    }

    const insertWebsite = db.prepare(`
      INSERT INTO websites (
        id, server_id, domain, aliases_json, ports_json, document_root, description,
        web_server, php_version, site_preset, proxy_target, ssl_enabled, ssl_expiry_days,
        ftp_account_json, database_name, status, requests_per_min, bandwidth_mb_today,
        vhost_config, redirects_json, access_logs_json, error_logs_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const w of INITIAL_WEBSITES) {
      insertWebsite.run(
        w.id,
        w.serverId,
        w.domain,
        JSON.stringify(w.aliases),
        JSON.stringify(w.ports ?? [80]),
        w.documentRoot,
        w.description ?? null,
        w.webServer,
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
        w.vhostConfig,
        JSON.stringify(w.redirects),
        JSON.stringify(w.accessLogs),
        JSON.stringify(w.errorLogs),
        w.createdAt,
      );
    }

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
      INSERT INTO runtime_processes (id, server_id, name, runtime, version, port, pid, memory_mb, cpu_percent, status, entry_command)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const proc of INITIAL_RUNTIME_PROCESSES) {
      insertProc.run(
        proc.id,
        proc.serverId,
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
      INSERT INTO databases (id, server_id, name, engine, version, size_mb, tables_count, charset, port, host, status, last_backup_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const d of INITIAL_DATABASES) {
      insertDb.run(
        d.id,
        d.serverId,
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
      INSERT INTO database_users (id, server_id, username, engine, host_scope, password_hash, privileges_json, databases_json)
      VALUES (?, ?, ?, ?, ?, NULL, ?, ?)
    `);
    for (const du of INITIAL_DB_USERS) {
      insertDbUser.run(
        du.id,
        du.serverId,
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
      INSERT INTO firewall_rules (id, server_id, port, protocol, action, source_ip, comment, protected)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const r of INITIAL_FIREWALL_RULES) {
      insertFwRule.run(
        r.id,
        r.serverId,
        r.port,
        r.protocol,
        r.action,
        r.sourceIp,
        r.comment,
        r.protected ? 1 : 0,
      );
    }

    const insertF2b = db.prepare(`
      INSERT INTO fail2ban_jails (id, server_id, jail, status, failed_attempts_24h, banned_ips_json, max_retry, ban_time_minutes)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const j of INITIAL_FAIL2BAN) {
      insertF2b.run(
        j.id,
        j.serverId,
        j.jail,
        j.status,
        j.failedAttempts24h,
        JSON.stringify(j.bannedIps),
        j.maxRetry,
        j.banTimeMinutes,
      );
    }

    const insertSsl = db.prepare(`
      INSERT INTO ssl_certificates (id, server_id, domain, issuer, valid_from, valid_until, days_remaining, auto_renew, status, key_type)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const c of INITIAL_SSL_CERTS) {
      insertSsl.run(
        c.id,
        c.serverId,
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
      INSERT INTO deployments (id, server_id, website_id, app_name, framework, repository, branch, commit_hash, build_command, deploy_command, env_vars_json, status, duration_sec, deployed_at, log_lines_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const dep of INITIAL_DEPLOYMENTS) {
      insertDeployment.run(
        dep.id,
        dep.serverId,
        dep.websiteId,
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
        svc.serverId,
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
      INSERT INTO cron_jobs (id, server_id, name, expression, human_schedule, command, sys_user, enabled, last_run_at, last_exit_code, next_run_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const c of INITIAL_CRONS) {
      insertCron.run(
        c.id,
        c.serverId,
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
      INSERT INTO backups (id, server_id, name, backup_type, storage_location, size_gb, encrypted, checksum_verified, status, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const b of INITIAL_BACKUPS) {
      insertBackup.run(
        b.id,
        b.serverId,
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
      INSERT INTO alerts (id, server_id, server_name, severity, category, title, detail, acknowledged, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const a of INITIAL_ALERTS) {
      insertAlert.run(
        a.id,
        a.serverId,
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
      INSERT INTO api_tokens (id, name, prefix, token_hash, role, last_used_at, expires_at)
      VALUES (?, ?, ?, NULL, ?, ?, ?)
    `);
    for (const t of INITIAL_TOKENS) {
      insertToken.run(t.id, t.name, t.prefix, t.role, t.lastUsedAt, t.expiresAt);
    }

    const insertAudit = db.prepare(`
      INSERT INTO audit_logs (id, user_id, user_email, server_id, server_name, action, resource, details, severity, ip_address, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const log of INITIAL_AUDIT_LOGS) {
      insertAudit.run(
        log.id,
        log.userId,
        log.userEmail,
        log.serverId,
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
  return {
    id: String(row.id),
    serverId: String(row.server_id),
    domain: String(row.domain),
    aliases: safeJsonParse<string[]>(row.aliases_json as string, []),
    ports: safeJsonParse<number[]>(row.ports_json as string, [80]),
    documentRoot: String(row.document_root),
    description: row.description ? String(row.description) : undefined,
    webServer: row.web_server as Website['webServer'],
    phpVersion: String(row.php_version),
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
    userId: String(row.user_id),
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
