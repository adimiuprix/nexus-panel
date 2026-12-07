import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import {
  initialThresholds,
  type AlertEvent,
  type AlertRuleThresholds,
  type ApiToken,
  type AuditLogEntry,
  type BackupArchive,
  type CronJob,
  type DatabaseInstance,
  type DatabaseUser,
  type DeploymentRecord,
  type Fail2banJail,
  type FileEntry,
  type FirewallRule,
  type PhpExtension,
  type PhpVersionEntry,
  type RuntimeProcess,
  type SslCertificate,
  type SystemService,
  type UserAccount,
  type Website,
  type WebsiteLanguage,
  type WebsiteRedirect,
} from './types';

export type DbRow = Record<string, unknown>;

let db: DatabaseSync | null = null;

function dbPath(): string {
  const envPath = process.env.NEXUS_DB_PATH?.trim();
  if (envPath) {
    return path.resolve(envPath);
  }
  return path.resolve(process.cwd(), 'db', 'nexus-panel.sqlite');
}

function schemaPath(): string {
  return path.resolve(process.cwd(), 'db', 'schema.sql');
}

export function openDatabase(): void {
  if (db) return;
  const p = dbPath();
  fs.mkdirSync(path.dirname(p), { recursive: true });

  const instance = new DatabaseSync(p);
  instance.exec('PRAGMA journal_mode = DELETE;');
  instance.exec('PRAGMA synchronous = NORMAL;');
  instance.exec('PRAGMA busy_timeout = 5000;');
  instance.exec('PRAGMA foreign_keys = ON;');

  const schemaSql = fs.readFileSync(schemaPath(), 'utf-8');
  migrateRemoveServerIdColumns(instance, schemaSql);
  instance.exec(schemaSql);

  db = instance;
  seedDatabaseIfEmpty();
}

function getColumnNames(instance: DatabaseSync, table: string): string[] {
  const cols = instance.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name?: string }>;
  return cols.map((c) => c.name).filter((n): n is string => Boolean(n));
}

function migrateRemoveServerIdColumns(instance: DatabaseSync, schemaSql: string): void {
  const candidateTables = [
    'websites',
    'runtime_processes',
    'databases',
    'database_users',
    'firewall_states',
    'firewall_rules',
    'fail2ban_jails',
    'ssl_certificates',
    'deployments',
    'services',
    'cron_jobs',
    'backups',
    'alerts',
    'audit_logs',
  ];

  const tablesToMigrate = candidateTables.filter((t) => getColumnNames(instance, t).includes('server_id'));
  if (tablesToMigrate.length === 0) {
    return;
  }

  instance.exec('PRAGMA foreign_keys = OFF;');
  instance.exec('BEGIN IMMEDIATE;');
  try {
    const legacyColsMap = new Map<string, string[]>();
    for (const table of tablesToMigrate) {
      const legacyName = `${table}__legacy_server_id`;
      legacyColsMap.set(
        table,
        getColumnNames(instance, table).filter((c) => c !== 'server_id'),
      );
      instance.exec(`ALTER TABLE ${table} RENAME TO ${legacyName};`);
    }

    instance.exec(schemaSql);

    for (const table of tablesToMigrate) {
      const legacyName = `${table}__legacy_server_id`;
      if (table === 'firewall_states') {
        instance.exec(`
          INSERT OR IGNORE INTO firewall_states (id, enabled)
          SELECT 1, enabled FROM ${legacyName} ORDER BY id ASC LIMIT 1;
        `);
      } else {
        const newCols = new Set(getColumnNames(instance, table));
        const sharedCols = (legacyColsMap.get(table) ?? []).filter((c) => newCols.has(c));
        if (sharedCols.length > 0) {
          const colList = sharedCols.join(', ');
          const insertVerb = table === 'services' ? 'INSERT OR IGNORE' : 'INSERT';
          instance.exec(`${insertVerb} INTO ${table} (${colList}) SELECT ${colList} FROM ${legacyName};`);
        }
      }
      instance.exec(`DROP TABLE ${legacyName};`);
    }

    instance.exec('COMMIT;');
  } catch (err) {
    try {
      instance.exec('ROLLBACK;');
    } catch {
      // ignore rollback errors
    }
    throw err;
  } finally {
    instance.exec('PRAGMA foreign_keys = ON;');
  }
}

export function closeDatabase(): void {
  if (db) {
    try {
      db.close();
    } catch {
      // ignore close errors
    }
    db = null;
  }
}

export function getDb(): DatabaseSync {
  if (!db) {
    openDatabase();
  }
  return db!;
}

function seedDatabaseIfEmpty(): void {
  const row = getMap('SELECT COUNT(*) AS cnt FROM users');
  const count = row ? rowInt(row, 'cnt') : 0;
  if (count > 0) return;

  execSql(
    `INSERT INTO users (name, email, role, status, two_factor_enabled, password_hash, last_login_at, avatar_url)
     VALUES (?, ?, ?, ?, 0, NULL, ?, NULL)`,
    ['Nexus Administrator', 'admin@nexuspanel.io', 'Super Administrator', 'Active', 'Never'],
  );
}

function normalizeSqlParams(args: unknown[]): SQLInputValue[] {
  return args.map((v) => {
    if (v === undefined || v === null) return null;
    if (typeof v === 'boolean') return v ? 1 : 0;
    if (typeof v === 'number' || typeof v === 'string' || typeof v === 'bigint' || v instanceof Uint8Array) {
      return v;
    }
    return String(v);
  });
}

export function queryMaps(query: string, args: unknown[] = []): DbRow[] {
  try {
    const stmt = getDb().prepare(query);
    return stmt.all(...normalizeSqlParams(args)) as DbRow[];
  } catch {
    return [];
  }
}

export function getMap(query: string, args: unknown[] = []): DbRow | null {
  try {
    const stmt = getDb().prepare(query);
    const row = stmt.get(...normalizeSqlParams(args)) as DbRow | undefined;
    return row ?? null;
  } catch {
    return null;
  }
}

export function execSql(query: string, args: unknown[] = []): { lastInsertRowid: number; changes: number } {
  const stmt = getDb().prepare(query);
  const res = stmt.run(...normalizeSqlParams(args));
  return {
    lastInsertRowid: Number(res.lastInsertRowid ?? 0),
    changes: Number(res.changes ?? 0),
  };
}

export function runInTransaction<T>(fn: () => T): T {
  const conn = getDb();
  conn.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    conn.exec('COMMIT');
    return result;
  } catch (err) {
    try {
      conn.exec('ROLLBACK');
    } catch {
      // ignore rollback errors
    }
    throw err;
  }
}

/* --- Row Getters --- */

export function rowStr(row: DbRow, key: string): string {
  const v = row[key];
  if (v === undefined || v === null) return '';
  return String(v);
}

export function rowNum(row: DbRow, key: string): number {
  const v = row[key];
  if (v === undefined || v === null) return 0;
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
}

export function rowInt(row: DbRow, key: string): number {
  return Math.trunc(rowNum(row, key));
}

export function rowBool(row: DbRow, key: string): boolean {
  const v = row[key];
  if (v === undefined || v === null) return false;
  if (typeof v === 'boolean') return v;
  if (typeof v === 'number') return v !== 0;
  if (typeof v === 'bigint') return v !== 0n;
  return v === '1' || v === 'true';
}

export function rowIntOrNull(row: DbRow, key: string): number | null {
  const v = row[key];
  if (v === undefined || v === null) return null;
  return rowInt(row, key);
}

export function rowStrOrUndefined(row: DbRow, key: string): string | undefined {
  const v = row[key];
  if (v === undefined || v === null) return undefined;
  return String(v);
}

export function rowStrOrNull(row: DbRow, key: string): string | null {
  const v = row[key];
  if (v === undefined || v === null) return null;
  return String(v);
}

function safeJson<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== 'string' || !raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

/* --- Secret Hashing (scrypt + SHA-256 matching Go backend) --- */

export function hashSecret(secret: string): string {
  const salt = crypto.randomBytes(16);
  const derived = crypto.scryptSync(secret, salt, 64, { N: 16384, r: 8, p: 1 });
  return `${salt.toString('hex')}:${derived.toString('hex')}`;
}

export function verifySecret(secret: string, storedHash: string): boolean {
  if (!storedHash || !storedHash.includes(':')) return false;
  const idx = storedHash.indexOf(':');
  const saltHex = storedHash.slice(0, idx);
  const expectedHex = storedHash.slice(idx + 1);
  if (!saltHex || !expectedHex) return false;
  try {
    const salt = Buffer.from(saltHex, 'hex');
    const expected = Buffer.from(expectedHex, 'hex');
    const actual = crypto.scryptSync(secret, salt, 64, { N: 16384, r: 8, p: 1 });
    if (actual.length !== expected.length) return false;
    return crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

export function timingSafeStringMatch(input: string, expected: string): boolean {
  const a = crypto.createHash('sha256').update(input).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

export function digestToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

/* --- Row Mappers --- */

export function mapUserRow(row: DbRow): UserAccount {
  return {
    id: rowInt(row, 'id'),
    name: rowStr(row, 'name'),
    email: rowStr(row, 'email'),
    role: rowStr(row, 'role') as UserAccount['role'],
    status: (rowStr(row, 'status') || 'Active') as UserAccount['status'],
    twoFactorEnabled: rowBool(row, 'two_factor_enabled'),
    lastLoginAt: rowStr(row, 'last_login_at'),
    avatarUrl: rowStrOrUndefined(row, 'avatar_url'),
  };
}

function inferWebsiteLanguage(phpVersion: string, explicitLang: unknown): WebsiteLanguage {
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
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return port;
}

export function mapWebsiteRow(row: DbRow): Website {
  const phpVersion = rowStr(row, 'php_version') || '8.4';
  const language = inferWebsiteLanguage(phpVersion, row['language']);
  let runtimeVersion = rowStr(row, 'runtime_version');
  if (!runtimeVersion.trim()) {
    runtimeVersion = language === 'nodejs' ? '22 LTS' : language === 'go' ? '1.24' : phpVersion;
  }
  const aliases = safeJson<string[]>(row['aliases_json'], []);
  let ports = safeJson<number[]>(row['ports_json'], []);
  if (!Array.isArray(ports) || ports.length === 0) ports = [80];

  const ftpParsed = safeJson<{ username?: string; path?: string } | null>(row['ftp_account_json'], null);
  const ftpAccount = ftpParsed && ftpParsed.username ? { username: ftpParsed.username, path: ftpParsed.path ?? '' } : null;

  const redirects = safeJson<WebsiteRedirect[]>(row['redirects_json'], []);
  const accessLogs = safeJson<string[]>(row['access_logs_json'], []);
  const errorLogs = safeJson<string[]>(row['error_logs_json'], []);

  let appPort = rowIntOrNull(row, 'app_port');
  if (appPort === null) {
    appPort = extractPortFromProxyTarget(row['proxy_target']);
    if (appPort === null) {
      if (language === 'nodejs') appPort = 3001;
      else if (language === 'go') appPort = 8080;
    }
  }

  let startCommand = rowStrOrNull(row, 'start_command');
  if (!startCommand) {
    if (language === 'nodejs') startCommand = 'node dist/server.js --cluster';
    else if (language === 'go') startCommand = './bin/app';
  }

  return {
    id: rowStr(row, 'id'),
    domain: rowStr(row, 'domain'),
    aliases: Array.isArray(aliases) ? aliases : [],
    ports,
    documentRoot: rowStr(row, 'document_root'),
    description: rowStrOrUndefined(row, 'description'),
    webServer: (rowStr(row, 'web_server') || 'Nginx') as Website['webServer'],
    language,
    runtimeVersion,
    appPort,
    startCommand,
    phpVersion,
    sitePreset: rowStrOrUndefined(row, 'site_preset') as Website['sitePreset'],
    proxyTarget: rowStrOrUndefined(row, 'proxy_target'),
    sslEnabled: rowBool(row, 'ssl_enabled'),
    sslExpiryDays: rowIntOrNull(row, 'ssl_expiry_days'),
    ftpAccount,
    databaseName: rowStrOrNull(row, 'database_name'),
    status: (rowStr(row, 'status') || 'active') as Website['status'],
    requestsPerMin: rowInt(row, 'requests_per_min'),
    bandwidthMbToday: rowNum(row, 'bandwidth_mb_today'),
    vhostConfig: rowStr(row, 'vhost_config'),
    redirects: Array.isArray(redirects) ? redirects : [],
    accessLogs: Array.isArray(accessLogs) ? accessLogs : [],
    errorLogs: Array.isArray(errorLogs) ? errorLogs : [],
    createdAt: rowStr(row, 'created_at'),
  };
}

export function mapPhpVersionRow(row: DbRow): PhpVersionEntry {
  const extensions = safeJson<PhpExtension[]>(row['extensions_json'], []);
  return {
    version: rowStr(row, 'version'),
    installed: rowBool(row, 'installed'),
    isDefault: rowBool(row, 'is_default'),
    fpmStatus: (rowStr(row, 'fpm_status') || 'running') as PhpVersionEntry['fpmStatus'],
    memoryLimit: rowStr(row, 'memory_limit'),
    maxExecutionTime: rowInt(row, 'max_execution_time'),
    uploadMaxFilesize: rowStr(row, 'upload_max_filesize'),
    pmMode: (rowStr(row, 'pm_mode') || 'dynamic') as PhpVersionEntry['pmMode'],
    pmMaxChildren: rowInt(row, 'pm_max_children'),
    extensions: Array.isArray(extensions) ? extensions : [],
    phpIniSnippet: rowStr(row, 'php_ini_snippet'),
  };
}

export function mapRuntimeProcessRow(row: DbRow): RuntimeProcess {
  return {
    id: rowStr(row, 'id'),
    name: rowStr(row, 'name'),
    runtime: rowStr(row, 'runtime') as RuntimeProcess['runtime'],
    version: rowStr(row, 'version'),
    port: rowInt(row, 'port'),
    pid: rowInt(row, 'pid'),
    memoryMb: rowNum(row, 'memory_mb'),
    cpuPercent: rowNum(row, 'cpu_percent'),
    status: rowStr(row, 'status') as RuntimeProcess['status'],
    entryCommand: rowStr(row, 'entry_command'),
  };
}

export function mapDatabaseRow(row: DbRow): DatabaseInstance {
  return {
    id: rowStr(row, 'id'),
    name: rowStr(row, 'name'),
    engine: rowStr(row, 'engine') as DatabaseInstance['engine'],
    version: rowStr(row, 'version'),
    sizeMb: rowNum(row, 'size_mb'),
    tablesCount: rowInt(row, 'tables_count'),
    charset: rowStr(row, 'charset'),
    port: rowInt(row, 'port'),
    host: rowStr(row, 'host'),
    status: rowStr(row, 'status') as DatabaseInstance['status'],
    lastBackupAt: rowStrOrNull(row, 'last_backup_at'),
  };
}

export function mapDatabaseUserRow(row: DbRow): DatabaseUser {
  const privileges = safeJson<string[]>(row['privileges_json'], []);
  const databases = safeJson<string[]>(row['databases_json'], []);
  return {
    id: rowStr(row, 'id'),
    username: rowStr(row, 'username'),
    engine: rowStr(row, 'engine') as DatabaseUser['engine'],
    hostScope: rowStr(row, 'host_scope'),
    privileges: Array.isArray(privileges) ? privileges : [],
    databases: Array.isArray(databases) ? databases : [],
  };
}

export function mapFileRow(row: DbRow): FileEntry {
  return {
    name: rowStr(row, 'name'),
    path: rowStr(row, 'path'),
    type: rowStr(row, 'type') as FileEntry['type'],
    sizeBytes: rowInt(row, 'size_bytes'),
    permissions: rowStr(row, 'permissions'),
    owner: rowStr(row, 'owner'),
    modifiedAt: rowStr(row, 'modified_at'),
    content: rowStrOrUndefined(row, 'content'),
    originalDir: rowStrOrUndefined(row, 'original_dir'),
  };
}

export function mapFirewallRuleRow(row: DbRow): FirewallRule {
  return {
    id: rowStr(row, 'id'),
    port: rowStr(row, 'port'),
    protocol: rowStr(row, 'protocol') as FirewallRule['protocol'],
    action: rowStr(row, 'action') as FirewallRule['action'],
    sourceIp: rowStr(row, 'source_ip'),
    comment: rowStr(row, 'comment'),
    protected: rowBool(row, 'protected'),
  };
}

export function mapFail2banRow(row: DbRow): Fail2banJail {
  const banned = safeJson<string[]>(row['banned_ips_json'], []);
  return {
    id: rowStr(row, 'id'),
    jail: rowStr(row, 'jail'),
    status: rowStr(row, 'status') as Fail2banJail['status'],
    failedAttempts24h: rowInt(row, 'failed_attempts_24h'),
    bannedIps: Array.isArray(banned) ? banned : [],
    maxRetry: rowInt(row, 'max_retry'),
    banTimeMinutes: rowInt(row, 'ban_time_minutes'),
  };
}

export function mapSslCertRow(row: DbRow): SslCertificate {
  return {
    id: rowStr(row, 'id'),
    domain: rowStr(row, 'domain'),
    issuer: rowStr(row, 'issuer'),
    validFrom: rowStr(row, 'valid_from'),
    validUntil: rowStr(row, 'valid_until'),
    daysRemaining: rowInt(row, 'days_remaining'),
    autoRenew: rowBool(row, 'auto_renew'),
    status: rowStr(row, 'status') as SslCertificate['status'],
    keyType: rowStr(row, 'key_type'),
  };
}

export function mapDeploymentRow(row: DbRow): DeploymentRecord {
  const envVars = safeJson<DeploymentRecord['envVars']>(row['env_vars_json'], []);
  const logLines = safeJson<string[]>(row['log_lines_json'], []);
  return {
    id: rowStr(row, 'id'),
    websiteId: rowStr(row, 'website_id'),
    appName: rowStr(row, 'app_name'),
    framework: rowStr(row, 'framework') as DeploymentRecord['framework'],
    repository: rowStr(row, 'repository'),
    branch: rowStr(row, 'branch'),
    commitHash: rowStr(row, 'commit_hash'),
    buildCommand: rowStr(row, 'build_command'),
    deployCommand: rowStr(row, 'deploy_command'),
    envVars: Array.isArray(envVars) ? envVars : [],
    status: rowStr(row, 'status') as DeploymentRecord['status'],
    durationSec: rowInt(row, 'duration_sec'),
    deployedAt: rowStr(row, 'deployed_at'),
    logLines: Array.isArray(logLines) ? logLines : [],
  };
}

export function mapServiceRow(row: DbRow): SystemService {
  const logs = safeJson<string[]>(row['recent_logs_json'], []);
  return {
    name: rowStr(row, 'name'),
    displayName: rowStr(row, 'display_name'),
    category: rowStr(row, 'category') as SystemService['category'],
    status: rowStr(row, 'status') as SystemService['status'],
    enabledOnBoot: rowBool(row, 'enabled_on_boot'),
    memoryMb: rowNum(row, 'memory_mb'),
    cpuPercent: rowNum(row, 'cpu_percent'),
    uptime: rowStr(row, 'uptime'),
    recentLogs: Array.isArray(logs) ? logs : [],
  };
}

export function mapCronJobRow(row: DbRow): CronJob {
  return {
    id: rowStr(row, 'id'),
    name: rowStr(row, 'name'),
    expression: rowStr(row, 'expression'),
    humanSchedule: rowStr(row, 'human_schedule'),
    command: rowStr(row, 'command'),
    user: rowStr(row, 'sys_user'),
    enabled: rowBool(row, 'enabled'),
    lastRunAt: rowStr(row, 'last_run_at'),
    lastExitCode: rowInt(row, 'last_exit_code'),
    nextRunAt: rowStr(row, 'next_run_at'),
  };
}

export function mapBackupRow(row: DbRow): BackupArchive {
  return {
    id: rowStr(row, 'id'),
    name: rowStr(row, 'name'),
    backupType: rowStr(row, 'backup_type') as BackupArchive['backupType'],
    storageLocation: rowStr(row, 'storage_location') as BackupArchive['storageLocation'],
    sizeGb: rowNum(row, 'size_gb'),
    encrypted: rowBool(row, 'encrypted'),
    checksumVerified: rowBool(row, 'checksum_verified'),
    status: rowStr(row, 'status') as BackupArchive['status'],
    createdAt: rowStr(row, 'created_at'),
  };
}

export function mapAlertRow(row: DbRow): AlertEvent {
  return {
    id: rowStr(row, 'id'),
    serverName: rowStr(row, 'server_name'),
    severity: rowStr(row, 'severity') as AlertEvent['severity'],
    category: rowStr(row, 'category') as AlertEvent['category'],
    title: rowStr(row, 'title'),
    detail: rowStr(row, 'detail'),
    acknowledged: rowBool(row, 'acknowledged'),
    createdAt: rowStr(row, 'created_at'),
  };
}

export function mapThresholdsRow(row: DbRow | null): AlertRuleThresholds {
  if (!row) return initialThresholds();
  return {
    cpuPercent: rowInt(row, 'cpu_percent'),
    ramPercent: rowInt(row, 'ram_percent'),
    diskPercent: rowInt(row, 'disk_percent'),
    sslExpiryDays: rowInt(row, 'ssl_expiry_days'),
    emailEnabled: rowBool(row, 'email_enabled'),
    telegramEnabled: rowBool(row, 'telegram_enabled'),
    inAppEnabled: rowBool(row, 'in_app_enabled'),
  };
}

export function mapApiTokenRow(row: DbRow): ApiToken {
  return {
    id: rowStr(row, 'id'),
    name: rowStr(row, 'name'),
    prefix: rowStr(row, 'prefix'),
    role: rowStr(row, 'role') as ApiToken['role'],
    lastUsedAt: rowStr(row, 'last_used_at'),
    expiresAt: rowStr(row, 'expires_at'),
  };
}

export function mapAuditLogRow(row: DbRow): AuditLogEntry {
  const userId = row['user_id'] !== undefined && row['user_id'] !== null ? rowStr(row, 'user_id') : 'system';
  return {
    id: rowStr(row, 'id'),
    userId,
    userEmail: rowStr(row, 'user_email'),
    serverName: rowStr(row, 'server_name'),
    action: rowStr(row, 'action'),
    resource: rowStr(row, 'resource'),
    details: rowStr(row, 'details'),
    severity: rowStr(row, 'severity') as AuditLogEntry['severity'],
    ipAddress: rowStr(row, 'ip_address'),
    createdAt: rowStr(row, 'created_at'),
  };
}
