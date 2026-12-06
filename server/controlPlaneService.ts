import crypto from 'node:crypto';
import { GoogleGenAI } from '@google/genai';
import type {
  AlertEvent,
  AlertRuleThresholds,
  ApiToken,
  AppStatePayload,
  AuditLogEntry,
  BackupArchive,
  CronJob,
  DatabaseInstance,
  DatabaseUser,
  DeploymentRecord,
  Fail2banJail,
  FileEntry,
  FirewallRule,
  MetricSample,
  PhpVersionEntry,
  RuntimeProcess,
  ServerNode,
  SslCertificate,
  SystemService,
  TimeRange,
  UserAccount,
  UserRole,
  WebServerEngine,
  Website,
  WebsiteLanguage,
} from '../src/types/nexus.ts';
import {
  generateNginxVhostConfig,
  getWebsiteProjectRoot,
  joinPosixPath,
  normalizePosixPath,
  parseCronExpression,
  parseWebsiteAliases,
  parseWebsiteDomainLines,
  sanitizeIdentifierFromDomain,
  validateDomainName,
  validateFilePath,
  validateIpAddress,
  validateNginxConfigSyntax,
  validatePortRule,
} from '../src/utils/nexusRules.ts';
import {
  db,
  digestToken,
  hashSecret,
  mapAlertRow,
  mapApiTokenRow,
  mapAuditLogRow,
  mapBackupRow,
  mapCronJobRow,
  mapDatabaseRow,
  mapDatabaseUserRow,
  mapDeploymentRow,
  mapFail2banRow,
  mapFileRow,
  mapFirewallRuleRow,
  mapPhpVersionRow,
  mapRuntimeProcessRow,
  mapServerRow,
  mapServiceRow,
  mapSslCertRow,
  mapThresholdsRow,
  mapUserRow,
  mapWebsiteRow,
  timingSafeStringMatch,
  verifySecret,
} from './db.ts';

type DbRow = Record<string, unknown>;

const utf8Encoder = new TextEncoder();
function byteLength(text: string): number {
  return utf8Encoder.encode(text).length;
}

function formatNowTimestamp(): string {
  return new Date().toISOString().slice(0, 16).replace('T', ' ');
}

function getEnvPasscode(): string {
  return (process.env.NEXUS_ADMIN_PASSCODE ?? '').trim();
}

function parseNumericId(raw: unknown): number | null {
  if (typeof raw === 'number') {
    return Number.isSafeInteger(raw) && raw > 0 ? raw : null;
  }
  const str = String(raw ?? '').trim();
  if (!/^\d+$/.test(str)) return null;
  const num = Number(str);
  return Number.isSafeInteger(num) && num > 0 ? num : null;
}

function resolveServerId(preferredId?: string | number | null): number {
  const numeric = parseNumericId(preferredId);
  if (numeric !== null) {
    const exists = db.prepare('SELECT id FROM servers WHERE id = ? LIMIT 1').get(numeric) as
      | { id: number }
      | undefined;
    if (exists) return Number(exists.id);
  }
  const firstRow = db
    .prepare('SELECT id FROM servers ORDER BY sort_order ASC, id ASC LIMIT 1')
    .get() as { id?: number } | undefined;
  return firstRow?.id ? Number(firstRow.id) : 1;
}

function getServerNameById(serverId: number): string {
  const row = db
    .prepare('SELECT name FROM servers WHERE id = ?')
    .get(serverId) as { name?: string } | undefined;
  return row?.name ?? 'control-plane';
}

function appendAudit(
  actor: Pick<UserAccount, 'id' | 'email'> | null,
  action: string,
  resource: string,
  details: string,
  serverId?: string | number | null,
  severity: AuditLogEntry['severity'] = 'info',
  ipAddress = '127.0.0.1',
): void {
  const resolvedServerId = resolveServerId(serverId);
  const serverName = getServerNameById(resolvedServerId);
  db.prepare(`
    INSERT INTO audit_logs (
      user_id, user_email, server_id, server_name, action, resource, details, severity, ip_address, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    actor ? Number(actor.id) : null,
    actor?.email ?? 'system@nexuspanel.io',
    resolvedServerId,
    serverName,
    action,
    resource,
    details,
    severity,
    ipAddress,
    new Date().toISOString(),
  );
}

function getLiveServerOverlay(server: ServerNode): ServerNode {
  if (server.status === 'offline') return server;
  const jitter = Math.sin(Date.now() / 4000 + server.name.length) * 1.8;
  const nextCpu = Number(Math.max(2, Math.min(99, server.cpuUsage + jitter)).toFixed(1));
  const nextLoad0 = Number(Math.max(0.08, server.loadAverage[0] + jitter * 0.05).toFixed(2));
  return {
    ...server,
    cpuUsage: nextCpu,
    loadAverage: [nextLoad0, server.loadAverage[1], server.loadAverage[2]],
    networkInMbps: Number(Math.max(1, server.networkInMbps + jitter * 4).toFixed(1)),
    networkOutMbps: Number(Math.max(1, server.networkOutMbps + jitter * 5).toFixed(1)),
    lastSeenAt: new Date().toISOString(),
  };
}

function generateTimeSeries(server: ServerNode, range: TimeRange): MetricSample[] {
  const counts: Record<TimeRange, number> = {
    '5m': 15,
    '15m': 18,
    '1h': 24,
    '24h': 24,
    '7d': 21,
  };
  const stepMs: Record<TimeRange, number> = {
    '5m': 20_000,
    '15m': 50_000,
    '1h': 150_000,
    '24h': 3_600_000,
    '7d': 28_800_000,
  };

  const totalPoints = counts[range] ?? 24;
  const interval = stepMs[range] ?? 150_000;
  const now = Date.now();
  const baseCpu = server.status === 'offline' ? 0 : server.cpuUsage;
  const baseRam =
    server.status === 'offline' ? 0 : (server.ramUsedGb / Math.max(1, server.ramTotalGb)) * 100;
  const baseNetIn = server.status === 'offline' ? 0 : server.networkInMbps;
  const baseNetOut = server.status === 'offline' ? 0 : server.networkOutMbps;

  const samples: MetricSample[] = [];
  for (let i = totalPoints - 1; i >= 0; i--) {
    const t = new Date(now - i * interval);
    const wave = Math.sin(i * 0.65 + server.name.length) * 6 + Math.cos(i * 0.3) * 3;
    const label =
      range === '7d'
        ? t.toLocaleDateString('en-US', { month: 'short', day: 'numeric' })
        : t.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', hour12: false });

    samples.push({
      timestamp: t.toISOString(),
      label,
      cpu:
        server.status === 'offline'
          ? 0
          : Number(Math.max(2, Math.min(99, baseCpu + wave)).toFixed(1)),
      ram:
        server.status === 'offline'
          ? 0
          : Number(Math.max(8, Math.min(98, baseRam + wave * 0.35)).toFixed(1)),
      diskIo:
        server.status === 'offline' ? 0 : Number(Math.max(2, 24 + wave * 1.4).toFixed(1)),
      netIn:
        server.status === 'offline' ? 0 : Number(Math.max(2, baseNetIn + wave * 8).toFixed(1)),
      netOut:
        server.status === 'offline' ? 0 : Number(Math.max(4, baseNetOut + wave * 11).toFixed(1)),
      load:
        server.status === 'offline'
          ? 0
          : Number(Math.max(0.1, server.loadAverage[0] + wave * 0.06).toFixed(2)),
    });
  }
  return samples;
}

/* --- SQLite File Tree Helpers --- */
function ensureDirectoryScaffoldDb(targetDir: string, owner = 'www-data:www-data'): void {
  const normalized = normalizePosixPath(targetDir);
  if (normalized === '/') return;
  const parts = normalized.split('/').filter(Boolean);
  const insertOrIgnore = db.prepare(`
    INSERT OR IGNORE INTO files (path, parent_dir, name, type, size_bytes, permissions, owner, modified_at, content, original_dir)
    VALUES (?, ?, ?, 'dir', 4096, '0755', ?, ?, NULL, NULL)
  `);
  let current = '';
  for (const part of parts) {
    const parent = current || '/';
    current = current ? `${current}/${part}` : `/${part}`;
    insertOrIgnore.run(current, parent, part, owner, formatNowTimestamp());
  }
}

function getParentDirFromPath(fullPath: string): string {
  const normalized = normalizePosixPath(fullPath);
  if (normalized === '/') return '/';
  const idx = normalized.lastIndexOf('/');
  return idx <= 0 ? '/' : normalized.slice(0, idx);
}

function cloneSubtreeDb(srcDir: string, destDir: string): void {
  const prefix = `${srcDir}/`;
  const rows = db
    .prepare('SELECT * FROM files WHERE substr(path, 1, ?) = ?')
    .all(prefix.length, prefix) as DbRow[];

  const upsert = db.prepare(`
    INSERT OR REPLACE INTO files (path, parent_dir, name, type, size_bytes, permissions, owner, modified_at, content, original_dir)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  for (const row of rows) {
    const oldPath = String(row.path);
    const suffix = oldPath.slice(srcDir.length);
    const nextPath = `${destDir}${suffix}`;
    const nextParent = getParentDirFromPath(nextPath);
    upsert.run(
      nextPath,
      nextParent,
      String(row.name),
      String(row.type),
      Number(row.size_bytes),
      String(row.permissions),
      String(row.owner),
      formatNowTimestamp(),
      row.content === null || row.content === undefined ? null : String(row.content),
      row.original_dir ? String(row.original_dir) : null,
    );
  }
}

function removeSubtreeDb(targetDir: string): void {
  const prefix = `${targetDir}/`;
  db.prepare('DELETE FROM files WHERE substr(path, 1, ?) = ?').run(prefix.length, prefix);
}

function listDirEntriesDb(dirPath: string): FileEntry[] {
  const rows = db
    .prepare('SELECT * FROM files WHERE parent_dir = ? ORDER BY type = \'dir\' DESC, name ASC')
    .all(dirPath) as DbRow[];
  return rows.map(mapFileRow);
}

/* --- Auth, JWT & Refresh Token Management --- */
const ACCESS_TOKEN_TTL_SECONDS = 15 * 60;
const REFRESH_TOKEN_TTL_SECONDS = 7 * 24 * 60 * 60;
const EPHEMERAL_JWT_SECRET = crypto.randomBytes(32);

function getJwtSigningKey(): Buffer | string {
  const envSecret = (process.env.NEXUS_JWT_SECRET ?? '').trim();
  return envSecret || EPHEMERAL_JWT_SECRET;
}

interface AccessJwtPayload {
  sub: string;
  email: string;
  role: UserRole;
  typ: 'access';
  jti: string;
  iat: number;
  exp: number;
}

function signAccessJwt(user: UserAccount): string {
  const headerB64 = Buffer.from(
    JSON.stringify({ alg: 'HS256', typ: 'JWT' }),
    'utf8',
  ).toString('base64url');

  const nowSec = Math.floor(Date.now() / 1000);
  const payload: AccessJwtPayload = {
    sub: String(user.id),
    email: user.email,
    role: user.role,
    typ: 'access',
    jti: crypto.randomUUID(),
    iat: nowSec,
    exp: nowSec + ACCESS_TOKEN_TTL_SECONDS,
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signingInput = `${headerB64}.${payloadB64}`;
  const sigB64 = crypto
    .createHmac('sha256', getJwtSigningKey())
    .update(signingInput)
    .digest('base64url');
  return `${signingInput}.${sigB64}`;
}

function verifyAccessJwt(token: string): AccessJwtPayload | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;
  if (!headerB64 || !payloadB64 || !sigB64) return null;

  let header: { alg?: unknown; typ?: unknown } | null = null;
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8')) as {
      alg?: unknown;
      typ?: unknown;
    };
  } catch {
    return null;
  }
  if (!header || header.alg !== 'HS256' || header.typ !== 'JWT') {
    return null;
  }

  const expectedSig = crypto
    .createHmac('sha256', getJwtSigningKey())
    .update(`${headerB64}.${payloadB64}`)
    .digest('base64url');

  if (!timingSafeStringMatch(sigB64, expectedSig)) {
    return null;
  }

  let payload: Partial<AccessJwtPayload> | null = null;
  try {
    payload = JSON.parse(
      Buffer.from(payloadB64, 'base64url').toString('utf8'),
    ) as Partial<AccessJwtPayload>;
  } catch {
    return null;
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (
    !payload ||
    typeof payload.sub !== 'string' ||
    !/^\d+$/.test(payload.sub) ||
    payload.typ !== 'access' ||
    typeof payload.exp !== 'number' ||
    !Number.isFinite(payload.exp) ||
    payload.exp <= nowSec
  ) {
    return null;
  }

  return payload as AccessJwtPayload;
}

export function getAuthStatus(): {
  setupRequired: boolean;
  envPasscodeConfigured: boolean;
  defaultEmail: string;
} {
  const envPasscodeConfigured = getEnvPasscode().length > 0;
  const claimedRow = db
    .prepare('SELECT COUNT(*) AS count FROM users WHERE password_hash IS NOT NULL')
    .get() as { count: number };
  const adminRow = db
    .prepare("SELECT email FROM users WHERE role = 'Super Administrator' ORDER BY rowid ASC LIMIT 1")
    .get() as { email?: string } | undefined;

  return {
    setupRequired: !envPasscodeConfigured && claimedRow.count === 0,
    envPasscodeConfigured,
    defaultEmail: adminRow?.email ?? 'admin@nexuspanel.io',
  };
}

function issueRefreshSession(userId: number, ipAddress: string): string {
  const nowIso = new Date().toISOString();
  db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(nowIso);
  const rawToken = `nxp_rt_${crypto.randomBytes(32).toString('hex')}`;
  const expiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_SECONDS * 1000).toISOString();
  db.prepare(`
    INSERT INTO sessions (token_hash, user_id, ip_address, expires_at, created_at)
    VALUES (?, ?, ?, ?, ?)
  `).run(digestToken(rawToken), userId, ipAddress, expiresAt, nowIso);
  return rawToken;
}

export function authenticateBearerToken(rawToken: string | undefined): UserAccount | null {
  if (!rawToken || !rawToken.trim()) return null;
  const payload = verifyAccessJwt(rawToken.trim());
  if (!payload) return null;
  const numericId = Number(payload.sub);
  if (!Number.isSafeInteger(numericId) || numericId <= 0) return null;
  const row = db
    .prepare("SELECT * FROM users WHERE id = ? AND status = 'Active' LIMIT 1")
    .get(numericId) as DbRow | undefined;
  return row ? mapUserRow(row) : null;
}

export function setupInitialAdmin(payload: {
  email?: string;
  password?: string;
  twoFactorCode?: string;
  ipAddress?: string;
}): { user?: UserAccount; accessToken?: string; refreshToken?: string; error?: string } {
  const cleanEmail = String(payload.email ?? '').trim().toLowerCase();
  const password = String(payload.password ?? '');
  const ip = payload.ipAddress ?? '127.0.0.1';

  if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
    return { error: 'Enter a valid administrator email address.' };
  }
  if (password.length < 8) {
    return { error: 'Administrator password must be at least 8 characters.' };
  }
  if (getEnvPasscode().length > 0) {
    return { error: 'Initial setup is disabled when NEXUS_ADMIN_PASSCODE is configured.' };
  }

  db.exec('BEGIN IMMEDIATE;');
  try {
    const claimedRow = db
      .prepare('SELECT COUNT(*) AS count FROM users WHERE password_hash IS NOT NULL')
      .get() as { count: number };
    if (claimedRow.count > 0) {
      db.exec('ROLLBACK;');
      return { error: 'Initial administrator password is already configured. Please sign in.' };
    }

    let targetRow = db
      .prepare("SELECT * FROM users WHERE LOWER(email) = LOWER(?) AND status = 'Active' LIMIT 1")
      .get(cleanEmail) as DbRow | undefined;

    if (!targetRow) {
      targetRow = db
        .prepare("SELECT * FROM users WHERE role = 'Super Administrator' AND status = 'Active' ORDER BY rowid ASC LIMIT 1")
        .get() as DbRow | undefined;
      if (!targetRow) {
        db.exec('ROLLBACK;');
        return { error: 'No active administrator account found to configure.' };
      }
      db.prepare('UPDATE users SET email = ? WHERE id = ?').run(cleanEmail, Number(targetRow.id));
    }

    const passwordHash = hashSecret(password);
    const nowIso = new Date().toISOString();
    db.prepare('UPDATE users SET password_hash = ?, last_login_at = ? WHERE id = ?').run(
      passwordHash,
      nowIso,
      Number(targetRow.id),
    );

    const updatedRow = db
      .prepare('SELECT * FROM users WHERE id = ?')
      .get(Number(targetRow.id)) as DbRow;
    const user = mapUserRow(updatedRow);
    const accessToken = signAccessJwt(user);
    const refreshToken = issueRefreshSession(user.id, ip);
    appendAudit(
      user,
      'AUTH_INITIAL_SETUP',
      user.email,
      `Configured initial administrator credentials (${user.role})`,
      null,
      'info',
      ip,
    );
    db.exec('COMMIT;');
    return { user, accessToken, refreshToken };
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }
}

export function loginUser(payload: {
  email?: string;
  password?: string;
  twoFactorCode?: string;
  ipAddress?: string;
}): { user?: UserAccount; accessToken?: string; refreshToken?: string; error?: string } {
  const email = String(payload.email ?? '').trim();
  const password = String(payload.password ?? '');
  const twoFactorCode = payload.twoFactorCode;
  const ip = payload.ipAddress ?? '127.0.0.1';

  if (!email || !password) {
    return { error: 'Email and password are required.' };
  }

  const envPasscode = getEnvPasscode();
  const status = getAuthStatus();
  if (status.setupRequired) {
    return { error: 'Initial administrator setup is required before signing in.' };
  }

  const row = db
    .prepare('SELECT * FROM users WHERE LOWER(email) = LOWER(?) LIMIT 1')
    .get(email) as DbRow | undefined;

  if (!row || String(row.status) !== 'Active') {
    return { error: 'Invalid email or password.' };
  }

  const storedHash = row.password_hash ? String(row.password_hash) : null;
  let credentialValid = false;
  if (envPasscode) {
    credentialValid = timingSafeStringMatch(password, envPasscode);
    if (!credentialValid && storedHash) {
      credentialValid = verifySecret(password, storedHash);
    }
  } else if (storedHash) {
    credentialValid = verifySecret(password, storedHash);
  }

  if (!credentialValid) {
    return { error: 'Invalid email or password.' };
  }

  const user = mapUserRow(row);
  if (
    user.twoFactorEnabled &&
    twoFactorCode !== undefined &&
    twoFactorCode.trim() !== '' &&
    twoFactorCode.trim().length < 6
  ) {
    return { error: 'Enter a valid 6-digit 2FA verification code.' };
  }

  const nowIso = new Date().toISOString();
  db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(nowIso, user.id);
  user.lastLoginAt = nowIso;

  const accessToken = signAccessJwt(user);
  const refreshToken = issueRefreshSession(user.id, ip);
  appendAudit(
    user,
    'AUTH_LOGIN',
    user.email,
    `Authenticated session (${user.role})`,
    null,
    'info',
    ip,
  );
  return { user, accessToken, refreshToken };
}

export function refreshAccessSession(
  rawRefreshToken: string | undefined,
  ipAddress: string,
): { user?: UserAccount; accessToken?: string; refreshToken?: string; error?: string } {
  if (!rawRefreshToken || !rawRefreshToken.trim()) {
    return { error: 'Refresh session missing.' };
  }

  const tokenHash = digestToken(rawRefreshToken.trim());
  const nowIso = new Date().toISOString();

  db.exec('BEGIN IMMEDIATE;');
  try {
    db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(nowIso);
    const row = db
      .prepare(`
        SELECT u.*
        FROM sessions s
        INNER JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ? AND s.expires_at > ? AND u.status = 'Active'
        LIMIT 1
      `)
      .get(tokenHash, nowIso) as DbRow | undefined;

    if (!row) {
      db.exec('ROLLBACK;');
      return { error: 'Refresh session expired or invalid.' };
    }

    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
    const user = mapUserRow(row);
    const accessToken = signAccessJwt(user);
    const refreshToken = issueRefreshSession(user.id, ipAddress);
    db.exec('COMMIT;');
    return { user, accessToken, refreshToken };
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }
}

export function logoutSession(
  rawRefreshToken: string | undefined,
  actor: UserAccount | null,
  ipAddress: string,
): void {
  let resolvedActor = actor;
  if (rawRefreshToken && rawRefreshToken.trim()) {
    const tokenHash = digestToken(rawRefreshToken.trim());
    if (!resolvedActor) {
      const row = db
        .prepare(`
          SELECT u.*
          FROM sessions s
          INNER JOIN users u ON u.id = s.user_id
          WHERE s.token_hash = ?
          LIMIT 1
        `)
        .get(tokenHash) as DbRow | undefined;
      if (row) {
        resolvedActor = mapUserRow(row);
      }
    }
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
  }
  if (resolvedActor) {
    appendAudit(
      resolvedActor,
      'AUTH_LOGOUT',
      resolvedActor.email,
      'Signed out of NEXUS Panel session',
      null,
      'info',
      ipAddress,
    );
  }
}

export function toggle2fa(actor: UserAccount, enabled: boolean, ipAddress: string): UserAccount | null {
  db.prepare('UPDATE users SET two_factor_enabled = ? WHERE id = ?').run(enabled ? 1 : 0, actor.id);
  const row = db.prepare('SELECT * FROM users WHERE id = ?').get(actor.id) as DbRow | undefined;
  if (!row) return null;
  const updated = mapUserRow(row);
  appendAudit(
    updated,
    'SECURITY_2FA_UPDATE',
    updated.email,
    `${enabled ? 'Enabled' : 'Disabled'} Two-Factor Authentication`,
    null,
    'info',
    ipAddress,
  );
  return updated;
}

/* --- State & Telemetry --- */
export function getAppState(currentUser: UserAccount): AppStatePayload {
  const servers = (db.prepare('SELECT * FROM servers ORDER BY sort_order ASC, id ASC').all() as DbRow[])
    .map(mapServerRow)
    .map(getLiveServerOverlay);

  const websites = (db.prepare('SELECT * FROM websites ORDER BY id DESC').all() as DbRow[]).map(
    mapWebsiteRow,
  );
  const phpVersions = (db.prepare('SELECT * FROM php_versions ORDER BY version DESC').all() as DbRow[]).map(
    mapPhpVersionRow,
  );
  const runtimeProcesses = (
    db.prepare('SELECT * FROM runtime_processes ORDER BY id ASC').all() as DbRow[]
  ).map(mapRuntimeProcessRow);
  const databases = (db.prepare('SELECT * FROM databases ORDER BY id DESC').all() as DbRow[]).map(
    mapDatabaseRow,
  );
  const databaseUsers = (
    db.prepare('SELECT * FROM database_users ORDER BY id DESC').all() as DbRow[]
  ).map(mapDatabaseUserRow);
  const firewallRules = (
    db.prepare('SELECT * FROM firewall_rules ORDER BY id ASC').all() as DbRow[]
  ).map(mapFirewallRuleRow);

  const firewallEnabled: Record<string, boolean> = {};
  const fwRows = db.prepare('SELECT server_id, enabled FROM firewall_states').all() as {
    server_id: number;
    enabled: number;
  }[];
  for (const fw of fwRows) {
    firewallEnabled[String(fw.server_id)] = Boolean(fw.enabled);
  }

  const fail2banJails = (
    db.prepare('SELECT * FROM fail2ban_jails ORDER BY id ASC').all() as DbRow[]
  ).map(mapFail2banRow);
  const sslCertificates = (
    db.prepare('SELECT * FROM ssl_certificates ORDER BY id DESC').all() as DbRow[]
  ).map(mapSslCertRow);
  const deployments = (
    db.prepare('SELECT * FROM deployments ORDER BY id DESC').all() as DbRow[]
  ).map(mapDeploymentRow);
  const services = (db.prepare('SELECT * FROM services ORDER BY id ASC').all() as DbRow[]).map(
    mapServiceRow,
  );
  const cronJobs = (db.prepare('SELECT * FROM cron_jobs ORDER BY id DESC').all() as DbRow[]).map(
    mapCronJobRow,
  );
  const backups = (db.prepare('SELECT * FROM backups ORDER BY id DESC').all() as DbRow[]).map(
    mapBackupRow,
  );
  const alerts = (db.prepare('SELECT * FROM alerts ORDER BY id DESC').all() as DbRow[]).map(
    mapAlertRow,
  );
  const alertThresholds = mapThresholdsRow(
    db.prepare('SELECT * FROM alert_thresholds WHERE id = 1').get() as DbRow | undefined,
  );
  const users = (db.prepare('SELECT * FROM users ORDER BY id ASC').all() as DbRow[]).map(
    mapUserRow,
  );
  const apiTokens = (db.prepare('SELECT * FROM api_tokens ORDER BY id DESC').all() as DbRow[]).map(
    mapApiTokenRow,
  );
  const auditLogs = (
    db.prepare('SELECT * FROM audit_logs ORDER BY created_at DESC, id DESC LIMIT 200').all() as DbRow[]
  ).map(mapAuditLogRow);

  return {
    currentUser,
    servers,
    websites,
    phpVersions,
    runtimeProcesses,
    databases,
    databaseUsers,
    firewallRules,
    firewallEnabled,
    fail2banJails,
    sslCertificates,
    deployments,
    services,
    cronJobs,
    backups,
    alerts,
    alertThresholds,
    users,
    apiTokens,
    auditLogs,
  };
}

export function getTelemetry(
  serverId: string,
  range: TimeRange,
): { server: ServerNode; series: MetricSample[] } {
  const numericServerId = resolveServerId(serverId);
  const row =
    (db.prepare('SELECT * FROM servers WHERE id = ?').get(numericServerId) as DbRow | undefined) ??
    (db.prepare('SELECT * FROM servers ORDER BY sort_order ASC, id ASC LIMIT 1').get() as DbRow);
  const liveServer = getLiveServerOverlay(mapServerRow(row));
  return {
    server: liveServer,
    series: generateTimeSeries(liveServer, range),
  };
}

/* --- Servers --- */
export function addServer(
  actor: UserAccount,
  payload: {
    name: string;
    hostname: string;
    ipAddress: string;
    os: string;
    region: string;
    group: string;
    tags: string;
  },
  ipAddress: string,
): { server?: ServerNode; error?: string } {
  if (!payload.name?.trim() || !payload.hostname?.trim()) {
    return { error: 'Server name and hostname are required.' };
  }
  const ipCheck = validateIpAddress(String(payload.ipAddress ?? ''));
  if (!ipCheck.valid) {
    return { error: ipCheck.error };
  }

  const enrollmentToken = `nxp_enroll_${crypto.randomBytes(8).toString('hex')}`;
  const cleanIp = payload.ipAddress.trim();
  const newServer: ServerNode = {
    id: '0',
    name: payload.name.trim(),
    hostname: payload.hostname.trim(),
    ipAddress: cleanIp,
    publicIp: cleanIp,
    os: payload.os || 'Ubuntu 24.04.1 LTS',
    kernelVersion: '6.8.0-48-generic',
    architecture: 'x86_64',
    cpuModel: 'AMD EPYC Virtual Core',
    cpuCores: 4,
    ramTotalGb: 16,
    ramUsedGb: 2.1,
    swapTotalGb: 2,
    swapUsedGb: 0,
    diskTotalGb: 160,
    diskUsedGb: 24,
    cpuUsage: 11.4,
    loadAverage: [0.32, 0.28, 0.21],
    networkInMbps: 14.2,
    networkOutMbps: 19.6,
    uptimeSeconds: 180,
    processCount: 94,
    status: 'enrolling',
    agentStatus: 'pending',
    agentVersion: '1.6.0',
    enrollmentToken,
    group: payload.group || 'General Pool',
    tags: String(payload.tags || 'vps')
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean),
    region: payload.region || 'Frankfurt (eu-central-1)',
    lastSeenAt: new Date().toISOString(),
    partitions: [
      {
        mountPoint: '/',
        filesystem: 'ext4',
        usedGb: 24,
        totalGb: 160,
        ioReadMbps: 4.1,
        ioWriteMbps: 2.3,
      },
    ],
    interfaces: [
      {
        name: 'eth0',
        ipv4: cleanIp,
        rxMbps: 14.2,
        txMbps: 19.6,
        packetsPerSec: 1200,
      },
    ],
  };

  db.exec('BEGIN IMMEDIATE;');
  try {
    const maxOrderRow = db.prepare('SELECT COALESCE(MAX(sort_order), 0) AS m FROM servers').get() as {
      m: number;
    };
    const insertRes = db.prepare(`
      INSERT INTO servers (
        name, hostname, ip_address, public_ip, os, kernel_version, architecture,
        cpu_model, cpu_cores, ram_total_gb, ram_used_gb, swap_total_gb, swap_used_gb,
        disk_total_gb, disk_used_gb, cpu_usage, load_avg_1, load_avg_5, load_avg_15,
        network_in_mbps, network_out_mbps, uptime_seconds, process_count, temperature_celsius,
        status, agent_status, agent_version, enrollment_token, server_group, tags_json,
        region, last_seen_at, is_live_host, partitions_json, interfaces_json, sort_order
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
    `).run(
      newServer.name,
      newServer.hostname,
      newServer.ipAddress,
      newServer.publicIp,
      newServer.os,
      newServer.kernelVersion,
      newServer.architecture,
      newServer.cpuModel,
      newServer.cpuCores,
      newServer.ramTotalGb,
      newServer.ramUsedGb,
      newServer.swapTotalGb,
      newServer.swapUsedGb,
      newServer.diskTotalGb,
      newServer.diskUsedGb,
      newServer.cpuUsage,
      newServer.loadAverage[0],
      newServer.loadAverage[1],
      newServer.loadAverage[2],
      newServer.networkInMbps,
      newServer.networkOutMbps,
      newServer.uptimeSeconds,
      newServer.processCount,
      newServer.status,
      newServer.agentStatus,
      newServer.agentVersion,
      newServer.enrollmentToken ?? null,
      newServer.group,
      JSON.stringify(newServer.tags),
      newServer.region,
      newServer.lastSeenAt,
      JSON.stringify(newServer.partitions),
      JSON.stringify(newServer.interfaces),
      maxOrderRow.m + 1,
    );

    const numericServerId = Number(insertRes.lastInsertRowid);
    newServer.id = String(numericServerId);

    db.prepare('INSERT INTO firewall_states (server_id, enabled) VALUES (?, 1)').run(numericServerId);
    db.prepare(`
      INSERT INTO firewall_rules (server_id, port, protocol, action, source_ip, comment, protected)
      VALUES (?, '22', 'TCP', 'ALLOW', '0.0.0.0/0', 'Default SSH access', 1)
    `).run(numericServerId);

    appendAudit(
      actor,
      'SERVER_REGISTER',
      newServer.name,
      `Registered VPS ${newServer.ipAddress} with pending agent enrollment`,
      numericServerId,
      'info',
      ipAddress,
    );
    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }

  return { server: newServer };
}

export function enrollServer(actor: UserAccount, id: string, ipAddress: string): boolean {
  const numericId = parseNumericId(id);
  if (!numericId) return false;
  const row = db.prepare('SELECT * FROM servers WHERE id = ?').get(numericId) as DbRow | undefined;
  if (!row) return false;
  const srv = mapServerRow(row);
  db.prepare(
    "UPDATE servers SET agent_status = 'connected', status = 'online', last_seen_at = ? WHERE id = ?",
  ).run(new Date().toISOString(), numericId);
  appendAudit(
    actor,
    'AGENT_ENROLLED',
    srv.name,
    `mTLS agent handshake verified (v${srv.agentVersion})`,
    srv.id,
    'info',
    ipAddress,
  );
  return true;
}

export function healthCheckServer(actor: UserAccount, id: string, ipAddress: string): boolean {
  const numericId = parseNumericId(id);
  if (!numericId) return false;
  const row = db.prepare('SELECT * FROM servers WHERE id = ?').get(numericId) as DbRow | undefined;
  if (!row) return false;
  const srv = mapServerRow(row);
  const nextAgentStatus = srv.agentStatus === 'pending' ? 'connected' : srv.agentStatus;
  const nextStatus =
    nextAgentStatus === 'disconnected'
      ? 'offline'
      : srv.cpuUsage > 85
        ? 'warning'
        : 'online';
  db.prepare('UPDATE servers SET agent_status = ?, status = ?, last_seen_at = ? WHERE id = ?').run(
    nextAgentStatus,
    nextStatus,
    new Date().toISOString(),
    numericId,
  );
  appendAudit(
    actor,
    'SERVER_HEALTH_CHECK',
    srv.name,
    `Health probe completed: status ${nextStatus}`,
    srv.id,
    'info',
    ipAddress,
  );
  return true;
}

export function toggleServerConnection(actor: UserAccount, id: string, ipAddress: string): boolean {
  const numericId = parseNumericId(id);
  if (!numericId) return false;
  const row = db.prepare('SELECT * FROM servers WHERE id = ?').get(numericId) as DbRow | undefined;
  if (!row) return false;
  const srv = mapServerRow(row);
  if (srv.agentStatus === 'connected') {
    db.prepare("UPDATE servers SET agent_status = 'disconnected', status = 'offline' WHERE id = ?").run(numericId);
    appendAudit(
      actor,
      'SERVER_DISCONNECT',
      srv.name,
      'Agent connection suspended by administrator',
      srv.id,
      'warning',
      ipAddress,
    );
  } else {
    db.prepare(
      "UPDATE servers SET agent_status = 'connected', status = 'online', last_seen_at = ? WHERE id = ?",
    ).run(new Date().toISOString(), numericId);
    appendAudit(
      actor,
      'SERVER_CONNECT',
      srv.name,
      'Agent reconnected and telemetry stream resumed',
      srv.id,
      'info',
      ipAddress,
    );
  }
  return true;
}

export function removeServer(actor: UserAccount, id: string, ipAddress: string): boolean {
  const numericId = parseNumericId(id);
  if (!numericId) return false;
  const row = db.prepare('SELECT * FROM servers WHERE id = ?').get(numericId) as DbRow | undefined;
  if (!row) return false;
  const removed = mapServerRow(row);
  db.prepare('DELETE FROM servers WHERE id = ?').run(numericId);
  appendAudit(
    actor,
    'SERVER_REMOVE',
    removed.name,
    `Removed server ${removed.ipAddress} from control plane`,
    null,
    'high-risk',
    ipAddress,
  );
  return true;
}

/* --- Alerts & Services --- */
export function ackAlert(actor: UserAccount, id: string, ipAddress: string): boolean {
  const numericId = parseNumericId(id);
  if (!numericId) return false;
  const row = db.prepare('SELECT * FROM alerts WHERE id = ?').get(numericId) as DbRow | undefined;
  if (!row) return false;
  const alert = mapAlertRow(row);
  db.prepare('UPDATE alerts SET acknowledged = 1 WHERE id = ?').run(numericId);
  appendAudit(
    actor,
    'ALERT_ACK',
    alert.title,
    `Acknowledged alert on ${alert.serverName}`,
    alert.serverId,
    'info',
    ipAddress,
  );
  return true;
}

export function serviceAction(
  actor: UserAccount,
  name: string,
  serverId: string,
  action: 'start' | 'stop' | 'restart' | 'reload' | 'toggle-boot',
  ipAddress: string,
): SystemService | null {
  const numericServerId = resolveServerId(serverId);
  const row =
    (db
      .prepare('SELECT * FROM services WHERE name = ? AND server_id = ? LIMIT 1')
      .get(name, numericServerId) as DbRow | undefined) ??
    (db.prepare('SELECT * FROM services WHERE name = ? LIMIT 1').get(name) as DbRow | undefined);
  if (!row) return null;

  const svc = mapServiceRow(row);
  if (action === 'toggle-boot') {
    svc.enabledOnBoot = !svc.enabledOnBoot;
    db.prepare('UPDATE services SET enabled_on_boot = ? WHERE server_id = ? AND name = ?').run(
      svc.enabledOnBoot ? 1 : 0,
      Number(svc.serverId),
      svc.name,
    );
    appendAudit(
      actor,
      'SERVICE_BOOT_POLICY',
      `${svc.name}.service`,
      `${svc.enabledOnBoot ? 'Enabled' : 'Disabled'} on boot`,
      svc.serverId,
      'info',
      ipAddress,
    );
    return svc;
  }

  if (action === 'stop') {
    svc.status = 'inactive';
    svc.cpuPercent = 0;
    svc.uptime = 'Stopped';
  } else {
    svc.status = 'active';
    svc.uptime = action === 'reload' ? svc.uptime : '0d 0h';
    svc.cpuPercent = svc.cpuPercent || 1.4;
  }

  svc.recentLogs = [
    `${new Date().toISOString()} ${svc.name}: systemd unit ${action} completed.`,
    ...svc.recentLogs,
  ].slice(0, 50);

  db.prepare(
    'UPDATE services SET status = ?, cpu_percent = ?, uptime = ?, recent_logs_json = ? WHERE server_id = ? AND name = ?',
  ).run(
    svc.status,
    svc.cpuPercent,
    svc.uptime,
    JSON.stringify(svc.recentLogs),
    Number(svc.serverId),
    svc.name,
  );

  appendAudit(
    actor,
    'SERVICE_CONTROL',
    `${svc.name}.service`,
    `Executed systemctl ${action}`,
    svc.serverId,
    svc.name === 'ssh' && action === 'stop' ? 'high-risk' : 'info',
    ipAddress,
  );
  return svc;
}

/* --- Websites --- */
export function createWebsite(
  actor: UserAccount,
  payload: {
    serverId: string;
    domainInput?: string;
    domain?: string;
    aliases?: string;
    documentRoot: string;
    description: string;
    webServer: WebServerEngine;
    language?: WebsiteLanguage;
    runtimeVersion?: string;
    appPort?: number | null;
    startCommand?: string | null;
    phpVersion: string;
    sitePreset:
      | 'Standard Web'
      | 'Laravel / Symfony'
      | 'WordPress'
      | 'SPA (React / Vue)'
      | 'Express / Fastify'
      | 'Next.js SSR'
      | 'Go Gin / Fiber'
      | 'Go Standard HTTP'
      | 'Reverse Proxy';
    proxyTarget?: string;
    sslEnabled: boolean;
    forceHttps: boolean;
    enableLogs: boolean;
    ftp: { create: boolean; username?: string; password?: string };
    database: {
      engine: 'Not create' | 'MySQL' | 'MariaDB' | 'PostgreSQL';
      name?: string;
      username?: string;
      password?: string;
      charset?: string;
    };
  },
  ipAddress: string,
): { website?: Website; error?: string } {
  let cleanDomain = '';
  let cleanAliases: string[] = [];
  let ports: number[] = [80];
  let pathSlug = '';

  if (typeof payload.domainInput === 'string') {
    const parsed = parseWebsiteDomainLines(payload.domainInput);
    if (!parsed.valid) return { error: parsed.error };
    cleanDomain = parsed.primaryDomain;
    cleanAliases = parsed.aliases;
    ports = parsed.ports;
    pathSlug = parsed.pathSlug;
  } else {
    const domainCheck = validateDomainName(String(payload.domain ?? ''));
    if (!domainCheck.valid) return { error: domainCheck.error };
    cleanDomain = String(payload.domain).trim().toLowerCase();
    const aliasCheck = parseWebsiteAliases(String(payload.aliases ?? ''), cleanDomain);
    if (!aliasCheck.valid) return { error: aliasCheck.error };
    cleanAliases = aliasCheck.aliases;
    pathSlug = cleanDomain.replace(/^\*\./, '');
  }

  const rawRoot = String(payload.documentRoot ?? '').trim();
  const candidateRoot =
    !rawRoot || rawRoot === '/www/wwwroot'
      ? `/www/wwwroot/${pathSlug}`
      : rawRoot.replace(/\/+$/, '');
  const rootCheck = validateFilePath('/', candidateRoot);
  if (!rootCheck.valid) {
    return { error: rootCheck.error };
  }
  const root = rootCheck.normalizedPath;

  const cleanDescription = String(payload.description ?? '').trim();
  const engine: WebServerEngine = payload.webServer || 'Nginx';

  const lang: WebsiteLanguage =
    payload.language === 'php' || payload.language === 'nodejs' || payload.language === 'go'
      ? payload.language
      : String(payload.phpVersion ?? '').toLowerCase().includes('go')
        ? 'go'
        : String(payload.phpVersion ?? '').startsWith('None')
          ? 'nodejs'
          : 'php';

  let runtimeVersion = '';
  let php = '';
  let preset = payload.sitePreset;
  let appPort: number | null = null;
  let startCommand: string | null = null;
  let cleanProxyTarget = '';

  if (lang === 'nodejs' || lang === 'go') {
    const defaultVer = lang === 'nodejs' ? '22 LTS' : '1.24';
    const defaultPort = lang === 'nodejs' ? 3001 : 8080;
    const defaultCmd = lang === 'nodejs' ? 'npm start' : './main';
    const defaultPreset = lang === 'nodejs' ? 'Express / Fastify' : 'Go Gin / Fiber';

    runtimeVersion = String(payload.runtimeVersion || defaultVer).trim();
    php = lang === 'nodejs' ? 'None (Node.js Proxy)' : 'None (Go Proxy)';
    preset = preset || defaultPreset;

    const rawPort =
      payload.appPort !== undefined && payload.appPort !== null
        ? Number(payload.appPort)
        : defaultPort;
    if (!Number.isInteger(rawPort) || rawPort < 1 || rawPort > 65535) {
      return { error: 'Application listen port must be an integer between 1 and 65535.' };
    }
    appPort = rawPort;
    startCommand = String(payload.startCommand ?? '').trim() || defaultCmd;
    cleanProxyTarget = String(payload.proxyTarget || `http://127.0.0.1:${appPort}`).trim();
    if (!/^https?:\/\/.+/.test(cleanProxyTarget)) {
      return { error: 'Upstream proxy URL must start with http:// or https://.' };
    }
  } else {
    runtimeVersion = String(payload.runtimeVersion || payload.phpVersion || '8.4').trim();
    php = runtimeVersion;
    preset = preset || 'Standard Web';
    if (preset === 'Reverse Proxy') {
      cleanProxyTarget = String(payload.proxyTarget || 'http://127.0.0.1:3001').trim();
      if (!/^https?:\/\/.+/.test(cleanProxyTarget)) {
        return { error: 'Upstream proxy URL must start with http:// or https://.' };
      }
    }
  }

  const ssl = Boolean(payload.sslEnabled);
  const resolvedServerId = resolveServerId(payload.serverId);
  const serverRow = db.prepare('SELECT * FROM servers WHERE id = ?').get(resolvedServerId) as DbRow;
  const srv = mapServerRow(serverRow);

  let createdDbName: string | null = null;
  let dbInstanceToCreate: DatabaseInstance | null = null;
  let dbUserToCreate: { user: DatabaseUser; passwordHash: string } | null = null;

  if (payload.database && payload.database.engine && payload.database.engine !== 'Not create') {
    const dbEngine = payload.database.engine;
    const dbName = String(payload.database.name || sanitizeIdentifierFromDomain(pathSlug)).trim();
    const dbUser = String(payload.database.username || dbName).trim();
    const dbPassword = String(payload.database.password ?? '');
    if (!/^[a-zA-Z][a-zA-Z0-9_]{1,48}$/.test(dbName)) {
      return {
        error: 'Database name must start with a letter and use letters, numbers, or underscores only.',
      };
    }
    if (dbPassword.length < 8) {
      return { error: 'Database password must be at least 8 characters.' };
    }
    dbInstanceToCreate = {
      id: '0',
      serverId: srv.id,
      name: dbName,
      engine: dbEngine,
      version: dbEngine === 'PostgreSQL' ? '16.4' : dbEngine === 'MariaDB' ? '11.4.3' : '8.0.40',
      sizeMb: 12,
      tablesCount: 0,
      charset: String(payload.database.charset || (dbEngine === 'PostgreSQL' ? 'UTF8' : 'utf8mb4')),
      port: dbEngine === 'PostgreSQL' ? 5432 : 3306,
      host: srv.ipAddress,
      status: 'running',
      lastBackupAt: null,
    };
    dbUserToCreate = {
      user: {
        id: '0',
        serverId: srv.id,
        username: dbUser,
        engine: dbEngine,
        hostScope: '127.0.0.1',
        privileges: ['ALL PRIVILEGES'],
        databases: [dbName],
      },
      passwordHash: hashSecret(dbPassword),
    };
    createdDbName = `${dbEngine}: ${dbName}`;
  }

  let createdFtp: { username: string; path: string } | null = null;
  if (payload.ftp && payload.ftp.create) {
    const ftpUser = String(payload.ftp.username || sanitizeIdentifierFromDomain(pathSlug)).trim();
    const ftpPass = String(payload.ftp.password ?? '');
    if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(ftpUser)) {
      return {
        error: 'FTP username must be 3-32 characters (letters, numbers, underscore, dot, hyphen).',
      };
    }
    if (ftpPass.length < 6) {
      return { error: 'FTP password must be at least 6 characters.' };
    }
    createdFtp = { username: ftpUser, path: root };
  }

  const site: Website = {
    id: '0',
    serverId: srv.id,
    domain: cleanDomain,
    aliases: cleanAliases,
    ports,
    documentRoot: root,
    description: cleanDescription || undefined,
    webServer: engine,
    language: lang,
    runtimeVersion,
    appPort,
    startCommand,
    phpVersion: php,
    sitePreset: preset,
    proxyTarget: cleanProxyTarget || undefined,
    sslEnabled: ssl,
    sslExpiryDays: ssl ? 90 : null,
    ftpAccount: createdFtp,
    databaseName: createdDbName,
    status: 'active',
    requestsPerMin: 0,
    bandwidthMbToday: 0,
    vhostConfig: generateNginxVhostConfig({
      domain: cleanDomain,
      aliases: cleanAliases,
      ports,
      documentRoot: root,
      language: lang,
      phpVersion: php,
      sslEnabled: ssl,
      forceHttps: payload.forceHttps !== false,
      enableLogs: payload.enableLogs !== false,
      sitePreset: preset,
      proxyTarget: cleanProxyTarget || undefined,
    }),
    redirects: [],
    accessLogs: [
      `127.0.0.1 - - [${new Date().toUTCString()}] "GET / HTTP/2.0" 200 1024 "-" "NEXUS-HealthCheck/1.6"`,
    ],
    errorLogs: [],
    createdAt: new Date().toISOString().slice(0, 10),
  };

  db.exec('BEGIN IMMEDIATE;');
  try {
    if (dbInstanceToCreate) {
      db.prepare(`
        INSERT INTO databases (server_id, name, engine, version, size_mb, tables_count, charset, port, host, status, last_backup_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        resolvedServerId,
        dbInstanceToCreate.name,
        dbInstanceToCreate.engine,
        dbInstanceToCreate.version,
        dbInstanceToCreate.sizeMb,
        dbInstanceToCreate.tablesCount,
        dbInstanceToCreate.charset,
        dbInstanceToCreate.port,
        dbInstanceToCreate.host,
        dbInstanceToCreate.status,
        dbInstanceToCreate.lastBackupAt,
      );
    }
    if (dbUserToCreate) {
      db.prepare(`
        INSERT INTO database_users (server_id, username, engine, host_scope, password_hash, privileges_json, databases_json)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `).run(
        resolvedServerId,
        dbUserToCreate.user.username,
        dbUserToCreate.user.engine,
        dbUserToCreate.user.hostScope,
        dbUserToCreate.passwordHash,
        JSON.stringify(dbUserToCreate.user.privileges),
        JSON.stringify(dbUserToCreate.user.databases),
      );
    }

    const insertSiteRes = db.prepare(`
      INSERT INTO websites (
        server_id, domain, aliases_json, ports_json, document_root, description,
        web_server, language, runtime_version, app_port, start_command, php_version,
        site_preset, proxy_target, ssl_enabled, ssl_expiry_days, ftp_account_json,
        database_name, status, requests_per_min, bandwidth_mb_today, vhost_config,
        redirects_json, access_logs_json, error_logs_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      resolvedServerId,
      site.domain,
      JSON.stringify(site.aliases),
      JSON.stringify(site.ports ?? [80]),
      site.documentRoot,
      site.description ?? null,
      site.webServer,
      site.language,
      site.runtimeVersion ?? null,
      site.appPort ?? null,
      site.startCommand ?? null,
      site.phpVersion,
      site.sitePreset ?? null,
      site.proxyTarget ?? null,
      site.sslEnabled ? 1 : 0,
      site.sslExpiryDays,
      site.ftpAccount ? JSON.stringify(site.ftpAccount) : null,
      site.databaseName ?? null,
      site.status,
      site.requestsPerMin,
      site.bandwidthMbToday,
      site.vhostConfig,
      JSON.stringify(site.redirects),
      JSON.stringify(site.accessLogs),
      JSON.stringify(site.errorLogs),
      site.createdAt,
    );
    site.id = String(insertSiteRes.lastInsertRowid);

    const scaffoldRoot = getWebsiteProjectRoot(root);
    ensureDirectoryScaffoldDb(scaffoldRoot);
    ensureDirectoryScaffoldDb(root);

    const existingCount = db
      .prepare('SELECT COUNT(*) AS count FROM files WHERE parent_dir = ?')
      .get(root) as { count: number };
    if (existingCount.count === 0) {
      const insertStarterFile = db.prepare(`
        INSERT OR IGNORE INTO files (path, parent_dir, name, type, size_bytes, permissions, owner, modified_at, content, original_dir)
        VALUES (?, ?, ?, 'file', ?, '0644', 'www-data:www-data', ?, ?, NULL)
      `);
      const nowStamp = formatNowTimestamp();

      if (lang === 'nodejs') {
        const portVal = appPort ?? 3001;
        const pkgContent = JSON.stringify(
          {
            name: sanitizeIdentifierFromDomain(pathSlug),
            version: '1.0.0',
            private: true,
            scripts: {
              start: startCommand || 'node server.js',
            },
          },
          null,
          2,
        );
        const serverJsContent = `import http from 'node:http';\n\nconst port = Number(process.env.PORT || ${portVal});\nconst server = http.createServer((_req, res) => {\n  res.writeHead(200, { 'Content-Type': 'application/json' });\n  res.end(JSON.stringify({ service: '${cleanDomain}', runtime: 'Node.js ${runtimeVersion}', status: 'ok' }));\n});\n\nserver.listen(port, '127.0.0.1', () => {\n  console.log('${cleanDomain} listening on :' + port);\n});\n`;
        insertStarterFile.run(
          joinPosixPath(root, 'package.json'),
          root,
          'package.json',
          byteLength(pkgContent),
          nowStamp,
          pkgContent,
        );
        insertStarterFile.run(
          joinPosixPath(root, 'server.js'),
          root,
          'server.js',
          byteLength(serverJsContent),
          nowStamp,
          serverJsContent,
        );
      } else if (lang === 'go') {
        const portVal = appPort ?? 8080;
        const goVerClean = runtimeVersion.replace(/[^0-9.]/g, '') || '1.24';
        const goModContent = `module ${cleanDomain}\n\ngo ${goVerClean}\n`;
        const mainGoContent = `package main\n\nimport (\n\t"fmt"\n\t"log"\n\t"net/http"\n)\n\nfunc main() {\n\thttp.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {\n\t\tfmt.Fprintf(w, "${cleanDomain} running on Go ${goVerClean}\\n")\n\t})\n\tlog.Fatal(http.ListenAndServe("127.0.0.1:${portVal}", nil))\n}\n`;
        insertStarterFile.run(
          joinPosixPath(root, 'go.mod'),
          root,
          'go.mod',
          byteLength(goModContent),
          nowStamp,
          goModContent,
        );
        insertStarterFile.run(
          joinPosixPath(root, 'main.go'),
          root,
          'main.go',
          byteLength(mainGoContent),
          nowStamp,
          mainGoContent,
        );
      } else {
        const entryFileName = php.startsWith('Static') ? 'index.html' : 'index.php';
        const starterContent =
          entryFileName === 'index.php'
            ? `<?php\necho "Welcome to ${cleanDomain}";\n`
            : `<!doctype html>\n<html>\n  <head><title>${cleanDomain}</title></head>\n  <body><h1>${cleanDomain} is live</h1></body>\n</html>\n`;
        insertStarterFile.run(
          joinPosixPath(root, entryFileName),
          root,
          entryFileName,
          byteLength(starterContent),
          nowStamp,
          starterContent,
        );
      }
    }

    if (ssl) {
      db.prepare(`
        INSERT INTO ssl_certificates (server_id, domain, issuer, valid_from, valid_until, days_remaining, auto_renew, status, key_type)
        VALUES (?, ?, ?, ?, ?, 90, 1, 'valid', 'ECDSA P-256')
      `).run(
        resolvedServerId,
        cleanDomain,
        "Let's Encrypt E6",
        new Date().toISOString().slice(0, 10),
        new Date(Date.now() + 90 * 86400_000).toISOString().slice(0, 10),
      );
    }

    const runtimeLabel =
      lang === 'nodejs'
        ? `Node.js ${runtimeVersion} (:${appPort})`
        : lang === 'go'
          ? `Go ${runtimeVersion} (:${appPort})`
          : `PHP ${runtimeVersion}`;

    appendAudit(
      actor,
      'WEBSITE_CREATE',
      cleanDomain,
      `Provisioned ${engine} vhost at ${root} (${runtimeLabel}${createdDbName ? `, db: ${createdDbName}` : ''}${createdFtp ? `, ftp: ${createdFtp.username}` : ''})`,
      resolvedServerId,
      'info',
      ipAddress,
    );
    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }

  return { website: site };
}

export function updateWebsite(
  actor: UserAccount,
  id: string,
  patch: {
    vhostConfig?: string;
    language?: WebsiteLanguage;
    runtimeVersion?: string;
    appPort?: number | null;
    startCommand?: string | null;
    phpVersion?: string;
    status?: 'active' | 'suspended';
    redirect?: { sourcePath: string; targetUrl: string; statusCode: 301 | 302 };
  },
  ipAddress: string,
): { error?: string } {
  const numericId = parseNumericId(id);
  if (!numericId) return { error: 'Website not found.' };
  const row = db.prepare('SELECT * FROM websites WHERE id = ?').get(numericId) as DbRow | undefined;
  if (!row) return { error: 'Website not found.' };
  const site = mapWebsiteRow(row);

  if (typeof patch.vhostConfig === 'string') {
    const check = validateNginxConfigSyntax(patch.vhostConfig);
    if (!check.valid) return { error: check.errors[0] };
    site.vhostConfig = patch.vhostConfig;
  }
  if (patch.language === 'php' || patch.language === 'nodejs' || patch.language === 'go') {
    site.language = patch.language;
  }
  if (typeof patch.runtimeVersion === 'string') {
    site.runtimeVersion = patch.runtimeVersion;
  }
  if (patch.appPort !== undefined) {
    site.appPort = patch.appPort;
  }
  if (patch.startCommand !== undefined) {
    site.startCommand = patch.startCommand;
  }
  if (typeof patch.phpVersion === 'string') {
    site.phpVersion = patch.phpVersion;
  }
  if (typeof patch.status === 'string') {
    site.status = patch.status === 'suspended' ? 'suspended' : 'active';
  }
  if (patch.redirect) {
    site.redirects.push({
      id: `red-${Date.now()}`,
      sourcePath: String(patch.redirect.sourcePath || '/old'),
      targetUrl: String(patch.redirect.targetUrl || '/new'),
      statusCode: patch.redirect.statusCode === 302 ? 302 : 301,
    });
  }

  db.prepare(
    `UPDATE websites
     SET vhost_config = ?, language = ?, runtime_version = ?, app_port = ?, start_command = ?, php_version = ?, status = ?, redirects_json = ?
     WHERE id = ?`,
  ).run(
    site.vhostConfig,
    site.language,
    site.runtimeVersion ?? null,
    site.appPort ?? null,
    site.startCommand ?? null,
    site.phpVersion,
    site.status,
    JSON.stringify(site.redirects),
    numericId,
  );

  appendAudit(
    actor,
    'WEBSITE_UPDATE',
    site.domain,
    `Updated configuration / status (${site.status})`,
    site.serverId,
    'info',
    ipAddress,
  );
  return {};
}

export function deleteWebsite(actor: UserAccount, id: string, ipAddress: string): boolean {
  const numericId = parseNumericId(id);
  if (!numericId) return false;
  const row = db.prepare('SELECT * FROM websites WHERE id = ?').get(numericId) as DbRow | undefined;
  if (!row) return false;
  const removed = mapWebsiteRow(row);
  db.prepare('DELETE FROM websites WHERE id = ?').run(numericId);
  appendAudit(
    actor,
    'WEBSITE_DELETE',
    removed.domain,
    'Deleted virtual host and document root reference',
    removed.serverId,
    'high-risk',
    ipAddress,
  );
  return true;
}

/* --- PHP Manager & Processes --- */
export function phpAction(
  actor: UserAccount,
  payload: {
    version: string;
    action?: 'install' | 'remove' | 'toggle-fpm' | 'reload-fpm';
    extensionName?: string;
    phpIniSnippet?: string;
    setDefault?: boolean;
    fpmSettings?: {
      memoryLimit?: string;
      maxExecutionTime?: number;
      uploadMaxFilesize?: string;
      pmMode?: 'dynamic' | 'ondemand' | 'static';
      pmMaxChildren?: number;
    };
  },
  ipAddress: string,
): { phpVersions?: PhpVersionEntry[]; error?: string } {
  const row =
    (db
      .prepare('SELECT * FROM php_versions WHERE version = ?')
      .get(payload.version || '8.4') as DbRow | undefined) ??
    (db.prepare('SELECT * FROM php_versions LIMIT 1').get() as DbRow | undefined);
  if (!row) return { error: 'PHP runtime not found.' };

  const php = mapPhpVersionRow(row);

  if (payload.action === 'install') {
    php.installed = true;
    php.fpmStatus = 'running';
    db.prepare("UPDATE php_versions SET installed = 1, fpm_status = 'running' WHERE version = ?").run(
      php.version,
    );
    appendAudit(
      actor,
      'PHP_INSTALL',
      `PHP ${php.version}`,
      `Installed PHP ${php.version} and PHP-FPM service`,
      null,
      'info',
      ipAddress,
    );
  } else if (payload.action === 'remove') {
    if (php.isDefault) {
      return { error: 'Cannot remove the active default PHP version.' };
    }
    db.prepare("UPDATE php_versions SET installed = 0, fpm_status = 'stopped' WHERE version = ?").run(
      php.version,
    );
    appendAudit(
      actor,
      'PHP_REMOVE',
      `PHP ${php.version}`,
      `Removed PHP ${php.version} packages`,
      null,
      'warning',
      ipAddress,
    );
  } else if (payload.action === 'toggle-fpm') {
    php.fpmStatus = php.fpmStatus === 'running' ? 'stopped' : 'running';
    db.prepare('UPDATE php_versions SET fpm_status = ? WHERE version = ?').run(
      php.fpmStatus,
      php.version,
    );
    appendAudit(
      actor,
      'PHP_FPM_TOGGLE',
      `php${php.version}-fpm`,
      `Changed PHP-FPM status to ${php.fpmStatus}`,
      null,
      'info',
      ipAddress,
    );
  } else if (payload.action === 'reload-fpm') {
    db.prepare("UPDATE php_versions SET fpm_status = 'running' WHERE version = ?").run(php.version);
    appendAudit(
      actor,
      'PHP_FPM_RELOAD',
      `php${php.version}-fpm`,
      `Gracefully reloaded PHP ${php.version}-FPM master pool`,
      null,
      'info',
      ipAddress,
    );
  } else if (payload.extensionName) {
    const ext = php.extensions.find((e) => e.name === payload.extensionName);
    if (!ext) return { error: `Extension "${payload.extensionName}" not found.` };
    ext.enabled = !ext.enabled;
    db.prepare('UPDATE php_versions SET extensions_json = ? WHERE version = ?').run(
      JSON.stringify(php.extensions),
      php.version,
    );
    appendAudit(
      actor,
      'PHP_EXT_TOGGLE',
      `php${php.version}-${ext.name}`,
      `${ext.enabled ? 'Enabled' : 'Disabled'} PHP ${php.version} extension`,
      null,
      'info',
      ipAddress,
    );
  } else if (payload.fpmSettings && typeof payload.fpmSettings === 'object') {
    const { memoryLimit, maxExecutionTime, uploadMaxFilesize, pmMode, pmMaxChildren } =
      payload.fpmSettings;
    if (memoryLimit) php.memoryLimit = String(memoryLimit).trim();
    if (typeof maxExecutionTime === 'number' && maxExecutionTime > 0) {
      php.maxExecutionTime = Math.round(maxExecutionTime);
    }
    if (uploadMaxFilesize) php.uploadMaxFilesize = String(uploadMaxFilesize).trim();
    if (pmMode === 'dynamic' || pmMode === 'ondemand' || pmMode === 'static') {
      php.pmMode = pmMode;
    }
    if (typeof pmMaxChildren === 'number' && pmMaxChildren > 0) {
      php.pmMaxChildren = Math.round(pmMaxChildren);
    }
    db.prepare(`
      UPDATE php_versions
      SET memory_limit = ?, max_execution_time = ?, upload_max_filesize = ?, pm_mode = ?, pm_max_children = ?
      WHERE version = ?
    `).run(
      php.memoryLimit,
      php.maxExecutionTime,
      php.uploadMaxFilesize,
      php.pmMode,
      php.pmMaxChildren,
      php.version,
    );
    appendAudit(
      actor,
      'PHP_FPM_POOL_UPDATE',
      `php${php.version}-fpm`,
      `Updated pool limits (${php.memoryLimit}, ${php.maxExecutionTime}s, ${php.pmMode} x${php.pmMaxChildren})`,
      null,
      'info',
      ipAddress,
    );
  } else if (typeof payload.phpIniSnippet === 'string') {
    db.prepare('UPDATE php_versions SET php_ini_snippet = ? WHERE version = ?').run(
      payload.phpIniSnippet,
      php.version,
    );
    appendAudit(
      actor,
      'PHP_INI_UPDATE',
      `php${php.version}.ini`,
      'Updated php.ini directives and reloaded FPM',
      null,
      'info',
      ipAddress,
    );
  } else if (payload.setDefault) {
    db.exec('BEGIN IMMEDIATE;');
    try {
      db.prepare('UPDATE php_versions SET is_default = 0').run();
      db.prepare('UPDATE php_versions SET is_default = 1 WHERE version = ?').run(php.version);
      appendAudit(
        actor,
        'PHP_SET_DEFAULT',
        `PHP ${php.version}`,
        `Switched CLI & default FPM version to PHP ${php.version}`,
        null,
        'info',
        ipAddress,
      );
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }
  }

  const all = (db.prepare('SELECT * FROM php_versions ORDER BY version DESC').all() as DbRow[]).map(
    mapPhpVersionRow,
  );
  return { phpVersions: all };
}

export function runtimeProcessAction(
  actor: UserAccount,
  id: string,
  action: 'start' | 'stop' | 'restart',
  ipAddress: string,
): RuntimeProcess | null {
  const numericId = parseNumericId(id);
  if (!numericId) return null;
  const row = db.prepare('SELECT * FROM runtime_processes WHERE id = ?').get(numericId) as
    | DbRow
    | undefined;
  if (!row) return null;
  const proc = mapRuntimeProcessRow(row);
  proc.status = action === 'stop' ? 'stopped' : 'running';
  proc.cpuPercent = proc.status === 'stopped' ? 0 : Number((8 + Math.random() * 14).toFixed(1));
  db.prepare('UPDATE runtime_processes SET status = ?, cpu_percent = ? WHERE id = ?').run(
    proc.status,
    proc.cpuPercent,
    numericId,
  );
  appendAudit(
    actor,
    'RUNTIME_PROCESS_CONTROL',
    proc.name,
    `${action} executed on ${proc.runtime} process`,
    proc.serverId,
    'info',
    ipAddress,
  );
  return proc;
}

/* --- Databases --- */
export function createDatabase(
  actor: UserAccount,
  payload: {
    serverId: string;
    name: string;
    engine: 'MySQL' | 'MariaDB' | 'PostgreSQL';
    charset?: string;
    username: string;
    password: string;
  },
  ipAddress: string,
): { error?: string } {
  const cleanName = String(payload.name ?? '').trim();
  if (!/^[a-zA-Z][a-zA-Z0-9_]{1,48}$/.test(cleanName)) {
    return { error: 'Database name must use letters, numbers, and underscores only.' };
  }
  if (!payload.password || payload.password.length < 8) {
    return {
      error: 'Database user password must be at least 8 characters (stored hashed on server).',
    };
  }

  const resolvedServerId = resolveServerId(payload.serverId);
  const srvRow = db.prepare('SELECT * FROM servers WHERE id = ?').get(resolvedServerId) as DbRow;
  const srv = mapServerRow(srvRow);
  const dbEngine = payload.engine || 'PostgreSQL';
  const version = dbEngine === 'PostgreSQL' ? '16.4' : dbEngine === 'MariaDB' ? '11.4.3' : '8.0.40';
  const charset = String(payload.charset || (dbEngine === 'PostgreSQL' ? 'UTF8' : 'utf8mb4'));
  const port = dbEngine === 'PostgreSQL' ? 5432 : 3306;

  db.exec('BEGIN IMMEDIATE;');
  try {
    db.prepare(`
      INSERT INTO databases (server_id, name, engine, version, size_mb, tables_count, charset, port, host, status, last_backup_at)
      VALUES (?, ?, ?, ?, 12, 0, ?, ?, ?, 'running', NULL)
    `).run(resolvedServerId, cleanName, dbEngine, version, charset, port, srv.ipAddress);

    if (payload.username?.trim()) {
      db.prepare(`
        INSERT INTO database_users (server_id, username, engine, host_scope, password_hash, privileges_json, databases_json)
        VALUES (?, ?, ?, '10.12.0.0/16', ?, ?, ?)
      `).run(
        resolvedServerId,
        payload.username.trim(),
        dbEngine,
        hashSecret(payload.password),
        JSON.stringify(['ALL PRIVILEGES']),
        JSON.stringify([cleanName]),
      );
    }

    appendAudit(
      actor,
      'DATABASE_CREATE',
      cleanName,
      `Created ${dbEngine} database on ${srv.name} (credentials hashed)`,
      resolvedServerId,
      'info',
      ipAddress,
    );
    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }

  return {};
}

export function backupDatabase(actor: UserAccount, id: string, ipAddress: string): boolean {
  const numericId = parseNumericId(id);
  if (!numericId) return false;
  const row = db.prepare('SELECT * FROM databases WHERE id = ?').get(numericId) as DbRow | undefined;
  if (!row) return false;
  const dbInst = mapDatabaseRow(row);
  const nowIso = new Date().toISOString();
  const archiveName = `${dbInst.name}_${nowIso.slice(0, 10)}.sql.zst.enc`;
  const sizeGb = Number(Math.max(0.05, dbInst.sizeMb / 1024).toFixed(2));

  db.exec('BEGIN IMMEDIATE;');
  try {
    db.prepare('UPDATE databases SET last_backup_at = ? WHERE id = ?').run(nowIso, numericId);
    db.prepare(`
      INSERT INTO backups (server_id, name, backup_type, storage_location, size_gb, encrypted, checksum_verified, status, created_at)
      VALUES (?, ?, 'Database', 'S3-Compatible', ?, 1, 1, 'completed', ?)
    `).run(Number(dbInst.serverId), archiveName, sizeGb, nowIso);
    appendAudit(
      actor,
      'DATABASE_BACKUP',
      dbInst.name,
      `Created encrypted backup ${archiveName}`,
      dbInst.serverId,
      'info',
      ipAddress,
    );
    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }
  return true;
}

export function deleteDatabase(actor: UserAccount, id: string, ipAddress: string): boolean {
  const numericId = parseNumericId(id);
  if (!numericId) return false;
  const row = db.prepare('SELECT * FROM databases WHERE id = ?').get(numericId) as DbRow | undefined;
  if (!row) return false;
  const removed = mapDatabaseRow(row);
  db.prepare('DELETE FROM databases WHERE id = ?').run(numericId);
  appendAudit(
    actor,
    'DATABASE_DELETE',
    removed.name,
    `Dropped ${removed.engine} database`,
    removed.serverId,
    'high-risk',
    ipAddress,
  );
  return true;
}

/* --- Security (Firewall, Fail2ban, SSL) --- */
export function toggleFirewall(actor: UserAccount, serverId: string, ipAddress: string): boolean {
  const resolvedServerId = resolveServerId(serverId);
  const row = db
    .prepare('SELECT enabled FROM firewall_states WHERE server_id = ?')
    .get(resolvedServerId) as { enabled: number } | undefined;
  const nextEnabled = !(row ? Boolean(row.enabled) : false);
  db.prepare('INSERT OR REPLACE INTO firewall_states (server_id, enabled) VALUES (?, ?)').run(
    resolvedServerId,
    nextEnabled ? 1 : 0,
  );
  appendAudit(
    actor,
    'FIREWALL_TOGGLE',
    'ufw',
    `${nextEnabled ? 'Enabled' : 'Disabled'} UFW firewall`,
    resolvedServerId,
    'high-risk',
    ipAddress,
  );
  return nextEnabled;
}

export function addFirewallRule(
  actor: UserAccount,
  payload: {
    serverId: string;
    port: string;
    protocol: 'TCP' | 'UDP' | 'ANY';
    action: 'ALLOW' | 'DENY';
    sourceIp: string;
    comment: string;
    allowLockoutRisk?: boolean;
  },
  ipAddress: string,
): {
  rule?: FirewallRule;
  error?: string;
  requiresConfirmation?: boolean;
  warning?: string;
} {
  const check = validatePortRule(
    String(payload.port ?? ''),
    payload.action === 'DENY' ? 'DENY' : 'ALLOW',
    String(payload.sourceIp ?? '0.0.0.0/0'),
    Boolean(payload.allowLockoutRisk),
  );
  if (!check.valid) {
    return {
      error: check.error,
      requiresConfirmation: check.requiresConfirmation,
      warning: check.warning,
    };
  }

  const resolvedServerId = resolveServerId(payload.serverId);
  const rule: FirewallRule = {
    id: '0',
    serverId: String(resolvedServerId),
    port: String(payload.port).trim(),
    protocol: payload.protocol || 'TCP',
    action: payload.action === 'DENY' ? 'DENY' : 'ALLOW',
    sourceIp: String(payload.sourceIp || '0.0.0.0/0').trim(),
    comment: String(payload.comment || 'Custom UFW policy').trim(),
  };

  const res = db.prepare(`
    INSERT INTO firewall_rules (server_id, port, protocol, action, source_ip, comment, protected)
    VALUES (?, ?, ?, ?, ?, ?, 0)
  `).run(resolvedServerId, rule.port, rule.protocol, rule.action, rule.sourceIp, rule.comment);
  rule.id = String(res.lastInsertRowid);

  appendAudit(
    actor,
    'FIREWALL_ADD_RULE',
    `ufw:${rule.port}/${rule.protocol}`,
    `${rule.action} from ${rule.sourceIp}`,
    resolvedServerId,
    rule.action === 'DENY' ? 'warning' : 'info',
    ipAddress,
  );
  return { rule };
}

export function removeFirewallRule(actor: UserAccount, id: string, ipAddress: string): boolean {
  const numericId = parseNumericId(id);
  if (!numericId) return false;
  const row = db.prepare('SELECT * FROM firewall_rules WHERE id = ?').get(numericId) as DbRow | undefined;
  if (!row) return false;
  const removed = mapFirewallRuleRow(row);
  db.prepare('DELETE FROM firewall_rules WHERE id = ?').run(numericId);
  appendAudit(
    actor,
    'FIREWALL_REMOVE_RULE',
    `ufw:${removed.port}/${removed.protocol}`,
    `Removed ${removed.action} rule`,
    removed.serverId,
    'warning',
    ipAddress,
  );
  return true;
}

export function unbanIp(
  actor: UserAccount,
  jailId: string,
  ipToUnban: string,
  ipAddress: string,
): Fail2banJail | null {
  const numericJailId = parseNumericId(jailId);
  if (!numericJailId) return null;
  const row = db.prepare('SELECT * FROM fail2ban_jails WHERE id = ?').get(numericJailId) as
    | DbRow
    | undefined;
  if (!row) return null;
  const jail = mapFail2banRow(row);
  jail.bannedIps = jail.bannedIps.filter((b) => b !== ipToUnban);
  db.prepare('UPDATE fail2ban_jails SET banned_ips_json = ? WHERE id = ?').run(
    JSON.stringify(jail.bannedIps),
    numericJailId,
  );
  appendAudit(
    actor,
    'FAIL2BAN_UNBAN',
    jail.jail,
    `Unbanned IP ${ipToUnban}`,
    jail.serverId,
    'info',
    ipAddress,
  );
  return jail;
}

export function issueSsl(
  actor: UserAccount,
  serverId: string,
  domain: string,
  keyType: string,
  ipAddress: string,
): { certificate?: SslCertificate; error?: string } {
  const check = validateDomainName(String(domain ?? ''));
  if (!check.valid) return { error: check.error };
  const resolvedServerId = resolveServerId(serverId);
  const cert: SslCertificate = {
    id: '0',
    serverId: String(resolvedServerId),
    domain: domain.trim().toLowerCase(),
    issuer: "Let's Encrypt E6",
    validFrom: new Date().toISOString().slice(0, 10),
    validUntil: new Date(Date.now() + 90 * 86400_000).toISOString().slice(0, 10),
    daysRemaining: 90,
    autoRenew: true,
    status: 'valid',
    keyType: keyType || 'ECDSA P-256',
  };
  const res = db.prepare(`
    INSERT INTO ssl_certificates (server_id, domain, issuer, valid_from, valid_until, days_remaining, auto_renew, status, key_type)
    VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
  `).run(
    resolvedServerId,
    cert.domain,
    cert.issuer,
    cert.validFrom,
    cert.validUntil,
    cert.daysRemaining,
    cert.status,
    cert.keyType,
  );
  cert.id = String(res.lastInsertRowid);
  appendAudit(
    actor,
    'SSL_ISSUE',
    cert.domain,
    `Issued ACME certificate (${cert.keyType})`,
    resolvedServerId,
    'info',
    ipAddress,
  );
  return { certificate: cert };
}

export function renewSsl(actor: UserAccount, id: string, ipAddress: string): boolean {
  const numericId = parseNumericId(id);
  if (!numericId) return false;
  const row = db.prepare('SELECT * FROM ssl_certificates WHERE id = ?').get(numericId) as DbRow | undefined;
  if (!row) return false;
  const cert = mapSslCertRow(row);
  const validFrom = new Date().toISOString().slice(0, 10);
  const validUntil = new Date(Date.now() + 90 * 86400_000).toISOString().slice(0, 10);
  db.prepare(
    "UPDATE ssl_certificates SET valid_from = ?, valid_until = ?, days_remaining = 90, status = 'valid' WHERE id = ?",
  ).run(validFrom, validUntil, numericId);
  appendAudit(
    actor,
    'SSL_RENEW',
    cert.domain,
    "Renewed Let's Encrypt certificate (+90 days)",
    cert.serverId,
    'info',
    ipAddress,
  );
  return true;
}

export function deleteSsl(actor: UserAccount, id: string, ipAddress: string): boolean {
  const numericId = parseNumericId(id);
  if (!numericId) return false;
  const row = db.prepare('SELECT * FROM ssl_certificates WHERE id = ?').get(numericId) as DbRow | undefined;
  if (!row) return false;
  const removed = mapSslCertRow(row);
  db.prepare('DELETE FROM ssl_certificates WHERE id = ?').run(numericId);
  appendAudit(
    actor,
    'SSL_DELETE',
    removed.domain,
    'Revoked and deleted SSL certificate',
    removed.serverId,
    'high-risk',
    ipAddress,
  );
  return true;
}

/* --- Deployments --- */
export function createDeployment(
  actor: UserAccount,
  payload: {
    serverId: string;
    appName: string;
    framework: 'Laravel' | 'Next.js' | 'Node.js' | 'PHP' | 'Python' | 'Go';
    repository: string;
    branch: string;
    buildCommand: string;
    deployCommand: string;
  },
  ipAddress: string,
): { deployment?: DeploymentRecord; error?: string } {
  if (!payload.appName?.trim() || !payload.repository?.trim()) {
    return { error: 'Application name and Git repository URL are required.' };
  }
  const resolvedServerId = resolveServerId(payload.serverId);
  const siteRow = db.prepare('SELECT id FROM websites ORDER BY id ASC LIMIT 1').get() as
    | { id?: number }
    | undefined;
  const resolvedWebsiteId = siteRow?.id ? Number(siteRow.id) : 1;
  const nowIso = new Date().toISOString();
  const timeStamp = nowIso.slice(11, 19);
  const dep: DeploymentRecord = {
    id: '0',
    serverId: String(resolvedServerId),
    websiteId: String(resolvedWebsiteId),
    appName: payload.appName.trim(),
    framework: payload.framework || 'Node.js',
    repository: payload.repository.trim(),
    branch: String(payload.branch || 'main').trim(),
    commitHash: crypto.randomBytes(4).toString('hex').slice(0, 7),
    buildCommand: String(payload.buildCommand || 'npm ci && npm run build'),
    deployCommand: String(payload.deployCommand || 'systemctl reload app.service'),
    envVars: [{ key: 'NODE_ENV', value: 'production', masked: false }],
    status: 'succeeded',
    durationSec: 24,
    deployedAt: nowIso,
    logLines: [
      `[${timeStamp}] Cloned ${payload.repository} (${payload.branch || 'main'})`,
      `[${timeStamp}] Build succeeded cleanly.`,
      `[${timeStamp}] Service health verified.`,
    ],
  };

  const res = db.prepare(`
    INSERT INTO deployments (server_id, website_id, app_name, framework, repository, branch, commit_hash, build_command, deploy_command, env_vars_json, status, duration_sec, deployed_at, log_lines_json)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    resolvedServerId,
    resolvedWebsiteId,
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
  dep.id = String(res.lastInsertRowid);

  appendAudit(
    actor,
    'DEPLOY_CREATE',
    dep.appName,
    `Configured and deployed ${dep.branch}`,
    resolvedServerId,
    'info',
    ipAddress,
  );
  return { deployment: dep };
}

export function triggerDeploy(actor: UserAccount, id: string, ipAddress: string): boolean {
  const numericId = parseNumericId(id);
  if (!numericId) return false;
  const row = db.prepare('SELECT * FROM deployments WHERE id = ?').get(numericId) as DbRow | undefined;
  if (!row) return false;
  const dep = mapDeploymentRow(row);
  dep.commitHash = crypto.randomBytes(4).toString('hex').slice(0, 7);
  dep.status = 'succeeded';
  dep.deployedAt = new Date().toISOString();
  dep.logLines.push(
    `[${dep.deployedAt.slice(11, 19)}] Pulled commit ${dep.commitHash} on ${dep.branch} -> deployed successfully.`,
  );
  db.prepare(
    'UPDATE deployments SET commit_hash = ?, status = ?, deployed_at = ?, log_lines_json = ? WHERE id = ?',
  ).run(dep.commitHash, dep.status, dep.deployedAt, JSON.stringify(dep.logLines), numericId);

  appendAudit(
    actor,
    'DEPLOY_TRIGGER',
    dep.appName,
    `Deployed ${dep.branch} (${dep.commitHash})`,
    dep.serverId,
    'info',
    ipAddress,
  );
  return true;
}

export function rollbackDeployment(actor: UserAccount, id: string, ipAddress: string): boolean {
  const numericId = parseNumericId(id);
  if (!numericId) return false;
  const row = db.prepare('SELECT * FROM deployments WHERE id = ?').get(numericId) as DbRow | undefined;
  if (!row) return false;
  const dep = mapDeploymentRow(row);
  dep.status = 'rolled_back';
  dep.logLines.push(
    `[${new Date().toISOString().slice(11, 19)}] Rolled back release to previous verified snapshot.`,
  );
  db.prepare("UPDATE deployments SET status = 'rolled_back', log_lines_json = ? WHERE id = ?").run(
    JSON.stringify(dep.logLines),
    numericId,
  );
  appendAudit(
    actor,
    'DEPLOY_ROLLBACK',
    dep.appName,
    'Rolled back application release',
    dep.serverId,
    'warning',
    ipAddress,
  );
  return true;
}

/* --- Crons & Backups --- */
export function createCron(
  actor: UserAccount,
  payload: {
    serverId: string;
    name: string;
    expression: string;
    command: string;
    user: string;
  },
  ipAddress: string,
): { cronJob?: CronJob; error?: string } {
  const parsed = parseCronExpression(String(payload.expression ?? ''));
  if (!parsed.valid) return { error: parsed.error };
  if (!payload.name?.trim() || !payload.command?.trim()) {
    return { error: 'Cron job name and command are required.' };
  }
  const resolvedServerId = resolveServerId(payload.serverId);
  const job: CronJob = {
    id: '0',
    serverId: String(resolvedServerId),
    name: payload.name.trim(),
    expression: payload.expression.trim(),
    humanSchedule: parsed.description,
    command: payload.command.trim(),
    user: String(payload.user || 'www-data').trim(),
    enabled: true,
    lastRunAt: 'Never',
    lastExitCode: 0,
    nextRunAt: new Date(Date.now() + 60_000).toISOString(),
  };

  const res = db.prepare(`
    INSERT INTO cron_jobs (server_id, name, expression, human_schedule, command, sys_user, enabled, last_run_at, last_exit_code, next_run_at)
    VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
  `).run(
    resolvedServerId,
    job.name,
    job.expression,
    job.humanSchedule,
    job.command,
    job.user,
    job.lastRunAt,
    job.lastExitCode,
    job.nextRunAt,
  );
  job.id = String(res.lastInsertRowid);

  appendAudit(
    actor,
    'CRON_CREATE',
    job.name,
    `Scheduled "${job.expression}" (${job.humanSchedule})`,
    resolvedServerId,
    'info',
    ipAddress,
  );
  return { cronJob: job };
}

export function toggleCron(actor: UserAccount, id: string, ipAddress: string): boolean {
  const numericId = parseNumericId(id);
  if (!numericId) return false;
  const row = db.prepare('SELECT * FROM cron_jobs WHERE id = ?').get(numericId) as DbRow | undefined;
  if (!row) return false;
  const job = mapCronJobRow(row);
  const nextEnabled = !job.enabled;
  db.prepare('UPDATE cron_jobs SET enabled = ? WHERE id = ?').run(nextEnabled ? 1 : 0, numericId);
  appendAudit(
    actor,
    'CRON_TOGGLE',
    job.name,
    `${nextEnabled ? 'Enabled' : 'Paused'} scheduled job`,
    job.serverId,
    'info',
    ipAddress,
  );
  return true;
}

export function deleteCron(actor: UserAccount, id: string, ipAddress: string): boolean {
  const numericId = parseNumericId(id);
  if (!numericId) return false;
  const row = db.prepare('SELECT * FROM cron_jobs WHERE id = ?').get(numericId) as DbRow | undefined;
  if (!row) return false;
  const removed = mapCronJobRow(row);
  db.prepare('DELETE FROM cron_jobs WHERE id = ?').run(numericId);
  appendAudit(
    actor,
    'CRON_DELETE',
    removed.name,
    'Deleted cron job',
    removed.serverId,
    'warning',
    ipAddress,
  );
  return true;
}

export function createBackup(
  actor: UserAccount,
  payload: {
    serverId: string;
    backupType: 'Full Server' | 'Website' | 'Database';
    storageLocation: 'Local Storage' | 'S3-Compatible' | 'SFTP Remote';
  },
  ipAddress: string,
): BackupArchive {
  const resolvedServerId = resolveServerId(payload.serverId);
  const srvRow = db.prepare('SELECT * FROM servers WHERE id = ?').get(resolvedServerId) as DbRow;
  const srv = mapServerRow(srvRow);
  const archive: BackupArchive = {
    id: '0',
    serverId: srv.id,
    name: `${srv.name}_${String(payload.backupType || 'Website').toLowerCase().replace(/\s+/g, '-')}_${new Date().toISOString().slice(0, 10)}.tar.zst.enc`,
    backupType: payload.backupType || 'Website',
    storageLocation: payload.storageLocation || 'S3-Compatible',
    sizeGb: payload.backupType === 'Full Server' ? 32.4 : 4.2,
    encrypted: true,
    checksumVerified: true,
    status: 'completed',
    createdAt: new Date().toISOString(),
  };

  const res = db.prepare(`
    INSERT INTO backups (server_id, name, backup_type, storage_location, size_gb, encrypted, checksum_verified, status, created_at)
    VALUES (?, ?, ?, ?, ?, 1, 1, 'completed', ?)
  `).run(
    resolvedServerId,
    archive.name,
    archive.backupType,
    archive.storageLocation,
    archive.sizeGb,
    archive.createdAt,
  );
  archive.id = String(res.lastInsertRowid);

  appendAudit(
    actor,
    'BACKUP_CREATE',
    archive.name,
    `Completed encrypted ${archive.backupType} backup to ${archive.storageLocation}`,
    resolvedServerId,
    'info',
    ipAddress,
  );
  return archive;
}

export function restoreBackup(
  actor: UserAccount,
  id: string,
  ipAddress: string,
): { message?: string } {
  const numericId = parseNumericId(id);
  if (!numericId) return {};
  const row = db.prepare('SELECT * FROM backups WHERE id = ?').get(numericId) as DbRow | undefined;
  if (!row) return {};
  const bkp = mapBackupRow(row);
  appendAudit(
    actor,
    'BACKUP_RESTORE',
    bkp.name,
    `Restored verified ${bkp.backupType} archive on target server`,
    bkp.serverId,
    'high-risk',
    ipAddress,
  );
  return {
    message: `Archive ${bkp.name} verified (SHA-256) and restored cleanly.`,
  };
}

export function deleteBackup(actor: UserAccount, id: string, ipAddress: string): boolean {
  const numericId = parseNumericId(id);
  if (!numericId) return false;
  const row = db.prepare('SELECT * FROM backups WHERE id = ?').get(numericId) as DbRow | undefined;
  if (!row) return false;
  const removed = mapBackupRow(row);
  db.prepare('DELETE FROM backups WHERE id = ?').run(numericId);
  appendAudit(
    actor,
    'BACKUP_DELETE',
    removed.name,
    'Purged backup archive from storage',
    removed.serverId,
    'high-risk',
    ipAddress,
  );
  return true;
}

/* --- Settings & API Tokens --- */
export function saveThresholds(
  actor: UserAccount,
  next: AlertRuleThresholds,
  ipAddress: string,
): AlertRuleThresholds {
  const current = mapThresholdsRow(
    db.prepare('SELECT * FROM alert_thresholds WHERE id = 1').get() as DbRow | undefined,
  );
  const merged: AlertRuleThresholds = {
    cpuPercent: Number(next.cpuPercent ?? current.cpuPercent),
    ramPercent: Number(next.ramPercent ?? current.ramPercent),
    diskPercent: Number(next.diskPercent ?? current.diskPercent),
    sslExpiryDays: Number(next.sslExpiryDays ?? current.sslExpiryDays),
    emailEnabled: next.emailEnabled ?? current.emailEnabled,
    telegramEnabled: next.telegramEnabled ?? current.telegramEnabled,
    inAppEnabled: next.inAppEnabled ?? current.inAppEnabled,
  };
  db.prepare(`
    INSERT OR REPLACE INTO alert_thresholds (id, cpu_percent, ram_percent, disk_percent, ssl_expiry_days, email_enabled, telegram_enabled, in_app_enabled)
    VALUES (1, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    merged.cpuPercent,
    merged.ramPercent,
    merged.diskPercent,
    merged.sslExpiryDays,
    merged.emailEnabled ? 1 : 0,
    merged.telegramEnabled ? 1 : 0,
    merged.inAppEnabled ? 1 : 0,
  );
  appendAudit(
    actor,
    'SETTINGS_THRESHOLDS',
    'monitoring.alerts',
    'Updated alert thresholds and notification channels',
    null,
    'info',
    ipAddress,
  );
  return merged;
}

export function createToken(
  actor: UserAccount,
  name: string,
  role: UserRole,
  ipAddress: string,
): { plaintextOnce?: string; error?: string } {
  if (!name?.trim()) return { error: 'Token name is required.' };
  const cleanName = name.trim();
  const rawSecret = `nxp_live_${crypto.randomBytes(12).toString('hex')}`;
  const prefix = rawSecret.slice(0, 13);
  db.prepare(`
    INSERT INTO api_tokens (name, prefix, token_hash, role, last_used_at, expires_at)
    VALUES (?, ?, ?, ?, 'Never', '2027-12-01')
  `).run(cleanName, prefix, digestToken(rawSecret), role || 'Operator');
  appendAudit(
    actor,
    'API_TOKEN_CREATE',
    cleanName,
    `Issued scoped API token (${role})`,
    null,
    'info',
    ipAddress,
  );
  return { plaintextOnce: rawSecret };
}

export function revokeToken(actor: UserAccount, id: string, ipAddress: string): boolean {
  const numericId = parseNumericId(id);
  if (!numericId) return false;
  const row = db.prepare('SELECT * FROM api_tokens WHERE id = ?').get(numericId) as DbRow | undefined;
  if (!row) return false;
  const removed = mapApiTokenRow(row);
  db.prepare('DELETE FROM api_tokens WHERE id = ?').run(numericId);
  appendAudit(
    actor,
    'API_TOKEN_REVOKE',
    removed.name,
    'Revoked API token',
    null,
    'warning',
    ipAddress,
  );
  return true;
}

/* --- File Manager --- */
export function listFiles(requestedDir: string): {
  path?: string;
  entries?: FileEntry[];
  error?: string;
} {
  const check = validateFilePath('/', (requestedDir || '/var/www').trim());
  if (!check.valid) return { error: check.error };
  return {
    path: check.normalizedPath,
    entries: listDirEntriesDb(check.normalizedPath),
  };
}

export function getFileTree(): Record<string, { name: string; path: string }[]> {
  const rows = db
    .prepare("SELECT path, parent_dir, name FROM files WHERE type = 'dir' ORDER BY name ASC")
    .all() as { path: string; parent_dir: string; name: string }[];

  const tree: Record<string, { name: string; path: string }[]> = { '/': [] };
  for (const r of rows) {
    if (!validateFilePath('/', r.path).valid) continue;
    if (!tree[r.path]) tree[r.path] = [];
  }
  for (const r of rows) {
    if (!validateFilePath('/', r.path).valid || !validateFilePath('/', r.parent_dir).valid) {
      continue;
    }
    if (!tree[r.parent_dir]) tree[r.parent_dir] = [];
    tree[r.parent_dir].push({ name: r.name, path: r.path });
  }
  return tree;
}

export function searchFiles(
  query: string,
  scope: 'all' | 'current',
  dirPath: string,
): FileEntry[] {
  const q = query.trim().toLowerCase();
  const currentDir = normalizePosixPath(dirPath || '/var/www');
  if (!q) {
    return listDirEntriesDb(currentDir);
  }

  const rows =
    scope === 'current'
      ? (db.prepare('SELECT * FROM files WHERE parent_dir = ?').all(currentDir) as DbRow[])
      : (db.prepare('SELECT * FROM files').all() as DbRow[]);

  const results: FileEntry[] = [];
  for (const row of rows) {
    const entry = mapFileRow(row);
    const parent = String(row.parent_dir);
    if (!validateFilePath('/', parent).valid || !validateFilePath('/', entry.path).valid) continue;
    if (entry.name.toLowerCase().includes(q) || entry.path.toLowerCase().includes(q)) {
      results.push(entry);
    }
  }
  return results;
}

export function mutateFiles(
  actor: UserAccount,
  payload: {
    action: string;
    dirPath?: string;
    name?: string;
    names?: string[];
    newName?: string;
    targetDir?: string;
    type?: 'file' | 'dir';
    content?: string;
    permissions?: string;
    files?: { name: string; sizeBytes?: number; content?: string }[];
    format?: 'zip' | 'tar.gz';
    archiveName?: string;
    permanent?: boolean;
  },
  ipAddress: string,
): { entries?: FileEntry[]; error?: string } {
  const {
    action,
    dirPath,
    name,
    names,
    newName,
    targetDir,
    type,
    content,
    permissions,
    files,
    format,
    archiveName,
    permanent,
  } = payload;

  const check = validateFilePath('/', String(dirPath || '/var/www'));
  if (!check.valid) return { error: check.error };
  const dir = check.normalizedPath;

  const upsertFile = db.prepare(`
    INSERT OR REPLACE INTO files (path, parent_dir, name, type, size_bytes, permissions, owner, modified_at, content, original_dir)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  if (action === 'create') {
    const cleanName = String(name ?? '').trim();
    if (!cleanName || cleanName.includes('/') || cleanName.includes('..')) {
      return { error: 'Invalid file or directory name.' };
    }
    const fullPath = joinPosixPath(dir, cleanName);
    const targetCheck = validateFilePath('/', fullPath);
    if (!targetCheck.valid) return { error: targetCheck.error };

    const entryType: FileEntry['type'] =
      type === 'dir'
        ? 'dir'
        : cleanName.endsWith('.tar.gz') || cleanName.endsWith('.zip')
          ? 'archive'
          : 'file';
    const perms = entryType === 'dir' ? '0755' : '0644';
    const owner = dir.startsWith('/etc') ? 'root:root' : 'www-data:www-data';
    const fileContent = entryType === 'dir' ? null : String(content ?? '');
    const sizeBytes = entryType === 'dir' ? 4096 : byteLength(fileContent ?? '');

    upsertFile.run(
      fullPath,
      dir,
      cleanName,
      entryType,
      sizeBytes,
      perms,
      owner,
      formatNowTimestamp(),
      fileContent,
      null,
    );
    appendAudit(actor, 'FILE_CREATE', fullPath, `Created ${entryType} (${perms})`, null, 'info', ipAddress);
    return { entries: listDirEntriesDb(dir) };
  }

  if (action === 'upload') {
    const incoming = Array.isArray(files) ? files : [];
    if (incoming.length === 0) return { error: 'Select at least one file to upload.' };

    db.exec('BEGIN IMMEDIATE;');
    try {
      for (const rawFile of incoming) {
        const cleanName = String(rawFile?.name ?? '').trim();
        if (!cleanName || cleanName.includes('/') || cleanName.includes('..')) {
          db.exec('ROLLBACK;');
          return { error: `Invalid uploaded filename "${cleanName}".` };
        }
        const fullPath = joinPosixPath(dir, cleanName);
        const targetCheck = validateFilePath('/', fullPath);
        if (!targetCheck.valid) {
          db.exec('ROLLBACK;');
          return { error: targetCheck.error };
        }

        const textContent = String(rawFile?.content ?? '');
        const entryType: FileEntry['type'] =
          cleanName.endsWith('.tar.gz') || cleanName.endsWith('.zip') ? 'archive' : 'file';
        const sizeBytes =
          typeof rawFile?.sizeBytes === 'number' && rawFile.sizeBytes >= 0
            ? rawFile.sizeBytes
            : byteLength(textContent);
        const owner = dir.startsWith('/etc') ? 'root:root' : 'www-data:www-data';

        upsertFile.run(
          fullPath,
          dir,
          cleanName,
          entryType,
          sizeBytes,
          '0644',
          owner,
          formatNowTimestamp(),
          textContent,
          null,
        );
        appendAudit(
          actor,
          'FILE_UPLOAD',
          fullPath,
          `Uploaded ${cleanName} (${sizeBytes} bytes)`,
          null,
          'info',
          ipAddress,
        );
      }
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }
    return { entries: listDirEntriesDb(dir) };
  }

  if (action === 'save') {
    const targetRow = db
      .prepare('SELECT * FROM files WHERE parent_dir = ? AND name = ? LIMIT 1')
      .get(dir, String(name ?? '')) as DbRow | undefined;
    if (!targetRow) return { error: 'File not found.' };
    const target = mapFileRow(targetRow);
    const targetCheck = validateFilePath('/', target.path);
    if (!targetCheck.valid) return { error: targetCheck.error };

    const nextContent = String(content ?? '');
    const nextSize = byteLength(nextContent);
    db.prepare('UPDATE files SET content = ?, size_bytes = ?, modified_at = ? WHERE path = ?').run(
      nextContent,
      nextSize,
      formatNowTimestamp(),
      target.path,
    );
    appendAudit(
      actor,
      'FILE_EDIT',
      target.path,
      `Saved file contents (${nextSize} bytes)`,
      null,
      'info',
      ipAddress,
    );
    return { entries: listDirEntriesDb(dir) };
  }

  if (action === 'rename') {
    const oldName = String(name ?? '').trim();
    const cleanNew = String(newName ?? '').trim();
    if (!cleanNew || cleanNew.includes('/') || cleanNew.includes('..')) {
      return { error: 'Invalid new name.' };
    }
    const targetRow = db
      .prepare('SELECT * FROM files WHERE parent_dir = ? AND name = ? LIMIT 1')
      .get(dir, oldName) as DbRow | undefined;
    if (!targetRow) return { error: 'Entry not found.' };
    const target = mapFileRow(targetRow);

    if (oldName !== cleanNew) {
      const collision = db
        .prepare('SELECT 1 FROM files WHERE parent_dir = ? AND name = ? LIMIT 1')
        .get(dir, cleanNew);
      if (collision) return { error: `"${cleanNew}" already exists in this directory.` };
    }

    const oldPath = target.path;
    const newPath = joinPosixPath(dir, cleanNew);
    const oldCheck = validateFilePath('/', oldPath);
    const newCheck = validateFilePath('/', newPath);
    if (!oldCheck.valid) return { error: oldCheck.error };
    if (!newCheck.valid) return { error: newCheck.error };

    db.exec('BEGIN IMMEDIATE;');
    try {
      if (target.type === 'dir' && oldPath !== newPath) {
        cloneSubtreeDb(oldPath, newPath);
        removeSubtreeDb(oldPath);
      }
      db.prepare('DELETE FROM files WHERE path = ?').run(oldPath);
      upsertFile.run(
        newPath,
        dir,
        cleanNew,
        target.type,
        target.sizeBytes,
        target.permissions,
        target.owner,
        formatNowTimestamp(),
        target.content ?? null,
        target.originalDir ?? null,
      );
      appendAudit(
        actor,
        'FILE_RENAME',
        oldPath,
        `Renamed to ${newPath}`,
        null,
        'info',
        ipAddress,
      );
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }
    return { entries: listDirEntriesDb(dir) };
  }

  if (action === 'copy' || action === 'move') {
    const selectedNames: string[] = Array.isArray(names)
      ? names.map(String)
      : name
        ? [String(name)]
        : [];
    if (selectedNames.length === 0) return { error: 'Select at least one item.' };

    const destCheck = validateFilePath('/', String(targetDir || ''));
    if (!destCheck.valid) return { error: destCheck.error };
    const destPath = destCheck.normalizedPath;

    db.exec('BEGIN IMMEDIATE;');
    try {
      ensureDirectoryScaffoldDb(destPath);
      for (const itemName of selectedNames) {
        const entryRow = db
          .prepare('SELECT * FROM files WHERE parent_dir = ? AND name = ? LIMIT 1')
          .get(dir, itemName) as DbRow | undefined;
        if (!entryRow) continue;
        const entry = mapFileRow(entryRow);
        if (!validateFilePath('/', entry.path).valid) {
          db.exec('ROLLBACK;');
          return {
            error: `Restricted entry "${entry.path}" cannot be ${action === 'copy' ? 'copied' : 'moved'}.`,
          };
        }
        const nextEntryPath = joinPosixPath(destPath, entry.name);
        if (!validateFilePath('/', nextEntryPath).valid) {
          db.exec('ROLLBACK;');
          return { error: `Destination "${nextEntryPath}" is restricted.` };
        }
        if (
          entry.type === 'dir' &&
          (destPath === entry.path || destPath.startsWith(`${entry.path}/`))
        ) {
          db.exec('ROLLBACK;');
          return {
            error: `Cannot ${action} folder "${entry.name}" into itself or a subdirectory.`,
          };
        }

        upsertFile.run(
          nextEntryPath,
          destPath,
          entry.name,
          entry.type,
          entry.sizeBytes,
          entry.permissions,
          entry.owner,
          formatNowTimestamp(),
          entry.content ?? null,
          entry.originalDir ?? null,
        );
        if (entry.type === 'dir') {
          cloneSubtreeDb(entry.path, nextEntryPath);
        }
        if (action === 'move' && destPath !== dir) {
          db.prepare('DELETE FROM files WHERE path = ?').run(entry.path);
          if (entry.type === 'dir') {
            removeSubtreeDb(entry.path);
          }
        }
        appendAudit(
          actor,
          action === 'copy' ? 'FILE_COPY' : 'FILE_MOVE',
          entry.path,
          `${action === 'copy' ? 'Copied' : 'Moved'} to ${nextEntryPath}`,
          null,
          'info',
          ipAddress,
        );
      }
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }
    return { entries: listDirEntriesDb(dir) };
  }

  if (action === 'chmod') {
    const selectedNames: string[] = Array.isArray(names)
      ? names.map(String)
      : name
        ? [String(name)]
        : [];
    if (!/^0?[0-7]{3}$/.test(String(permissions ?? ''))) {
      return { error: 'Permissions must be valid octal mode (e.g., 0644 or 0755).' };
    }
    const modeStr = String(permissions).padStart(4, '0');
    let updated = 0;

    db.exec('BEGIN IMMEDIATE;');
    try {
      for (const itemName of selectedNames) {
        const targetRow = db
          .prepare('SELECT * FROM files WHERE parent_dir = ? AND name = ? LIMIT 1')
          .get(dir, itemName) as DbRow | undefined;
        if (!targetRow) continue;
        const target = mapFileRow(targetRow);
        const targetCheck = validateFilePath('/', target.path);
        if (!targetCheck.valid) {
          db.exec('ROLLBACK;');
          return { error: targetCheck.error };
        }
        db.prepare('UPDATE files SET permissions = ?, modified_at = ? WHERE path = ?').run(
          modeStr,
          formatNowTimestamp(),
          target.path,
        );
        appendAudit(
          actor,
          'FILE_CHMOD',
          target.path,
          `Changed permissions to ${modeStr}`,
          null,
          'info',
          ipAddress,
        );
        updated++;
      }
      if (updated === 0) {
        db.exec('ROLLBACK;');
        return { error: 'Entry not found.' };
      }
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }
    return { entries: listDirEntriesDb(dir) };
  }

  if (action === 'compress') {
    const selectedNames: string[] = Array.isArray(names)
      ? names.map(String)
      : name
        ? [String(name)]
        : [];
    const ext = format === 'zip' ? '.zip' : '.tar.gz';
    const rawArchive = String(
      archiveName || (selectedNames.length === 1 ? selectedNames[0] : 'archive'),
    ).trim();
    const baseArchive = rawArchive.replace(/\.(tar\.gz|tgz|zip)$/i, '') || 'archive';
    const finalArchiveName = `${baseArchive}${ext}`;
    if (finalArchiveName.includes('/') || finalArchiveName.includes('..')) {
      return { error: 'Invalid archive name.' };
    }
    const fullPath = joinPosixPath(dir, finalArchiveName);
    const targetCheck = validateFilePath('/', fullPath);
    if (!targetCheck.valid) return { error: targetCheck.error };

    upsertFile.run(
      fullPath,
      dir,
      finalArchiveName,
      'archive',
      Math.max(4096, selectedNames.length * 14336),
      '0644',
      'www-data:www-data',
      formatNowTimestamp(),
      null,
      null,
    );
    appendAudit(
      actor,
      'FILE_COMPRESS',
      fullPath,
      `Compressed ${selectedNames.join(', ') || 'items'} into ${finalArchiveName}`,
      null,
      'info',
      ipAddress,
    );
    return { entries: listDirEntriesDb(dir) };
  }

  if (action === 'extract') {
    const targetRow = db
      .prepare('SELECT * FROM files WHERE parent_dir = ? AND name = ? LIMIT 1')
      .get(dir, String(name ?? '')) as DbRow | undefined;
    if (!targetRow) return { error: 'Archive not found.' };
    const target = mapFileRow(targetRow);
    const destCheck = validateFilePath('/', String(targetDir || dir));
    if (!destCheck.valid) return { error: destCheck.error };
    const destPath = destCheck.normalizedPath;

    const folderSlug = target.name.replace(/\.(tar\.gz|tgz|zip)$/i, '') || 'extracted';
    const extractedDirPath = joinPosixPath(destPath, folderSlug);
    if (!validateFilePath('/', extractedDirPath).valid) {
      return { error: 'Extraction target path is restricted.' };
    }

    db.exec('BEGIN IMMEDIATE;');
    try {
      ensureDirectoryScaffoldDb(destPath);
      upsertFile.run(
        extractedDirPath,
        destPath,
        folderSlug,
        'dir',
        4096,
        '0755',
        'www-data:www-data',
        formatNowTimestamp(),
        null,
        null,
      );
      const existingChild = db
        .prepare('SELECT COUNT(*) AS count FROM files WHERE parent_dir = ?')
        .get(extractedDirPath) as { count: number };
      if (existingChild.count === 0) {
        upsertFile.run(
          joinPosixPath(extractedDirPath, 'README.txt'),
          extractedDirPath,
          'README.txt',
          'file',
          128,
          '0644',
          'www-data:www-data',
          formatNowTimestamp(),
          `Extracted from ${target.name} on ${formatNowTimestamp()}\n`,
          null,
        );
      }
      appendAudit(
        actor,
        'FILE_EXTRACT',
        target.path,
        `Extracted archive into ${extractedDirPath}`,
        null,
        'info',
        ipAddress,
      );
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }
    return { entries: listDirEntriesDb(dir) };
  }

  if (action === 'delete') {
    const selectedNames: string[] = Array.isArray(names)
      ? names.map(String)
      : name
        ? [String(name)]
        : [];
    if (selectedNames.length === 0) return { error: 'Select at least one item to delete.' };
    const skipTrash = Boolean(permanent) || dir === '/.trash';

    db.exec('BEGIN IMMEDIATE;');
    try {
      for (const itemName of selectedNames) {
        const targetRow = db
          .prepare('SELECT * FROM files WHERE parent_dir = ? AND name = ? LIMIT 1')
          .get(dir, itemName) as DbRow | undefined;
        if (!targetRow) continue;
        const target = mapFileRow(targetRow);
        const targetCheck = validateFilePath('/', target.path);
        if (!targetCheck.valid) {
          db.exec('ROLLBACK;');
          return { error: targetCheck.error };
        }

        if (!skipTrash) {
          ensureDirectoryScaffoldDb('/.trash', 'root:root');
          const trashPath = joinPosixPath('/.trash', target.name);
          upsertFile.run(
            trashPath,
            '/.trash',
            target.name,
            target.type,
            target.sizeBytes,
            target.permissions,
            target.owner,
            formatNowTimestamp(),
            target.content ?? null,
            dir,
          );
          if (target.type === 'dir') {
            cloneSubtreeDb(target.path, trashPath);
            removeSubtreeDb(target.path);
          }
        } else if (target.type === 'dir') {
          removeSubtreeDb(target.path);
        }

        db.prepare('DELETE FROM files WHERE path = ?').run(target.path);
        appendAudit(
          actor,
          skipTrash ? 'FILE_DELETE_PERMANENT' : 'FILE_TRASH',
          target.path,
          skipTrash ? 'Permanently deleted file system entry' : 'Moved entry to /.trash',
          null,
          skipTrash ? 'high-risk' : 'warning',
          ipAddress,
        );
      }
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }
    return { entries: listDirEntriesDb(dir) };
  }

  if (action === 'restore') {
    const selectedNames: string[] = Array.isArray(names)
      ? names.map(String)
      : name
        ? [String(name)]
        : [];

    db.exec('BEGIN IMMEDIATE;');
    try {
      for (const itemName of selectedNames) {
        const targetRow = db
          .prepare("SELECT * FROM files WHERE parent_dir = '/.trash' AND name = ? LIMIT 1")
          .get(itemName) as DbRow | undefined;
        if (!targetRow) continue;
        const target = mapFileRow(targetRow);
        const restoreDir = target.originalDir || '/var/www';
        if (!validateFilePath('/', restoreDir).valid) continue;

        ensureDirectoryScaffoldDb(restoreDir);
        const restoredPath = joinPosixPath(restoreDir, target.name);
        upsertFile.run(
          restoredPath,
          restoreDir,
          target.name,
          target.type,
          target.sizeBytes,
          target.permissions,
          target.owner,
          formatNowTimestamp(),
          target.content ?? null,
          null,
        );
        if (target.type === 'dir') {
          cloneSubtreeDb(target.path, restoredPath);
          removeSubtreeDb(target.path);
        }
        db.prepare('DELETE FROM files WHERE path = ?').run(target.path);
        appendAudit(
          actor,
          'FILE_RESTORE',
          restoredPath,
          `Restored from /.trash to ${restoreDir}`,
          null,
          'info',
          ipAddress,
        );
      }
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }
    return { entries: listDirEntriesDb(dir) };
  }

  if (action === 'empty-trash') {
    db.exec('BEGIN IMMEDIATE;');
    try {
      const trashItems = listDirEntriesDb('/.trash');
      for (const item of trashItems) {
        if (item.type === 'dir') removeSubtreeDb(item.path);
      }
      db.prepare("DELETE FROM files WHERE parent_dir = '/.trash'").run();
      appendAudit(
        actor,
        'FILE_EMPTY_TRASH',
        '/.trash',
        'Emptied Trash permanently',
        null,
        'high-risk',
        ipAddress,
      );
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }
    return { entries: listDirEntriesDb(dir) };
  }

  return { error: 'Unsupported file manager action.' };
}

/* --- Allowlisted Virtual Terminal --- */
export function execTerminalCommand(
  actor: UserAccount,
  serverId: string,
  command: string,
  ipAddress: string,
): { output?: string; error?: string } {
  const cmd = command.trim();
  if (!cmd) return { error: 'Empty command.' };

  const resolvedServerId = resolveServerId(serverId);
  const srvRow = db.prepare('SELECT * FROM servers WHERE id = ?').get(resolvedServerId) as DbRow;
  const srv = getLiveServerOverlay(mapServerRow(srvRow));

  let output = '';
  const base = cmd.split(/\s+/)[0];
  if (cmd === 'help') {
    output =
      'Available allowlisted commands: uname -a, uptime, df -h, free -m, systemctl status, nginx -t, php -v, ss -tulpn, top -n 1, whoami, ls /var/www';
  } else if (base === 'whoami') {
    output = 'nexus-admin';
  } else if (cmd.startsWith('uname')) {
    output = `Linux ${srv.hostname} ${srv.kernelVersion} #48-Ubuntu SMP PREEMPT_DYNAMIC ${srv.architecture} GNU/Linux`;
  } else if (base === 'uptime') {
    output = ` 16:50:12 up ${Math.floor(srv.uptimeSeconds / 86400)} days, 1 user, load average: ${srv.loadAverage.join(', ')}`;
  } else if (cmd.startsWith('free')) {
    const totalMb = Math.round(srv.ramTotalGb * 1024);
    const usedMb = Math.round(srv.ramUsedGb * 1024);
    output = `               total        used        free      shared  buff/cache   available\nMem:           ${totalMb}       ${usedMb}        ${totalMb - usedMb}         412        3120        ${totalMb - usedMb + 1800}\nSwap:           ${srv.swapTotalGb * 1024}         ${Math.round(srv.swapUsedGb * 1024)}        ${srv.swapTotalGb * 1024 - Math.round(srv.swapUsedGb * 1024)}`;
  } else if (cmd.startsWith('df')) {
    output = [
      'Filesystem      Size  Used Avail Use% Mounted on',
      ...srv.partitions.map(
        (p) =>
          `/dev/nvme0n1p1  ${p.totalGb}G  ${p.usedGb}G  ${p.totalGb - p.usedGb}G  ${Math.round((p.usedGb / p.totalGb) * 100)}% ${p.mountPoint}`,
      ),
    ].join('\n');
  } else if (cmd.startsWith('nginx -t')) {
    output =
      'nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\nnginx: configuration file /etc/nginx/nginx.conf test is successful';
  } else if (cmd.startsWith('php -v')) {
    const defRow =
      (db.prepare('SELECT * FROM php_versions WHERE is_default = 1 LIMIT 1').get() as
        | DbRow
        | undefined) ??
      (db.prepare('SELECT * FROM php_versions LIMIT 1').get() as DbRow);
    const def = mapPhpVersionRow(defRow);
    output = `PHP ${def.version}.4 (cli) (built: Nov 21 2026 11:04:12) (NTS)\nCopyright (c) The PHP Group\nZend Engine v4.4.0, with Zend OPcache v${def.version}.4`;
  } else if (cmd.startsWith('systemctl')) {
    const services = (
      db.prepare('SELECT * FROM services WHERE server_id = ?').all(Number(srv.id)) as DbRow[]
    ).map(mapServiceRow);
    output = services
      .map((s) => `${s.name.padEnd(18)} loaded ${s.status.padEnd(10)} ${s.displayName}`)
      .join('\n');
  } else if (cmd.startsWith('ss')) {
    output =
      'Netid  State   Recv-Q  Send-Q  Local Address:Port   Peer Address:Port\ntcp    LISTEN  0       511     0.0.0.0:80           0.0.0.0:*\ntcp    LISTEN  0       511     0.0.0.0:443          0.0.0.0:*\ntcp    LISTEN  0       128     10.12.0.14:22        0.0.0.0:*';
  } else if (cmd.startsWith('ls')) {
    const entries = listDirEntriesDb('/var/www');
    output = entries
      .map(
        (f) => `${f.permissions} ${f.owner.padEnd(18)} ${String(f.sizeBytes).padStart(8)} ${f.name}`,
      )
      .join('\n');
  } else {
    output = `Command "${base}" is not in the NEXUS Agent allowlist. Type "help" to inspect permitted diagnostic commands.`;
  }

  appendAudit(
    actor,
    'TERMINAL_EXEC',
    srv.name,
    `Executed terminal command: ${cmd}`,
    srv.id,
    'info',
    ipAddress,
  );
  return { output };
}

/* --- Diagnostics (Gemini Server-Side or SQLite Rule Fallback) --- */
export async function runDiagnostics(payload: {
  serverId: string;
  question: string;
  focus: 'infrastructure_root_cause' | 'security_hardening' | 'webserver_tuning';
}): Promise<{ analysis: string }> {
  const resolvedServerId = resolveServerId(payload.serverId);
  const srvRow = db.prepare('SELECT * FROM servers WHERE id = ?').get(resolvedServerId) as DbRow;
  const srv = getLiveServerOverlay(mapServerRow(srvRow));

  const ramPct = Math.round((srv.ramUsedGb / Math.max(1, srv.ramTotalGb)) * 100);
  const diskPct = Math.round((srv.diskUsedGb / Math.max(1, srv.diskTotalGb)) * 100);

  const serverServices = (
    db.prepare('SELECT * FROM services WHERE server_id = ?').all(resolvedServerId) as DbRow[]
  ).map(mapServiceRow);
  const inactiveServices = serverServices.filter((s) => s.status !== 'active');

  const serverAlerts = (
    db
      .prepare('SELECT * FROM alerts WHERE server_id = ? AND acknowledged = 0')
      .all(resolvedServerId) as DbRow[]
  ).map(mapAlertRow);

  const serverRules = (
    db.prepare('SELECT * FROM firewall_rules WHERE server_id = ?').all(resolvedServerId) as DbRow[]
  ).map(mapFirewallRuleRow);

  const fwRow = db
    .prepare('SELECT enabled FROM firewall_states WHERE server_id = ?')
    .get(resolvedServerId) as { enabled: number } | undefined;
  const fwEnabled = Boolean(fwRow?.enabled);

  const f2bJails = (
    db.prepare('SELECT * FROM fail2ban_jails WHERE server_id = ?').all(resolvedServerId) as DbRow[]
  ).map(mapFail2banRow);
  const bannedCount = f2bJails.reduce((sum, j) => sum + j.bannedIps.length, 0);

  const expiringSsl = (
    db
      .prepare('SELECT * FROM ssl_certificates WHERE server_id = ? AND days_remaining <= 30')
      .all(resolvedServerId) as DbRow[]
  ).map(mapSslCertRow);

  const defaultPhpRow =
    (db.prepare('SELECT * FROM php_versions WHERE is_default = 1 LIMIT 1').get() as
      | DbRow
      | undefined) ??
    (db.prepare('SELECT * FROM php_versions LIMIT 1').get() as DbRow);
  const defaultPhp = mapPhpVersionRow(defaultPhpRow);

  const apiKey = (process.env.GEMINI_API_KEY ?? '').trim();
  if (apiKey) {
    try {
      const ai = new GoogleGenAI({ apiKey });
      const contextSummary = [
        `Target Server: ${srv.name} (${srv.os}, ${srv.cpuCores} vCPU, IP ${srv.ipAddress})`,
        `Focus: ${payload.focus}`,
        `Metrics: CPU ${srv.cpuUsage}%, Load ${srv.loadAverage.join(' ')}, RAM ${srv.ramUsedGb}/${srv.ramTotalGb} GB (${ramPct}%), Disk ${diskPct}%`,
        `Firewall: ${fwEnabled ? 'ENABLED' : 'DISABLED'} (${serverRules.length} rules), Fail2ban banned IPs: ${bannedCount}`,
        `Services: ${serverServices.map((s) => `${s.name}:${s.status}`).join(', ') || 'none'}`,
        `Unacknowledged Alerts: ${serverAlerts.map((a) => `[${a.severity}] ${a.title}`).join('; ') || 'none'}`,
        `Expiring SSL (<=30d): ${expiringSsl.map((c) => `${c.domain} (${c.daysRemaining}d)`).join(', ') || 'none'}`,
        `Default PHP: ${defaultPhp.version} (${defaultPhp.pmMode}, max_children=${defaultPhp.pmMaxChildren}, memory_limit=${defaultPhp.memoryLimit})`,
      ].join('\n');

      const response = await ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: `You are an SRE / Linux server engineer assisting inside the NEXUS Server Control Panel.\nProvide a concise, plain-text root-cause diagnosis with sections "Summary", "Root Cause Signals", and "Recommended Actions" (exact safe Linux/nginx/ufw/php-fpm commands).\n\nServer Snapshot:\n${contextSummary}\n\nOperator Question:\n${payload.question.trim()}`,
      });
      const text = response.text?.trim();
      if (text) {
        return { analysis: text };
      }
    } catch {
      // Fall back to deterministic diagnostics if external API call fails
    }
  }

  if (payload.focus === 'security_hardening') {
    return {
      analysis: [
        `Summary (${srv.name} · Security Posture)`,
        `Query: "${payload.question.trim()}"`,
        `UFW Firewall: ${fwEnabled ? 'ENABLED' : 'DISABLED'} (${serverRules.length} active rules) · Fail2ban active bans: ${bannedCount}`,
        '',
        'Root Cause Signals',
        `- ${fwEnabled ? 'Host firewall policy is enforced on public interfaces.' : 'WARNING: Host UFW firewall is currently disabled on this node.'}`,
        `- Expiring or critical SSL certificates within 30 days: ${expiringSsl.length}${expiringSsl.length > 0 ? ` (${expiringSsl.map((c) => `${c.domain}: ${c.daysRemaining}d`).join(', ')})` : ''}.`,
        `- Active unacknowledged alerts on ${srv.name}: ${serverAlerts.length}.`,
        '',
        'Recommended Actions',
        fwEnabled
          ? '- ufw status numbered   # Verify SSH (22/tcp) is restricted to bastion CIDR 10.12.0.0/16'
          : '- ufw --force enable && ufw allow 80,443/tcp && ufw allow from 10.12.0.0/16 to any port 22',
        expiringSsl.length > 0
          ? `- certbot renew --cert-name ${expiringSsl[0].domain} --nginx`
          : '- certbot renew --dry-run   # Confirm ACME auto-renewal timer health',
        '- fail2ban-client status sshd && systemctl reload fail2ban',
      ].join('\n'),
    };
  }

  return {
    analysis: [
      `Summary (${srv.name} · ${srv.os})`,
      `Query: "${payload.question.trim()}"`,
      `CPU: ${srv.cpuUsage}% (${srv.cpuCores} vCPU, load ${srv.loadAverage.join(' ')}) · RAM: ${srv.ramUsedGb}/${srv.ramTotalGb} GB (${ramPct}%) · Disk: ${diskPct}%`,
      '',
      'Root Cause Signals',
      `- Systemd unit state: ${serverServices.length - inactiveServices.length}/${serverServices.length} active${inactiveServices.length ? ` (inactive: ${inactiveServices.map((s) => s.name).join(', ')})` : ''}.`,
      `- Active PHP-FPM runtime: PHP ${defaultPhp.version} (${defaultPhp.pmMode}, pm.max_children=${defaultPhp.pmMaxChildren}, memory_limit=${defaultPhp.memoryLimit}).`,
      `- Unacknowledged server alerts: ${serverAlerts.length}${serverAlerts.length > 0 ? ` (${serverAlerts[0].title})` : ''}.`,
      '',
      'Recommended Actions',
      `- php-fpm${defaultPhp.version} -t && systemctl reload php${defaultPhp.version}-fpm`,
      '- nginx -t && systemctl reload nginx',
      ramPct > 80
        ? `- Reduce pm.max_children from ${defaultPhp.pmMaxChildren} to ${Math.max(12, Math.floor(defaultPhp.pmMaxChildren * 0.75))} in /etc/php/${defaultPhp.version}/fpm/pool.d/www.conf`
        : '- Current headroom is healthy; monitor p95 worker memory and opcache hit ratio via VPS Monitor.',
    ].join('\n'),
  };
}
