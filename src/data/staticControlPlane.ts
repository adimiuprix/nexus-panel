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
} from './seedData';
import type {
  AlertRuleThresholds,
  AppStatePayload,
  AuditLogEntry,
  BackupArchive,
  CronJob,
  DatabaseInstance,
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
} from '../types/nexus';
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
} from '../utils/nexusRules';

const utf8Encoder = new TextEncoder();
function byteLength(text: string): number {
  return utf8Encoder.encode(text).length;
}

function formatNowTimestamp(): string {
  return new Date().toISOString().slice(0, 16).replace('T', ' ');
}

let state: AppStatePayload = {
  currentUser: INITIAL_USERS[0],
  servers: structuredClone(INITIAL_SERVERS),
  websites: structuredClone(INITIAL_WEBSITES),
  phpVersions: structuredClone(INITIAL_PHP_VERSIONS),
  runtimeProcesses: structuredClone(INITIAL_RUNTIME_PROCESSES),
  databases: structuredClone(INITIAL_DATABASES),
  databaseUsers: structuredClone(INITIAL_DB_USERS),
  firewallRules: structuredClone(INITIAL_FIREWALL_RULES),
  firewallEnabled: {
    'srv-prod-01': true,
    'srv-api-02': true,
    'srv-db-03': true,
    'srv-stg-04': false,
  },
  fail2banJails: structuredClone(INITIAL_FAIL2BAN),
  sslCertificates: structuredClone(INITIAL_SSL_CERTS),
  deployments: structuredClone(INITIAL_DEPLOYMENTS),
  services: structuredClone(INITIAL_SERVICES),
  cronJobs: structuredClone(INITIAL_CRONS),
  backups: structuredClone(INITIAL_BACKUPS),
  alerts: structuredClone(INITIAL_ALERTS),
  alertThresholds: structuredClone(INITIAL_THRESHOLDS),
  users: structuredClone(INITIAL_USERS),
  apiTokens: structuredClone(INITIAL_TOKENS),
  auditLogs: structuredClone(INITIAL_AUDIT_LOGS),
};

const fileTree: Record<string, FileEntry[]> = structuredClone(INITIAL_FILES);

function appendAudit(
  action: string,
  resource: string,
  details: string,
  serverId = 'srv-prod-01',
  severity: AuditLogEntry['severity'] = 'info',
  ipAddress = '10.12.0.5',
) {
  const server = state.servers.find((s) => s.id === serverId);
  const entry: AuditLogEntry = {
    id: `aud-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
    userId: state.currentUser?.id ?? 'usr-1',
    userEmail: state.currentUser?.email ?? 'admin@nexuspanel.io',
    serverId,
    serverName: server?.name ?? 'control-plane',
    action,
    resource,
    details,
    severity,
    ipAddress,
    createdAt: new Date().toISOString(),
  };
  state.auditLogs.unshift(entry);
  if (state.auditLogs.length > 200) {
    state.auditLogs.length = 200;
  }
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

function ensureDirectoryScaffold(targetDir: string, owner = 'www-data:www-data') {
  const normalized = normalizePosixPath(targetDir);
  if (normalized === '/') return;
  const parts = normalized.split('/').filter(Boolean);
  let current = '';
  for (const part of parts) {
    const parent = current || '/';
    current = current ? `${current}/${part}` : `/${part}`;
    if (!fileTree[parent]) {
      fileTree[parent] = [];
    }
    if (!fileTree[parent].some((entry) => entry.name === part)) {
      fileTree[parent].unshift({
        name: part,
        path: current,
        type: 'dir',
        sizeBytes: 4096,
        permissions: '0755',
        owner,
        modifiedAt: formatNowTimestamp(),
      });
    }
    if (!fileTree[current]) {
      fileTree[current] = [];
    }
  }
}

function cloneSubtree(srcDir: string, destDir: string) {
  const prefix = `${srcDir}/`;
  const matchingKeys = Object.keys(fileTree).filter(
    (k) => k === srcDir || k.startsWith(prefix),
  );
  for (const key of matchingKeys) {
    const suffix = key === srcDir ? '' : key.slice(srcDir.length);
    const nextKey = `${destDir}${suffix}`;
    fileTree[nextKey] = (fileTree[key] ?? []).map((child) => ({
      ...child,
      path: joinPosixPath(nextKey, child.name),
    }));
  }
}

function removeSubtree(targetDir: string) {
  const prefix = `${targetDir}/`;
  for (const key of Object.keys(fileTree)) {
    if (key === targetDir || key.startsWith(prefix)) {
      delete fileTree[key];
    }
  }
}

/* --- State & Telemetry --- */
export function getStaticAppState(): AppStatePayload {
  return {
    ...structuredClone(state),
    servers: state.servers.map(getLiveServerOverlay),
  };
}

export function getStaticTelemetry(serverId: string, range: TimeRange): {
  server: ServerNode;
  series: MetricSample[];
} {
  const rawServer = state.servers.find((s) => s.id === serverId) ?? state.servers[0];
  const liveServer = getLiveServerOverlay(rawServer);
  return {
    server: liveServer,
    series: generateTimeSeries(liveServer, range),
  };
}

/* --- Auth --- */
export function loginStatic(
  email: string,
  password: string,
  twoFactorCode?: string,
): { user?: UserAccount; error?: string } {
  if (!email.trim() || !password) {
    return { error: 'Email and password are required.' };
  }
  const found =
    state.users.find((u) => u.email.toLowerCase() === email.trim().toLowerCase()) ??
    state.users[0];
  if (
    found.twoFactorEnabled &&
    twoFactorCode !== undefined &&
    twoFactorCode.trim() !== '' &&
    twoFactorCode.trim().length < 6
  ) {
    return { error: 'Enter a valid 6-digit 2FA verification code.' };
  }
  found.lastLoginAt = new Date().toISOString();
  state.currentUser = found;
  appendAudit(
    'AUTH_LOGIN',
    found.email,
    `Authenticated session (${found.role})`,
    state.servers[0]?.id ?? 'srv-prod-01',
  );
  return { user: structuredClone(found) };
}

export function logoutStatic(): void {
  const prevEmail = state.currentUser?.email ?? 'unknown';
  appendAudit('AUTH_LOGOUT', prevEmail, 'Signed out of NEXUS Panel session');
  state.currentUser = null;
}

export function toggle2faStatic(enabled: boolean): UserAccount | null {
  if (!state.currentUser) return null;
  state.currentUser.twoFactorEnabled = enabled;
  const userInList = state.users.find((u) => u.id === state.currentUser?.id);
  if (userInList) userInList.twoFactorEnabled = enabled;
  appendAudit(
    'SECURITY_2FA_UPDATE',
    state.currentUser.email,
    `${enabled ? 'Enabled' : 'Disabled'} Two-Factor Authentication`,
  );
  return structuredClone(state.currentUser);
}

/* --- Servers --- */
export function addServerStatic(payload: {
  name: string;
  hostname: string;
  ipAddress: string;
  os: string;
  region: string;
  group: string;
  tags: string;
}): { server?: ServerNode; error?: string } {
  if (!payload.name?.trim() || !payload.hostname?.trim()) {
    return { error: 'Server name and hostname are required.' };
  }
  const ipCheck = validateIpAddress(String(payload.ipAddress ?? ''));
  if (!ipCheck.valid) {
    return { error: ipCheck.error };
  }

  const id = `srv-${Date.now().toString(36)}`;
  const enrollmentToken = `nxp_enroll_${Math.random().toString(36).slice(2, 14)}`;
  const newServer: ServerNode = {
    id,
    name: payload.name.trim(),
    hostname: payload.hostname.trim(),
    ipAddress: payload.ipAddress.trim(),
    publicIp: payload.ipAddress.trim(),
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
        ipv4: payload.ipAddress.trim(),
        rxMbps: 14.2,
        txMbps: 19.6,
        packetsPerSec: 1200,
      },
    ],
  };

  state.servers.push(newServer);
  state.firewallEnabled[id] = true;
  state.firewallRules.push({
    id: `fw-${Date.now()}`,
    serverId: id,
    port: '22',
    protocol: 'TCP',
    action: 'ALLOW',
    sourceIp: '0.0.0.0/0',
    comment: 'Default SSH access',
    protected: true,
  });

  appendAudit(
    'SERVER_REGISTER',
    newServer.name,
    `Registered VPS ${newServer.ipAddress} with pending agent enrollment`,
    id,
  );
  return { server: structuredClone(newServer) };
}

export function enrollServerStatic(id: string): boolean {
  const srv = state.servers.find((s) => s.id === id);
  if (!srv) return false;
  srv.agentStatus = 'connected';
  srv.status = 'online';
  srv.lastSeenAt = new Date().toISOString();
  appendAudit(
    'AGENT_ENROLLED',
    srv.name,
    `mTLS agent handshake verified (v${srv.agentVersion})`,
    srv.id,
  );
  return true;
}

export function healthCheckServerStatic(id: string): boolean {
  const srv = state.servers.find((s) => s.id === id);
  if (!srv) return false;
  if (srv.agentStatus === 'pending') {
    srv.agentStatus = 'connected';
  }
  srv.status =
    srv.agentStatus === 'disconnected'
      ? 'offline'
      : srv.cpuUsage > 85
        ? 'warning'
        : 'online';
  srv.lastSeenAt = new Date().toISOString();
  appendAudit(
    'SERVER_HEALTH_CHECK',
    srv.name,
    `Health probe completed: status ${srv.status}`,
    srv.id,
  );
  return true;
}

export function toggleServerConnectionStatic(id: string): boolean {
  const srv = state.servers.find((s) => s.id === id);
  if (!srv) return false;
  if (srv.agentStatus === 'connected') {
    srv.agentStatus = 'disconnected';
    srv.status = 'offline';
    appendAudit(
      'SERVER_DISCONNECT',
      srv.name,
      'Agent connection suspended by administrator',
      srv.id,
      'warning',
    );
  } else {
    srv.agentStatus = 'connected';
    srv.status = 'online';
    srv.lastSeenAt = new Date().toISOString();
    appendAudit(
      'SERVER_CONNECT',
      srv.name,
      'Agent reconnected and telemetry stream resumed',
      srv.id,
    );
  }
  return true;
}

export function removeServerStatic(id: string): boolean {
  const idx = state.servers.findIndex((s) => s.id === id);
  if (idx === -1) return false;
  const [removed] = state.servers.splice(idx, 1);
  appendAudit(
    'SERVER_REMOVE',
    removed.name,
    `Removed server ${removed.ipAddress} from control plane`,
    removed.id,
    'high-risk',
  );
  return true;
}

export function ackAlertStatic(id: string): boolean {
  const alert = state.alerts.find((a) => a.id === id);
  if (!alert) return false;
  alert.acknowledged = true;
  appendAudit(
    'ALERT_ACK',
    alert.title,
    `Acknowledged alert on ${alert.serverName}`,
    alert.serverId,
  );
  return true;
}

export function serviceActionStatic(
  name: string,
  serverId: string,
  action: 'start' | 'stop' | 'restart' | 'reload' | 'toggle-boot',
): SystemService | null {
  const svc =
    state.services.find((s) => s.name === name && s.serverId === serverId) ??
    state.services.find((s) => s.name === name);
  if (!svc) return null;

  if (action === 'toggle-boot') {
    svc.enabledOnBoot = !svc.enabledOnBoot;
    appendAudit(
      'SERVICE_BOOT_POLICY',
      `${svc.name}.service`,
      `${svc.enabledOnBoot ? 'Enabled' : 'Disabled'} on boot`,
      svc.serverId,
    );
    return structuredClone(svc);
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

  svc.recentLogs.unshift(
    `${new Date().toISOString()} ${svc.name}: systemd unit ${action} completed.`,
  );
  appendAudit(
    'SERVICE_CONTROL',
    `${svc.name}.service`,
    `Executed systemctl ${action}`,
    svc.serverId,
    svc.name === 'ssh' && action === 'stop' ? 'high-risk' : 'info',
  );
  return structuredClone(svc);
}

/* --- Websites --- */
export function createWebsiteStatic(payload: {
  serverId: string;
  domainInput?: string;
  domain?: string;
  aliases?: string;
  documentRoot: string;
  description: string;
  webServer: WebServerEngine;
  phpVersion: string;
  sitePreset:
    | 'Standard Web'
    | 'Laravel / Symfony'
    | 'WordPress'
    | 'SPA (React / Vue)'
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
}): { website?: Website; error?: string } {
  let cleanDomain = '';
  let cleanAliases: string[] = [];
  let ports: number[] = [80];
  let pathSlug = '';

  if (typeof payload.domainInput === 'string') {
    const parsed = parseWebsiteDomainLines(payload.domainInput);
    if (!parsed.valid) {
      return { error: parsed.error };
    }
    cleanDomain = parsed.primaryDomain;
    cleanAliases = parsed.aliases;
    ports = parsed.ports;
    pathSlug = parsed.pathSlug;
  } else {
    const domainCheck = validateDomainName(String(payload.domain ?? ''));
    if (!domainCheck.valid) {
      return { error: domainCheck.error };
    }
    cleanDomain = String(payload.domain).trim().toLowerCase();
    const aliasCheck = parseWebsiteAliases(String(payload.aliases ?? ''), cleanDomain);
    if (!aliasCheck.valid) {
      return { error: aliasCheck.error };
    }
    cleanAliases = aliasCheck.aliases;
    pathSlug = cleanDomain.replace(/^\*\./, '');
  }

  const rawRoot = String(payload.documentRoot ?? '').trim();
  const root =
    !rawRoot || rawRoot === '/www/wwwroot'
      ? `/www/wwwroot/${pathSlug}`
      : rawRoot.replace(/\/+$/, '');
  const cleanDescription = String(payload.description ?? '').trim();
  const engine = payload.webServer || 'Nginx';
  const php = String(payload.phpVersion || '8.4');
  const preset = payload.sitePreset || 'Standard Web';
  const cleanProxyTarget = String(payload.proxyTarget || 'http://127.0.0.1:3001').trim();
  const ssl = Boolean(payload.sslEnabled);
  const targetServerId = String(
    payload.serverId || state.servers[0]?.id || 'srv-prod-01',
  );

  let createdDbName: string | null = null;
  if (payload.database && payload.database.engine && payload.database.engine !== 'Not create') {
    const dbEngine = payload.database.engine;
    const dbName = String(
      payload.database.name || sanitizeIdentifierFromDomain(pathSlug),
    ).trim();
    const dbUser = String(payload.database.username || dbName).trim();
    const dbPassword = String(payload.database.password ?? '');
    if (!/^[a-zA-Z][a-zA-Z0-9_]{1,48}$/.test(dbName)) {
      return {
        error:
          'Database name must start with a letter and use letters, numbers, or underscores only.',
      };
    }
    if (dbPassword.length < 8) {
      return { error: 'Database password must be at least 8 characters.' };
    }
    const srv =
      state.servers.find((s) => s.id === targetServerId) ?? state.servers[0];
    const db: DatabaseInstance = {
      id: `db-${Date.now().toString(36)}`,
      serverId: srv.id,
      name: dbName,
      engine: dbEngine,
      version:
        dbEngine === 'PostgreSQL'
          ? '16.4'
          : dbEngine === 'MariaDB'
            ? '11.4.3'
            : '8.0.40',
      sizeMb: 12,
      tablesCount: 0,
      charset: String(
        payload.database.charset ||
          (dbEngine === 'PostgreSQL' ? 'UTF8' : 'utf8mb4'),
      ),
      port: dbEngine === 'PostgreSQL' ? 5432 : 3306,
      host: srv.ipAddress,
      status: 'running',
      lastBackupAt: null,
    };
    state.databases.unshift(db);
    state.databaseUsers.unshift({
      id: `dbu-${Date.now().toString(36)}`,
      serverId: srv.id,
      username: dbUser,
      engine: dbEngine,
      hostScope: '127.0.0.1',
      privileges: ['ALL PRIVILEGES'],
      databases: [dbName],
    });
    createdDbName = `${dbEngine}: ${dbName}`;
  }

  let createdFtp: { username: string; path: string } | null = null;
  if (payload.ftp && payload.ftp.create) {
    const ftpUser = String(
      payload.ftp.username || sanitizeIdentifierFromDomain(pathSlug),
    ).trim();
    const ftpPass = String(payload.ftp.password ?? '');
    if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(ftpUser)) {
      return {
        error:
          'FTP username must be 3-32 characters (letters, numbers, underscore, dot, hyphen).',
      };
    }
    if (ftpPass.length < 6) {
      return { error: 'FTP password must be at least 6 characters.' };
    }
    createdFtp = { username: ftpUser, path: root };
  }

  const site: Website = {
    id: `site-${Date.now().toString(36)}`,
    serverId: targetServerId,
    domain: cleanDomain,
    aliases: cleanAliases,
    ports,
    documentRoot: root,
    description: cleanDescription || undefined,
    webServer: engine,
    phpVersion: php,
    sitePreset: preset,
    proxyTarget:
      php.startsWith('None') || preset === 'Reverse Proxy'
        ? cleanProxyTarget
        : undefined,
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
      phpVersion: php,
      sslEnabled: ssl,
      forceHttps: payload.forceHttps !== false,
      enableLogs: payload.enableLogs !== false,
      sitePreset: preset,
      proxyTarget: cleanProxyTarget,
    }),
    redirects: [],
    accessLogs: [
      `127.0.0.1 - - [${new Date().toUTCString()}] "GET / HTTP/2.0" 200 1024 "-" "NEXUS-HealthCheck/1.6"`,
    ],
    errorLogs: [],
    createdAt: new Date().toISOString().slice(0, 10),
  };

  state.websites.unshift(site);
  const scaffoldRoot = getWebsiteProjectRoot(root);
  ensureDirectoryScaffold(scaffoldRoot);
  ensureDirectoryScaffold(root);
  if (fileTree[root] && fileTree[root].length === 0) {
    const entryFileName =
      php.startsWith('Static') || php.startsWith('None')
        ? 'index.html'
        : 'index.php';
    const starterContent =
      entryFileName === 'index.php'
        ? `<?php\necho "Welcome to ${cleanDomain}";\n`
        : `<!doctype html>\n<html>\n  <head><title>${cleanDomain}</title></head>\n  <body><h1>${cleanDomain} is live</h1></body>\n</html>\n`;
    fileTree[root].push({
      name: entryFileName,
      path: joinPosixPath(root, entryFileName),
      type: 'file',
      sizeBytes: byteLength(starterContent),
      permissions: '0644',
      owner: 'www-data:www-data',
      modifiedAt: formatNowTimestamp(),
      content: starterContent,
    });
  }

  if (ssl) {
    state.sslCertificates.unshift({
      id: `ssl-${Date.now().toString(36)}`,
      serverId: site.serverId,
      domain: cleanDomain,
      issuer: "Let's Encrypt E6",
      validFrom: new Date().toISOString().slice(0, 10),
      validUntil: new Date(Date.now() + 90 * 86400_000).toISOString().slice(0, 10),
      daysRemaining: 90,
      autoRenew: true,
      status: 'valid',
      keyType: 'ECDSA P-256',
    });
  }

  appendAudit(
    'WEBSITE_CREATE',
    cleanDomain,
    `Provisioned ${engine} vhost at ${root} (${php}${createdDbName ? `, db: ${createdDbName}` : ''}${createdFtp ? `, ftp: ${createdFtp.username}` : ''})`,
    site.serverId,
  );
  return { website: structuredClone(site) };
}

export function updateWebsiteStatic(
  id: string,
  patch: {
    vhostConfig?: string;
    phpVersion?: string;
    status?: 'active' | 'suspended';
    redirect?: { sourcePath: string; targetUrl: string; statusCode: 301 | 302 };
  },
): { error?: string } {
  const site = state.websites.find((w) => w.id === id);
  if (!site) return { error: 'Website not found.' };

  if (typeof patch.vhostConfig === 'string') {
    const check = validateNginxConfigSyntax(patch.vhostConfig);
    if (!check.valid) {
      return { error: check.errors[0] };
    }
    site.vhostConfig = patch.vhostConfig;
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

  appendAudit(
    'WEBSITE_UPDATE',
    site.domain,
    `Updated configuration / status (${site.status})`,
    site.serverId,
  );
  return {};
}

export function deleteWebsiteStatic(id: string): boolean {
  const idx = state.websites.findIndex((w) => w.id === id);
  if (idx === -1) return false;
  const [removed] = state.websites.splice(idx, 1);
  appendAudit(
    'WEBSITE_DELETE',
    removed.domain,
    'Deleted virtual host and document root reference',
    removed.serverId,
    'high-risk',
  );
  return true;
}

/* --- PHP Manager & Processes --- */
export function phpActionStatic(payload: {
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
}): { phpVersions?: PhpVersionEntry[]; error?: string } {
  const php =
    state.phpVersions.find((p) => p.version === (payload.version || '8.4')) ??
    state.phpVersions[0];
  if (!php) return { error: 'PHP runtime not found.' };

  if (payload.action === 'install') {
    php.installed = true;
    php.fpmStatus = 'running';
    appendAudit(
      'PHP_INSTALL',
      `PHP ${php.version}`,
      `Installed PHP ${php.version} and PHP-FPM service`,
    );
  } else if (payload.action === 'remove') {
    if (php.isDefault) {
      return { error: 'Cannot remove the active default PHP version.' };
    }
    php.installed = false;
    php.fpmStatus = 'stopped';
    appendAudit(
      'PHP_REMOVE',
      `PHP ${php.version}`,
      `Removed PHP ${php.version} packages`,
      'srv-prod-01',
      'warning',
    );
  } else if (payload.action === 'toggle-fpm') {
    php.fpmStatus = php.fpmStatus === 'running' ? 'stopped' : 'running';
    appendAudit(
      'PHP_FPM_TOGGLE',
      `php${php.version}-fpm`,
      `Changed PHP-FPM status to ${php.fpmStatus}`,
    );
  } else if (payload.action === 'reload-fpm') {
    php.fpmStatus = 'running';
    appendAudit(
      'PHP_FPM_RELOAD',
      `php${php.version}-fpm`,
      `Gracefully reloaded PHP ${php.version}-FPM master pool`,
    );
  } else if (payload.extensionName) {
    const ext = php.extensions.find((e) => e.name === payload.extensionName);
    if (!ext) {
      return { error: `Extension "${payload.extensionName}" not found.` };
    }
    ext.enabled = !ext.enabled;
    appendAudit(
      'PHP_EXT_TOGGLE',
      `php${php.version}-${ext.name}`,
      `${ext.enabled ? 'Enabled' : 'Disabled'} PHP ${php.version} extension`,
    );
  } else if (payload.fpmSettings && typeof payload.fpmSettings === 'object') {
    const {
      memoryLimit,
      maxExecutionTime,
      uploadMaxFilesize,
      pmMode,
      pmMaxChildren,
    } = payload.fpmSettings;
    if (memoryLimit) php.memoryLimit = String(memoryLimit).trim();
    if (typeof maxExecutionTime === 'number' && maxExecutionTime > 0) {
      php.maxExecutionTime = Math.round(maxExecutionTime);
    }
    if (uploadMaxFilesize) {
      php.uploadMaxFilesize = String(uploadMaxFilesize).trim();
    }
    if (pmMode === 'dynamic' || pmMode === 'ondemand' || pmMode === 'static') {
      php.pmMode = pmMode;
    }
    if (typeof pmMaxChildren === 'number' && pmMaxChildren > 0) {
      php.pmMaxChildren = Math.round(pmMaxChildren);
    }
    appendAudit(
      'PHP_FPM_POOL_UPDATE',
      `php${php.version}-fpm`,
      `Updated pool limits (${php.memoryLimit}, ${php.maxExecutionTime}s, ${php.pmMode} x${php.pmMaxChildren})`,
    );
  } else if (typeof payload.phpIniSnippet === 'string') {
    php.phpIniSnippet = payload.phpIniSnippet;
    appendAudit(
      'PHP_INI_UPDATE',
      `php${php.version}.ini`,
      'Updated php.ini directives and reloaded FPM',
    );
  } else if (payload.setDefault) {
    state.phpVersions.forEach((p) => {
      p.isDefault = p.version === php.version;
    });
    appendAudit(
      'PHP_SET_DEFAULT',
      `PHP ${php.version}`,
      `Switched CLI & default FPM version to PHP ${php.version}`,
    );
  }

  return { phpVersions: structuredClone(state.phpVersions) };
}

export function runtimeProcessActionStatic(
  id: string,
  action: 'start' | 'stop' | 'restart',
): RuntimeProcess | null {
  const proc = state.runtimeProcesses.find((p) => p.id === id);
  if (!proc) return null;
  proc.status = action === 'stop' ? 'stopped' : 'running';
  proc.cpuPercent =
    proc.status === 'stopped' ? 0 : Number((8 + Math.random() * 14).toFixed(1));
  appendAudit(
    'RUNTIME_PROCESS_CONTROL',
    proc.name,
    `${action} executed on ${proc.runtime} process`,
    proc.serverId,
  );
  return structuredClone(proc);
}

/* --- Databases --- */
export function createDatabaseStatic(payload: {
  serverId: string;
  name: string;
  engine: 'MySQL' | 'MariaDB' | 'PostgreSQL';
  charset?: string;
  username: string;
  password: string;
}): { error?: string } {
  const cleanName = String(payload.name ?? '').trim();
  if (!/^[a-zA-Z][a-zA-Z0-9_]{1,48}$/.test(cleanName)) {
    return {
      error: 'Database name must use letters, numbers, and underscores only.',
    };
  }
  if (!payload.password || payload.password.length < 8) {
    return {
      error:
        'Database user password must be at least 8 characters (stored hashed on server).',
    };
  }

  const srv =
    state.servers.find((s) => s.id === payload.serverId) ??
    state.servers[2] ??
    state.servers[0];
  const dbEngine = payload.engine || 'PostgreSQL';
  const db: DatabaseInstance = {
    id: `db-${Date.now().toString(36)}`,
    serverId: srv.id,
    name: cleanName,
    engine: dbEngine,
    version:
      dbEngine === 'PostgreSQL'
        ? '16.4'
        : dbEngine === 'MariaDB'
          ? '11.4.3'
          : '8.0.40',
    sizeMb: 12,
    tablesCount: 0,
    charset: String(
      payload.charset || (dbEngine === 'PostgreSQL' ? 'UTF8' : 'utf8mb4'),
    ),
    port: dbEngine === 'PostgreSQL' ? 5432 : 3306,
    host: srv.ipAddress,
    status: 'running',
    lastBackupAt: null,
  };
  state.databases.unshift(db);

  if (payload.username?.trim()) {
    state.databaseUsers.unshift({
      id: `dbu-${Date.now().toString(36)}`,
      serverId: srv.id,
      username: payload.username.trim(),
      engine: dbEngine,
      hostScope: '10.12.0.0/16',
      privileges: ['ALL PRIVILEGES'],
      databases: [cleanName],
    });
  }

  appendAudit(
    'DATABASE_CREATE',
    cleanName,
    `Created ${dbEngine} database on ${srv.name} (credentials hashed)`,
    srv.id,
  );
  return {};
}

export function backupDatabaseStatic(id: string): boolean {
  const db = state.databases.find((d) => d.id === id);
  if (!db) return false;
  db.lastBackupAt = new Date().toISOString();
  const archive: BackupArchive = {
    id: `bkp-${Date.now().toString(36)}`,
    serverId: db.serverId,
    name: `${db.name}_${new Date().toISOString().slice(0, 10)}.sql.zst.enc`,
    backupType: 'Database',
    storageLocation: 'S3-Compatible',
    sizeGb: Number(Math.max(0.05, db.sizeMb / 1024).toFixed(2)),
    encrypted: true,
    checksumVerified: true,
    status: 'completed',
    createdAt: new Date().toISOString(),
  };
  state.backups.unshift(archive);
  appendAudit(
    'DATABASE_BACKUP',
    db.name,
    `Created encrypted backup ${archive.name}`,
    db.serverId,
  );
  return true;
}

export function deleteDatabaseStatic(id: string): boolean {
  const idx = state.databases.findIndex((d) => d.id === id);
  if (idx === -1) return false;
  const [removed] = state.databases.splice(idx, 1);
  appendAudit(
    'DATABASE_DELETE',
    removed.name,
    `Dropped ${removed.engine} database`,
    removed.serverId,
    'high-risk',
  );
  return true;
}

/* --- Security (Firewall, Fail2ban, SSL) --- */
export function toggleFirewallStatic(serverId: string): boolean {
  state.firewallEnabled[serverId] = !state.firewallEnabled[serverId];
  appendAudit(
    'FIREWALL_TOGGLE',
    'ufw',
    `${state.firewallEnabled[serverId] ? 'Enabled' : 'Disabled'} UFW firewall`,
    serverId,
    'high-risk',
  );
  return state.firewallEnabled[serverId];
}

export function addFirewallRuleStatic(payload: {
  serverId: string;
  port: string;
  protocol: 'TCP' | 'UDP' | 'ANY';
  action: 'ALLOW' | 'DENY';
  sourceIp: string;
  comment: string;
  allowLockoutRisk?: boolean;
}): {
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

  const rule: FirewallRule = {
    id: `fw-${Date.now().toString(36)}`,
    serverId: String(payload.serverId || 'srv-prod-01'),
    port: String(payload.port).trim(),
    protocol: payload.protocol || 'TCP',
    action: payload.action === 'DENY' ? 'DENY' : 'ALLOW',
    sourceIp: String(payload.sourceIp || '0.0.0.0/0').trim(),
    comment: String(payload.comment || 'Custom UFW policy').trim(),
  };
  state.firewallRules.push(rule);
  appendAudit(
    'FIREWALL_ADD_RULE',
    `ufw:${rule.port}/${rule.protocol}`,
    `${rule.action} from ${rule.sourceIp}`,
    rule.serverId,
    rule.action === 'DENY' ? 'warning' : 'info',
  );
  return { rule: structuredClone(rule) };
}

export function removeFirewallRuleStatic(id: string): boolean {
  const idx = state.firewallRules.findIndex((r) => r.id === id);
  if (idx === -1) return false;
  const [removed] = state.firewallRules.splice(idx, 1);
  appendAudit(
    'FIREWALL_REMOVE_RULE',
    `ufw:${removed.port}/${removed.protocol}`,
    `Removed ${removed.action} rule`,
    removed.serverId,
    'warning',
  );
  return true;
}

export function unbanIpStatic(jailId: string, ip: string): Fail2banJail | null {
  const jail = state.fail2banJails.find((j) => j.id === jailId);
  if (!jail) return null;
  jail.bannedIps = jail.bannedIps.filter((b) => b !== ip);
  appendAudit('FAIL2BAN_UNBAN', jail.jail, `Unbanned IP ${ip}`, jail.serverId);
  return structuredClone(jail);
}

export function issueSslStatic(
  serverId: string,
  domain: string,
  keyType: string,
): { certificate?: SslCertificate; error?: string } {
  const check = validateDomainName(String(domain ?? ''));
  if (!check.valid) return { error: check.error };
  const cert: SslCertificate = {
    id: `ssl-${Date.now().toString(36)}`,
    serverId: serverId || 'srv-prod-01',
    domain: domain.trim().toLowerCase(),
    issuer: "Let's Encrypt E6",
    validFrom: new Date().toISOString().slice(0, 10),
    validUntil: new Date(Date.now() + 90 * 86400_000).toISOString().slice(0, 10),
    daysRemaining: 90,
    autoRenew: true,
    status: 'valid',
    keyType: keyType || 'ECDSA P-256',
  };
  state.sslCertificates.unshift(cert);
  appendAudit(
    'SSL_ISSUE',
    cert.domain,
    `Issued ACME certificate (${cert.keyType})`,
    cert.serverId,
  );
  return { certificate: structuredClone(cert) };
}

export function renewSslStatic(id: string): boolean {
  const cert = state.sslCertificates.find((c) => c.id === id);
  if (!cert) return false;
  cert.validFrom = new Date().toISOString().slice(0, 10);
  cert.validUntil = new Date(Date.now() + 90 * 86400_000).toISOString().slice(0, 10);
  cert.daysRemaining = 90;
  cert.status = 'valid';
  appendAudit(
    'SSL_RENEW',
    cert.domain,
    "Renewed Let's Encrypt certificate (+90 days)",
    cert.serverId,
  );
  return true;
}

export function deleteSslStatic(id: string): boolean {
  const idx = state.sslCertificates.findIndex((c) => c.id === id);
  if (idx === -1) return false;
  const [removed] = state.sslCertificates.splice(idx, 1);
  appendAudit(
    'SSL_DELETE',
    removed.domain,
    'Revoked and deleted SSL certificate',
    removed.serverId,
    'high-risk',
  );
  return true;
}

/* --- Deployments --- */
export function createDeploymentStatic(payload: {
  serverId: string;
  appName: string;
  framework: 'Laravel' | 'Next.js' | 'Node.js' | 'PHP' | 'Python';
  repository: string;
  branch: string;
  buildCommand: string;
  deployCommand: string;
}): { deployment?: DeploymentRecord; error?: string } {
  if (!payload.appName?.trim() || !payload.repository?.trim()) {
    return { error: 'Application name and Git repository URL are required.' };
  }
  const dep: DeploymentRecord = {
    id: `dep-${Date.now().toString(36)}`,
    serverId: String(payload.serverId || 'srv-prod-01'),
    websiteId: state.websites[0]?.id ?? 'site-1',
    appName: payload.appName.trim(),
    framework: payload.framework || 'Node.js',
    repository: payload.repository.trim(),
    branch: String(payload.branch || 'main').trim(),
    commitHash: Math.random().toString(16).slice(2, 9),
    buildCommand: String(payload.buildCommand || 'npm ci && npm run build'),
    deployCommand: String(payload.deployCommand || 'systemctl reload app.service'),
    envVars: [{ key: 'NODE_ENV', value: 'production', masked: false }],
    status: 'succeeded',
    durationSec: 24,
    deployedAt: new Date().toISOString(),
    logLines: [
      `[${new Date().toISOString().slice(11, 19)}] Cloned ${payload.repository} (${payload.branch || 'main'})`,
      `[${new Date().toISOString().slice(11, 19)}] Build succeeded cleanly.`,
      `[${new Date().toISOString().slice(11, 19)}] Service health verified.`,
    ],
  };
  state.deployments.unshift(dep);
  appendAudit(
    'DEPLOY_CREATE',
    dep.appName,
    `Configured and deployed ${dep.branch}`,
    dep.serverId,
  );
  return { deployment: structuredClone(dep) };
}

export function triggerDeployStatic(id: string): boolean {
  const dep = state.deployments.find((d) => d.id === id);
  if (!dep) return false;
  dep.commitHash = Math.random().toString(16).slice(2, 9);
  dep.status = 'succeeded';
  dep.deployedAt = new Date().toISOString();
  dep.logLines.push(
    `[${new Date().toISOString().slice(11, 19)}] Pulled commit ${dep.commitHash} on ${dep.branch} -> deployed successfully.`,
  );
  appendAudit(
    'DEPLOY_TRIGGER',
    dep.appName,
    `Deployed ${dep.branch} (${dep.commitHash})`,
    dep.serverId,
  );
  return true;
}

export function rollbackDeploymentStatic(id: string): boolean {
  const dep = state.deployments.find((d) => d.id === id);
  if (!dep) return false;
  dep.status = 'rolled_back';
  dep.logLines.push(
    `[${new Date().toISOString().slice(11, 19)}] Rolled back release to previous verified snapshot.`,
  );
  appendAudit(
    'DEPLOY_ROLLBACK',
    dep.appName,
    'Rolled back application release',
    dep.serverId,
    'warning',
  );
  return true;
}

/* --- Crons & Backups --- */
export function createCronStatic(payload: {
  serverId: string;
  name: string;
  expression: string;
  command: string;
  user: string;
}): { cronJob?: CronJob; error?: string } {
  const parsed = parseCronExpression(String(payload.expression ?? ''));
  if (!parsed.valid) return { error: parsed.error };
  if (!payload.name?.trim() || !payload.command?.trim()) {
    return { error: 'Cron job name and command are required.' };
  }
  const job: CronJob = {
    id: `cron-${Date.now().toString(36)}`,
    serverId: String(payload.serverId || 'srv-prod-01'),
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
  state.cronJobs.unshift(job);
  appendAudit(
    'CRON_CREATE',
    job.name,
    `Scheduled "${job.expression}" (${job.humanSchedule})`,
    job.serverId,
  );
  return { cronJob: structuredClone(job) };
}

export function toggleCronStatic(id: string): boolean {
  const job = state.cronJobs.find((c) => c.id === id);
  if (!job) return false;
  job.enabled = !job.enabled;
  appendAudit(
    'CRON_TOGGLE',
    job.name,
    `${job.enabled ? 'Enabled' : 'Paused'} scheduled job`,
    job.serverId,
  );
  return true;
}

export function deleteCronStatic(id: string): boolean {
  const idx = state.cronJobs.findIndex((c) => c.id === id);
  if (idx === -1) return false;
  const [removed] = state.cronJobs.splice(idx, 1);
  appendAudit('CRON_DELETE', removed.name, 'Deleted cron job', removed.serverId, 'warning');
  return true;
}

export function createBackupStatic(payload: {
  serverId: string;
  backupType: 'Full Server' | 'Website' | 'Database';
  storageLocation: 'Local Storage' | 'S3-Compatible' | 'SFTP Remote';
}): BackupArchive {
  const srv =
    state.servers.find((s) => s.id === payload.serverId) ?? state.servers[0];
  const archive: BackupArchive = {
    id: `bkp-${Date.now().toString(36)}`,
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
  state.backups.unshift(archive);
  appendAudit(
    'BACKUP_CREATE',
    archive.name,
    `Completed encrypted ${archive.backupType} backup to ${archive.storageLocation}`,
    srv.id,
  );
  return structuredClone(archive);
}

export function restoreBackupStatic(id: string): { message?: string } {
  const bkp = state.backups.find((b) => b.id === id);
  if (!bkp) return {};
  appendAudit(
    'BACKUP_RESTORE',
    bkp.name,
    `Restored verified ${bkp.backupType} archive on target server`,
    bkp.serverId,
    'high-risk',
  );
  return {
    message: `Archive ${bkp.name} verified (SHA-256) and restored cleanly.`,
  };
}

export function deleteBackupStatic(id: string): boolean {
  const idx = state.backups.findIndex((b) => b.id === id);
  if (idx === -1) return false;
  const [removed] = state.backups.splice(idx, 1);
  appendAudit(
    'BACKUP_DELETE',
    removed.name,
    'Purged backup archive from storage',
    removed.serverId,
    'high-risk',
  );
  return true;
}

/* --- Settings & Tokens --- */
export function saveThresholdsStatic(next: AlertRuleThresholds): AlertRuleThresholds {
  state.alertThresholds = { ...state.alertThresholds, ...next };
  appendAudit(
    'SETTINGS_THRESHOLDS',
    'monitoring.alerts',
    'Updated alert thresholds and notification channels',
  );
  return structuredClone(state.alertThresholds);
}

export function createTokenStatic(
  name: string,
  role: UserRole,
): { plaintextOnce?: string; error?: string } {
  if (!name?.trim()) return { error: 'Token name is required.' };
  const rawSecret = `nxp_live_${Math.random().toString(36).slice(2, 10)}${Math.random().toString(36).slice(2, 10)}`;
  state.apiTokens.unshift({
    id: `tok-${Date.now().toString(36)}`,
    name: name.trim(),
    prefix: rawSecret.slice(0, 13),
    role: role || 'Operator',
    lastUsedAt: 'Never',
    expiresAt: '2027-12-01',
  });
  appendAudit('API_TOKEN_CREATE', name.trim(), `Issued scoped API token (${role})`);
  return { plaintextOnce: rawSecret };
}

export function revokeTokenStatic(id: string): boolean {
  const idx = state.apiTokens.findIndex((t) => t.id === id);
  if (idx === -1) return false;
  const [removed] = state.apiTokens.splice(idx, 1);
  appendAudit(
    'API_TOKEN_REVOKE',
    removed.name,
    'Revoked API token',
    'srv-prod-01',
    'warning',
  );
  return true;
}

/* --- File Manager --- */
export function listFilesStatic(requestedDir: string): {
  path?: string;
  entries?: FileEntry[];
  error?: string;
} {
  const check = validateFilePath('/', requestedDir.trim() || '/var/www');
  if (!check.valid) {
    return { error: check.error };
  }
  return {
    path: check.normalizedPath,
    entries: structuredClone(fileTree[check.normalizedPath] ?? []),
  };
}

export function getFileTreeStatic(): Record<string, { name: string; path: string }[]> {
  const tree: Record<string, { name: string; path: string }[]> = {};
  for (const [dirPath, entries] of Object.entries(fileTree)) {
    if (!validateFilePath('/', dirPath).valid) continue;
    tree[dirPath] = entries
      .filter((e) => e.type === 'dir' && validateFilePath('/', e.path).valid)
      .map((e) => ({ name: e.name, path: e.path }))
      .sort((a, b) => a.name.localeCompare(b.name));
  }
  return tree;
}

export function searchFilesStatic(
  query: string,
  scope: 'all' | 'current',
  dirPath: string,
): FileEntry[] {
  const q = query.trim().toLowerCase();
  const currentDir = normalizePosixPath(dirPath || '/var/www');
  if (!q) {
    return structuredClone(fileTree[currentDir] ?? []);
  }

  const results: FileEntry[] = [];
  for (const [keyDir, entries] of Object.entries(fileTree)) {
    if (!validateFilePath('/', keyDir).valid) continue;
    if (scope === 'current' && keyDir !== currentDir) continue;
    for (const entry of entries) {
      if (
        entry.name.toLowerCase().includes(q) ||
        entry.path.toLowerCase().includes(q)
      ) {
        results.push(structuredClone(entry));
      }
    }
  }
  return results;
}

export function mutateFilesStatic(payload: {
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
}): { entries?: FileEntry[]; error?: string } {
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

  const list = fileTree[check.normalizedPath] ?? [];

  if (action === 'create') {
    const cleanName = String(name ?? '').trim();
    if (!cleanName || cleanName.includes('/') || cleanName.includes('..')) {
      return { error: 'Invalid file or directory name.' };
    }
    const fullPath = joinPosixPath(check.normalizedPath, cleanName);
    const targetCheck = validateFilePath('/', fullPath);
    if (!targetCheck.valid) return { error: targetCheck.error };

    const entry: FileEntry = {
      name: cleanName,
      path: fullPath,
      type:
        type === 'dir'
          ? 'dir'
          : cleanName.endsWith('.tar.gz') || cleanName.endsWith('.zip')
            ? 'archive'
            : 'file',
      sizeBytes: type === 'dir' ? 4096 : byteLength(String(content ?? '')),
      permissions: type === 'dir' ? '0755' : '0644',
      owner: check.normalizedPath.startsWith('/etc') ? 'root:root' : 'www-data:www-data',
      modifiedAt: formatNowTimestamp(),
      content: type === 'dir' ? undefined : String(content ?? ''),
    };
    fileTree[check.normalizedPath] = [entry, ...list.filter((e) => e.name !== cleanName)];
    if (entry.type === 'dir' && !fileTree[fullPath]) {
      fileTree[fullPath] = [];
    }
    appendAudit('FILE_CREATE', fullPath, `Created ${entry.type} (${entry.permissions})`);
    return { entries: structuredClone(fileTree[check.normalizedPath]) };
  }

  if (action === 'upload') {
    const incoming = Array.isArray(files) ? files : [];
    if (incoming.length === 0) {
      return { error: 'Select at least one file to upload.' };
    }
    let nextList = [...list];
    for (const rawFile of incoming) {
      const cleanName = String(rawFile?.name ?? '').trim();
      if (!cleanName || cleanName.includes('/') || cleanName.includes('..')) {
        return { error: `Invalid uploaded filename "${cleanName}".` };
      }
      const fullPath = joinPosixPath(check.normalizedPath, cleanName);
      const targetCheck = validateFilePath('/', fullPath);
      if (!targetCheck.valid) return { error: targetCheck.error };

      const textContent = String(rawFile?.content ?? '');
      const entry: FileEntry = {
        name: cleanName,
        path: fullPath,
        type:
          cleanName.endsWith('.tar.gz') || cleanName.endsWith('.zip')
            ? 'archive'
            : 'file',
        sizeBytes:
          typeof rawFile?.sizeBytes === 'number' && rawFile.sizeBytes >= 0
            ? rawFile.sizeBytes
            : byteLength(textContent),
        permissions: '0644',
        owner: check.normalizedPath.startsWith('/etc') ? 'root:root' : 'www-data:www-data',
        modifiedAt: formatNowTimestamp(),
        content: textContent,
      };
      nextList = [entry, ...nextList.filter((e) => e.name !== cleanName)];
      appendAudit(
        'FILE_UPLOAD',
        fullPath,
        `Uploaded ${cleanName} (${entry.sizeBytes} bytes)`,
      );
    }
    fileTree[check.normalizedPath] = nextList;
    return { entries: structuredClone(nextList) };
  }

  if (action === 'save') {
    const target = list.find((e) => e.name === name);
    if (!target) return { error: 'File not found.' };
    const targetCheck = validateFilePath('/', target.path);
    if (!targetCheck.valid) return { error: targetCheck.error };
    target.content = String(content ?? '');
    target.sizeBytes = byteLength(target.content);
    target.modifiedAt = formatNowTimestamp();
    appendAudit('FILE_EDIT', target.path, `Saved file contents (${target.sizeBytes} bytes)`);
    return { entries: structuredClone(list) };
  }

  if (action === 'rename') {
    const oldName = String(name ?? '').trim();
    const cleanNew = String(newName ?? '').trim();
    if (!cleanNew || cleanNew.includes('/') || cleanNew.includes('..')) {
      return { error: 'Invalid new name.' };
    }
    const target = list.find((e) => e.name === oldName);
    if (!target) return { error: 'Entry not found.' };
    if (oldName !== cleanNew && list.some((e) => e.name === cleanNew)) {
      return { error: `"${cleanNew}" already exists in this directory.` };
    }
    const oldPath = target.path;
    const newPath = joinPosixPath(check.normalizedPath, cleanNew);
    const oldCheck = validateFilePath('/', oldPath);
    const newCheck = validateFilePath('/', newPath);
    if (!oldCheck.valid) return { error: oldCheck.error };
    if (!newCheck.valid) return { error: newCheck.error };

    target.name = cleanNew;
    target.path = newPath;
    target.modifiedAt = formatNowTimestamp();
    if (target.type === 'dir' && oldPath !== newPath) {
      cloneSubtree(oldPath, newPath);
      removeSubtree(oldPath);
    }
    appendAudit('FILE_RENAME', oldPath, `Renamed to ${newPath}`);
    return { entries: structuredClone(fileTree[check.normalizedPath]) };
  }

  if (action === 'copy' || action === 'move') {
    const selectedNames: string[] = Array.isArray(names)
      ? names.map(String)
      : name
        ? [String(name)]
        : [];
    if (selectedNames.length === 0) {
      return { error: 'Select at least one item.' };
    }
    const destCheck = validateFilePath('/', String(targetDir || ''));
    if (!destCheck.valid) return { error: destCheck.error };
    const destPath = destCheck.normalizedPath;
    ensureDirectoryScaffold(destPath);
    const destList = fileTree[destPath] ?? [];

    for (const itemName of selectedNames) {
      const entry = list.find((e) => e.name === itemName);
      if (!entry) continue;
      if (!validateFilePath('/', entry.path).valid) {
        return {
          error: `Restricted entry "${entry.path}" cannot be ${action === 'copy' ? 'copied' : 'moved'}.`,
        };
      }
      const nextEntryPath = joinPosixPath(destPath, entry.name);
      if (!validateFilePath('/', nextEntryPath).valid) {
        return { error: `Destination "${nextEntryPath}" is restricted.` };
      }
      if (
        entry.type === 'dir' &&
        (destPath === entry.path || destPath.startsWith(`${entry.path}/`))
      ) {
        return {
          error: `Cannot ${action} folder "${entry.name}" into itself or a subdirectory.`,
        };
      }

      const cloned: FileEntry = {
        ...entry,
        path: nextEntryPath,
        modifiedAt: formatNowTimestamp(),
      };
      fileTree[destPath] = [
        cloned,
        ...(fileTree[destPath] ?? destList).filter((e) => e.name !== entry.name),
      ];
      if (entry.type === 'dir') {
        cloneSubtree(entry.path, nextEntryPath);
      }

      if (action === 'move' && destPath !== check.normalizedPath) {
        fileTree[check.normalizedPath] = (fileTree[check.normalizedPath] ?? []).filter(
          (e) => e.name !== entry.name,
        );
        if (entry.type === 'dir') {
          removeSubtree(entry.path);
        }
      }
      appendAudit(
        action === 'copy' ? 'FILE_COPY' : 'FILE_MOVE',
        entry.path,
        `${action === 'copy' ? 'Copied' : 'Moved'} to ${nextEntryPath}`,
      );
    }

    return { entries: structuredClone(fileTree[check.normalizedPath] ?? []) };
  }

  if (action === 'chmod') {
    const selectedNames: string[] = Array.isArray(names)
      ? names.map(String)
      : name
        ? [String(name)]
        : [];
    if (!/^0?[0-7]{3}$/.test(String(permissions ?? ''))) {
      return {
        error: 'Permissions must be valid octal mode (e.g., 0644 or 0755).',
      };
    }
    const modeStr = String(permissions).padStart(4, '0');
    let updated = 0;
    for (const itemName of selectedNames) {
      const target = list.find((e) => e.name === itemName);
      if (!target) continue;
      const targetCheck = validateFilePath('/', target.path);
      if (!targetCheck.valid) return { error: targetCheck.error };
      target.permissions = modeStr;
      target.modifiedAt = formatNowTimestamp();
      appendAudit('FILE_CHMOD', target.path, `Changed permissions to ${modeStr}`);
      updated++;
    }
    if (updated === 0) return { error: 'Entry not found.' };
    return { entries: structuredClone(list) };
  }

  if (action === 'compress') {
    const selectedNames: string[] = Array.isArray(names)
      ? names.map(String)
      : name
        ? [String(name)]
        : [];
    const ext = format === 'zip' ? '.zip' : '.tar.gz';
    const rawArchive = String(
      archiveName ||
        (selectedNames.length === 1 ? selectedNames[0] : 'archive'),
    ).trim();
    const baseArchive =
      rawArchive.replace(/\.(tar\.gz|tgz|zip)$/i, '') || 'archive';
    const finalArchiveName = `${baseArchive}${ext}`;
    if (finalArchiveName.includes('/') || finalArchiveName.includes('..')) {
      return { error: 'Invalid archive name.' };
    }
    const fullPath = joinPosixPath(check.normalizedPath, finalArchiveName);
    const targetCheck = validateFilePath('/', fullPath);
    if (!targetCheck.valid) return { error: targetCheck.error };

    const entry: FileEntry = {
      name: finalArchiveName,
      path: fullPath,
      type: 'archive',
      sizeBytes: Math.max(4096, selectedNames.length * 14336),
      permissions: '0644',
      owner: 'www-data:www-data',
      modifiedAt: formatNowTimestamp(),
    };
    fileTree[check.normalizedPath] = [
      entry,
      ...list.filter((e) => e.name !== finalArchiveName),
    ];
    appendAudit(
      'FILE_COMPRESS',
      fullPath,
      `Compressed ${selectedNames.join(', ') || 'items'} into ${finalArchiveName}`,
    );
    return { entries: structuredClone(fileTree[check.normalizedPath]) };
  }

  if (action === 'extract') {
    const target = list.find((e) => e.name === name);
    if (!target) return { error: 'Archive not found.' };
    const destCheck = validateFilePath('/', String(targetDir || check.normalizedPath));
    if (!destCheck.valid) return { error: destCheck.error };
    const destPath = destCheck.normalizedPath;
    ensureDirectoryScaffold(destPath);

    const folderSlug =
      target.name.replace(/\.(tar\.gz|tgz|zip)$/i, '') || 'extracted';
    const extractedDirPath = joinPosixPath(destPath, folderSlug);
    if (!validateFilePath('/', extractedDirPath).valid) {
      return { error: 'Extraction target path is restricted.' };
    }

    const dirEntry: FileEntry = {
      name: folderSlug,
      path: extractedDirPath,
      type: 'dir',
      sizeBytes: 4096,
      permissions: '0755',
      owner: 'www-data:www-data',
      modifiedAt: formatNowTimestamp(),
    };
    fileTree[destPath] = [
      dirEntry,
      ...(fileTree[destPath] ?? []).filter((e) => e.name !== folderSlug),
    ];
    if (!fileTree[extractedDirPath]) {
      fileTree[extractedDirPath] = [
        {
          name: 'README.txt',
          path: joinPosixPath(extractedDirPath, 'README.txt'),
          type: 'file',
          sizeBytes: 128,
          permissions: '0644',
          owner: 'www-data:www-data',
          modifiedAt: formatNowTimestamp(),
          content: `Extracted from ${target.name} on ${formatNowTimestamp()}\n`,
        },
      ];
    }
    appendAudit(
      'FILE_EXTRACT',
      target.path,
      `Extracted archive into ${extractedDirPath}`,
    );
    return { entries: structuredClone(fileTree[check.normalizedPath]) };
  }

  if (action === 'delete') {
    const selectedNames: string[] = Array.isArray(names)
      ? names.map(String)
      : name
        ? [String(name)]
        : [];
    if (selectedNames.length === 0) {
      return { error: 'Select at least one item to delete.' };
    }
    const skipTrash = Boolean(permanent) || check.normalizedPath === '/.trash';

    for (const itemName of selectedNames) {
      const target = list.find((e) => e.name === itemName);
      if (!target) continue;
      const targetCheck = validateFilePath('/', target.path);
      if (!targetCheck.valid) return { error: targetCheck.error };

      if (!skipTrash) {
        if (!fileTree['/.trash']) fileTree['/.trash'] = [];
        const trashEntry: FileEntry = {
          ...target,
          path: joinPosixPath('/.trash', target.name),
          originalDir: check.normalizedPath,
          modifiedAt: formatNowTimestamp(),
        };
        fileTree['/.trash'] = [
          trashEntry,
          ...fileTree['/.trash'].filter((e) => e.name !== target.name),
        ];
        if (target.type === 'dir') {
          cloneSubtree(target.path, trashEntry.path);
          removeSubtree(target.path);
        }
      } else if (target.type === 'dir') {
        removeSubtree(target.path);
      }

      fileTree[check.normalizedPath] = (fileTree[check.normalizedPath] ?? []).filter(
        (e) => e.name !== itemName,
      );
      appendAudit(
        skipTrash ? 'FILE_DELETE_PERMANENT' : 'FILE_TRASH',
        target.path,
        skipTrash
          ? 'Permanently deleted file system entry'
          : 'Moved entry to /.trash',
        'srv-prod-01',
        skipTrash ? 'high-risk' : 'warning',
      );
    }

    return { entries: structuredClone(fileTree[check.normalizedPath] ?? []) };
  }

  if (action === 'restore') {
    const selectedNames: string[] = Array.isArray(names)
      ? names.map(String)
      : name
        ? [String(name)]
        : [];
    const trashList = fileTree['/.trash'] ?? [];
    for (const itemName of selectedNames) {
      const target = trashList.find((e) => e.name === itemName);
      if (!target) continue;
      const restoreDir = target.originalDir || '/var/www';
      if (!validateFilePath('/', restoreDir).valid) continue;
      ensureDirectoryScaffold(restoreDir);
      const restoredPath = joinPosixPath(restoreDir, target.name);
      const restoredEntry: FileEntry = {
        ...target,
        path: restoredPath,
        originalDir: undefined,
        modifiedAt: formatNowTimestamp(),
      };
      fileTree[restoreDir] = [
        restoredEntry,
        ...(fileTree[restoreDir] ?? []).filter((e) => e.name !== target.name),
      ];
      if (target.type === 'dir') {
        cloneSubtree(target.path, restoredPath);
        removeSubtree(target.path);
      }
      fileTree['/.trash'] = (fileTree['/.trash'] ?? []).filter(
        (e) => e.name !== itemName,
      );
      appendAudit(
        'FILE_RESTORE',
        restoredPath,
        `Restored from /.trash to ${restoreDir}`,
      );
    }
    return { entries: structuredClone(fileTree[check.normalizedPath] ?? []) };
  }

  if (action === 'empty-trash') {
    for (const item of fileTree['/.trash'] ?? []) {
      if (item.type === 'dir') removeSubtree(item.path);
    }
    fileTree['/.trash'] = [];
    appendAudit(
      'FILE_EMPTY_TRASH',
      '/.trash',
      'Emptied Trash permanently',
      'srv-prod-01',
      'high-risk',
    );
    return { entries: structuredClone(fileTree[check.normalizedPath] ?? []) };
  }

  return { error: 'Unsupported file manager action.' };
}

/* --- Terminal --- */
export function execTerminalCommandStatic(
  serverId: string,
  command: string,
): { output?: string; error?: string } {
  const cmd = command.trim();
  const srv = getLiveServerOverlay(
    state.servers.find((s) => s.id === serverId) ?? state.servers[0],
  );
  if (!cmd) return { error: 'Empty command.' };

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
    const def = state.phpVersions.find((p) => p.isDefault) ?? state.phpVersions[0];
    output = `PHP ${def.version}.4 (cli) (built: Nov 21 2026 11:04:12) (NTS)\nCopyright (c) The PHP Group\nZend Engine v4.4.0, with Zend OPcache v${def.version}.4`;
  } else if (cmd.startsWith('systemctl')) {
    output = state.services
      .filter((s) => s.serverId === srv.id)
      .map(
        (s) =>
          `${s.name.padEnd(18)} loaded ${s.status.padEnd(10)} ${s.displayName}`,
      )
      .join('\n');
  } else if (cmd.startsWith('ss')) {
    output =
      'Netid  State   Recv-Q  Send-Q  Local Address:Port   Peer Address:Port\ntcp    LISTEN  0       511     0.0.0.0:80           0.0.0.0:*\ntcp    LISTEN  0       511     0.0.0.0:443          0.0.0.0:*\ntcp    LISTEN  0       128     10.12.0.14:22        0.0.0.0:*';
  } else if (cmd.startsWith('ls')) {
    output = (fileTree['/var/www'] ?? [])
      .map(
        (f) =>
          `${f.permissions} ${f.owner.padEnd(18)} ${String(f.sizeBytes).padStart(8)} ${f.name}`,
      )
      .join('\n');
  } else {
    output = `Command "${base}" is not in the NEXUS Agent allowlist. Type "help" to inspect permitted diagnostic commands.`;
  }

  appendAudit('TERMINAL_EXEC', srv.name, `Executed terminal command: ${cmd}`, srv.id);
  return { output };
}

/* --- Rule-Based Static Diagnostics --- */
export function runStaticDiagnostics(
  serverId: string,
  question: string,
  focus: 'infrastructure_root_cause' | 'security_hardening' | 'webserver_tuning',
): string {
  const srv = getLiveServerOverlay(
    state.servers.find((s) => s.id === serverId) ?? state.servers[0],
  );
  const ramPct = Math.round((srv.ramUsedGb / Math.max(1, srv.ramTotalGb)) * 100);
  const diskPct = Math.round((srv.diskUsedGb / Math.max(1, srv.diskTotalGb)) * 100);
  const serverServices = state.services.filter((s) => s.serverId === srv.id);
  const inactiveServices = serverServices.filter((s) => s.status !== 'active');
  const serverAlerts = state.alerts.filter(
    (a) => a.serverId === srv.id && !a.acknowledged,
  );
  const serverRules = state.firewallRules.filter((r) => r.serverId === srv.id);
  const expiringSsl = state.sslCertificates.filter(
    (c) => c.serverId === srv.id && c.daysRemaining <= 30,
  );
  const defaultPhp =
    state.phpVersions.find((p) => p.isDefault) ?? state.phpVersions[0];

  if (focus === 'security_hardening') {
    const fwEnabled = Boolean(state.firewallEnabled[srv.id]);
    const bannedCount = state.fail2banJails
      .filter((j) => j.serverId === srv.id)
      .reduce((sum, j) => sum + j.bannedIps.length, 0);
    return [
      `Summary (${srv.name} · Security Posture)`,
      `Query: "${question.trim()}"`,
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
    ].join('\n');
  }

  return [
    `Summary (${srv.name} · ${srv.os})`,
    `Query: "${question.trim()}"`,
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
  ].join('\n');
}
