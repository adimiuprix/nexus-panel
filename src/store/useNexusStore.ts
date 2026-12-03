import { create } from 'zustand';
import { persist } from 'zustand/middleware';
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
} from '../data/seedData';
import type {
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
  Website,
} from '../types/nexus';
import {
  generateNginxVhostConfig,
  getWebsiteProjectRoot,
  joinPosixPath,
  normalizePosixPath,
  sanitizeIdentifierFromDomain,
  validateDomainName,
  validateIpAddress,
  validateNginxConfigSyntax,
  parseWebsiteDomainLines,
  parseWebsiteAliases,
} from '../utils/nexusRules';

interface NexusState extends AppStatePayload {
  fileTree: Record<string, FileEntry[]>;
  
  // Actions
  login: (email: string, password: string, twoFactorCode?: string) => Promise<{ success: boolean; error?: string; user?: UserAccount }>;
  logout: () => void;
  toggle2FA: (enabled: boolean) => void;
  
  // Server actions
  addServer: (data: Partial<ServerNode>) => { success: boolean; error?: string; server?: ServerNode };
  enrollServer: (id: string) => { success: boolean; server?: ServerNode };
  healthCheckServer: (id: string) => void;
  toggleServerConnection: (id: string) => void;
  removeServer: (id: string) => void;
  getLiveHostOverlay: (server: ServerNode) => ServerNode;
  
  // Website actions
  addWebsite: (data: any) => { success: boolean; error?: string; website?: Website };
  updateWebsite: (id: string, data: Partial<Website>) => { success: boolean; error?: string };
  deleteWebsite: (id: string) => void;
  
  // PHP actions
  updatePhp: (version: string, action: string, data?: any) => { success: boolean; error?: string };
  
  // Runtime process actions
  controlProcess: (id: string, action: string) => { success: boolean; process?: RuntimeProcess };
  
  // Database actions
  addDatabase: (data: any) => { success: boolean; error?: string; database?: DatabaseInstance };
  backupDatabase: (id: string) => { success: boolean; backup?: BackupArchive };
  deleteDatabase: (id: string) => void;
  
  // Firewall actions
  addFirewallRule: (data: any) => { success: boolean; error?: string };
  toggleFirewallRule: (id: string) => void;
  deleteFirewallRule: (id: string) => void;
  toggleFirewall: (serverId: string) => void;
  
  // SSL actions
  renewSslCert: (id: string) => void;
  deleteSslCert: (id: string) => void;
  
  // Deployment actions
  triggerDeployment: (data: any) => { success: boolean; deployment?: DeploymentRecord };
  rollbackDeployment: (id: string) => void;
  
  // Service actions
  controlService: (id: string, action: string) => void;
  
  // Cron actions
  addCronJob: (data: any) => { success: boolean; error?: string };
  toggleCronJob: (id: string) => void;
  deleteCronJob: (id: string) => void;
  
  // Backup actions
  createBackup: (data: any) => { success: boolean; backup?: BackupArchive };
  restoreBackup: (id: string) => void;
  deleteBackup: (id: string) => void;
  
  // Alert actions
  acknowledgeAlert: (id: string) => void;
  updateAlertThresholds: (data: Partial<typeof INITIAL_THRESHOLDS>) => void;
  
  // User actions
  addUser: (data: any) => { success: boolean; error?: string };
  updateUser: (id: string, data: Partial<UserAccount>) => void;
  deleteUser: (id: string) => void;
  
  // API Token actions
  generateApiToken: (data: any) => { success: boolean; token?: string };
  revokeApiToken: (id: string) => void;
  
  // File manager actions
  listFiles: (path: string) => FileEntry[];
  createFile: (path: string, name: string, type: 'file' | 'dir', content?: string) => { success: boolean; error?: string };
  updateFile: (path: string, content: string) => { success: boolean; error?: string };
  deleteFile: (path: string) => { success: boolean; error?: string };
  
  // Telemetry
  getTelemetry: (serverId: string, range: TimeRange) => { server: ServerNode; series: MetricSample[] };
  
  // Audit log helper
  appendAudit: (action: string, resource: string, details: string, serverId?: string, severity?: AuditLogEntry['severity']) => void;
}

// Helper functions
function ensureDirectoryScaffold(
  fileTree: Record<string, FileEntry[]>,
  targetDir: string,
  owner = 'www-data:www-data'
): void {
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
        modifiedAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
      });
    }
    if (!fileTree[current]) {
      fileTree[current] = [];
    }
  }
}

function getLiveHostOverlay(server: ServerNode): ServerNode {
  if (!server.isLiveHost) {
    if (server.status === 'offline') return server;
    const jitter = Math.sin(Date.now() / 4000 + server.name.length) * 1.8;
    return {
      ...server,
      cpuUsage: Number(Math.max(2, Math.min(99, server.cpuUsage + jitter)).toFixed(1)),
      networkInMbps: Number(Math.max(1, server.networkInMbps + jitter * 4).toFixed(1)),
      networkOutMbps: Number(Math.max(1, server.networkOutMbps + jitter * 5).toFixed(1)),
      lastSeenAt: new Date().toISOString(),
    };
  }

  // For live host, use real OS metrics if available (browser won't have this)
  // Fall back to simulation
  const totalMemGb = 16; // Simulated
  const freeMemGb = 8; // Simulated
  const usedMemGb = Math.max(0.4, totalMemGb - freeMemGb);
  const loads = [0.5, 0.4, 0.3]; // Simulated
  const cpuCount = 8; // Simulated
  const cpuPercent = Math.min(
    98,
    Math.max(4, Number(((loads[0] / Math.max(1, cpuCount)) * 100 + 18 + Math.sin(Date.now() / 5000) * 3).toFixed(1)))
  );

  return {
    ...server,
    cpuCores: Math.max(server.cpuCores, cpuCount),
    ramTotalGb: Number(Math.max(server.ramTotalGb, totalMemGb).toFixed(1)),
    ramUsedGb: Number((server.ramTotalGb * (usedMemGb / Math.max(1, totalMemGb))).toFixed(1)),
    cpuUsage: cpuPercent,
    loadAverage: [
      Number(loads[0].toFixed(2)),
      Number(loads[1].toFixed(2)),
      Number(loads[2].toFixed(2)),
    ],
    uptimeSeconds: Math.floor(Date.now() / 1000),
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
  const baseRam = server.status === 'offline' ? 0 : (server.ramUsedGb / Math.max(1, server.ramTotalGb)) * 100;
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
      cpu: server.status === 'offline' ? 0 : Number(Math.max(2, Math.min(99, baseCpu + wave)).toFixed(1)),
      ram: server.status === 'offline' ? 0 : Number(Math.max(8, Math.min(98, baseRam + wave * 0.35)).toFixed(1)),
      diskIo: server.status === 'offline' ? 0 : Number(Math.max(2, 24 + wave * 1.4).toFixed(1)),
      netIn: server.status === 'offline' ? 0 : Number(Math.max(2, baseNetIn + wave * 8).toFixed(1)),
      netOut: server.status === 'offline' ? 0 : Number(Math.max(4, baseNetOut + wave * 11).toFixed(1)),
      load: server.status === 'offline' ? 0 : Number(Math.max(0.1, server.loadAverage[0] + wave * 0.06).toFixed(2)),
    });
  }
  return samples;
}

export const useNexusStore = create<NexusState>()(
  persist(
    (set, get) => ({
      // Initial state
      currentUser: null,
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
      fileTree: structuredClone(INITIAL_FILES),

      // Auth actions
      login: async (email: string, password: string, twoFactorCode?: string) => {
        const state = get();
        if (!email || !password) {
          return { success: false, error: 'Email and password are required.' };
        }
        const found = state.users.find((u) => u.email.toLowerCase() === email.trim().toLowerCase()) ?? state.users[0];
        
        if (found.twoFactorEnabled && twoFactorCode !== undefined && String(twoFactorCode).trim() !== '' && String(twoFactorCode).trim().length < 6) {
          return { success: false, error: 'Enter a valid 6-digit 2FA verification code.' };
        }
        
        found.lastLoginAt = new Date().toISOString();
        set({ currentUser: found });
        get().appendAudit('AUTH_LOGIN', found.email, `Authenticated session (${found.role})`, state.servers[0]?.id ?? 'srv-prod-01');
        return { success: true, user: found };
      },

      logout: () => {
        const state = get();
        const prevEmail = state.currentUser?.email ?? 'unknown';
        get().appendAudit('AUTH_LOGOUT', prevEmail, 'Signed out of NEXUS Panel session');
        set({ currentUser: null });
      },

      toggle2FA: (enabled: boolean) => {
        const state = get();
        if (!state.currentUser) return;
        
        set((state) => ({
          currentUser: state.currentUser ? { ...state.currentUser, twoFactorEnabled: enabled } : null,
          users: state.users.map((u) =>
            u.id === state.currentUser?.id ? { ...u, twoFactorEnabled: enabled } : u
          ),
        }));
        
        get().appendAudit(
          'SECURITY_2FA_UPDATE',
          state.currentUser.email,
          `${enabled ? 'Enabled' : 'Disabled'} Two-Factor Authentication`
        );
      },

      // Server actions
      addServer: (data) => {
        const state = get();
        const { name, hostname, ipAddress, os: osName, region, group, tags } = data;
        
        if (!name?.trim() || !hostname?.trim()) {
          return { success: false, error: 'Server name and hostname are required.' };
        }
        
        const ipCheck = validateIpAddress(String(ipAddress ?? ''));
        if (!ipCheck.valid) {
          return { success: false, error: ipCheck.error };
        }

        const id = `srv-${Date.now().toString(36)}`;
        const enrollmentToken = `nxp_enroll_${Math.random().toString(36).slice(2, 14)}`;
        const newServer: ServerNode = {
          id,
          name: String(name).trim(),
          hostname: String(hostname).trim(),
          ipAddress: String(ipAddress).trim(),
          publicIp: String(ipAddress).trim(),
          os: String(osName || 'Ubuntu 24.04.1 LTS'),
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
          group: String(group || 'General Pool'),
          tags: Array.isArray(tags) ? tags : String(tags || 'vps').split(',').map((t) => t.trim()).filter(Boolean),
          region: String(region || 'Frankfurt (eu-central-1)'),
          lastSeenAt: new Date().toISOString(),
          partitions: [
            { mountPoint: '/', filesystem: 'ext4', usedGb: 24, totalGb: 160, ioReadMbps: 4.1, ioWriteMbps: 2.3 },
          ],
          interfaces: [
            { name: 'eth0', ipv4: String(ipAddress).trim(), rxMbps: 14.2, txMbps: 19.6, packetsPerSec: 1200 },
          ],
        };

        set((state) => ({
          servers: [...state.servers, newServer],
          firewallEnabled: { ...state.firewallEnabled, [id]: true },
          firewallRules: [
            ...state.firewallRules,
            {
              id: `fw-${Date.now()}`,
              serverId: id,
              port: '22',
              protocol: 'TCP',
              action: 'ALLOW',
              sourceIp: '0.0.0.0/0',
              comment: 'Default SSH access',
              protected: true,
            },
          ],
        }));

        get().appendAudit('SERVER_REGISTER', newServer.name, `Registered VPS ${newServer.ipAddress} with pending agent enrollment`, id);
        return { success: true, server: newServer };
      },

      enrollServer: (id) => {
        const state = get();
        const srv = state.servers.find((s) => s.id === id);
        if (!srv) return { success: false };

        set((state) => ({
          servers: state.servers.map((s) =>
            s.id === id
              ? { ...s, agentStatus: 'connected', status: 'online', lastSeenAt: new Date().toISOString() }
              : s
          ),
        }));

        get().appendAudit('AGENT_ENROLLED', srv.name, `mTLS agent handshake verified (v${srv.agentVersion})`, srv.id);
        return { success: true, server: get().servers.find((s) => s.id === id) };
      },

      healthCheckServer: (id) => {
        set((state) => ({
          servers: state.servers.map((s) => {
            if (s.id !== id) return s;
            const newAgentStatus = s.agentStatus === 'pending' ? 'connected' : s.agentStatus;
            const newStatus = newAgentStatus === 'disconnected' ? 'offline' : s.cpuUsage > 85 ? 'warning' : 'online';
            return { ...s, agentStatus: newAgentStatus, status: newStatus, lastSeenAt: new Date().toISOString() };
          }),
        }));
        
        const srv = get().servers.find((s) => s.id === id);
        if (srv) {
          get().appendAudit('SERVER_HEALTH_CHECK', srv.name, `Health probe completed: status ${srv.status}`, srv.id);
        }
      },

      toggleServerConnection: (id) => {
        set((state) => ({
          servers: state.servers.map((s) => {
            if (s.id !== id) return s;
            const isConnecting = s.agentStatus === 'connected';
            return {
              ...s,
              agentStatus: isConnecting ? 'disconnected' : 'connected',
              status: isConnecting ? 'offline' : 'online',
              lastSeenAt: isConnecting ? s.lastSeenAt : new Date().toISOString(),
            };
          }),
        }));

        const srv = get().servers.find((s) => s.id === id);
        if (srv) {
          if (srv.agentStatus === 'disconnected') {
            get().appendAudit('SERVER_DISCONNECT', srv.name, 'Agent connection suspended by administrator', srv.id, 'warning');
          } else {
            get().appendAudit('SERVER_CONNECT', srv.name, 'Agent reconnected and telemetry stream resumed', srv.id);
          }
        }
      },

      removeServer: (id) => {
        const state = get();
        const removed = state.servers.find((s) => s.id === id);
        if (!removed) return;

        set((state) => ({
          servers: state.servers.filter((s) => s.id !== id),
        }));

        get().appendAudit('SERVER_REMOVE', removed.name, `Removed server ${removed.ipAddress} from control plane`, removed.id, 'high-risk');
      },

      getLiveHostOverlay,

      // Website actions
      addWebsite: (data) => {
        const state = get();
        const {
          serverId,
          domainInput,
          domain,
          aliases,
          documentRoot,
          description,
          webServer,
          phpVersion,
          sitePreset,
          proxyTarget,
          sslEnabled,
          forceHttps,
          enableLogs,
          ftp,
          database,
        } = data;

        let cleanDomain = '';
        let cleanAliases: string[] = [];
        let ports: number[] = [80];
        let pathSlug = '';

        if (typeof domainInput === 'string') {
          const parsed = parseWebsiteDomainLines(domainInput);
          if (!parsed.valid) {
            return { success: false, error: parsed.error };
          }
          cleanDomain = parsed.primaryDomain;
          cleanAliases = parsed.aliases;
          ports = parsed.ports;
          pathSlug = parsed.pathSlug;
        } else {
          const domainCheck = validateDomainName(String(domain ?? ''));
          if (!domainCheck.valid) {
            return { success: false, error: domainCheck.error };
          }
          cleanDomain = String(domain).trim().toLowerCase();
          const aliasCheck = parseWebsiteAliases(String(aliases ?? ''), cleanDomain);
          if (!aliasCheck.valid) {
            return { success: false, error: aliasCheck.error };
          }
          cleanAliases = aliasCheck.aliases;
          pathSlug = cleanDomain.replace(/^\*\./, '');
        }

        const rawRoot = String(documentRoot ?? '').trim();
        const root = !rawRoot || rawRoot === '/www/wwwroot' ? `/www/wwwroot/${pathSlug}` : rawRoot.replace(/\/+$/, '');
        const cleanDescription = String(description ?? '').trim();
        const engine = (webServer || 'Nginx') as Website['webServer'];
        const php = String(phpVersion || '8.4');
        const preset = (sitePreset || 'Standard Web') as NonNullable<Website['sitePreset']>;
        const cleanProxyTarget = String(proxyTarget || 'http://127.0.0.1:3001').trim();
        const ssl = Boolean(sslEnabled);
        const targetServerId = String(serverId || state.servers[0]?.id || 'srv-prod-01');

        // Optional Database provisioning
        let createdDbName: string | null = null;
        if (database && database.engine && database.engine !== 'Not create') {
          const dbEngine = database.engine as 'MySQL' | 'MariaDB' | 'PostgreSQL';
          const dbName = String(database.name || sanitizeIdentifierFromDomain(pathSlug)).trim();
          const dbUser = String(database.username || dbName).trim();
          const dbPassword = String(database.password ?? '');
          
          if (!/^[a-zA-Z][a-zA-Z0-9_]{1,48}$/.test(dbName)) {
            return {
              success: false,
              error: 'Database name must start with a letter and use letters, numbers, or underscores only.',
            };
          }
          if (dbPassword.length < 8) {
            return { success: false, error: 'Database password must be at least 8 characters.' };
          }
          
          const srv = state.servers.find((s) => s.id === targetServerId) ?? state.servers[0];
          const db: DatabaseInstance = {
            id: `db-${Date.now().toString(36)}`,
            serverId: srv.id,
            name: dbName,
            engine: dbEngine,
            version: dbEngine === 'PostgreSQL' ? '16.4' : dbEngine === 'MariaDB' ? '11.4.3' : '8.0.40',
            sizeMb: 12,
            tablesCount: 0,
            charset: String(database.charset || (dbEngine === 'PostgreSQL' ? 'UTF8' : 'utf8mb4')),
            port: dbEngine === 'PostgreSQL' ? 5432 : 3306,
            host: srv.ipAddress,
            status: 'running',
            lastBackupAt: null,
          };
          
          set((state) => ({
            databases: [db, ...state.databases],
            databaseUsers: [
              {
                id: `dbu-${Date.now().toString(36)}`,
                serverId: srv.id,
                username: dbUser,
                engine: dbEngine,
                hostScope: '127.0.0.1',
                privileges: ['ALL PRIVILEGES'],
                databases: [dbName],
              },
              ...state.databaseUsers,
            ],
          }));
          
          createdDbName = `${dbEngine}: ${dbName}`;
        }

        // Optional FTP provisioning
        let createdFtp: { username: string; path: string } | null = null;
        if (ftp && ftp.create) {
          const ftpUser = String(ftp.username || sanitizeIdentifierFromDomain(pathSlug)).trim();
          const ftpPass = String(ftp.password ?? '');
          
          if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(ftpUser)) {
            return {
              success: false,
              error: 'FTP username must be 3-32 characters (letters, numbers, underscore, dot, hyphen).',
            };
          }
          if (ftpPass.length < 6) {
            return { success: false, error: 'FTP password must be at least 6 characters.' };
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
          proxyTarget: php.startsWith('None') || preset === 'Reverse Proxy' ? cleanProxyTarget : undefined,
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
            forceHttps: forceHttps !== false,
            enableLogs: enableLogs !== false,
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

        set((state) => ({
          websites: [site, ...state.websites],
        }));

        const scaffoldRoot = getWebsiteProjectRoot(root);
        const fileTree = get().fileTree;
        ensureDirectoryScaffold(fileTree, scaffoldRoot);
        ensureDirectoryScaffold(fileTree, root);
        
        if (fileTree[root] && fileTree[root].length === 0) {
          const entryFileName = php.startsWith('Static') || php.startsWith('None') ? 'index.html' : 'index.php';
          const starterContent =
            entryFileName === 'index.php'
              ? `<?php\necho "Welcome to ${cleanDomain}";\n`
              : `<!doctype html>\n<html>\n  <head><title>${cleanDomain}</title></head>\n  <body><h1>${cleanDomain} is live</h1></body>\n</html>\n`;
          
          fileTree[root].push({
            name: entryFileName,
            path: joinPosixPath(root, entryFileName),
            type: 'file',
            sizeBytes: Buffer.byteLength(starterContent),
            permissions: '0644',
            owner: 'www-data:www-data',
            modifiedAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
            content: starterContent,
          });
        }

        if (ssl) {
          set((state) => ({
            sslCertificates: [
              {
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
              },
              ...state.sslCertificates,
            ],
          }));
        }

        get().appendAudit(
          'WEBSITE_CREATE',
          cleanDomain,
          `Provisioned ${engine} vhost at ${root} (${php}${createdDbName ? `, db: ${createdDbName}` : ''}${createdFtp ? `, ftp: ${createdFtp.username}` : ''})`,
          site.serverId
        );

        return { success: true, website: site };
      },

      updateWebsite: (id, data) => {
        const state = get();
        const site = state.websites.find((w) => w.id === id);
        if (!site) return { success: false, error: 'Website not found.' };

        if (typeof data.vhostConfig === 'string') {
          const check = validateNginxConfigSyntax(data.vhostConfig);
          if (!check.valid) {
            return { success: false, error: check.errors[0] };
          }
        }

        set((state) => ({
          websites: state.websites.map((w) =>
            w.id === id ? { ...w, ...data } : w
          ),
        }));

        const updated = get().websites.find((w) => w.id === id);
        if (updated) {
          get().appendAudit('WEBSITE_UPDATE', updated.domain, `Updated configuration / status (${updated.status})`, updated.serverId);
        }

        return { success: true };
      },

      deleteWebsite: (id) => {
        const state = get();
        const removed = state.websites.find((w) => w.id === id);
        if (!removed) return;

        set((state) => ({
          websites: state.websites.filter((w) => w.id !== id),
        }));

        get().appendAudit('WEBSITE_DELETE', removed.domain, `Deleted virtual host and document root reference`, removed.serverId, 'high-risk');
      },

      // PHP actions
      updatePhp: (version, action, data) => {
        const state = get();
        const php = state.phpVersions.find((p) => p.version === version) ?? state.phpVersions[0];
        if (!php) return { success: false, error: 'PHP runtime not found.' };

        if (action === 'install') {
          set((state) => ({
            phpVersions: state.phpVersions.map((p) =>
              p.version === version ? { ...p, installed: true, fpmStatus: 'running' } : p
            ),
          }));
          get().appendAudit('PHP_INSTALL', `PHP ${php.version}`, `Installed PHP ${php.version} and PHP-FPM service`);
        } else if (action === 'remove') {
          if (php.isDefault) {
            return { success: false, error: 'Cannot remove the active default PHP version.' };
          }
          set((state) => ({
            phpVersions: state.phpVersions.map((p) =>
              p.version === version ? { ...p, installed: false, fpmStatus: 'stopped' } : p
            ),
          }));
          get().appendAudit('PHP_REMOVE', `PHP ${php.version}`, `Removed PHP ${php.version} packages`, 'srv-prod-01', 'warning');
        } else if (action === 'toggle-fpm') {
          set((state) => ({
            phpVersions: state.phpVersions.map((p) =>
              p.version === version ? { ...p, fpmStatus: p.fpmStatus === 'running' ? 'stopped' : 'running' } : p
            ),
          }));
          const updatedPhp = get().phpVersions.find((p) => p.version === version);
          if (updatedPhp) {
            get().appendAudit('PHP_FPM_TOGGLE', `php${updatedPhp.version}-fpm`, `Changed PHP-FPM status to ${updatedPhp.fpmStatus}`);
          }
        } else if (action === 'reload-fpm') {
          set((state) => ({
            phpVersions: state.phpVersions.map((p) =>
              p.version === version ? { ...p, fpmStatus: 'running' } : p
            ),
          }));
          get().appendAudit('PHP_FPM_RELOAD', `php${php.version}-fpm`, `Gracefully reloaded PHP ${php.version}-FPM master pool`);
        } else if (action === 'toggle-extension' && data?.extensionName) {
          set((state) => ({
            phpVersions: state.phpVersions.map((p) =>
              p.version === version
                ? {
                    ...p,
                    extensions: p.extensions.map((e) =>
                      e.name === data.extensionName ? { ...e, enabled: !e.enabled } : e
                    ),
                  }
                : p
            ),
          }));
          const ext = get().phpVersions.find((p) => p.version === version)?.extensions.find((e) => e.name === data.extensionName);
          if (ext) {
            get().appendAudit('PHP_EXT_TOGGLE', `php${version}-${ext.name}`, `${ext.enabled ? 'Enabled' : 'Disabled'} PHP ${version} extension`);
          }
        } else if (action === 'update-fpm-settings' && data) {
          set((state) => ({
            phpVersions: state.phpVersions.map((p) =>
              p.version === version ? { ...p, ...data } : p
            ),
          }));
          const updatedPhp = get().phpVersions.find((p) => p.version === version);
          if (updatedPhp) {
            get().appendAudit(
              'PHP_FPM_POOL_UPDATE',
              `php${updatedPhp.version}-fpm`,
              `Updated pool limits (${updatedPhp.memoryLimit}, ${updatedPhp.maxExecutionTime}s, ${updatedPhp.pmMode} x${updatedPhp.pmMaxChildren})`
            );
          }
        } else if (action === 'update-ini' && data?.phpIniSnippet) {
          set((state) => ({
            phpVersions: state.phpVersions.map((p) =>
              p.version === version ? { ...p, phpIniSnippet: data.phpIniSnippet } : p
            ),
          }));
          get().appendAudit('PHP_INI_UPDATE', `php${version}.ini`, 'Updated php.ini directives and reloaded FPM');
        } else if (action === 'set-default') {
          set((state) => ({
            phpVersions: state.phpVersions.map((p) => ({ ...p, isDefault: p.version === version })),
          }));
          get().appendAudit('PHP_SET_DEFAULT', `PHP ${version}`, `Switched CLI & default FPM version to PHP ${version}`);
        }

        return { success: true };
      },

      // Runtime process actions
      controlProcess: (id, action) => {
        const state = get();
        const proc = state.runtimeProcesses.find((p) => p.id === id);
        if (!proc) return { success: false };

        set((state) => ({
          runtimeProcesses: state.runtimeProcesses.map((p) =>
            p.id === id
              ? {
                  ...p,
                  status: action === 'stop' ? 'stopped' : 'running',
                  cpuPercent: action === 'stop' ? 0 : Number((8 + Math.random() * 14).toFixed(1)),
                }
              : p
          ),
        }));

        const updated = get().runtimeProcesses.find((p) => p.id === id);
        if (updated) {
          get().appendAudit('RUNTIME_PROCESS_CONTROL', updated.name, `${action} executed on ${updated.runtime} process`, updated.serverId);
        }

        return { success: true, process: updated };
      },

      // Database actions
      addDatabase: (data) => {
        const state = get();
        const { serverId, name, engine, charset, username, password } = data;
        
        const cleanName = String(name ?? '').trim();
        if (!/^[a-zA-Z][a-zA-Z0-9_]{1,48}$/.test(cleanName)) {
          return { success: false, error: 'Database name must use letters, numbers, and underscores only.' };
        }
        if (!password || String(password).length < 8) {
          return { success: false, error: 'Database user password must be at least 8 characters (stored hashed on server).' };
        }

        const srv = state.servers.find((s) => s.id === serverId) ?? state.servers[2] ?? state.servers[0];
        const dbEngine = (engine || 'PostgreSQL') as 'MySQL' | 'MariaDB' | 'PostgreSQL';
        const db: DatabaseInstance = {
          id: `db-${Date.now().toString(36)}`,
          serverId: srv.id,
          name: cleanName,
          engine: dbEngine,
          version: dbEngine === 'PostgreSQL' ? '16.4' : dbEngine === 'MariaDB' ? '11.4.3' : '8.0.40',
          sizeMb: 12,
          tablesCount: 0,
          charset: String(charset || (dbEngine === 'PostgreSQL' ? 'UTF8' : 'utf8mb4')),
          port: dbEngine === 'PostgreSQL' ? 5432 : 3306,
          host: srv.ipAddress,
          status: 'running',
          lastBackupAt: null,
        };

        set((state) => ({
          databases: [db, ...state.databases],
        }));

        if (username?.trim()) {
          set((state) => ({
            databaseUsers: [
              {
                id: `dbu-${Date.now().toString(36)}`,
                serverId: srv.id,
                username: String(username).trim(),
                engine: dbEngine,
                hostScope: '10.12.0.0/16',
                privileges: ['ALL PRIVILEGES'],
                databases: [cleanName],
              },
              ...state.databaseUsers,
            ],
          }));
        }

        get().appendAudit('DATABASE_CREATE', cleanName, `Created ${dbEngine} database on ${srv.name} (credentials hashed)`, srv.id);
        return { success: true, database: db };
      },

      backupDatabase: (id) => {
        const state = get();
        const db = state.databases.find((d) => d.id === id);
        if (!db) return { success: false };

        set((state) => ({
          databases: state.databases.map((d) =>
            d.id === id ? { ...d, lastBackupAt: new Date().toISOString() } : d
          ),
        }));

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

        set((state) => ({
          backups: [archive, ...state.backups],
        }));

        get().appendAudit('DATABASE_BACKUP', db.name, `Created encrypted backup ${archive.name}`, db.serverId);
        return { success: true, backup: archive };
      },

      deleteDatabase: (id) => {
        const state = get();
        const removed = state.databases.find((d) => d.id === id);
        if (!removed) return;

        set((state) => ({
          databases: state.databases.filter((d) => d.id !== id),
        }));

        get().appendAudit('DATABASE_DELETE', removed.name, `Dropped database and revoked all user grants`, removed.serverId, 'high-risk');
      },

      // Firewall actions
      addFirewallRule: (data) => {
        const { serverId, port, protocol, action, sourceIp, comment } = data;
        
        set((state) => ({
          firewallRules: [
            {
              id: `fw-${Date.now().toString(36)}`,
              serverId: String(serverId || state.servers[0]?.id),
              port: String(port || '80'),
              protocol: String(protocol || 'TCP'),
              action: String(action || 'ALLOW'),
              sourceIp: String(sourceIp || '0.0.0.0/0'),
              comment: String(comment || ''),
              protected: false,
            },
            ...state.firewallRules,
          ],
        }));

        get().appendAudit('FIREWALL_RULE_ADD', `${port}/${protocol}`, `Added firewall rule (${action} from ${sourceIp})`, serverId);
        return { success: true };
      },

      toggleFirewallRule: (id) => {
        set((state) => ({
          firewallRules: state.firewallRules.map((r) =>
            r.id === id ? { ...r, action: r.action === 'ALLOW' ? 'DENY' : 'ALLOW' } : r
          ),
        }));
      },

      deleteFirewallRule: (id) => {
        const state = get();
        const removed = state.firewallRules.find((r) => r.id === id);
        if (!removed) return;

        set((state) => ({
          firewallRules: state.firewallRules.filter((r) => r.id !== id),
        }));

        get().appendAudit('FIREWALL_RULE_DELETE', `${removed.port}/${removed.protocol}`, 'Deleted firewall rule', removed.serverId);
      },

      toggleFirewall: (serverId) => {
        set((state) => ({
          firewallEnabled: {
            ...state.firewallEnabled,
            [serverId]: !state.firewallEnabled[serverId],
          },
        }));

        const enabled = get().firewallEnabled[serverId];
        get().appendAudit('FIREWALL_TOGGLE', serverId, `Firewall ${enabled ? 'enabled' : 'disabled'}`, serverId, enabled ? 'info' : 'warning');
      },

      // SSL actions
      renewSslCert: (id) => {
        set((state) => ({
          sslCertificates: state.sslCertificates.map((c) =>
            c.id === id
              ? {
                  ...c,
                  validFrom: new Date().toISOString().slice(0, 10),
                  validUntil: new Date(Date.now() + 90 * 86400_000).toISOString().slice(0, 10),
                  daysRemaining: 90,
                  status: 'valid',
                }
              : c
          ),
        }));

        const cert = get().sslCertificates.find((c) => c.id === id);
        if (cert) {
          get().appendAudit('SSL_RENEW', cert.domain, `Renewed SSL certificate via ACME`, cert.serverId);
        }
      },

      deleteSslCert: (id) => {
        const state = get();
        const removed = state.sslCertificates.find((c) => c.id === id);
        if (!removed) return;

        set((state) => ({
          sslCertificates: state.sslCertificates.filter((c) => c.id !== id),
        }));

        get().appendAudit('SSL_DELETE', removed.domain, 'Removed SSL certificate', removed.serverId);
      },

      // Deployment actions
      triggerDeployment: (data) => {
        const { websiteId, branch, commitHash } = data;
        const state = get();
        const website = state.websites.find((w) => w.id === websiteId);
        if (!website) return { success: false };

        const deployment: DeploymentRecord = {
          id: `dep-${Date.now().toString(36)}`,
          websiteId,
          websiteDomain: website.domain,
          serverId: website.serverId,
          branch: String(branch || 'main'),
          commitHash: String(commitHash || Math.random().toString(36).slice(2, 9)),
          status: 'running',
          triggeredBy: state.currentUser?.email ?? 'admin@nexuspanel.io',
          startedAt: new Date().toISOString(),
          completedAt: null,
          duration: null,
          logs: ['🚀 Deployment started...', '📦 Cloning repository...', '⚙️  Installing dependencies...'],
        };

        set((state) => ({
          deployments: [deployment, ...state.deployments],
        }));

        // Simulate deployment completion
        setTimeout(() => {
          set((state) => ({
            deployments: state.deployments.map((d) =>
              d.id === deployment.id
                ? {
                    ...d,
                    status: 'success',
                    completedAt: new Date().toISOString(),
                    duration: 45,
                    logs: [...d.logs, '✅ Build successful', '🎉 Deployment complete'],
                  }
                : d
            ),
          }));
        }, 3000);

        get().appendAudit('DEPLOYMENT_TRIGGER', website.domain, `Deployed ${branch}@${deployment.commitHash}`, website.serverId);
        return { success: true, deployment };
      },

      rollbackDeployment: (id) => {
        const state = get();
        const dep = state.deployments.find((d) => d.id === id);
        if (!dep) return;

        get().appendAudit('DEPLOYMENT_ROLLBACK', dep.websiteDomain, `Rolled back to previous deployment`, dep.serverId, 'warning');
      },

      // Service actions
      controlService: (id, action) => {
        set((state) => ({
          services: state.services.map((s) =>
            s.id === id
              ? {
                  ...s,
                  status: action === 'stop' ? 'stopped' : action === 'restart' ? 'running' : s.status,
                }
              : s
          ),
        }));

        const service = get().services.find((s) => s.id === id);
        if (service) {
          get().appendAudit('SERVICE_CONTROL', service.name, `Executed ${action} on systemd service`, service.serverId);
        }
      },

      // Cron actions
      addCronJob: (data) => {
        const { serverId, schedule, command, description } = data;
        
        set((state) => ({
          cronJobs: [
            {
              id: `cron-${Date.now().toString(36)}`,
              serverId: String(serverId || state.servers[0]?.id),
              schedule: String(schedule || '0 0 * * *'),
              command: String(command || '/bin/true'),
              description: String(description || 'Custom cron job'),
              enabled: true,
              lastRun: null,
              nextRun: new Date(Date.now() + 3600_000).toISOString(),
            },
            ...state.cronJobs,
          ],
        }));

        get().appendAudit('CRON_ADD', command, `Added cron job: ${schedule}`, serverId);
        return { success: true };
      },

      toggleCronJob: (id) => {
        set((state) => ({
          cronJobs: state.cronJobs.map((c) =>
            c.id === id ? { ...c, enabled: !c.enabled } : c
          ),
        }));
      },

      deleteCronJob: (id) => {
        const state = get();
        const removed = state.cronJobs.find((c) => c.id === id);
        if (!removed) return;

        set((state) => ({
          cronJobs: state.cronJobs.filter((c) => c.id !== id),
        }));

        get().appendAudit('CRON_DELETE', removed.command, 'Removed cron job', removed.serverId);
      },

      // Backup actions
      createBackup: (data) => {
        const { serverId, backupType, name } = data;
        
        const archive: BackupArchive = {
          id: `bkp-${Date.now().toString(36)}`,
          serverId: String(serverId),
          name: String(name || `backup_${new Date().toISOString().slice(0, 10)}.tar.zst.enc`),
          backupType: String(backupType || 'Full System'),
          storageLocation: 'S3-Compatible',
          sizeGb: Number((Math.random() * 10 + 5).toFixed(2)),
          encrypted: true,
          checksumVerified: true,
          status: 'completed',
          createdAt: new Date().toISOString(),
        };

        set((state) => ({
          backups: [archive, ...state.backups],
        }));

        get().appendAudit('BACKUP_CREATE', archive.name, `Created ${backupType} backup (${archive.sizeGb}GB encrypted)`, serverId);
        return { success: true, backup: archive };
      },

      restoreBackup: (id) => {
        const state = get();
        const backup = state.backups.find((b) => b.id === id);
        if (!backup) return;

        get().appendAudit('BACKUP_RESTORE', backup.name, `Restored backup to server`, backup.serverId, 'high-risk');
      },

      deleteBackup: (id) => {
        const state = get();
        const removed = state.backups.find((b) => b.id === id);
        if (!removed) return;

        set((state) => ({
          backups: state.backups.filter((b) => b.id !== id),
        }));

        get().appendAudit('BACKUP_DELETE', removed.name, 'Deleted backup archive', removed.serverId);
      },

      // Alert actions
      acknowledgeAlert: (id) => {
        set((state) => ({
          alerts: state.alerts.map((a) =>
            a.id === id ? { ...a, acknowledged: true, acknowledgedAt: new Date().toISOString() } : a
          ),
        }));
      },

      updateAlertThresholds: (data) => {
        set((state) => ({
          alertThresholds: { ...state.alertThresholds, ...data },
        }));

        get().appendAudit('ALERT_THRESHOLD_UPDATE', 'System', 'Updated alert threshold configuration');
      },

      // User actions
      addUser: (data) => {
        const { name, email, role } = data;
        
        const user: UserAccount = {
          id: `usr-${Date.now().toString(36)}`,
          name: String(name),
          email: String(email),
          role: String(role || 'Operator'),
          status: 'Active',
          twoFactorEnabled: false,
          lastLoginAt: null,
        };

        set((state) => ({
          users: [...state.users, user],
        }));

        get().appendAudit('USER_CREATE', email, `Created user account with ${role} role`);
        return { success: true };
      },

      updateUser: (id, data) => {
        set((state) => ({
          users: state.users.map((u) => (u.id === id ? { ...u, ...data } : u)),
        }));

        const user = get().users.find((u) => u.id === id);
        if (user) {
          get().appendAudit('USER_UPDATE', user.email, `Updated user account`);
        }
      },

      deleteUser: (id) => {
        const state = get();
        const removed = state.users.find((u) => u.id === id);
        if (!removed) return;

        set((state) => ({
          users: state.users.filter((u) => u.id !== id),
        }));

        get().appendAudit('USER_DELETE', removed.email, 'Deleted user account', undefined, 'high-risk');
      },

      // API Token actions
      generateApiToken: (data) => {
        const { description, expiresInDays } = data;
        const token = `nxp_${Math.random().toString(36).slice(2, 18)}${Math.random().toString(36).slice(2, 18)}`;
        
        set((state) => ({
          apiTokens: [
            {
              id: `tok-${Date.now().toString(36)}`,
              name: String(description || 'API Token'),
              token,
              createdAt: new Date().toISOString(),
              expiresAt: expiresInDays ? new Date(Date.now() + expiresInDays * 86400_000).toISOString() : null,
              lastUsedAt: null,
            },
            ...state.apiTokens,
          ],
        }));

        get().appendAudit('API_TOKEN_GENERATE', description, 'Generated new API access token');
        return { success: true, token };
      },

      revokeApiToken: (id) => {
        const state = get();
        const removed = state.apiTokens.find((t) => t.id === id);
        if (!removed) return;

        set((state) => ({
          apiTokens: state.apiTokens.filter((t) => t.id !== id),
        }));

        get().appendAudit('API_TOKEN_REVOKE', removed.name, 'Revoked API token', undefined, 'warning');
      },

      // File manager actions
      listFiles: (path) => {
        const state = get();
        return state.fileTree[path] ?? [];
      },

      createFile: (path, name, type, content) => {
        const state = get();
        const fullPath = joinPosixPath(path, name);
        
        if (!state.fileTree[path]) {
          state.fileTree[path] = [];
        }

        if (state.fileTree[path].some((f) => f.name === name)) {
          return { success: false, error: 'File or directory already exists.' };
        }

        const entry: FileEntry = {
          name,
          path: fullPath,
          type,
          sizeBytes: type === 'dir' ? 4096 : content ? Buffer.byteLength(content) : 0,
          permissions: type === 'dir' ? '0755' : '0644',
          owner: 'www-data:www-data',
          modifiedAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
          content: type === 'file' ? content : undefined,
        };

        set((state) => ({
          fileTree: {
            ...state.fileTree,
            [path]: [...state.fileTree[path], entry],
            ...(type === 'dir' ? { [fullPath]: [] } : {}),
          },
        }));

        get().appendAudit('FILE_CREATE', fullPath, `Created ${type}: ${name}`);
        return { success: true };
      },

      updateFile: (path, content) => {
        const state = get();
        const parts = path.split('/');
        const name = parts[parts.length - 1];
        const dir = parts.slice(0, -1).join('/') || '/';

        if (!state.fileTree[dir]) {
          return { success: false, error: 'Directory not found.' };
        }

        const file = state.fileTree[dir].find((f) => f.name === name);
        if (!file) {
          return { success: false, error: 'File not found.' };
        }

        set((state) => ({
          fileTree: {
            ...state.fileTree,
            [dir]: state.fileTree[dir].map((f) =>
              f.name === name
                ? {
                    ...f,
                    content,
                    sizeBytes: Buffer.byteLength(content),
                    modifiedAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
                  }
                : f
            ),
          },
        }));

        get().appendAudit('FILE_UPDATE', path, `Modified file content`);
        return { success: true };
      },

      deleteFile: (path) => {
        const state = get();
        const parts = path.split('/');
        const name = parts[parts.length - 1];
        const dir = parts.slice(0, -1).join('/') || '/';

        if (!state.fileTree[dir]) {
          return { success: false, error: 'Directory not found.' };
        }

        set((state) => ({
          fileTree: {
            ...state.fileTree,
            [dir]: state.fileTree[dir].filter((f) => f.name !== name),
          },
        }));

        get().appendAudit('FILE_DELETE', path, `Deleted file or directory`, undefined, 'warning');
        return { success: true };
      },

      // Telemetry
      getTelemetry: (serverId, range) => {
        const state = get();
        const rawServer = state.servers.find((s) => s.id === serverId) ?? state.servers[0];
        const liveServer = getLiveHostOverlay(rawServer);
        return {
          server: liveServer,
          series: generateTimeSeries(liveServer, range),
        };
      },

      // Audit log helper
      appendAudit: (action, resource, details, serverId = 'srv-prod-01', severity = 'info') => {
        const state = get();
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
          ipAddress: '10.12.0.5',
          createdAt: new Date().toISOString(),
        };

        set((state) => ({
          auditLogs: [entry, ...state.auditLogs.slice(0, 199)],
        }));
      },
    }),
    {
      name: 'nexus-storage',
      partialize: (state) => ({
        // Only persist essential state, exclude computed/live data
        currentUser: state.currentUser,
        servers: state.servers,
        websites: state.websites,
        databases: state.databases,
        databaseUsers: state.databaseUsers,
        firewallRules: state.firewallRules,
        firewallEnabled: state.firewallEnabled,
        sslCertificates: state.sslCertificates,
        cronJobs: state.cronJobs,
        users: state.users,
        apiTokens: state.apiTokens,
        fileTree: state.fileTree,
      }),
    }
  )
);
