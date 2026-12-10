export type UserRole = 'Super Administrator' | 'Administrator' | 'Operator' | 'Read Only';

export interface UserAccount {
  id: number;
  name: string;
  email: string;
  role: UserRole;
  status: 'Active' | 'Suspended';
  twoFactorEnabled: boolean;
  lastLoginAt: string;
  avatarUrl?: string;
}

export type HostStatus = 'online' | 'warning' | 'offline';

export interface DiskPartition {
  mountPoint: string;
  filesystem: string;
  usedGb: number;
  totalGb: number;
  ioReadMbps: number;
  ioWriteMbps: number;
}

export interface NetworkInterface {
  name: string;
  ipv4: string;
  rxMbps: number;
  txMbps: number;
  packetsPerSec: number;
}

export interface VpsHost {
  hostname: string;
  ipAddress: string;
  publicIp: string;
  os: string;
  kernelVersion: string;
  architecture: string;
  cpuModel: string;
  cpuCores: number;
  ramTotalGb: number;
  ramUsedGb: number;
  swapTotalGb: number;
  swapUsedGb: number;
  diskTotalGb: number;
  diskUsedGb: number;
  cpuUsage: number;
  loadAverage: [number, number, number];
  networkInMbps: number;
  networkOutMbps: number;
  uptimeSeconds: number;
  processCount: number;
  temperatureCelsius?: number;
  status: HostStatus;
  partitions: DiskPartition[];
  interfaces: NetworkInterface[];
}

export type TimeRange = '5m' | '15m' | '1h' | '24h' | '7d';

export interface MetricSample {
  timestamp: string;
  label: string;
  cpu: number;
  ram: number;
  diskIo: number;
  netIn: number;
  netOut: number;
  load: number;
}

export type WebServerEngine = 'Nginx' | 'Apache' | 'OpenResty';

export interface WebsiteRedirect {
  id: string;
  sourcePath: string;
  targetUrl: string;
  statusCode: 301 | 302;
}

export type WebsiteLanguage = 'php' | 'nodejs' | 'go';

export type SitePreset =
  | 'Standard Web'
  | 'Laravel / Symfony'
  | 'WordPress'
  | 'SPA (React / Vue)'
  | 'Reverse Proxy'
  | 'Express / Fastify'
  | 'Next.js SSR'
  | 'Go Gin / Fiber'
  | 'Go Standard HTTP';

export interface Website {
  id: string;
  domain: string;
  aliases: string[];
  ports?: number[];
  documentRoot: string;
  description?: string;
  webServer: WebServerEngine;
  language: WebsiteLanguage;
  runtimeVersion?: string;
  appPort?: number | null;
  startCommand?: string | null;
  phpVersion: string;
  sitePreset?: SitePreset;
  proxyTarget?: string;
  sslEnabled: boolean;
  sslExpiryDays: number | null;
  ftpAccount?: { username: string; path: string } | null;
  databaseName?: string | null;
  status: 'active' | 'suspended';
  requestsPerMin: number;
  bandwidthMbToday: number;
  vhostConfig: string;
  redirects: WebsiteRedirect[];
  accessLogs: string[];
  errorLogs: string[];
  createdAt: string;
}

export type PhpExtensionCategory =
  | 'Core & Performance'
  | 'Database'
  | 'Cache & Queue'
  | 'Web & Network'
  | 'Image & Media'
  | 'Security & Archive'
  | 'Text & XML'
  | 'System & Dev';

export interface PhpExtension {
  name: string;
  enabled: boolean;
  description: string;
  category?: PhpExtensionCategory;
}

export interface PhpVersionEntry {
  version: string;
  installed: boolean;
  isDefault: boolean;
  fpmStatus: 'running' | 'stopped';
  memoryLimit: string;
  maxExecutionTime: number;
  uploadMaxFilesize: string;
  pmMode: 'dynamic' | 'ondemand' | 'static';
  pmMaxChildren: number;
  extensions: PhpExtension[];
  phpIniSnippet: string;
}

export interface RuntimeProcess {
  id: string;
  name: string;
  runtime: 'Node.js' | 'Python' | 'PHP-FPM' | 'Go';
  version: string;
  port: number;
  pid: number;
  memoryMb: number;
  cpuPercent: number;
  status: 'running' | 'stopped' | 'restarting';
  entryCommand: string;
}

export interface DatabaseInstance {
  id: string;
  name: string;
  engine: 'MySQL' | 'MariaDB' | 'PostgreSQL';
  version: string;
  sizeMb: number;
  tablesCount: number;
  charset: string;
  port: number;
  host: string;
  status: 'running' | 'stopped';
  lastBackupAt: string | null;
}

export interface DatabaseUser {
  id: string;
  username: string;
  engine: 'MySQL' | 'MariaDB' | 'PostgreSQL';
  hostScope: string;
  privileges: string[];
  databases: string[];
}

export interface FileEntry {
  name: string;
  path: string;
  type: 'dir' | 'file' | 'archive';
  sizeBytes: number;
  permissions: string;
  owner: string;
  modifiedAt: string;
  content?: string;
  originalDir?: string;
}

export interface FirewallRule {
  id: string;
  port: string;
  protocol: 'TCP' | 'UDP' | 'ANY';
  action: 'ALLOW' | 'DENY';
  sourceIp: string;
  comment: string;
  protected?: boolean;
}

export interface Fail2banJail {
  id: string;
  jail: string;
  status: 'active' | 'inactive';
  failedAttempts24h: number;
  bannedIps: string[];
  maxRetry: number;
  banTimeMinutes: number;
}

export interface SslCertificate {
  id: string;
  domain: string;
  issuer: string;
  validFrom: string;
  validUntil: string;
  daysRemaining: number;
  autoRenew: boolean;
  status: 'valid' | 'expiring' | 'expired';
  keyType: string;
}

export interface DeploymentEnvVar {
  key: string;
  value: string;
  masked: boolean;
}

export interface DeploymentCommit {
  hash: string;
  shortHash: string;
  message: string;
  author: string;
  relativeDate: string;
}

export interface DeploymentRecord {
  id: string;
  websiteId: string;
  appName: string;
  framework: 'Laravel' | 'Next.js' | 'Node.js' | 'PHP' | 'Python' | 'Go';
  repository: string;
  branch: string;
  targetPath: string;
  commitHash: string;
  previousCommitHash?: string;
  commitMessage?: string;
  buildCommand: string;
  deployCommand: string;
  envVars: DeploymentEnvVar[];
  status: 'succeeded' | 'running' | 'failed' | 'rolled_back';
  durationSec: number;
  deployedAt: string;
  logLines: string[];
}

export interface CreateDeploymentPayload {
  appName: string;
  framework: DeploymentRecord['framework'];
  repository: string;
  branch: string;
  websiteId?: string;
  targetPath?: string;
  buildCommand: string;
  deployCommand: string;
  envVars?: DeploymentEnvVar[];
}

export interface UpdateDeploymentPayload {
  branch?: string;
  buildCommand?: string;
  deployCommand?: string;
  targetPath?: string;
  websiteId?: string;
}

export interface SystemService {
  name: string;
  displayName: string;
  category: 'Web' | 'Database' | 'Cache' | 'Container' | 'Security' | 'System';
  status: 'active' | 'inactive' | 'failed';
  enabledOnBoot: boolean;
  memoryMb: number;
  cpuPercent: number;
  uptime: string;
  recentLogs: string[];
  description?: string;
  execStart?: string;
  workingDirectory?: string;
  runAsUser?: string;
  pid?: number;
  custom?: boolean;
  initSystem?: 'systemd' | 'sysvinit';
}

export interface CreateServicePayload {
  name: string;
  displayName?: string;
  description?: string;
  execStart: string;
  workingDirectory?: string;
  runAsUser?: string;
  category: SystemService['category'];
  autoStart: boolean;
  enabledOnBoot: boolean;
}

export interface CronJob {
  id: string;
  name: string;
  expression: string;
  humanSchedule: string;
  command: string;
  user: string;
  enabled: boolean;
  lastRunAt: string;
  lastExitCode: number;
  nextRunAt: string;
  source?: string;
  readOnly?: boolean;
  custom?: boolean;
}

export interface BackupArchive {
  id: string;
  name: string;
  backupType: 'Full Server' | 'Website' | 'Database';
  storageLocation: 'Local Storage' | 'S3-Compatible' | 'SFTP Remote';
  sizeGb: number;
  encrypted: boolean;
  checksumVerified: boolean;
  status: 'completed' | 'running' | 'failed';
  createdAt: string;
}

export interface AlertRuleThresholds {
  cpuPercent: number;
  ramPercent: number;
  diskPercent: number;
  sslExpiryDays: number;
  emailEnabled: boolean;
  telegramEnabled: boolean;
  inAppEnabled: boolean;
}

export interface AlertEvent {
  id: string;
  serverName: string;
  severity: 'critical' | 'warning' | 'info';
  category: 'Resource' | 'Service' | 'Security' | 'SSL' | 'Backup';
  title: string;
  detail: string;
  acknowledged: boolean;
  createdAt: string;
}

export interface ApiToken {
  id: string;
  name: string;
  prefix: string;
  role: UserRole;
  lastUsedAt: string;
  expiresAt: string;
}

export interface AuditLogEntry {
  id: string;
  userId: string;
  userEmail: string;
  serverName: string;
  action: string;
  resource: string;
  details: string;
  severity: 'info' | 'warning' | 'high-risk';
  ipAddress: string;
  createdAt: string;
}

export type NavSectionId =
  | 'dashboard'
  | 'notifications'
  | 'monitoring'
  | 'websites'
  | 'runtime'
  | 'databases'
  | 'files'
  | 'firewall'
  | 'ssl'
  | 'security-audit'
  | 'deployments'
  | 'services'
  | 'cron'
  | 'terminal'
  | 'backups'
  | 'settings'
  | 'audit-logs';

export interface AppStatePayload {
  currentUser: UserAccount | null;
  host: VpsHost;
  websites: Website[];
  phpVersions: PhpVersionEntry[];
  runtimeProcesses: RuntimeProcess[];
  databases: DatabaseInstance[];
  databaseUsers: DatabaseUser[];
  firewallRules: FirewallRule[];
  firewallEnabled: boolean;
  firewallInstalled?: boolean;
  firewallDefaultPolicy?: string;
  fail2banJails: Fail2banJail[];
  fail2banInstalled?: boolean;
  fail2banRunning?: boolean;
  sslCertificates: SslCertificate[];
  deployments: DeploymentRecord[];
  services: SystemService[];
  initSystem?: 'systemd' | 'sysvinit';
  cronJobs: CronJob[];
  cronDaemonInstalled?: boolean;
  cronDaemonRunning?: boolean;
  backups: BackupArchive[];
  alerts: AlertEvent[];
  alertThresholds: AlertRuleThresholds;
  users: UserAccount[];
  apiTokens: ApiToken[];
  auditLogs: AuditLogEntry[];
}
