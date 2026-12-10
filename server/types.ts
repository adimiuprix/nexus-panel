export type {
  AlertEvent,
  AlertRuleThresholds,
  ApiToken,
  AppStatePayload,
  AuditLogEntry,
  BackupArchive,
  CreateDeploymentPayload,
  CreateServicePayload,
  CronJob,
  DatabaseInstance,
  DatabaseUser,
  DeploymentCommit,
  DeploymentEnvVar,
  DeploymentRecord,
  DiskPartition,
  Fail2banJail,
  FileEntry,
  FirewallRule,
  HostStatus,
  MetricSample,
  NetworkInterface,
  PhpExtension,
  PhpExtensionCategory,
  PhpVersionEntry,
  RuntimeProcess,
  SitePreset,
  SslCertificate,
  SystemService,
  TimeRange,
  UpdateDeploymentPayload,
  UserAccount,
  UserRole,
  VpsHost,
  WebServerEngine,
  Website,
  WebsiteLanguage,
  WebsiteRedirect,
} from '../frontend/src/types/nexus';

export interface AuthStatusPayload {
  setupRequired: boolean;
  envPasscodeConfigured: boolean;
  defaultEmail: string;
  hasRefreshSession?: boolean;
}

export function initialThresholds() {
  return {
    cpuPercent: 90,
    ramPercent: 90,
    diskPercent: 85,
    sslExpiryDays: 14,
    emailEnabled: true,
    telegramEnabled: true,
    inAppEnabled: true,
  };
}
