import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import {
  ackAlertApi,
  addFirewallRuleApi,
  backupDatabaseApi,
  createBackupApi,
  createCronApi,
  createDatabaseApi,
  createDeploymentApi,
  createServiceApi,
  createTokenApi,
  createWebsiteApi,
  deleteBackupApi,
  deleteCronApi,
  deleteDatabaseApi,
  deleteDeploymentApi,
  deleteServiceApi,
  deleteSslApi,
  deleteWebsiteApi,
  fetchAppStateApi,
  fetchAuthStatus,
  fetchTelemetryApi,
  issueSslApi,
  loadStoredToken,
  logoutApi,
  phpActionApi,
  refreshSessionApi,
  removeFirewallRuleApi,
  renewSslApi,
  restoreBackupApi,
  revokeTokenApi,
  rollbackDeploymentApi,
  runtimeProcessActionApi,
  saveThresholdsApi,
  serviceActionApi,
  setAuthToken,
  setUnauthorizedHandler,
  toggle2faApi,
  toggleCronApi,
  toggleFirewallApi,
  triggerDeployApi,
  unbanIpApi,
  updateDeploymentConfigApi,
  updateDeploymentEnvApi,
  updateWebsiteApi,
  type AuthStatusResponse,
} from '../api/nexusApi';
import { TELEMETRY_RANGES } from '../components/TelemetryChart';
import { clearSavedPanelRoute } from '../routes/navConfig';
import type {
  AlertRuleThresholds,
  AppStatePayload,
  CreateDeploymentPayload,
  CreateServicePayload,
  DeploymentEnvVar,
  DeploymentRecord,
  MetricSample,
  SitePreset,
  TimeRange,
  UpdateDeploymentPayload,
  UserAccount,
  UserRole,
  VpsHost,
  WebServerEngine,
  WebsiteLanguage,
} from '../types/nexus';

export interface ToastMessage {
  id: number;
  text: string;
  tone: 'ok' | 'err';
}

const EMPTY_HOST: VpsHost = {
  hostname: '',
  ipAddress: '127.0.0.1',
  publicIp: '127.0.0.1',
  os: 'Linux',
  kernelVersion: '',
  architecture: '',
  cpuModel: '',
  cpuCores: 0,
  ramTotalGb: 0,
  ramUsedGb: 0,
  swapTotalGb: 0,
  swapUsedGb: 0,
  diskTotalGb: 0,
  diskUsedGb: 0,
  cpuUsage: 0,
  loadAverage: [0, 0, 0],
  networkInMbps: 0,
  networkOutMbps: 0,
  uptimeSeconds: 0,
  processCount: 0,
  status: 'online',
  partitions: [],
  interfaces: [],
};

const EMPTY_STATE: AppStatePayload = {
  currentUser: null,
  host: EMPTY_HOST,
  websites: [],
  phpVersions: [],
  runtimeProcesses: [],
  databases: [],
  databaseUsers: [],
  firewallRules: [],
  firewallEnabled: false,
  firewallInstalled: false,
  firewallDefaultPolicy: '',
  fail2banJails: [],
  fail2banInstalled: false,
  fail2banRunning: false,
  sslCertificates: [],
  deployments: [],
  services: [],
  initSystem: 'systemd',
  cronJobs: [],
  cronDaemonInstalled: false,
  cronDaemonRunning: false,
  backups: [],
  alerts: [],
  alertThresholds: {
    cpuPercent: 90,
    ramPercent: 90,
    diskPercent: 85,
    sslExpiryDays: 14,
    emailEnabled: true,
    telegramEnabled: true,
    inAppEnabled: true,
  },
  users: [],
  apiTokens: [],
  auditLogs: [],
};

interface NexusContextValue {
  state: AppStatePayload;
  authLoading: boolean;
  authStatus: AuthStatusResponse;
  stateLoading: boolean;
  host: VpsHost;
  range: TimeRange;
  setRange: (range: TimeRange) => void;
  telemetrySeries: MetricSample[];
  theme: 'light' | 'dark';
  toggleTheme: () => void;
  unreadAlerts: number;
  toasts: ToastMessage[];
  pushToast: (text: string, tone?: 'ok' | 'err') => void;
  fetchState: () => Promise<void>;
  refreshAuthStatus: (restoreSession?: boolean) => Promise<void>;
  setAuthenticatedUser: (user: UserAccount, token: string) => Promise<void>;
  handleLogout: () => Promise<void>;
  handleAckAlert: (id: string) => Promise<void>;
  handleServiceAction: (
    name: string,
    action: 'start' | 'stop' | 'restart' | 'reload' | 'toggle-boot',
  ) => Promise<void>;
  handleCreateService: (payload: CreateServicePayload) => Promise<{ error?: string }>;
  handleDeleteService: (name: string) => Promise<{ error?: string }>;
  handleCreateWebsite: (payload: {
    domainInput: string;
    documentRoot: string;
    description: string;
    webServer: WebServerEngine;
    language?: WebsiteLanguage;
    runtimeVersion?: string;
    appPort?: number | null;
    startCommand?: string | null;
    phpVersion: string;
    sitePreset: SitePreset;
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
  }) => Promise<{ error?: string }>;
  handleUpdateWebsite: (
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
  ) => Promise<{ error?: string }>;
  handleDeleteWebsite: (id: string) => Promise<void>;
  handlePhpAction: (payload: {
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
  }) => Promise<{ error?: string }>;
  handleRuntimeProcessAction: (
    id: string,
    action: 'start' | 'stop' | 'restart',
  ) => Promise<void>;
  handleCreateDatabase: (payload: {
    name: string;
    engine: 'MySQL' | 'MariaDB' | 'PostgreSQL';
    username: string;
    password: string;
  }) => Promise<{ error?: string }>;
  handleBackupDatabase: (id: string) => Promise<void>;
  handleDeleteDatabase: (id: string) => Promise<void>;
  handleToggleFirewall: () => Promise<void>;
  handleAddFirewallRule: (payload: {
    port: string;
    protocol: 'TCP' | 'UDP' | 'ANY';
    action: 'ALLOW' | 'DENY';
    sourceIp: string;
    comment: string;
    allowLockoutRisk?: boolean;
  }) => Promise<{ error?: string; requiresConfirmation?: boolean; warning?: string }>;
  handleRemoveFirewallRule: (id: string) => Promise<void>;
  handleUnbanIp: (jailId: string, ip: string) => Promise<void>;
  handleIssueSsl: (domain: string, keyType: string) => Promise<{ error?: string }>;
  handleRenewSsl: (id: string) => Promise<void>;
  handleDeleteSsl: (id: string) => Promise<void>;
  handleCreateDeployment: (
    payload: CreateDeploymentPayload,
  ) => Promise<{ deployment?: DeploymentRecord; error?: string }>;
  handleTriggerDeploy: (
    id: string,
  ) => Promise<{ deployment?: DeploymentRecord; error?: string }>;
  handleRollback: (
    id: string,
    targetCommit?: string,
  ) => Promise<{ deployment?: DeploymentRecord; error?: string }>;
  handleUpdateDeploymentEnv: (
    id: string,
    envVars: DeploymentEnvVar[],
  ) => Promise<{ error?: string }>;
  handleUpdateDeploymentConfig: (
    id: string,
    patch: UpdateDeploymentPayload,
  ) => Promise<{ error?: string }>;
  handleDeleteDeployment: (
    id: string,
    purgeFiles?: boolean,
  ) => Promise<{ error?: string }>;
  patchDeploymentInState: (deployment: DeploymentRecord) => void;
  handleCreateCron: (payload: {
    name: string;
    expression: string;
    command: string;
    user: string;
  }) => Promise<{ error?: string }>;
  handleToggleCron: (id: string) => Promise<void>;
  handleDeleteCron: (id: string) => Promise<void>;
  handleCreateBackup: (payload: {
    backupType: 'Full Server' | 'Website' | 'Database';
    storageLocation: 'Local Storage' | 'S3-Compatible' | 'SFTP Remote';
  }) => Promise<void>;
  handleRestoreBackup: (id: string) => Promise<{ message?: string }>;
  handleDeleteBackup: (id: string) => Promise<void>;
  handleToggle2FA: (enabled: boolean) => Promise<void>;
  handleSaveThresholds: (next: AlertRuleThresholds) => Promise<void>;
  handleCreateToken: (name: string, role: UserRole) => Promise<{ plaintextOnce?: string }>;
  handleRevokeToken: (id: string) => Promise<void>;
}

const NexusContext = createContext<NexusContextValue | null>(null);

export function NexusProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AppStatePayload>(EMPTY_STATE);
  const [authLoading, setAuthLoading] = useState(true);
  const [stateLoading, setStateLoading] = useState(false);
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse>({
    setupRequired: false,
    envPasscodeConfigured: false,
    defaultEmail: 'admin@nexuspanel.io',
  });

  const [range, setRange] = useState<TimeRange>(TELEMETRY_RANGES[0]);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const [theme, setTheme] = useState<'light' | 'dark'>(() => {
    if (typeof window !== 'undefined') {
      const saved = localStorage.getItem('nexus-theme');
      if (saved === 'dark' || saved === 'light') return saved;
    }
    return 'dark';
  });

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
    localStorage.setItem('nexus-theme', theme);
  }, [theme]);

  const toggleTheme = useCallback(() => {
    setTheme((t) => (t === 'dark' ? 'light' : 'dark'));
  }, []);

  const pushToast = useCallback((text: string, tone: 'ok' | 'err' = 'ok') => {
    const id = Date.now() + Math.floor(Math.random() * 100);
    setToasts((prev) => [...prev.slice(-2), { id, text, tone }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3600);
  }, []);

  const [telemetrySeries, setTelemetrySeries] = useState<MetricSample[]>([]);

  const fetchState = useCallback(async () => {
    setStateLoading(true);
    try {
      const data = await fetchAppStateApi();
      if (data.error || !data.host) {
        if (data.error) pushToast(data.error, 'err');
        return;
      }
      setState(data);
    } finally {
      setStateLoading(false);
    }
  }, [pushToast]);

  const refreshAuthStatus = useCallback(
    async (restoreSession = false) => {
      setAuthLoading(true);
      try {
        const data = await fetchAuthStatus();
        if (!data.error) {
          setAuthStatus({
            setupRequired: Boolean(data.setupRequired),
            envPasscodeConfigured: Boolean(data.envPasscodeConfigured),
            defaultEmail: data.defaultEmail || 'admin@nexuspanel.io',
          });
          if (restoreSession && !data.setupRequired) {
            // Coba restore dari localStorage token dulu (lebih reliable dari cookie cross-port)
            const storedToken = loadStoredToken();
            if (storedToken) {
              setAuthToken(storedToken);
              const appData = await fetchAppStateApi();
              if (!appData.error && appData.currentUser) {
                // Token masih valid — set state dan loading sekaligus agar tidak race condition
                setState(appData);
                setAuthLoading(false);
                return;
              }
              // Token expired atau currentUser null — hapus dan coba cookie refresh
              setAuthToken(null);
            }
            // Fallback: coba refresh via cookie
            const refreshed = await refreshSessionApi();
            if (refreshed?.user && refreshed.token) {
              setAuthToken(refreshed.token);
              setState((prev) => ({ ...prev, currentUser: refreshed.user }));
              await fetchState();
            }
          }
        }
      } finally {
        setAuthLoading(false);
      }
    },
    [fetchState],
  );

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setState(EMPTY_STATE);
      setTelemetrySeries([]);
    });
    void refreshAuthStatus(true);
    return () => {
      setUnauthorizedHandler(null);
    };
  }, [refreshAuthStatus]);

  const fetchTelemetry = useCallback(async (timeRange: TimeRange) => {
    const data = await fetchTelemetryApi(timeRange);
    if (data.error) return;
    setTelemetrySeries(data.series ?? []);
    setState((prev) => {
      if (!data.host) return prev;
      return {
        ...prev,
        host: data.host,
      };
    });
  }, []);

  const currentUserId = state.currentUser?.id ?? null;

  useEffect(() => {
    if (!currentUserId) return;
    void fetchTelemetry(range);
    const timer = setInterval(() => {
      void fetchTelemetry(range);
    }, 5000);
    return () => clearInterval(timer);
  }, [currentUserId, range, fetchTelemetry]);

  const unreadAlerts = useMemo(
    () => (state.alerts ?? []).filter((a) => !a.acknowledged).length,
    [state.alerts],
  );

  const host: VpsHost = useMemo(
    () => state.host?.hostname ? state.host : EMPTY_HOST,
    [state.host],
  );

  const setAuthenticatedUser = useCallback(
    async (user: UserAccount, token: string) => {
      setAuthToken(token);
      setAuthStatus((prev) => ({ ...prev, setupRequired: false }));
      setState((prev) => ({ ...prev, currentUser: user }));
      await fetchState();
    },
    [fetchState],
  );

  const handleLogout = useCallback(async () => {
    await logoutApi();
    clearSavedPanelRoute();
    setAuthToken(null);
    setState(EMPTY_STATE);
    setTelemetrySeries([]);
    await refreshAuthStatus(false);
  }, [refreshAuthStatus]);

  const handleAckAlert = useCallback(
    async (id: string) => {
      const res = await ackAlertApi(id);
      if (res.error) {
        pushToast(res.error, 'err');
        return;
      }
      await fetchState();
      pushToast('Alert acknowledged.');
    },
    [fetchState, pushToast],
  );

  const handleServiceAction = useCallback(
    async (
      name: string,
      action: 'start' | 'stop' | 'restart' | 'reload' | 'toggle-boot',
    ) => {
      const res = await serviceActionApi(name, action);
      if (res.error) {
        pushToast(res.error, 'err');
        return;
      }
      await fetchState();
      pushToast(`Service ${name}: ${action} completed.`);
    },
    [fetchState, pushToast],
  );

  const handleCreateService = useCallback(
    async (payload: CreateServicePayload) => {
      const res = await createServiceApi(payload);
      if (res.error || !res.service) {
        const msg = res.error || 'Failed to create service.';
        pushToast(msg, 'err');
        return { error: msg };
      }
      await fetchState();
      pushToast(`Service "${res.service.name}" created on Linux host.`);
      return {};
    },
    [fetchState, pushToast],
  );

  const handleDeleteService = useCallback(
    async (name: string) => {
      const res = await deleteServiceApi(name);
      if (res.error) {
        pushToast(res.error, 'err');
        return { error: res.error };
      }
      await fetchState();
      pushToast(`Custom service "${name}" removed.`);
      return {};
    },
    [fetchState, pushToast],
  );

  const handleCreateWebsite = useCallback(
    async (payload: {
      domainInput: string;
      documentRoot: string;
      description: string;
      webServer: WebServerEngine;
      language?: WebsiteLanguage;
      runtimeVersion?: string;
      appPort?: number | null;
      startCommand?: string | null;
      phpVersion: string;
      sitePreset: SitePreset;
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
    }) => {
      const data = await createWebsiteApi(payload);
      if (data.error || !data.website) return { error: data.error };
      await fetchState();
      pushToast(`Created virtual host ${data.website.domain}.`);
      return {};
    },
    [fetchState, pushToast],
  );

  const handleUpdateWebsite = useCallback(
    async (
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
    ) => {
      const data = await updateWebsiteApi(id, patch);
      if (data.error) return { error: data.error };
      await fetchState();
      pushToast('Website configuration updated.');
      return {};
    },
    [fetchState, pushToast],
  );

  const handleDeleteWebsite = useCallback(
    async (id: string) => {
      const res = await deleteWebsiteApi(id);
      if (res.error) {
        pushToast(res.error, 'err');
        return;
      }
      await fetchState();
      pushToast('Website virtual host deleted.');
    },
    [fetchState, pushToast],
  );

  const handlePhpAction = useCallback(
    async (payload: {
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
    }) => {
      const data = await phpActionApi(payload);
      if (data.error) return { error: data.error };
      await fetchState();
      if (payload.extensionName) {
        pushToast(`Updated php${payload.version}-${payload.extensionName}.`);
      } else if (payload.action === 'reload-fpm') {
        pushToast(`Reloaded PHP ${payload.version}-FPM pool.`);
      } else if (payload.fpmSettings) {
        pushToast(`Updated PHP ${payload.version}-FPM pool limits.`);
      } else {
        pushToast(`Updated PHP ${payload.version}.`);
      }
      return {};
    },
    [fetchState, pushToast],
  );

  const handleRuntimeProcessAction = useCallback(
    async (id: string, action: 'start' | 'stop' | 'restart') => {
      const res = await runtimeProcessActionApi(id, action);
      if (res.error) {
        pushToast(res.error, 'err');
        return;
      }
      await fetchState();
      pushToast(`Process ${action} completed.`);
    },
    [fetchState, pushToast],
  );

  const handleCreateDatabase = useCallback(
    async (payload: {
      name: string;
      engine: 'MySQL' | 'MariaDB' | 'PostgreSQL';
      username: string;
      password: string;
    }) => {
      const data = await createDatabaseApi(payload);
      if (data.error) return { error: data.error };
      await fetchState();
      pushToast(`Created ${payload.engine} database ${payload.name}.`);
      return {};
    },
    [fetchState, pushToast],
  );

  const handleBackupDatabase = useCallback(
    async (id: string) => {
      const res = await backupDatabaseApi(id);
      if (res.error) {
        pushToast(res.error, 'err');
        return;
      }
      await fetchState();
      pushToast('Encrypted database backup created.');
    },
    [fetchState, pushToast],
  );

  const handleDeleteDatabase = useCallback(
    async (id: string) => {
      const res = await deleteDatabaseApi(id);
      if (res.error) {
        pushToast(res.error, 'err');
        return;
      }
      await fetchState();
      pushToast('Database dropped.');
    },
    [fetchState, pushToast],
  );

  const handleToggleFirewall = useCallback(async () => {
    const res = await toggleFirewallApi();
    if (res.error) {
      pushToast(res.error, 'err');
      return;
    }
    await fetchState();
    pushToast(res.enabled ? 'Enabled UFW firewall on Linux host.' : 'Disabled UFW firewall on Linux host.');
  }, [fetchState, pushToast]);

  const handleAddFirewallRule = useCallback(
    async (payload: {
      port: string;
      protocol: 'TCP' | 'UDP' | 'ANY';
      action: 'ALLOW' | 'DENY';
      sourceIp: string;
      comment: string;
      allowLockoutRisk?: boolean;
    }) => {
      const data = await addFirewallRuleApi(payload);
      if (data.error) {
        return {
          error: data.error,
          requiresConfirmation: data.requiresConfirmation,
          warning: data.warning,
        };
      }
      await fetchState();
      pushToast(`Added UFW ${payload.action} ${payload.port}/${payload.protocol} rule.`);
      return {};
    },
    [fetchState, pushToast],
  );

  const handleRemoveFirewallRule = useCallback(
    async (id: string) => {
      const res = await removeFirewallRuleApi(id);
      if (res.error) {
        pushToast(res.error, 'err');
        return;
      }
      await fetchState();
      pushToast('Removed firewall rule.');
    },
    [fetchState, pushToast],
  );

  const handleUnbanIp = useCallback(
    async (jailId: string, ip: string) => {
      const res = await unbanIpApi(jailId, ip);
      if (res.error) {
        pushToast(res.error, 'err');
        return;
      }
      await fetchState();
      pushToast(`Unbanned ${ip}.`);
    },
    [fetchState, pushToast],
  );

  const handleIssueSsl = useCallback(
    async (domain: string, keyType: string) => {
      const data = await issueSslApi(domain, keyType);
      if (data.error) return { error: data.error };
      await fetchState();
      pushToast(data.note || `Issued SSL certificate for ${domain}.`);
      return {};
    },
    [fetchState, pushToast],
  );

  const handleRenewSsl = useCallback(
    async (id: string) => {
      const res = await renewSslApi(id);
      if (res.error) {
        pushToast(res.error, 'err');
        return;
      }
      await fetchState();
      pushToast('Renewed SSL certificate (+90 days).');
    },
    [fetchState, pushToast],
  );

  const handleDeleteSsl = useCallback(
    async (id: string) => {
      const res = await deleteSslApi(id);
      if (res.error) {
        pushToast(res.error, 'err');
        return;
      }
      await fetchState();
      pushToast('Deleted SSL certificate.');
    },
    [fetchState, pushToast],
  );

  const patchDeploymentInState = useCallback((updated: DeploymentRecord) => {
    setState((prev) => {
      const exists = prev.deployments.some((d) => d.id === updated.id);
      const nextDeployments = exists
        ? prev.deployments.map((d) => (d.id === updated.id ? updated : d))
        : [updated, ...prev.deployments];
      return { ...prev, deployments: nextDeployments };
    });
  }, []);

  const handleCreateDeployment = useCallback(
    async (payload: CreateDeploymentPayload) => {
      const data = await createDeploymentApi(payload);
      if (data.error || !data.deployment) return { error: data.error || 'Failed creating pipeline.' };
      patchDeploymentInState(data.deployment);
      pushToast(`Pipeline "${payload.appName}" started.`);
      return { deployment: data.deployment };
    },
    [patchDeploymentInState, pushToast],
  );

  const handleTriggerDeploy = useCallback(
    async (id: string) => {
      const res = await triggerDeployApi(id);
      if (res.error) {
        pushToast(res.error, 'err');
        return { error: res.error };
      }
      if (res.deployment) {
        patchDeploymentInState(res.deployment);
      } else {
        await fetchState();
      }
      pushToast('Pull & deploy pipeline started.');
      return { deployment: res.deployment };
    },
    [fetchState, patchDeploymentInState, pushToast],
  );

  const handleRollback = useCallback(
    async (id: string, targetCommit?: string) => {
      const res = await rollbackDeploymentApi(id, targetCommit);
      if (res.error) {
        pushToast(res.error, 'err');
        return { error: res.error };
      }
      if (res.deployment) {
        patchDeploymentInState(res.deployment);
      } else {
        await fetchState();
      }
      pushToast(`Rollback${targetCommit ? ` (${targetCommit.slice(0, 7)})` : ''} started.`);
      return { deployment: res.deployment };
    },
    [fetchState, patchDeploymentInState, pushToast],
  );

  const handleUpdateDeploymentEnv = useCallback(
    async (id: string, envVars: DeploymentEnvVar[]) => {
      const res = await updateDeploymentEnvApi(id, envVars);
      if (res.error) {
        pushToast(res.error, 'err');
        return { error: res.error };
      }
      if (res.deployment) patchDeploymentInState(res.deployment);
      pushToast('Saved and synced .env file to Linux host.');
      return {};
    },
    [patchDeploymentInState, pushToast],
  );

  const handleUpdateDeploymentConfig = useCallback(
    async (id: string, patch: UpdateDeploymentPayload) => {
      const res = await updateDeploymentConfigApi(id, patch);
      if (res.error) {
        pushToast(res.error, 'err');
        return { error: res.error };
      }
      if (res.deployment) patchDeploymentInState(res.deployment);
      pushToast('Updated deployment pipeline configuration.');
      return {};
    },
    [patchDeploymentInState, pushToast],
  );

  const handleDeleteDeployment = useCallback(
    async (id: string, purgeFiles = false) => {
      const res = await deleteDeploymentApi(id, purgeFiles);
      if (res.error) {
        pushToast(res.error, 'err');
        return { error: res.error };
      }
      await fetchState();
      pushToast(res.purged ? 'Pipeline and deployment directory removed.' : 'Pipeline deleted.');
      return {};
    },
    [fetchState, pushToast],
  );

  const handleCreateCron = useCallback(
    async (payload: {
      name: string;
      expression: string;
      command: string;
      user: string;
    }) => {
      const data = await createCronApi(payload);
      if (data.error) return { error: data.error };
      await fetchState();
      pushToast(`Scheduled cron job "${payload.name}".`);
      return {};
    },
    [fetchState, pushToast],
  );

  const handleToggleCron = useCallback(
    async (id: string) => {
      const res = await toggleCronApi(id);
      if (res.error) {
        pushToast(res.error, 'err');
        return;
      }
      await fetchState();
      pushToast('Updated cron job schedule.');
    },
    [fetchState, pushToast],
  );

  const handleDeleteCron = useCallback(
    async (id: string) => {
      const res = await deleteCronApi(id);
      if (res.error) {
        pushToast(res.error, 'err');
        return;
      }
      await fetchState();
      pushToast('Deleted cron job.');
    },
    [fetchState, pushToast],
  );

  const handleCreateBackup = useCallback(
    async (payload: {
      backupType: 'Full Server' | 'Website' | 'Database';
      storageLocation: 'Local Storage' | 'S3-Compatible' | 'SFTP Remote';
    }) => {
      const res = await createBackupApi(payload);
      if (res.error) {
        pushToast(res.error, 'err');
        return;
      }
      await fetchState();
      pushToast('Completed encrypted backup archive.');
    },
    [fetchState, pushToast],
  );

  const handleRestoreBackup = useCallback(
    async (id: string) => {
      const data = await restoreBackupApi(id);
      if (data.error) {
        pushToast(data.error, 'err');
        return {};
      }
      await fetchState();
      pushToast('Snapshot restored.');
      return { message: data.message };
    },
    [fetchState, pushToast],
  );

  const handleDeleteBackup = useCallback(
    async (id: string) => {
      const res = await deleteBackupApi(id);
      if (res.error) {
        pushToast(res.error, 'err');
        return;
      }
      await fetchState();
      pushToast('Backup archive deleted.');
    },
    [fetchState, pushToast],
  );

  const handleToggle2FA = useCallback(
    async (enabled: boolean) => {
      const res = await toggle2faApi(enabled);
      if (res.error) {
        pushToast(res.error, 'err');
        return;
      }
      await fetchState();
      pushToast(`Two-Factor Authentication ${enabled ? 'enabled' : 'disabled'}.`);
    },
    [fetchState, pushToast],
  );

  const handleSaveThresholds = useCallback(
    async (next: AlertRuleThresholds) => {
      const res = await saveThresholdsApi(next);
      if (res.error) {
        pushToast(res.error, 'err');
        return;
      }
      await fetchState();
      pushToast('Alert thresholds updated.');
    },
    [fetchState, pushToast],
  );

  const handleCreateToken = useCallback(
    async (name: string, role: UserRole) => {
      const data = await createTokenApi(name, role);
      if (data.error) {
        pushToast(data.error, 'err');
        return {};
      }
      await fetchState();
      pushToast(`Issued API token "${name}".`);
      return { plaintextOnce: data.plaintextOnce };
    },
    [fetchState, pushToast],
  );

  const handleRevokeToken = useCallback(
    async (id: string) => {
      const res = await revokeTokenApi(id);
      if (res.error) {
        pushToast(res.error, 'err');
        return;
      }
      await fetchState();
      pushToast('API token revoked.');
    },
    [fetchState, pushToast],
  );

  const value: NexusContextValue = {
    state,
    authLoading,
    authStatus,
    stateLoading,
    host,
    range,
    setRange,
    telemetrySeries,
    theme,
    toggleTheme,
    unreadAlerts,
    toasts,
    pushToast,
    fetchState,
    refreshAuthStatus,
    setAuthenticatedUser,
    handleLogout,
    handleAckAlert,
    handleServiceAction,
    handleCreateService,
    handleDeleteService,
    handleCreateWebsite,
    handleUpdateWebsite,
    handleDeleteWebsite,
    handlePhpAction,
    handleRuntimeProcessAction,
    handleCreateDatabase,
    handleBackupDatabase,
    handleDeleteDatabase,
    handleToggleFirewall,
    handleAddFirewallRule,
    handleRemoveFirewallRule,
    handleUnbanIp,
    handleIssueSsl,
    handleRenewSsl,
    handleDeleteSsl,
    handleCreateDeployment,
    handleTriggerDeploy,
    handleRollback,
    handleUpdateDeploymentEnv,
    handleUpdateDeploymentConfig,
    handleDeleteDeployment,
    patchDeploymentInState,
    handleCreateCron,
    handleToggleCron,
    handleDeleteCron,
    handleCreateBackup,
    handleRestoreBackup,
    handleDeleteBackup,
    handleToggle2FA,
    handleSaveThresholds,
    handleCreateToken,
    handleRevokeToken,
  };

  return <NexusContext.Provider value={value}>{children}</NexusContext.Provider>;
}

export function useNexus(): NexusContextValue {
  const ctx = useContext(NexusContext);
  if (!ctx) {
    throw new Error('useNexus must be used within NexusProvider');
  }
  return ctx;
}
