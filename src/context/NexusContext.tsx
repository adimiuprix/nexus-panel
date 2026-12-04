import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { TELEMETRY_RANGES } from '../components/TelemetryChart';
import {
  ackAlertStatic,
  addFirewallRuleStatic,
  addServerStatic,
  backupDatabaseStatic,
  createBackupStatic,
  createCronStatic,
  createDatabaseStatic,
  createDeploymentStatic,
  createTokenStatic,
  createWebsiteStatic,
  deleteBackupStatic,
  deleteCronStatic,
  deleteDatabaseStatic,
  deleteSslStatic,
  deleteWebsiteStatic,
  enrollServerStatic,
  getStaticAppState,
  getStaticTelemetry,
  healthCheckServerStatic,
  issueSslStatic,
  logoutStatic,
  phpActionStatic,
  removeFirewallRuleStatic,
  removeServerStatic,
  renewSslStatic,
  restoreBackupStatic,
  revokeTokenStatic,
  rollbackDeploymentStatic,
  runtimeProcessActionStatic,
  saveThresholdsStatic,
  serviceActionStatic,
  toggle2faStatic,
  toggleCronStatic,
  toggleFirewallStatic,
  toggleServerConnectionStatic,
  triggerDeployStatic,
  unbanIpStatic,
  updateWebsiteStatic,
} from '../data/staticControlPlane';
import type {
  AlertRuleThresholds,
  AppStatePayload,
  MetricSample,
  ServerNode,
  TimeRange,
  UserAccount,
  UserRole,
  WebServerEngine,
} from '../types/nexus';

export interface ToastMessage {
  id: number;
  text: string;
  tone: 'ok' | 'err';
}

interface NexusContextValue {
  state: AppStatePayload;
  selectedServerId: string;
  setSelectedServerId: (id: string) => void;
  selectedServer: ServerNode;
  range: TimeRange;
  setRange: (range: TimeRange) => void;
  telemetrySeries: MetricSample[];
  theme: 'light' | 'dark';
  toggleTheme: () => void;
  unreadAlerts: number;
  toasts: ToastMessage[];
  pushToast: (text: string, tone?: 'ok' | 'err') => void;
  fetchState: () => Promise<void>;
  setAuthenticatedUser: (user: UserAccount) => void;
  handleLogout: () => Promise<void>;
  handleAddServer: (payload: {
    name: string;
    hostname: string;
    ipAddress: string;
    os: string;
    region: string;
    group: string;
    tags: string;
  }) => Promise<ServerNode | null>;
  handleEnrollServer: (id: string) => Promise<void>;
  handleHealthCheck: (id: string) => Promise<void>;
  handleToggleServerConnection: (id: string) => Promise<void>;
  handleRemoveServer: (id: string) => Promise<void>;
  handleAckAlert: (id: string) => Promise<void>;
  handleServiceAction: (
    name: string,
    action: 'start' | 'stop' | 'restart' | 'reload' | 'toggle-boot',
  ) => Promise<void>;
  handleCreateWebsite: (payload: {
    serverId: string;
    domainInput: string;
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
  }) => Promise<{ error?: string }>;
  handleUpdateWebsite: (
    id: string,
    patch: {
      vhostConfig?: string;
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
    serverId: string;
    name: string;
    engine: 'MySQL' | 'MariaDB' | 'PostgreSQL';
    username: string;
    password: string;
  }) => Promise<{ error?: string }>;
  handleBackupDatabase: (id: string) => Promise<void>;
  handleDeleteDatabase: (id: string) => Promise<void>;
  handleToggleFirewall: () => Promise<void>;
  handleAddFirewallRule: (payload: {
    serverId: string;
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
  handleCreateDeployment: (payload: {
    serverId: string;
    appName: string;
    framework: 'Laravel' | 'Next.js' | 'Node.js' | 'PHP' | 'Python';
    repository: string;
    branch: string;
    buildCommand: string;
    deployCommand: string;
  }) => Promise<{ error?: string }>;
  handleTriggerDeploy: (id: string) => Promise<void>;
  handleRollback: (id: string) => Promise<void>;
  handleCreateCron: (payload: {
    serverId: string;
    name: string;
    expression: string;
    command: string;
    user: string;
  }) => Promise<{ error?: string }>;
  handleToggleCron: (id: string) => Promise<void>;
  handleDeleteCron: (id: string) => Promise<void>;
  handleCreateBackup: (payload: {
    serverId: string;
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
  const [state, setState] = useState<AppStatePayload>(() => getStaticAppState());
  const [selectedServerId, setSelectedServerId] = useState<string>('srv-prod-01');
  const [range, setRange] = useState<TimeRange>(TELEMETRY_RANGES[0]);
  const [telemetrySeries, setTelemetrySeries] = useState<MetricSample[]>([]);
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

  const selectedServerIdRef = useRef(selectedServerId);
  selectedServerIdRef.current = selectedServerId;

  const fetchState = useCallback(async () => {
    const data = getStaticAppState();
    setState(data);
    if (data.servers.length > 0 && !data.servers.some((s) => s.id === selectedServerIdRef.current)) {
      setSelectedServerId(data.servers[0].id);
    }
  }, []);

  const fetchTelemetry = useCallback(async (srvId: string, timeRange: TimeRange) => {
    const data = getStaticTelemetry(srvId, timeRange);
    setTelemetrySeries(data.series ?? []);
    setState((prev) => {
      if (!data.server) return prev;
      return {
        ...prev,
        servers: prev.servers.map((s) => (s.id === data.server.id ? data.server : s)),
      };
    });
  }, []);

  const currentUserId = state.currentUser?.id ?? null;

  useEffect(() => {
    if (!currentUserId) return;
    fetchTelemetry(selectedServerId, range);
    const timer = setInterval(() => {
      fetchTelemetry(selectedServerId, range);
    }, 5000);
    return () => clearInterval(timer);
  }, [currentUserId, selectedServerId, range, fetchTelemetry]);

  const unreadAlerts = useMemo(
    () => (state.alerts ?? []).filter((a) => !a.acknowledged).length,
    [state.alerts],
  );

  const selectedServer: ServerNode = useMemo(
    () => state.servers.find((s) => s.id === selectedServerId) ?? state.servers[0],
    [state.servers, selectedServerId],
  );

  const setAuthenticatedUser = useCallback(
    (user: UserAccount) => {
      setState((prev) => ({ ...prev, currentUser: user }));
      fetchState();
    },
    [fetchState],
  );

  const handleLogout = useCallback(async () => {
    logoutStatic();
    setState((prev) => ({ ...prev, currentUser: null }));
  }, []);

  const handleAddServer = useCallback(
    async (payload: {
      name: string;
      hostname: string;
      ipAddress: string;
      os: string;
      region: string;
      group: string;
      tags: string;
    }) => {
      const data = addServerStatic(payload);
      if (data.error || !data.server) {
        pushToast(data.error || 'Failed to add server', 'err');
        return null;
      }
      await fetchState();
      setSelectedServerId(data.server.id);
      pushToast(`Registered ${data.server.name}. Enrollment token ready.`);
      return data.server;
    },
    [fetchState, pushToast],
  );

  const handleEnrollServer = useCallback(
    async (id: string) => {
      if (enrollServerStatic(id)) {
        await fetchState();
        pushToast('Agent mTLS handshake verified.');
      }
    },
    [fetchState, pushToast],
  );

  const handleHealthCheck = useCallback(
    async (id: string) => {
      if (healthCheckServerStatic(id)) {
        await fetchState();
        pushToast('Server health check completed.');
      }
    },
    [fetchState, pushToast],
  );

  const handleToggleServerConnection = useCallback(
    async (id: string) => {
      if (toggleServerConnectionStatic(id)) {
        await fetchState();
        pushToast('Updated agent connection state.');
      }
    },
    [fetchState, pushToast],
  );

  const handleRemoveServer = useCallback(
    async (id: string) => {
      if (removeServerStatic(id)) {
        await fetchState();
        pushToast('Server removed from control plane.');
      }
    },
    [fetchState, pushToast],
  );

  const handleAckAlert = useCallback(
    async (id: string) => {
      if (ackAlertStatic(id)) {
        await fetchState();
        pushToast('Alert acknowledged.');
      }
    },
    [fetchState, pushToast],
  );

  const handleServiceAction = useCallback(
    async (
      name: string,
      action: 'start' | 'stop' | 'restart' | 'reload' | 'toggle-boot',
    ) => {
      if (serviceActionStatic(name, selectedServer.id, action)) {
        await fetchState();
        pushToast(`Service ${name}: ${action} completed.`);
      }
    },
    [fetchState, pushToast, selectedServer.id],
  );

  const handleCreateWebsite = useCallback(
    async (payload: {
      serverId: string;
      domainInput: string;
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
    }) => {
      const data = createWebsiteStatic(payload);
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
        phpVersion?: string;
        status?: 'active' | 'suspended';
        redirect?: { sourcePath: string; targetUrl: string; statusCode: 301 | 302 };
      },
    ) => {
      const data = updateWebsiteStatic(id, patch);
      if (data.error) return { error: data.error };
      await fetchState();
      pushToast('Website configuration updated.');
      return {};
    },
    [fetchState, pushToast],
  );

  const handleDeleteWebsite = useCallback(
    async (id: string) => {
      if (deleteWebsiteStatic(id)) {
        await fetchState();
        pushToast('Website virtual host deleted.');
      }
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
      const data = phpActionStatic(payload);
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
      if (runtimeProcessActionStatic(id, action)) {
        await fetchState();
        pushToast(`Process ${action} completed.`);
      }
    },
    [fetchState, pushToast],
  );

  const handleCreateDatabase = useCallback(
    async (payload: {
      serverId: string;
      name: string;
      engine: 'MySQL' | 'MariaDB' | 'PostgreSQL';
      username: string;
      password: string;
    }) => {
      const data = createDatabaseStatic(payload);
      if (data.error) return { error: data.error };
      await fetchState();
      pushToast(`Created ${payload.engine} database ${payload.name}.`);
      return {};
    },
    [fetchState, pushToast],
  );

  const handleBackupDatabase = useCallback(
    async (id: string) => {
      if (backupDatabaseStatic(id)) {
        await fetchState();
        pushToast('Encrypted database backup created.');
      }
    },
    [fetchState, pushToast],
  );

  const handleDeleteDatabase = useCallback(
    async (id: string) => {
      if (deleteDatabaseStatic(id)) {
        await fetchState();
        pushToast('Database dropped.');
      }
    },
    [fetchState, pushToast],
  );

  const handleToggleFirewall = useCallback(async () => {
    toggleFirewallStatic(selectedServer.id);
    await fetchState();
    pushToast('Updated UFW firewall status.');
  }, [fetchState, pushToast, selectedServer.id]);

  const handleAddFirewallRule = useCallback(
    async (payload: {
      serverId: string;
      port: string;
      protocol: 'TCP' | 'UDP' | 'ANY';
      action: 'ALLOW' | 'DENY';
      sourceIp: string;
      comment: string;
      allowLockoutRisk?: boolean;
    }) => {
      const data = addFirewallRuleStatic(payload);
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
      if (removeFirewallRuleStatic(id)) {
        await fetchState();
        pushToast('Removed firewall rule.');
      }
    },
    [fetchState, pushToast],
  );

  const handleUnbanIp = useCallback(
    async (jailId: string, ip: string) => {
      if (unbanIpStatic(jailId, ip)) {
        await fetchState();
        pushToast(`Unbanned ${ip}.`);
      }
    },
    [fetchState, pushToast],
  );

  const handleIssueSsl = useCallback(
    async (domain: string, keyType: string) => {
      const data = issueSslStatic(selectedServer.id, domain, keyType);
      if (data.error) return { error: data.error };
      await fetchState();
      pushToast(`Issued Let's Encrypt certificate for ${domain}.`);
      return {};
    },
    [fetchState, pushToast, selectedServer.id],
  );

  const handleRenewSsl = useCallback(
    async (id: string) => {
      if (renewSslStatic(id)) {
        await fetchState();
        pushToast('Renewed SSL certificate (+90 days).');
      }
    },
    [fetchState, pushToast],
  );

  const handleDeleteSsl = useCallback(
    async (id: string) => {
      if (deleteSslStatic(id)) {
        await fetchState();
        pushToast('Deleted SSL certificate.');
      }
    },
    [fetchState, pushToast],
  );

  const handleCreateDeployment = useCallback(
    async (payload: {
      serverId: string;
      appName: string;
      framework: 'Laravel' | 'Next.js' | 'Node.js' | 'PHP' | 'Python';
      repository: string;
      branch: string;
      buildCommand: string;
      deployCommand: string;
    }) => {
      const data = createDeploymentStatic(payload);
      if (data.error) return { error: data.error };
      await fetchState();
      pushToast(`Deployed ${payload.appName}.`);
      return {};
    },
    [fetchState, pushToast],
  );

  const handleTriggerDeploy = useCallback(
    async (id: string) => {
      if (triggerDeployStatic(id)) {
        await fetchState();
        pushToast('Pulled latest commit and deployed.');
      }
    },
    [fetchState, pushToast],
  );

  const handleRollback = useCallback(
    async (id: string) => {
      if (rollbackDeploymentStatic(id)) {
        await fetchState();
        pushToast('Rolled back to previous release.');
      }
    },
    [fetchState, pushToast],
  );

  const handleCreateCron = useCallback(
    async (payload: {
      serverId: string;
      name: string;
      expression: string;
      command: string;
      user: string;
    }) => {
      const data = createCronStatic(payload);
      if (data.error) return { error: data.error };
      await fetchState();
      pushToast(`Scheduled cron job "${payload.name}".`);
      return {};
    },
    [fetchState, pushToast],
  );

  const handleToggleCron = useCallback(
    async (id: string) => {
      if (toggleCronStatic(id)) {
        await fetchState();
        pushToast('Updated cron job schedule.');
      }
    },
    [fetchState, pushToast],
  );

  const handleDeleteCron = useCallback(
    async (id: string) => {
      if (deleteCronStatic(id)) {
        await fetchState();
        pushToast('Deleted cron job.');
      }
    },
    [fetchState, pushToast],
  );

  const handleCreateBackup = useCallback(
    async (payload: {
      serverId: string;
      backupType: 'Full Server' | 'Website' | 'Database';
      storageLocation: 'Local Storage' | 'S3-Compatible' | 'SFTP Remote';
    }) => {
      createBackupStatic(payload);
      await fetchState();
      pushToast('Completed encrypted backup archive.');
    },
    [fetchState, pushToast],
  );

  const handleRestoreBackup = useCallback(
    async (id: string) => {
      const data = restoreBackupStatic(id);
      await fetchState();
      pushToast('Snapshot restored.');
      return { message: data.message };
    },
    [fetchState, pushToast],
  );

  const handleDeleteBackup = useCallback(
    async (id: string) => {
      if (deleteBackupStatic(id)) {
        await fetchState();
        pushToast('Backup archive deleted.');
      }
    },
    [fetchState, pushToast],
  );

  const handleToggle2FA = useCallback(
    async (enabled: boolean) => {
      if (toggle2faStatic(enabled)) {
        await fetchState();
        pushToast(`Two-Factor Authentication ${enabled ? 'enabled' : 'disabled'}.`);
      }
    },
    [fetchState, pushToast],
  );

  const handleSaveThresholds = useCallback(
    async (next: AlertRuleThresholds) => {
      saveThresholdsStatic(next);
      await fetchState();
      pushToast('Alert thresholds updated.');
    },
    [fetchState, pushToast],
  );

  const handleCreateToken = useCallback(
    async (name: string, role: UserRole) => {
      const data = createTokenStatic(name, role);
      if (!data.error) {
        await fetchState();
        pushToast(`Issued API token "${name}".`);
        return { plaintextOnce: data.plaintextOnce };
      }
      return {};
    },
    [fetchState, pushToast],
  );

  const handleRevokeToken = useCallback(
    async (id: string) => {
      if (revokeTokenStatic(id)) {
        await fetchState();
        pushToast('API token revoked.');
      }
    },
    [fetchState, pushToast],
  );

  const value: NexusContextValue = {
    state,
    selectedServerId,
    setSelectedServerId,
    selectedServer,
    range,
    setRange,
    telemetrySeries,
    theme,
    toggleTheme,
    unreadAlerts,
    toasts,
    pushToast,
    fetchState,
    setAuthenticatedUser,
    handleLogout,
    handleAddServer,
    handleEnrollServer,
    handleHealthCheck,
    handleToggleServerConnection,
    handleRemoveServer,
    handleAckAlert,
    handleServiceAction,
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
