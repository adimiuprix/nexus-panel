import { useCallback, useEffect, useMemo, useState } from 'react';
import { CommandPalette, type CommandItem } from './components/CommandPalette';
import { FaIcon } from './components/FaIcon';
import { LoginView } from './components/LoginView';
import { Sidebar, type NavGroup } from './components/Sidebar';
import { TELEMETRY_RANGES } from './components/TelemetryChart';
import { TopBar } from './components/TopBar';
import { BackupView } from './components/views/BackupView';
import { DashboardView } from './components/views/DashboardView';
import { DeploymentView } from './components/views/DeploymentView';
import { DatabaseView } from './components/views/DatabaseView';
import { FileManagerView } from './components/views/FileManagerView';
import { InfrastructureView } from './components/views/InfrastructureView';
import { RuntimeView } from './components/views/RuntimeView';
import { SecurityView } from './components/views/SecurityView';
import { SettingsView } from './components/views/SettingsView';
import { SystemView } from './components/views/SystemView';
import { WebsitesView } from './components/views/WebsitesView';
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
} from './data/staticControlPlane';
import type {
  AlertRuleThresholds,
  AppStatePayload,
  MetricSample,
  NavSectionId,
  ServerNode,
  TimeRange,
  UserAccount,
  UserRole,
  WebServerEngine,
} from './types/nexus';
import { parseRouteFromPath, resolvePhpBySlug } from './utils/nexusRules';

interface NavHistoryEntry {
  section: NavSectionId;
  runtimeSlug: string | null;
}

interface ToastMessage {
  id: number;
  text: string;
  tone: 'ok' | 'err';
}

export default function App() {
  const initialRoute = useMemo(() => {
    if (typeof window === 'undefined') {
      return { section: 'dashboard' as NavSectionId, runtimeSlug: null };
    }
    const parsed = parseRouteFromPath(window.location.pathname);
    return {
      section: parsed.section ?? ('dashboard' as NavSectionId),
      runtimeSlug: parsed.runtimeSlug,
    };
  }, []);

  const [state, setState] = useState<AppStatePayload | null>(() => getStaticAppState());
  const [loading, setLoading] = useState(false);
  const [activeSection, setActiveSection] = useState<NavSectionId>(initialRoute.section);
  const [selectedRuntimeSlug, setSelectedRuntimeSlug] = useState<string | null>(
    initialRoute.runtimeSlug,
  );
  const [selectedServerId, setSelectedServerId] = useState<string>('srv-prod-01');
  const [range, setRange] = useState<TimeRange>(TELEMETRY_RANGES[0]);
  const [telemetrySeries, setTelemetrySeries] = useState<MetricSample[]>([]);

  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [commandOpen, setCommandOpen] = useState(false);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const [navHistory, setNavHistory] = useState<NavHistoryEntry[]>([
    { section: initialRoute.section, runtimeSlug: initialRoute.runtimeSlug },
  ]);
  const [historyIndex, setHistoryIndex] = useState(0);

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

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCommandOpen((prev) => !prev);
      } else if (e.key === 'Escape') {
        setCommandOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const pushToast = useCallback((text: string, tone: 'ok' | 'err' = 'ok') => {
    const id = Date.now() + Math.floor(Math.random() * 100);
    setToasts((prev) => [...prev.slice(-2), { id, text, tone }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3600);
  }, []);

  const fetchState = useCallback(async () => {
    const data = getStaticAppState();
    setState(data);
    if (data.servers.length > 0 && !data.servers.some((s) => s.id === selectedServerId)) {
      setSelectedServerId(data.servers[0].id);
    }
    setLoading(false);
  }, [selectedServerId]);

  const fetchTelemetry = useCallback(async (srvId: string, timeRange: TimeRange) => {
    const data = getStaticTelemetry(srvId, timeRange);
    setTelemetrySeries(data.series ?? []);
    setState((prev) => {
      if (!prev || !data.server) return prev;
      return {
        ...prev,
        servers: prev.servers.map((s) => (s.id === data.server.id ? data.server : s)),
      };
    });
  }, []);

  useEffect(() => {
    if (!state?.currentUser) return;
    fetchTelemetry(selectedServerId, range);
    const timer = setInterval(() => {
      fetchTelemetry(selectedServerId, range);
    }, 5000);
    return () => clearInterval(timer);
  }, [state?.currentUser, selectedServerId, range, fetchTelemetry]);

  const unreadAlerts = useMemo(
    () => (state?.alerts ?? []).filter((a) => !a.acknowledged).length,
    [state?.alerts],
  );

  const navGroups: NavGroup[] = useMemo(
    () => [
      {
        label: 'Overview',
        items: [
          { id: 'dashboard', label: 'Dashboard', icon: 'gauge-high' },
          { id: 'notifications', label: 'Notifications', icon: 'bell', badgeCount: unreadAlerts },
        ],
      },
      {
        label: 'Web Hosting',
        items: [
          { id: 'websites', label: 'Websites', icon: 'globe' },
          { id: 'runtime', label: 'PHP Manager', icon: ['fab', 'php'] },
          { id: 'databases', label: 'Databases', icon: 'database' },
          { id: 'files', label: 'File Manager', icon: 'folder-open' },
        ],
      },
      {
        label: 'Security & SSL',
        items: [
          { id: 'ssl', label: 'SSL Certificates', icon: 'lock' },
          { id: 'firewall', label: 'Firewall & Fail2ban', icon: 'shield-halved' },
          { id: 'security-audit', label: 'Security Audit', icon: 'user-shield' },
        ],
      },
      {
        label: 'Deploy & System',
        items: [
          { id: 'deployments', label: 'Git Deployment', icon: ['fab', 'git-alt'] },
          { id: 'services', label: 'Service Manager', icon: 'sliders' },
          { id: 'cron', label: 'Cron Jobs', icon: 'clock' },
          { id: 'terminal', label: 'Terminal', icon: 'terminal' },
          { id: 'backups', label: 'Backups', icon: 'box-archive' },
          { id: 'monitoring', label: 'VPS Monitor', icon: 'heart-pulse' },
        ],
      },
      {
        label: 'Panel',
        items: [
          { id: 'settings', label: 'Settings & Users', icon: 'gear' },
          { id: 'audit-logs', label: 'Audit Logs', icon: 'file-lines' },
        ],
      },
    ],
    [unreadAlerts],
  );

  const commandItems: CommandItem[] = useMemo(
    () =>
      navGroups.flatMap((g) =>
        g.items.map((item) => ({
          id: item.id,
          label: item.label,
          group: g.label,
        })),
      ),
    [navGroups],
  );

  const activeMeta = useMemo(
    () => commandItems.find((c) => c.id === activeSection) ?? { id: 'dashboard', label: 'Dashboard', group: 'Overview' },
    [commandItems, activeSection],
  );

  const activePhpSlugTarget = useMemo(() => {
    if (activeSection !== 'runtime' || !selectedRuntimeSlug || !state) return null;
    return resolvePhpBySlug(state.phpVersions, selectedRuntimeSlug);
  }, [activeSection, selectedRuntimeSlug, state]);

  useEffect(() => {
    const onPopState = () => {
      const parsed = parseRouteFromPath(window.location.pathname);
      setActiveSection(parsed.section ?? 'dashboard');
      setSelectedRuntimeSlug(parsed.runtimeSlug);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const navigateRoute = useCallback(
    (id: NavSectionId, runtimeSlug: string | null = null) => {
      const normalizedSlug = id === 'runtime' ? runtimeSlug : null;
      if (id !== activeSection || normalizedSlug !== selectedRuntimeSlug) {
        setNavHistory((prev) => {
          const next = [
            ...prev.slice(0, historyIndex + 1),
            { section: id, runtimeSlug: normalizedSlug },
          ];
          setHistoryIndex(next.length - 1);
          return next;
        });
        const targetPath =
          id === 'runtime' && normalizedSlug
            ? `/runtime/${normalizedSlug}`
            : id === 'dashboard'
              ? '/'
              : `/${id}`;
        if (typeof window !== 'undefined' && window.location.pathname !== targetPath) {
          window.history.pushState({ section: id, runtimeSlug: normalizedSlug }, '', targetPath);
        }
      }
      setActiveSection(id);
      setSelectedRuntimeSlug(normalizedSlug);
      if (id === 'audit-logs' || id === 'dashboard') {
        fetchState();
      }
    },
    [activeSection, selectedRuntimeSlug, historyIndex, fetchState],
  );

  const handleNavigate = useCallback(
    (id: NavSectionId) => {
      navigateRoute(id, null);
    },
    [navigateRoute],
  );

  const handleSelectRuntimeSlug = useCallback(
    (slug: string | null) => {
      navigateRoute('runtime', slug);
    },
    [navigateRoute],
  );

  const canGoBack = historyIndex > 0;
  const canGoForward = historyIndex < navHistory.length - 1;

  const handleHistoryBack = useCallback(() => {
    if (historyIndex <= 0) return;
    const nextIdx = historyIndex - 1;
    const entry = navHistory[nextIdx];
    setHistoryIndex(nextIdx);
    setActiveSection(entry.section);
    setSelectedRuntimeSlug(entry.runtimeSlug);
    const targetPath =
      entry.section === 'runtime' && entry.runtimeSlug
        ? `/runtime/${entry.runtimeSlug}`
        : entry.section === 'dashboard'
          ? '/'
          : `/${entry.section}`;
    window.history.replaceState(entry, '', targetPath);
  }, [historyIndex, navHistory]);

  const handleHistoryForward = useCallback(() => {
    if (historyIndex >= navHistory.length - 1) return;
    const nextIdx = historyIndex + 1;
    const entry = navHistory[nextIdx];
    setHistoryIndex(nextIdx);
    setActiveSection(entry.section);
    setSelectedRuntimeSlug(entry.runtimeSlug);
    const targetPath =
      entry.section === 'runtime' && entry.runtimeSlug
        ? `/runtime/${entry.runtimeSlug}`
        : entry.section === 'dashboard'
          ? '/'
          : `/${entry.section}`;
    window.history.replaceState(entry, '', targetPath);
  }, [historyIndex, navHistory]);

  if (loading || !state) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#F7F6F3] dark:bg-[#0C0C0D] text-stone-600 dark:text-[#B8B6B2] text-sm">
        <div className="flex items-center gap-3">
          <FaIcon icon="rotate" spin className="w-4 h-4 text-[#EA4C18]" />
          <span>Loading NEXUS Control Center...</span>
        </div>
      </div>
    );
  }

  if (!state.currentUser) {
    return (
      <LoginView
        onAuthenticated={(user: UserAccount) => {
          setState((prev) => (prev ? { ...prev, currentUser: user } : prev));
          fetchState();
        }}
      />
    );
  }

  const selectedServer: ServerNode =
    state.servers.find((s) => s.id === selectedServerId) ?? state.servers[0];

  const handleLogout = async () => {
    logoutStatic();
    setActiveSection('dashboard');
    setState((prev) => (prev ? { ...prev, currentUser: null } : prev));
  };

  // --- Static Control Plane Action Handlers ---
  const handleAddServer = async (payload: {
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
  };

  const handleEnrollServer = async (id: string) => {
    if (enrollServerStatic(id)) {
      await fetchState();
      pushToast('Agent mTLS handshake verified.');
    }
  };

  const handleHealthCheck = async (id: string) => {
    if (healthCheckServerStatic(id)) {
      await fetchState();
      pushToast('Server health check completed.');
    }
  };

  const handleToggleServerConnection = async (id: string) => {
    if (toggleServerConnectionStatic(id)) {
      await fetchState();
      pushToast('Updated agent connection state.');
    }
  };

  const handleRemoveServer = async (id: string) => {
    if (removeServerStatic(id)) {
      await fetchState();
      pushToast('Server removed from control plane.');
    }
  };

  const handleAckAlert = async (id: string) => {
    if (ackAlertStatic(id)) {
      await fetchState();
      pushToast('Alert acknowledged.');
    }
  };

  const handleServiceAction = async (
    name: string,
    action: 'start' | 'stop' | 'restart' | 'reload' | 'toggle-boot',
  ) => {
    if (serviceActionStatic(name, selectedServer.id, action)) {
      await fetchState();
      pushToast(`Service ${name}: ${action} completed.`);
    }
  };

  const handleCreateWebsite = async (payload: {
    serverId: string;
    domainInput: string;
    documentRoot: string;
    description: string;
    webServer: WebServerEngine;
    phpVersion: string;
    sitePreset: 'Standard Web' | 'Laravel / Symfony' | 'WordPress' | 'SPA (React / Vue)' | 'Reverse Proxy';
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
  };

  const handleUpdateWebsite = async (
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
  };

  const handleDeleteWebsite = async (id: string) => {
    if (deleteWebsiteStatic(id)) {
      await fetchState();
      pushToast('Website virtual host deleted.');
    }
  };

  const handlePhpAction = async (payload: {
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
  };

  const handleRuntimeProcessAction = async (id: string, action: 'start' | 'stop' | 'restart') => {
    if (runtimeProcessActionStatic(id, action)) {
      await fetchState();
      pushToast(`Process ${action} completed.`);
    }
  };

  const handleCreateDatabase = async (payload: {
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
  };

  const handleBackupDatabase = async (id: string) => {
    if (backupDatabaseStatic(id)) {
      await fetchState();
      pushToast('Encrypted database backup created.');
    }
  };

  const handleDeleteDatabase = async (id: string) => {
    if (deleteDatabaseStatic(id)) {
      await fetchState();
      pushToast('Database dropped.');
    }
  };

  const handleToggleFirewall = async () => {
    toggleFirewallStatic(selectedServer.id);
    await fetchState();
    pushToast('Updated UFW firewall status.');
  };

  const handleAddFirewallRule = async (payload: {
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
  };

  const handleRemoveFirewallRule = async (id: string) => {
    if (removeFirewallRuleStatic(id)) {
      await fetchState();
      pushToast('Removed firewall rule.');
    }
  };

  const handleUnbanIp = async (jailId: string, ip: string) => {
    if (unbanIpStatic(jailId, ip)) {
      await fetchState();
      pushToast(`Unbanned ${ip}.`);
    }
  };

  const handleIssueSsl = async (domain: string, keyType: string) => {
    const data = issueSslStatic(selectedServer.id, domain, keyType);
    if (data.error) return { error: data.error };
    await fetchState();
    pushToast(`Issued Let's Encrypt certificate for ${domain}.`);
    return {};
  };

  const handleRenewSsl = async (id: string) => {
    if (renewSslStatic(id)) {
      await fetchState();
      pushToast('Renewed SSL certificate (+90 days).');
    }
  };

  const handleDeleteSsl = async (id: string) => {
    if (deleteSslStatic(id)) {
      await fetchState();
      pushToast('Deleted SSL certificate.');
    }
  };

  const handleCreateDeployment = async (payload: {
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
  };

  const handleTriggerDeploy = async (id: string) => {
    if (triggerDeployStatic(id)) {
      await fetchState();
      pushToast('Pulled latest commit and deployed.');
    }
  };

  const handleRollback = async (id: string) => {
    if (rollbackDeploymentStatic(id)) {
      await fetchState();
      pushToast('Rolled back to previous release.');
    }
  };

  const handleCreateCron = async (payload: {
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
  };

  const handleToggleCron = async (id: string) => {
    if (toggleCronStatic(id)) {
      await fetchState();
      pushToast('Updated cron job schedule.');
    }
  };

  const handleDeleteCron = async (id: string) => {
    if (deleteCronStatic(id)) {
      await fetchState();
      pushToast('Deleted cron job.');
    }
  };

  const handleCreateBackup = async (payload: {
    serverId: string;
    backupType: 'Full Server' | 'Website' | 'Database';
    storageLocation: 'Local Storage' | 'S3-Compatible' | 'SFTP Remote';
  }) => {
    createBackupStatic(payload);
    await fetchState();
    pushToast('Completed encrypted backup archive.');
  };

  const handleRestoreBackup = async (id: string) => {
    const data = restoreBackupStatic(id);
    await fetchState();
    pushToast('Snapshot restored.');
    return { message: data.message };
  };

  const handleDeleteBackup = async (id: string) => {
    if (deleteBackupStatic(id)) {
      await fetchState();
      pushToast('Backup archive deleted.');
    }
  };

  const handleToggle2FA = async (enabled: boolean) => {
    if (toggle2faStatic(enabled)) {
      await fetchState();
      pushToast(`Two-Factor Authentication ${enabled ? 'enabled' : 'disabled'}.`);
    }
  };

  const handleSaveThresholds = async (next: AlertRuleThresholds) => {
    saveThresholdsStatic(next);
    await fetchState();
    pushToast('Alert thresholds updated.');
  };

  const handleCreateToken = async (name: string, role: UserRole) => {
    const data = createTokenStatic(name, role);
    if (!data.error) {
      await fetchState();
      pushToast(`Issued API token "${name}".`);
      return { plaintextOnce: data.plaintextOnce };
    }
    return {};
  };

  const handleRevokeToken = async (id: string) => {
    if (revokeTokenStatic(id)) {
      await fetchState();
      pushToast('API token revoked.');
    }
  };

  return (
    <div className="min-h-screen flex bg-[#F7F6F3] dark:bg-[#0C0C0D] text-stone-900 dark:text-[#F3F1EE]">
      <Sidebar
        groups={navGroups}
        activeId={activeSection}
        collapsed={sidebarCollapsed}
        mobileOpen={mobileMenuOpen}
        onSelect={handleNavigate}
        onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
        onCloseMobile={() => setMobileMenuOpen(false)}
        onOpenCommandPalette={() => setCommandOpen(true)}
        onLogout={handleLogout}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        <TopBar
          sectionTitle={activeMeta.label}
          sectionGroup={activeMeta.group}
          sectionSlug={
            activePhpSlugTarget ? `PHP ${activePhpSlugTarget.version}` : null
          }
          onClearSlug={() => handleSelectRuntimeSlug(null)}
          server={selectedServer}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          onOpenCommandPalette={() => setCommandOpen(true)}
          canGoBack={canGoBack}
          canGoForward={canGoForward}
          onBack={handleHistoryBack}
          onForward={handleHistoryForward}
          theme={theme}
          onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
          unreadAlerts={unreadAlerts}
          onNavigate={handleNavigate}
          currentUser={state.currentUser}
          onLogout={handleLogout}
        />

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          {activeSection === 'dashboard' && (
            <DashboardView
              server={selectedServer}
              websites={state.websites}
              databases={state.databases}
              telemetrySeries={telemetrySeries}
              range={range}
              onRangeChange={setRange}
              services={state.services}
              deployments={state.deployments}
              alerts={state.alerts}
              backups={state.backups}
              auditLogs={state.auditLogs}
              onNavigate={handleNavigate}
              onServiceAction={handleServiceAction}
            />
          )}

          {(activeSection === 'servers' ||
            activeSection === 'server-groups' ||
            activeSection === 'monitoring' ||
            activeSection === 'notifications') && (
            <InfrastructureView
              mode={activeSection}
              servers={state.servers}
              selectedServer={selectedServer}
              telemetrySeries={telemetrySeries}
              range={range}
              onRangeChange={setRange}
              services={state.services}
              alerts={state.alerts}
              onSelectServer={setSelectedServerId}
              onAddServer={handleAddServer}
              onEnrollServer={handleEnrollServer}
              onHealthCheck={handleHealthCheck}
              onToggleConnection={handleToggleServerConnection}
              onRemoveServer={handleRemoveServer}
              onAckAlert={handleAckAlert}
            />
          )}

          {activeSection === 'websites' && (
            <WebsitesView
              websites={state.websites}
              servers={state.servers}
              selectedServerId={selectedServer.id}
              onCreateWebsite={handleCreateWebsite}
              onUpdateWebsite={handleUpdateWebsite}
              onDeleteWebsite={handleDeleteWebsite}
            />
          )}

          {activeSection === 'runtime' && (
            <RuntimeView
              phpVersions={state.phpVersions}
              runtimeProcesses={state.runtimeProcesses}
              selectedSlug={selectedRuntimeSlug}
              onSelectSlug={handleSelectRuntimeSlug}
              onPhpAction={handlePhpAction}
              onProcessAction={handleRuntimeProcessAction}
            />
          )}

          {activeSection === 'databases' && (
            <DatabaseView
              databases={state.databases}
              databaseUsers={state.databaseUsers}
              servers={state.servers}
              selectedServerId={selectedServer.id}
              onCreateDatabase={handleCreateDatabase}
              onBackupDatabase={handleBackupDatabase}
              onDeleteDatabase={handleDeleteDatabase}
            />
          )}

          {activeSection === 'files' && <FileManagerView serverName={selectedServer.name} />}

          {(activeSection === 'firewall' ||
            activeSection === 'ssl' ||
            activeSection === 'security-audit') && (
            <SecurityView
              mode={activeSection}
              serverId={selectedServer.id}
              serverName={selectedServer.name}
              firewallEnabled={Boolean(state.firewallEnabled[selectedServer.id])}
              firewallRules={state.firewallRules}
              fail2banJails={state.fail2banJails}
              sslCertificates={state.sslCertificates}
              onToggleFirewall={handleToggleFirewall}
              onAddFirewallRule={handleAddFirewallRule}
              onRemoveFirewallRule={handleRemoveFirewallRule}
              onUnbanIp={handleUnbanIp}
              onIssueSsl={handleIssueSsl}
              onRenewSsl={handleRenewSsl}
              onDeleteSsl={handleDeleteSsl}
            />
          )}

          {activeSection === 'deployments' && (
            <DeploymentView
              serverId={selectedServer.id}
              serverName={selectedServer.name}
              deployments={state.deployments}
              onCreateDeployment={handleCreateDeployment}
              onTriggerDeploy={handleTriggerDeploy}
              onRollback={handleRollback}
            />
          )}

          {(activeSection === 'services' ||
            activeSection === 'cron' ||
            activeSection === 'terminal') && (
            <SystemView
              mode={activeSection}
              serverId={selectedServer.id}
              serverName={selectedServer.name}
              services={state.services}
              cronJobs={state.cronJobs}
              onServiceAction={handleServiceAction}
              onCreateCron={handleCreateCron}
              onToggleCron={handleToggleCron}
              onDeleteCron={handleDeleteCron}
              onCommandExecuted={fetchState}
            />
          )}

          {activeSection === 'backups' && (
            <BackupView
              serverId={selectedServer.id}
              servers={state.servers}
              backups={state.backups}
              onCreateBackup={handleCreateBackup}
              onRestoreBackup={handleRestoreBackup}
              onDeleteBackup={handleDeleteBackup}
            />
          )}

          {(activeSection === 'settings' || activeSection === 'audit-logs') && (
            <SettingsView
              mode={activeSection}
              currentUser={state.currentUser}
              users={state.users}
              apiTokens={state.apiTokens}
              auditLogs={state.auditLogs}
              servers={state.servers}
              thresholds={state.alertThresholds}
              onToggle2FA={handleToggle2FA}
              onSaveThresholds={handleSaveThresholds}
              onCreateToken={handleCreateToken}
              onRevokeToken={handleRevokeToken}
            />
          )}
        </main>
      </div>

      <CommandPalette
        open={commandOpen}
        onClose={() => setCommandOpen(false)}
        navItems={commandItems}
        websites={state.websites}
        onNavigate={handleNavigate}
      />

      {/* Toast Stack */}
      {toasts.length > 0 && (
        <div className="fixed bottom-4 right-4 z-50 space-y-2 max-w-sm">
          {toasts.map((t) => (
            <div
              key={t.id}
              role="status"
              className={`px-4 py-2.5 rounded-xl border text-xs font-medium shadow-lg flex items-center gap-2 ${
                t.tone === 'err'
                  ? 'bg-red-50 dark:bg-red-950 border-red-200 dark:border-red-900 text-red-800 dark:text-red-200'
                  : 'bg-white dark:bg-[#151517] border-stone-200 dark:border-white/[0.1] text-stone-800 dark:text-[#F3F1EE]'
              }`}
            >
              <FaIcon
                icon={t.tone === 'err' ? 'circle-exclamation' : 'circle-check'}
                className={`w-3.5 h-3.5 ${t.tone === 'err' ? 'text-red-600' : 'text-[#EA4C18]'}`}
              />
              <span>{t.text}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
