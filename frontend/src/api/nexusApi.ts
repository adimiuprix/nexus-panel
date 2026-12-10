import type {
  AlertRuleThresholds,
  AppStatePayload,
  BackupArchive,
  CreateDeploymentPayload,
  CreateServicePayload,
  CronJob,
  DeploymentCommit,
  DeploymentEnvVar,
  DeploymentRecord,
  Fail2banJail,
  FileEntry,
  FirewallRule,
  MetricSample,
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
} from '../types/nexus';

let authToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;
let refreshPromise: Promise<RefreshSessionResponse | null> | null = null;

try {
  if (typeof localStorage !== 'undefined') {
    localStorage.removeItem('nexus-access-token');
  }
} catch {
  // ignore storage errors
}

export function setAuthToken(token: string | null): void {
  authToken = token;
}

export function getAuthToken(): string | null {
  return authToken;
}

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

export interface AuthStatusResponse {
  setupRequired: boolean;
  envPasscodeConfigured: boolean;
  defaultEmail: string;
  hasRefreshSession?: boolean;
}

export interface RefreshSessionResponse {
  user: UserAccount;
  token: string;
}

export async function refreshSessionApi(): Promise<RefreshSessionResponse | null> {
  if (refreshPromise) {
    return refreshPromise;
  }
  refreshPromise = (async () => {
    try {
      const res = await fetch('/api/auth/refresh', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'X-Requested-With': 'XMLHttpRequest',
        },
      });
      if (!res.ok) {
        authToken = null;
        return null;
      }
      const data = (await res.json()) as { user?: UserAccount; token?: string };
      if (!data.user || !data.token) {
        authToken = null;
        return null;
      }
      authToken = data.token;
      return { user: data.user, token: data.token };
    } catch {
      return null;
    } finally {
      refreshPromise = null;
    }
  })();
  return refreshPromise;
}

async function apiRequest<T>(
  url: string,
  options: RequestInit = {},
  allowRefresh = true,
): Promise<T & { error?: string }> {
  const isAuthEndpoint =
    url.startsWith('/api/auth/login') ||
    url.startsWith('/api/auth/setup') ||
    url.startsWith('/api/auth/refresh') ||
    url.startsWith('/api/auth/status') ||
    url.startsWith('/api/auth/logout');

  const headers = new Headers(options.headers);
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (authToken) {
    headers.set('Authorization', `Bearer ${authToken}`);
  }

  const res = await fetch(url, {
    ...options,
    credentials: 'same-origin',
    headers,
  });

  if (res.status === 401 && !isAuthEndpoint) {
    if (allowRefresh) {
      const refreshed = await refreshSessionApi();
      if (refreshed?.token) {
        return apiRequest<T>(url, options, false);
      }
    }
    authToken = null;
    if (unauthorizedHandler) {
      unauthorizedHandler();
    }
  }

  let data: (T & { error?: string }) | null = null;
  try {
    data = (await res.json()) as T & { error?: string };
  } catch {
    data = null;
  }

  if (!res.ok) {
    return {
      ...(data ?? ({} as T)),
      error: data?.error || `Request failed (${res.status})`,
    } as T & { error?: string };
  }

  return (data ?? ({} as T)) as T & { error?: string };
}

/* --- Auth --- */
export function fetchAuthStatus(): Promise<AuthStatusResponse & { error?: string }> {
  return apiRequest<AuthStatusResponse>('/api/auth/status');
}

export function setupInitialAdminApi(payload: {
  email: string;
  password: string;
  twoFactorCode?: string;
}): Promise<{ user?: UserAccount; token?: string; error?: string }> {
  return apiRequest<{ user?: UserAccount; token?: string }>('/api/auth/setup', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function loginApi(payload: {
  email: string;
  password: string;
  twoFactorCode?: string;
}): Promise<{ user?: UserAccount; token?: string; error?: string }> {
  return apiRequest<{ user?: UserAccount; token?: string }>('/api/auth/login', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function logoutApi(): Promise<{ ok?: boolean; error?: string }> {
  return apiRequest<{ ok?: boolean }>('/api/auth/logout', {
    method: 'POST',
    headers: {
      'X-Requested-With': 'XMLHttpRequest',
    },
  });
}

export function toggle2faApi(enabled: boolean): Promise<{ user?: UserAccount; error?: string }> {
  return apiRequest<{ user?: UserAccount }>('/api/auth/2fa', {
    method: 'POST',
    body: JSON.stringify({ enabled }),
  });
}

/* --- State & Telemetry --- */
export function fetchAppStateApi(): Promise<AppStatePayload & { error?: string }> {
  return apiRequest<AppStatePayload>('/api/state');
}

export function fetchTelemetryApi(
  range: TimeRange,
): Promise<{ host?: VpsHost; series?: MetricSample[]; error?: string }> {
  const qs = new URLSearchParams({ range }).toString();
  return apiRequest<{ host?: VpsHost; series?: MetricSample[] }>(`/api/telemetry?${qs}`);
}

/* --- Alerts & Services --- */
export function ackAlertApi(id: string): Promise<{ ok?: boolean; error?: string }> {
  return apiRequest<{ ok?: boolean }>(`/api/alerts/${encodeURIComponent(id)}/acknowledge`, {
    method: 'POST',
  });
}

export function saveThresholdsApi(
  next: AlertRuleThresholds,
): Promise<{ alertThresholds?: AlertRuleThresholds; error?: string }> {
  return apiRequest<{ alertThresholds?: AlertRuleThresholds }>('/api/alerts/thresholds', {
    method: 'PATCH',
    body: JSON.stringify(next),
  });
}

export function serviceActionApi(
  name: string,
  action: 'start' | 'stop' | 'restart' | 'reload' | 'toggle-boot',
): Promise<{ service?: SystemService; error?: string }> {
  return apiRequest<{ service?: SystemService }>(
    `/api/services/${encodeURIComponent(name)}/${encodeURIComponent(action)}`,
    {
      method: 'POST',
    },
  );
}

export function createServiceApi(
  payload: CreateServicePayload,
): Promise<{ service?: SystemService; error?: string }> {
  return apiRequest<{ service?: SystemService }>('/api/services', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function deleteServiceApi(name: string): Promise<{ ok?: boolean; error?: string }> {
  return apiRequest<{ ok?: boolean }>(`/api/services/${encodeURIComponent(name)}`, {
    method: 'DELETE',
  });
}

/* --- Websites --- */
export function createWebsiteApi(payload: {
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
}): Promise<{ website?: Website; error?: string }> {
  return apiRequest<{ website?: Website }>('/api/websites', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function updateWebsiteApi(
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
): Promise<{ ok?: boolean; error?: string }> {
  return apiRequest<{ ok?: boolean }>(`/api/websites/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: JSON.stringify(patch),
  });
}

export function deleteWebsiteApi(id: string): Promise<{ ok?: boolean; error?: string }> {
  return apiRequest<{ ok?: boolean }>(`/api/websites/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

/* --- PHP & Runtime Processes --- */
export function phpActionApi(payload: {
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
}): Promise<{ phpVersions?: PhpVersionEntry[]; error?: string }> {
  return apiRequest<{ phpVersions?: PhpVersionEntry[] }>('/api/runtimes/php', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function runtimeProcessActionApi(
  id: string,
  action: 'start' | 'stop' | 'restart',
): Promise<{ process?: RuntimeProcess; error?: string }> {
  return apiRequest<{ process?: RuntimeProcess }>(
    `/api/runtimes/process/${encodeURIComponent(id)}/action`,
    {
      method: 'POST',
      body: JSON.stringify({ action }),
    },
  );
}

/* --- Databases --- */
export function createDatabaseApi(payload: {
  name: string;
  engine: 'MySQL' | 'MariaDB' | 'PostgreSQL';
  username: string;
  password: string;
}): Promise<{ ok?: boolean; error?: string }> {
  return apiRequest<{ ok?: boolean }>('/api/databases', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function backupDatabaseApi(id: string): Promise<{ ok?: boolean; error?: string }> {
  return apiRequest<{ ok?: boolean }>(`/api/databases/${encodeURIComponent(id)}/backup`, {
    method: 'POST',
  });
}

export function deleteDatabaseApi(id: string): Promise<{ ok?: boolean; error?: string }> {
  return apiRequest<{ ok?: boolean }>(`/api/databases/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

/* --- Security (Firewall, Fail2ban, SSL) --- */
export function toggleFirewallApi(): Promise<{ enabled?: boolean; error?: string }> {
  return apiRequest<{ enabled?: boolean }>('/api/firewall/toggle', { method: 'POST' });
}

export function addFirewallRuleApi(payload: {
  port: string;
  protocol: 'TCP' | 'UDP' | 'ANY';
  action: 'ALLOW' | 'DENY';
  sourceIp: string;
  comment: string;
  allowLockoutRisk?: boolean;
}): Promise<{
  rule?: FirewallRule;
  error?: string;
  requiresConfirmation?: boolean;
  warning?: string;
}> {
  return apiRequest<{
    rule?: FirewallRule;
    requiresConfirmation?: boolean;
    warning?: string;
  }>('/api/firewall/rules', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function removeFirewallRuleApi(id: string): Promise<{ ok?: boolean; error?: string }> {
  return apiRequest<{ ok?: boolean }>(`/api/firewall/rules/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export function unbanIpApi(
  jailId: string,
  ip: string,
): Promise<{ jail?: Fail2banJail; error?: string }> {
  return apiRequest<{ jail?: Fail2banJail }>(
    `/api/fail2ban/${encodeURIComponent(jailId)}/unban`,
    {
      method: 'POST',
      body: JSON.stringify({ ip }),
    },
  );
}

export function issueSslApi(
  domain: string,
  keyType: string,
): Promise<{
  certificate?: SslCertificate;
  certPath?: string;
  keyPath?: string;
  note?: string;
  error?: string;
}> {
  return apiRequest<{
    certificate?: SslCertificate;
    certPath?: string;
    keyPath?: string;
    note?: string;
  }>('/api/ssl', {
    method: 'POST',
    body: JSON.stringify({ domain, keyType }),
  });
}

export function renewSslApi(id: string): Promise<{ ok?: boolean; error?: string }> {
  return apiRequest<{ ok?: boolean }>(`/api/ssl/${encodeURIComponent(id)}/renew`, {
    method: 'POST',
  });
}

export function deleteSslApi(id: string): Promise<{ ok?: boolean; error?: string }> {
  return apiRequest<{ ok?: boolean }>(`/api/ssl/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

/* --- Deployments --- */
export function createDeploymentApi(
  payload: CreateDeploymentPayload,
): Promise<{ deployment?: DeploymentRecord; error?: string }> {
  return apiRequest<{ deployment?: DeploymentRecord }>('/api/deployments', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function triggerDeployApi(
  id: string,
): Promise<{ ok?: boolean; deployment?: DeploymentRecord; error?: string }> {
  return apiRequest<{ ok?: boolean; deployment?: DeploymentRecord }>(
    `/api/deployments/${encodeURIComponent(id)}/trigger`,
    { method: 'POST' },
  );
}

export function rollbackDeploymentApi(
  id: string,
  targetCommit?: string,
): Promise<{ ok?: boolean; deployment?: DeploymentRecord; error?: string }> {
  return apiRequest<{ ok?: boolean; deployment?: DeploymentRecord }>(
    `/api/deployments/${encodeURIComponent(id)}/rollback`,
    {
      method: 'POST',
      body: JSON.stringify(targetCommit ? { targetCommit } : {}),
    },
  );
}

export function updateDeploymentEnvApi(
  id: string,
  envVars: DeploymentEnvVar[],
): Promise<{ deployment?: DeploymentRecord; error?: string }> {
  return apiRequest<{ deployment?: DeploymentRecord }>(
    `/api/deployments/${encodeURIComponent(id)}/env`,
    {
      method: 'PUT',
      body: JSON.stringify({ envVars }),
    },
  );
}

export function updateDeploymentConfigApi(
  id: string,
  patch: UpdateDeploymentPayload,
): Promise<{ deployment?: DeploymentRecord; error?: string }> {
  return apiRequest<{ deployment?: DeploymentRecord }>(
    `/api/deployments/${encodeURIComponent(id)}`,
    {
      method: 'PATCH',
      body: JSON.stringify(patch),
    },
  );
}

export function deleteDeploymentApi(
  id: string,
  purgeFiles = false,
): Promise<{ ok?: boolean; purged?: boolean; error?: string }> {
  const qs = purgeFiles ? '?purgeFiles=true' : '';
  return apiRequest<{ ok?: boolean; purged?: boolean }>(
    `/api/deployments/${encodeURIComponent(id)}${qs}`,
    { method: 'DELETE' },
  );
}

export function fetchDeploymentCommitsApi(
  id: string,
): Promise<{ commits?: DeploymentCommit[]; error?: string }> {
  return apiRequest<{ commits?: DeploymentCommit[] }>(
    `/api/deployments/${encodeURIComponent(id)}/commits`,
  );
}

export async function streamDeploymentLogsApi(
  id: string,
  handlers: {
    onSnapshot?: (dep: DeploymentRecord) => void;
    onLog?: (line: string) => void;
    onDone?: (dep: DeploymentRecord) => void;
    onError?: (message: string) => void;
  },
  signal?: AbortSignal,
): Promise<void> {
  const connect = async (allowRefresh: boolean): Promise<Response> => {
    const headers = new Headers();
    if (authToken) {
      headers.set('Authorization', `Bearer ${authToken}`);
    }
    const res = await fetch(`/api/deployments/${encodeURIComponent(id)}/stream`, {
      credentials: 'same-origin',
      headers,
      signal,
    });
    if (res.status === 401 && allowRefresh) {
      const refreshed = await refreshSessionApi();
      if (refreshed?.token) {
        return connect(false);
      }
      authToken = null;
      if (unauthorizedHandler) unauthorizedHandler();
    }
    return res;
  };

  try {
    const res = await connect(true);
    if (!res.ok || !res.body) {
      handlers.onError?.(`Stream connection failed (${res.status})`);
      return;
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder('utf-8');
    let buffer = '';

    const processBlock = (block: string) => {
      let eventName = 'message';
      const dataLines: string[] = [];
      for (const rawLine of block.split('\n')) {
        const line = rawLine.replace(/\r$/, '');
        if (!line || line.startsWith(':')) continue;
        if (line.startsWith('event:')) {
          eventName = line.slice('event:'.length).trim();
        } else if (line.startsWith('data:')) {
          dataLines.push(line.slice('data:'.length).trim());
        }
      }
      if (dataLines.length === 0) return;
      try {
        const parsed = JSON.parse(dataLines.join('\n')) as {
          deployment?: DeploymentRecord;
          line?: string;
        };
        if (eventName === 'snapshot' && parsed.deployment) {
          handlers.onSnapshot?.(parsed.deployment);
        } else if (eventName === 'log' && parsed.line !== undefined) {
          handlers.onLog?.(parsed.line);
        } else if (eventName === 'done' && parsed.deployment) {
          handlers.onDone?.(parsed.deployment);
        }
      } catch {
        // ignore malformed SSE chunk
      }
    };

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let sepIndex = buffer.indexOf('\n\n');
      while (sepIndex !== -1) {
        const block = buffer.slice(0, sepIndex);
        buffer = buffer.slice(sepIndex + 2);
        processBlock(block);
        sepIndex = buffer.indexOf('\n\n');
      }
    }
    if (buffer.trim()) {
      processBlock(buffer);
    }
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      return;
    }
    handlers.onError?.(err instanceof Error ? err.message : String(err));
  }
}

/* --- Cron & Backups --- */
export function createCronApi(payload: {
  name: string;
  expression: string;
  command: string;
  user: string;
}): Promise<{ cronJob?: CronJob; error?: string }> {
  return apiRequest<{ cronJob?: CronJob }>('/api/cron', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function toggleCronApi(id: string): Promise<{ ok?: boolean; error?: string }> {
  return apiRequest<{ ok?: boolean }>(`/api/cron/${encodeURIComponent(id)}/toggle`, {
    method: 'POST',
  });
}

export function deleteCronApi(id: string): Promise<{ ok?: boolean; error?: string }> {
  return apiRequest<{ ok?: boolean }>(`/api/cron/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export function createBackupApi(payload: {
  backupType: 'Full Server' | 'Website' | 'Database';
  storageLocation: 'Local Storage' | 'S3-Compatible' | 'SFTP Remote';
}): Promise<{ archive?: BackupArchive; error?: string }> {
  return apiRequest<{ archive?: BackupArchive }>('/api/backups', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function restoreBackupApi(id: string): Promise<{ message?: string; error?: string }> {
  return apiRequest<{ message?: string }>(`/api/backups/${encodeURIComponent(id)}/restore`, {
    method: 'POST',
  });
}

export function deleteBackupApi(id: string): Promise<{ ok?: boolean; error?: string }> {
  return apiRequest<{ ok?: boolean }>(`/api/backups/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

/* --- API Tokens --- */
export function createTokenApi(
  name: string,
  role: UserRole,
): Promise<{ plaintextOnce?: string; error?: string }> {
  return apiRequest<{ plaintextOnce?: string }>('/api/tokens', {
    method: 'POST',
    body: JSON.stringify({ name, role }),
  });
}

export function revokeTokenApi(id: string): Promise<{ ok?: boolean; error?: string }> {
  return apiRequest<{ ok?: boolean }>(`/api/tokens/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

/* --- File Manager --- */
export function listFilesApi(dirPath: string): Promise<{
  path?: string;
  entries?: FileEntry[];
  error?: string;
}> {
  const qs = new URLSearchParams({ path: dirPath }).toString();
  return apiRequest<{ path?: string; entries?: FileEntry[] }>(`/api/files?${qs}`);
}

export function getFileTreeApi(
  dirPath = '/var/www',
  expandedPaths: string[] = [],
): Promise<{
  tree?: Record<string, { name: string; path: string }[]>;
  error?: string;
}> {
  const params = new URLSearchParams({ path: dirPath });
  if (expandedPaths.length > 0) {
    params.set('expanded', expandedPaths.join(','));
  }
  return apiRequest<{ tree?: Record<string, { name: string; path: string }[]> }>(
    `/api/files/tree?${params.toString()}`,
  );
}

export function readFileApi(filePath: string): Promise<{
  entry?: FileEntry;
  content?: string;
  error?: string;
}> {
  const qs = new URLSearchParams({ path: filePath }).toString();
  return apiRequest<{ entry?: FileEntry; content?: string }>(`/api/files/read?${qs}`);
}

export async function downloadFileApi(
  filePath: string,
  fileName: string,
): Promise<{ ok?: boolean; error?: string }> {
  const performFetch = async (allowRefresh: boolean): Promise<Response> => {
    const headers = new Headers();
    if (authToken) {
      headers.set('Authorization', `Bearer ${authToken}`);
    }
    const qs = new URLSearchParams({ path: filePath }).toString();
    const res = await fetch(`/api/files/download?${qs}`, {
      credentials: 'same-origin',
      headers,
    });
    if (res.status === 401 && allowRefresh) {
      const refreshed = await refreshSessionApi();
      if (refreshed?.token) {
        return performFetch(false);
      }
      authToken = null;
      if (unauthorizedHandler) unauthorizedHandler();
    }
    return res;
  };

  try {
    const res = await performFetch(true);
    if (!res.ok) {
      const errJson = (await res.json().catch(() => null)) as { error?: string } | null;
      return { error: errJson?.error || `Download failed (${res.status})` };
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = fileName;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
    return { ok: true };
  } catch (err) {
    return { error: err instanceof Error ? err.message : 'Download failed.' };
  }
}

export function searchFilesApi(
  query: string,
  scope: 'all' | 'current',
  dirPath: string,
): Promise<{ entries?: FileEntry[]; error?: string }> {
  const qs = new URLSearchParams({ q: query, scope, path: dirPath }).toString();
  return apiRequest<{ entries?: FileEntry[] }>(`/api/files/search?${qs}`);
}

export interface FileMutationPayload {
  action: string;
  dirPath?: string;
  name?: string;
  names?: string[];
  newName?: string;
  targetDir?: string;
  type?: 'file' | 'dir';
  content?: string;
  permissions?: string;
  files?: { name: string; sizeBytes?: number; content?: string; contentBase64?: string }[];
  format?: 'zip' | 'tar.gz';
  archiveName?: string;
  permanent?: boolean;
}

export function mutateFilesApi(
  payload: FileMutationPayload,
): Promise<{ entries?: FileEntry[]; error?: string }> {
  return apiRequest<{ entries?: FileEntry[] }>('/api/files/mutate', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

/* --- Terminal & Diagnostics --- */
export interface TerminalSessionSummary {
  id: string;
  title: string;
  shell: string;
  pid: number | null;
  cwd: string;
  cols: number;
  rows: number;
  status: 'running' | 'exited';
  exitCode: number | null;
  createdAt: string;
  lastActivityAt: string;
}

export interface TerminalSessionListResponse {
  sessions: TerminalSessionSummary[];
  defaultCwd: string;
  hostUser: string;
}

export interface TerminalStreamEvent {
  type: 'output' | 'meta' | 'exit';
  dataBase64?: string;
  cwd?: string;
  pid?: number | null;
  status?: 'running' | 'exited';
  code?: number | null;
}

export function listTerminalSessionsApi(): Promise<TerminalSessionListResponse & { error?: string }> {
  return apiRequest<TerminalSessionListResponse>('/api/terminal/sessions');
}

export function createTerminalSessionApi(payload: {
  cwd?: string;
  cols?: number;
  rows?: number;
  title?: string;
}): Promise<{ session?: TerminalSessionSummary; error?: string }> {
  return apiRequest<{ session?: TerminalSessionSummary }>('/api/terminal/sessions', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function sendTerminalInputApi(
  sessionId: string,
  data: string,
): Promise<{ ok?: boolean; error?: string }> {
  return apiRequest<{ ok?: boolean }>(`/api/terminal/sessions/${encodeURIComponent(sessionId)}/input`, {
    method: 'POST',
    body: JSON.stringify({ data }),
  });
}

export function resizeTerminalSessionApi(
  sessionId: string,
  cols: number,
  rows: number,
): Promise<{ ok?: boolean; error?: string }> {
  return apiRequest<{ ok?: boolean }>(`/api/terminal/sessions/${encodeURIComponent(sessionId)}/resize`, {
    method: 'POST',
    body: JSON.stringify({ cols, rows }),
  });
}

export function sendTerminalSignalApi(
  sessionId: string,
  signal: 'SIGINT' | 'SIGTERM' | 'SIGHUP',
): Promise<{ ok?: boolean; error?: string }> {
  return apiRequest<{ ok?: boolean }>(`/api/terminal/sessions/${encodeURIComponent(sessionId)}/signal`, {
    method: 'POST',
    body: JSON.stringify({ signal }),
  });
}

export function closeTerminalSessionApi(
  sessionId: string,
): Promise<{ ok?: boolean; error?: string }> {
  return apiRequest<{ ok?: boolean }>(`/api/terminal/sessions/${encodeURIComponent(sessionId)}`, {
    method: 'DELETE',
  });
}

export async function streamTerminalSession(
  sessionId: string,
  callbacks: {
    onEvent: (event: TerminalStreamEvent) => void;
    onError?: (message: string) => void;
  },
  signal: AbortSignal,
): Promise<void> {
  const openStream = async (allowRefresh: boolean): Promise<Response | null> => {
    const headers = new Headers({ Accept: 'text/event-stream' });
    if (authToken) {
      headers.set('Authorization', `Bearer ${authToken}`);
    }
    const res = await fetch(`/api/terminal/sessions/${encodeURIComponent(sessionId)}/stream`, {
      method: 'GET',
      credentials: 'same-origin',
      headers,
      signal,
    });
    if (res.status === 401 && allowRefresh) {
      const refreshed = await refreshSessionApi();
      if (refreshed?.token) {
        return openStream(false);
      }
      authToken = null;
      if (unauthorizedHandler) unauthorizedHandler();
      return null;
    }
    return res;
  };

  try {
    const res = await openStream(true);
    if (!res) return;
    if (!res.ok || !res.body) {
      let msg = `Terminal stream failed (${res.status})`;
      try {
        const body = (await res.json()) as { error?: string };
        if (body.error) msg = body.error;
      } catch {
        // ignore JSON parse failure
      }
      callbacks.onError?.(msg);
      return;
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    while (!signal.aborted) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      let sepIdx = buffer.indexOf('\n\n');
      while (sepIdx !== -1) {
        const rawEvent = buffer.slice(0, sepIdx);
        buffer = buffer.slice(sepIdx + 2);
        sepIdx = buffer.indexOf('\n\n');

        const dataLines: string[] = [];
        for (const line of rawEvent.split('\n')) {
          if (line.startsWith('data:')) {
            dataLines.push(line.slice(5).trimStart());
          }
        }
        if (dataLines.length > 0) {
          try {
            const parsed = JSON.parse(dataLines.join('\n')) as TerminalStreamEvent;
            callbacks.onEvent(parsed);
          } catch {
            // ignore malformed SSE chunk
          }
        }
      }
    }
  } catch (err) {
    if (signal.aborted) return;
    callbacks.onError?.(err instanceof Error ? err.message : 'Terminal connection interrupted.');
  }
}

export function execTerminalCommandApi(
  command: string,
): Promise<{ output?: string; error?: string }> {
  return apiRequest<{ output?: string }>('/api/terminal/exec', {
    method: 'POST',
    body: JSON.stringify({ command }),
  });
}

export function runDiagnosticsApi(
  question: string,
  focus: 'infrastructure_root_cause' | 'security_hardening' | 'webserver_tuning',
): Promise<{ analysis?: string; error?: string }> {
  return apiRequest<{ analysis?: string }>('/api/ai/diagnose', {
    method: 'POST',
    body: JSON.stringify({ question, focus }),
  });
}
