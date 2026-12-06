import 'dotenv/config';
import express, { type NextFunction, type Request, type Response } from 'express';
import path from 'node:path';
import type {
  SitePreset,
  TimeRange,
  UserAccount,
  UserRole,
  WebServerEngine,
  WebsiteLanguage,
} from './src/types/nexus.ts';
import {
  authService,
  automationService,
  databaseService,
  deploymentService,
  diagnosticsService,
  fileManagerService,
  runtimeService,
  securityService,
  serverNodeService,
  serviceControlService,
  settingsService,
  telemetryService,
  terminalService,
  websiteService,
} from './server/services/index.ts';

interface AuthenticatedRequest extends Request {
  user?: UserAccount;
  authToken?: string;
}

function getClientIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return req.socket.remoteAddress || '127.0.0.1';
}

function extractBearerToken(req: Request): string | undefined {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return undefined;
  const token = header.slice('Bearer '.length).trim();
  return token || undefined;
}

const REFRESH_COOKIE_NAME = 'nexus_refresh';
const REFRESH_COOKIE_MAX_AGE_SECONDS = 7 * 24 * 60 * 60;

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = part.slice(0, eqIdx).trim();
    const rawVal = part.slice(eqIdx + 1).trim();
    if (!key) continue;
    try {
      out[key] = decodeURIComponent(rawVal);
    } catch {
      out[key] = rawVal;
    }
  }
  return out;
}

function setRefreshCookie(res: Response, refreshToken: string): void {
  const value = `${REFRESH_COOKIE_NAME}=${encodeURIComponent(refreshToken)}; HttpOnly; Secure; SameSite=None; Partitioned; Path=/api/auth; Max-Age=${REFRESH_COOKIE_MAX_AGE_SECONDS}`;
  res.setHeader('Set-Cookie', value);
}

function clearRefreshCookie(res: Response): void {
  const value = `${REFRESH_COOKIE_NAME}=; HttpOnly; Secure; SameSite=None; Partitioned; Path=/api/auth; Max-Age=0`;
  res.setHeader('Set-Cookie', value);
}

function verifyCsrfForCookieRoute(req: Request, res: Response): boolean {
  const requestedWith = req.headers['x-requested-with'];
  if (requestedWith !== 'XMLHttpRequest') {
    res.status(403).json({ error: 'Missing required CSRF verification header.' });
    return false;
  }

  const origin = req.headers.origin;
  if (typeof origin === 'string' && origin.trim()) {
    try {
      const originHost = new URL(origin).host.toLowerCase();
      const rawTargetHost =
        (typeof req.headers['x-forwarded-host'] === 'string' && req.headers['x-forwarded-host']) ||
        req.headers.host ||
        '';
      const expectedHost = rawTargetHost.split(',')[0].trim().toLowerCase();
      if (!expectedHost || originHost !== expectedHost) {
        res.status(403).json({ error: 'Origin mismatch rejected.' });
        return false;
      }
    } catch {
      res.status(403).json({ error: 'Invalid Origin header.' });
      return false;
    }
  }
  return true;
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const token = extractBearerToken(req);
  const user = authService.authenticateBearerToken(token);
  if (!user || !token) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  req.user = user;
  req.authToken = token;
  next();
}

function requireWriteAccess(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  if (!req.user || req.user.role === 'Read Only') {
    res.status(403).json({ error: 'Read Only accounts cannot perform write operations.' });
    return;
  }
  next();
}

function requireAdminAccess(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  if (
    !req.user ||
    (req.user.role !== 'Super Administrator' && req.user.role !== 'Administrator')
  ) {
    res.status(403).json({ error: 'Administrator privileges required.' });
    return;
  }
  next();
}

function paramStr(val: string | string[] | undefined): string {
  return Array.isArray(val) ? (val[0] ?? '') : (val ?? '');
}

async function startServer(): Promise<void> {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '2mb' }));

  /* --- Public Auth Routes --- */
  app.get('/api/auth/status', (_req: Request, res: Response) => {
    res.json(authService.getAuthStatus());
  });

  app.post('/api/auth/setup', (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { email?: string; password?: string; twoFactorCode?: string };
    const result = authService.setupInitialAdmin({
      email: body.email,
      password: body.password,
      twoFactorCode: body.twoFactorCode,
      ipAddress: getClientIp(req),
    });
    if (result.error || !result.user || !result.accessToken || !result.refreshToken) {
      res.status(400).json({ error: result.error || 'Setup failed.' });
      return;
    }
    setRefreshCookie(res, result.refreshToken);
    res.json({ user: result.user, token: result.accessToken });
  });

  app.post('/api/auth/login', (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { email?: string; password?: string; twoFactorCode?: string };
    const result = authService.loginUser({
      email: body.email,
      password: body.password,
      twoFactorCode: body.twoFactorCode,
      ipAddress: getClientIp(req),
    });
    if (result.error || !result.user || !result.accessToken || !result.refreshToken) {
      res.status(401).json({ error: result.error || 'Authentication failed.' });
      return;
    }
    setRefreshCookie(res, result.refreshToken);
    res.json({ user: result.user, token: result.accessToken });
  });

  app.post('/api/auth/refresh', (req: Request, res: Response) => {
    if (!verifyCsrfForCookieRoute(req, res)) return;
    const cookies = parseCookies(req.headers.cookie);
    const result = authService.refreshAccessSession(cookies[REFRESH_COOKIE_NAME], getClientIp(req));
    if (result.error || !result.user || !result.accessToken || !result.refreshToken) {
      clearRefreshCookie(res);
      res.status(401).json({ error: result.error || 'Session refresh failed.' });
      return;
    }
    setRefreshCookie(res, result.refreshToken);
    res.json({ user: result.user, token: result.accessToken });
  });

  /* --- Authenticated Auth Management --- */
  app.post('/api/auth/logout', (req: Request, res: Response) => {
    if (!verifyCsrfForCookieRoute(req, res)) return;
    const cookies = parseCookies(req.headers.cookie);
    const bearer = extractBearerToken(req);
    const actor = authService.authenticateBearerToken(bearer);
    authService.logoutSession(cookies[REFRESH_COOKIE_NAME], actor, getClientIp(req));
    clearRefreshCookie(res);
    res.json({ ok: true });
  });

  app.post('/api/auth/2fa', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const body = (req.body ?? {}) as { enabled?: boolean };
    const updated = authService.toggle2fa(req.user!, Boolean(body.enabled), getClientIp(req));
    if (!updated) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }
    res.json({ user: updated });
  });

  /* --- Control Plane State & Telemetry --- */
  app.get('/api/state', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    res.json(telemetryService.getAppState(req.user!));
  });

  app.get('/api/telemetry', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const serverId = String(req.query.serverId || '');
    const rawRange = String(req.query.range || '5m');
    const validRanges = new Set<TimeRange>(['5m', '15m', '1h', '24h', '7d']);
    const range: TimeRange = validRanges.has(rawRange as TimeRange) ? (rawRange as TimeRange) : '5m';
    res.json(telemetryService.getTelemetry(serverId, range));
  });

  /* --- Servers --- */
  app.post('/api/servers', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const body = (req.body ?? {}) as {
      name: string;
      hostname: string;
      ipAddress: string;
      os: string;
      region: string;
      group: string;
      tags: string;
    };
    const result = serverNodeService.addServer(req.user!, body, getClientIp(req));
    if (result.error || !result.server) {
      res.status(400).json({ error: result.error || 'Failed to add server.' });
      return;
    }
    res.status(201).json(result);
  });

  app.post('/api/servers/:id/enroll', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const ok = serverNodeService.enrollServer(req.user!, paramStr(req.params.id), getClientIp(req));
    if (!ok) {
      res.status(404).json({ error: 'Server not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.post('/api/servers/:id/health', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const ok = serverNodeService.healthCheckServer(req.user!, paramStr(req.params.id), getClientIp(req));
    if (!ok) {
      res.status(404).json({ error: 'Server not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.post('/api/servers/:id/toggle-connection', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const ok = serverNodeService.toggleServerConnection(req.user!, paramStr(req.params.id), getClientIp(req));
    if (!ok) {
      res.status(404).json({ error: 'Server not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.delete('/api/servers/:id', requireAuth, requireAdminAccess, (req: AuthenticatedRequest, res: Response) => {
    const ok = serverNodeService.removeServer(req.user!, paramStr(req.params.id), getClientIp(req));
    if (!ok) {
      res.status(404).json({ error: 'Server not found.' });
      return;
    }
    res.json({ ok: true });
  });

  /* --- Alerts & Thresholds --- */
  app.post('/api/alerts/:id/acknowledge', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const ok = serviceControlService.ackAlert(req.user!, paramStr(req.params.id), getClientIp(req));
    if (!ok) {
      res.status(404).json({ error: 'Alert not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.patch('/api/alerts/thresholds', requireAuth, requireAdminAccess, (req: AuthenticatedRequest, res: Response) => {
    const thresholds = settingsService.saveThresholds(req.user!, req.body ?? {}, getClientIp(req));
    res.json({ alertThresholds: thresholds });
  });

  /* --- Systemd Services --- */
  app.post('/api/services/:name/:action', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const action = paramStr(req.params.action);
    const validActions = new Set(['start', 'stop', 'restart', 'reload', 'toggle-boot']);
    if (!validActions.has(action)) {
      res.status(400).json({ error: 'Invalid service action.' });
      return;
    }
    const serverId = String((req.body as { serverId?: string } | undefined)?.serverId || '');
    const svc = serviceControlService.serviceAction(
      req.user!,
      paramStr(req.params.name),
      serverId,
      action as 'start' | 'stop' | 'restart' | 'reload' | 'toggle-boot',
      getClientIp(req),
    );
    if (!svc) {
      res.status(404).json({ error: 'Service not found.' });
      return;
    }
    res.json({ service: svc });
  });

  /* --- Websites --- */
  app.post('/api/websites', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const result = websiteService.createWebsite(
      req.user!,
      (req.body ?? {}) as {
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
      },
      getClientIp(req),
    );
    if (result.error || !result.website) {
      res.status(400).json({ error: result.error || 'Failed to create website.' });
      return;
    }
    res.status(201).json(result);
  });

  app.patch('/api/websites/:id', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const result = websiteService.updateWebsite(req.user!, paramStr(req.params.id), req.body ?? {}, getClientIp(req));
    if (result.error) {
      res.status(result.error === 'Website not found.' ? 404 : 400).json(result);
      return;
    }
    res.json({ ok: true });
  });

  app.delete('/api/websites/:id', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const ok = websiteService.deleteWebsite(req.user!, paramStr(req.params.id), getClientIp(req));
    if (!ok) {
      res.status(404).json({ error: 'Website not found.' });
      return;
    }
    res.json({ ok: true });
  });

  /* --- PHP & Runtime Processes --- */
  app.post('/api/runtimes/php', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const result = runtimeService.phpAction(req.user!, req.body ?? {}, getClientIp(req));
    if (result.error) {
      res.status(400).json(result);
      return;
    }
    res.json(result);
  });

  app.post('/api/runtimes/process/:id/action', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const action = String((req.body as { action?: string } | undefined)?.action || '');
    if (action !== 'start' && action !== 'stop' && action !== 'restart') {
      res.status(400).json({ error: 'Invalid process action.' });
      return;
    }
    const proc = runtimeService.runtimeProcessAction(req.user!, paramStr(req.params.id), action, getClientIp(req));
    if (!proc) {
      res.status(404).json({ error: 'Runtime process not found.' });
      return;
    }
    res.json({ process: proc });
  });

  /* --- Databases --- */
  app.post('/api/databases', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const result = databaseService.createDatabase(req.user!, req.body ?? {}, getClientIp(req));
    if (result.error) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json({ ok: true });
  });

  app.post('/api/databases/:id/backup', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const ok = databaseService.backupDatabase(req.user!, paramStr(req.params.id), getClientIp(req));
    if (!ok) {
      res.status(404).json({ error: 'Database not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.delete('/api/databases/:id', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const ok = databaseService.deleteDatabase(req.user!, paramStr(req.params.id), getClientIp(req));
    if (!ok) {
      res.status(404).json({ error: 'Database not found.' });
      return;
    }
    res.json({ ok: true });
  });

  /* --- Firewall, Fail2ban & SSL --- */
  app.post('/api/firewall/:serverId/toggle', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const enabled = securityService.toggleFirewall(req.user!, paramStr(req.params.serverId), getClientIp(req));
    res.json({ enabled });
  });

  app.post('/api/firewall/rules', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const result = securityService.addFirewallRule(req.user!, req.body ?? {}, getClientIp(req));
    if (result.error) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json(result);
  });

  app.delete('/api/firewall/rules/:id', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const ok = securityService.removeFirewallRule(req.user!, paramStr(req.params.id), getClientIp(req));
    if (!ok) {
      res.status(404).json({ error: 'Firewall rule not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.post('/api/fail2ban/:jailId/unban', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const ipToUnban = String((req.body as { ip?: string } | undefined)?.ip || '');
    if (!ipToUnban) {
      res.status(400).json({ error: 'IP address is required.' });
      return;
    }
    const jail = securityService.unbanIp(req.user!, paramStr(req.params.jailId), ipToUnban, getClientIp(req));
    if (!jail) {
      res.status(404).json({ error: 'Fail2ban jail not found.' });
      return;
    }
    res.json({ jail });
  });

  app.post('/api/ssl', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const body = (req.body ?? {}) as { serverId?: string; domain?: string; keyType?: string };
    const result = securityService.issueSsl(
      req.user!,
      String(body.serverId || ''),
      String(body.domain || ''),
      String(body.keyType || 'ECDSA P-256'),
      getClientIp(req),
    );
    if (result.error) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json(result);
  });

  app.post('/api/ssl/:id/renew', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const ok = securityService.renewSsl(req.user!, paramStr(req.params.id), getClientIp(req));
    if (!ok) {
      res.status(404).json({ error: 'SSL certificate not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.delete('/api/ssl/:id', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const ok = securityService.deleteSsl(req.user!, paramStr(req.params.id), getClientIp(req));
    if (!ok) {
      res.status(404).json({ error: 'SSL certificate not found.' });
      return;
    }
    res.json({ ok: true });
  });

  /* --- Deployments --- */
  app.post('/api/deployments', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const result = deploymentService.createDeployment(req.user!, req.body ?? {}, getClientIp(req));
    if (result.error) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json(result);
  });

  app.post('/api/deployments/:id/trigger', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const ok = deploymentService.triggerDeploy(req.user!, paramStr(req.params.id), getClientIp(req));
    if (!ok) {
      res.status(404).json({ error: 'Deployment not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.post('/api/deployments/:id/rollback', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const ok = deploymentService.rollbackDeployment(req.user!, paramStr(req.params.id), getClientIp(req));
    if (!ok) {
      res.status(404).json({ error: 'Deployment not found.' });
      return;
    }
    res.json({ ok: true });
  });

  /* --- Cron & Backups --- */
  app.post('/api/cron', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const result = automationService.createCron(req.user!, req.body ?? {}, getClientIp(req));
    if (result.error) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json(result);
  });

  app.post('/api/cron/:id/toggle', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const ok = automationService.toggleCron(req.user!, paramStr(req.params.id), getClientIp(req));
    if (!ok) {
      res.status(404).json({ error: 'Cron job not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.delete('/api/cron/:id', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const ok = automationService.deleteCron(req.user!, paramStr(req.params.id), getClientIp(req));
    if (!ok) {
      res.status(404).json({ error: 'Cron job not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.post('/api/backups', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const archive = automationService.createBackup(req.user!, req.body ?? {}, getClientIp(req));
    res.status(201).json({ archive });
  });

  app.post('/api/backups/:id/restore', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const result = automationService.restoreBackup(req.user!, paramStr(req.params.id), getClientIp(req));
    if (!result.message) {
      res.status(404).json({ error: 'Backup archive not found.' });
      return;
    }
    res.json(result);
  });

  app.delete('/api/backups/:id', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const ok = automationService.deleteBackup(req.user!, paramStr(req.params.id), getClientIp(req));
    if (!ok) {
      res.status(404).json({ error: 'Backup archive not found.' });
      return;
    }
    res.json({ ok: true });
  });

  /* --- API Tokens --- */
  app.post('/api/tokens', requireAuth, requireAdminAccess, (req: AuthenticatedRequest, res: Response) => {
    const body = (req.body ?? {}) as { name?: string; role?: UserRole };
    const result = settingsService.createToken(
      req.user!,
      String(body.name || ''),
      (body.role || 'Operator') as UserRole,
      getClientIp(req),
    );
    if (result.error) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json(result);
  });

  app.delete('/api/tokens/:id', requireAuth, requireAdminAccess, (req: AuthenticatedRequest, res: Response) => {
    const ok = settingsService.revokeToken(req.user!, paramStr(req.params.id), getClientIp(req));
    if (!ok) {
      res.status(404).json({ error: 'API token not found.' });
      return;
    }
    res.json({ ok: true });
  });

  /* --- File Manager --- */
  app.get('/api/files', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const dirPath = String(req.query.path || '/var/www');
    const result = fileManagerService.listFiles(dirPath);
    if (result.error) {
      res.status(400).json(result);
      return;
    }
    res.json(result);
  });

  app.get('/api/files/tree', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const focusPath = String(req.query.path || '/var/www');
    const expanded = String(req.query.expanded || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    res.json({ tree: fileManagerService.getFileTree(focusPath, expanded) });
  });

  app.get('/api/files/read', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const filePath = String(req.query.path || '');
    const result = fileManagerService.readFileContent(filePath);
    if (result.error) {
      res.status(400).json(result);
      return;
    }
    res.json(result);
  });

  app.get('/api/files/download', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const filePath = String(req.query.path || '');
    const result = fileManagerService.getFileDownload(filePath);
    if (result.error || !result.filePath || !result.fileName) {
      res.status(400).json({ error: result.error || 'File cannot be downloaded.' });
      return;
    }
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.download(result.filePath, result.fileName);
  });

  app.get('/api/files/search', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const query = String(req.query.q || '');
    const scope = req.query.scope === 'current' ? 'current' : 'all';
    const dirPath = String(req.query.path || '/var/www');
    res.json({ entries: fileManagerService.searchFiles(query, scope, dirPath) });
  });

  app.post('/api/files/mutate', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const result = fileManagerService.mutateFiles(req.user!, req.body ?? {}, getClientIp(req));
    if (result.error) {
      res.status(400).json(result);
      return;
    }
    res.json(result);
  });

  /* --- Allowlisted Web Terminal --- */
  app.post('/api/terminal/exec', requireAuth, requireWriteAccess, (req: AuthenticatedRequest, res: Response) => {
    const body = (req.body ?? {}) as { serverId?: string; command?: string };
    const result = terminalService.execTerminalCommand(
      req.user!,
      String(body.serverId || ''),
      String(body.command || ''),
      getClientIp(req),
    );
    if (result.error) {
      res.status(400).json(result);
      return;
    }
    res.json(result);
  });

  /* --- Server-Side AI / Rule Diagnostics --- */
  app.post('/api/ai/diagnose', requireAuth, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const body = (req.body ?? {}) as {
        serverId?: string;
        question?: string;
        focus?: 'infrastructure_root_cause' | 'security_hardening' | 'webserver_tuning';
      };
      if (!String(body.question ?? '').trim()) {
        res.status(400).json({ error: 'Diagnostic question is required.' });
        return;
      }
      const focus =
        body.focus === 'security_hardening' || body.focus === 'webserver_tuning'
          ? body.focus
          : 'infrastructure_root_cause';
      const result = await diagnosticsService.runDiagnostics({
        serverId: String(body.serverId || ''),
        question: String(body.question),
        focus,
      });
      res.json(result);
    } catch (err) {
      next(err);
    }
  });

  /* --- Unknown API Routes --- */
  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  /* --- Block Direct HTTP Access to Database, Schema & Server Files --- */
  app.use((req: Request, res: Response, next: NextFunction) => {
    const p = req.path.toLowerCase();
    if (
      p.startsWith('/db/') ||
      p.startsWith('/server/') ||
      p.endsWith('.sqlite') ||
      p.endsWith('.sqlite3') ||
      p.endsWith('.sqlite-journal') ||
      p.endsWith('.sqlite-wal') ||
      p.endsWith('.sqlite-shm') ||
      p.endsWith('.db') ||
      p.endsWith('.db-wal') ||
      p.endsWith('.db-shm') ||
      p.endsWith('.sql')
    ) {
      res.status(404).end();
      return;
    }
    next();
  });

  /* --- Frontend Serving (Vite Dev Middleware vs Production Dist) --- */
  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*splat', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  /* --- Global Error Handler --- */
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    console.error('[NEXUS API Error]', err instanceof Error ? err.message : 'Unknown error');
    if (res.headersSent) return;
    res.status(500).json({ error: 'Internal server error.' });
  });

  const port = Number(process.env.PORT || 3000);
  app.listen(port, '0.0.0.0', () => {
    console.log(`NEXUS Panel server listening on http://0.0.0.0:${port}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start NEXUS Panel server:', err);
  process.exit(1);
});
