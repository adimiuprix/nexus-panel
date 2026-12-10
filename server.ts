import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';
import { closeDatabase, openDatabase } from './server/db';
import { controlPlane } from './server/services/controlPlane';
import type { TimeRange, UserAccount } from './server/types';

const REFRESH_COOKIE_NAME = 'nexus_refresh';
const REFRESH_COOKIE_MAX_AGE_SECONDS = 7 * 24 * 60 * 60;

interface AuthedRequest extends Request {
  user?: UserAccount;
  authToken?: string;
}

function getClientIp(req: Request): string {
  const fwd = req.header('x-forwarded-for');
  if (fwd) {
    return fwd.split(',')[0].trim();
  }
  return req.ip || req.socket.remoteAddress || '127.0.0.1';
}

function extractBearerToken(req: Request): string {
  const header = req.header('authorization') ?? '';
  if (!header.startsWith('Bearer ')) return '';
  return header.slice('Bearer '.length).trim();
}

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

function isHttpsRequest(req: Request): boolean {
  const rawProto = req.header('x-forwarded-proto') || req.protocol || 'http';
  const proto = rawProto.split(',')[0].trim().toLowerCase();
  return proto === 'https';
}

function setRefreshCookie(req: Request, res: Response, refreshToken: string): void {
  const secure = isHttpsRequest(req) ? 'Secure; SameSite=None; Partitioned; ' : 'SameSite=Lax; ';
  res.setHeader(
    'Set-Cookie',
    `${REFRESH_COOKIE_NAME}=${encodeURIComponent(refreshToken)}; HttpOnly; ${secure}Path=/api/auth; Max-Age=${REFRESH_COOKIE_MAX_AGE_SECONDS}`,
  );
}

function clearRefreshCookie(req: Request, res: Response): void {
  const secure = isHttpsRequest(req) ? 'Secure; SameSite=None; Partitioned; ' : 'SameSite=Lax; ';
  res.setHeader(
    'Set-Cookie',
    `${REFRESH_COOKIE_NAME}=; HttpOnly; ${secure}Path=/api/auth; Max-Age=0`,
  );
}

function verifyCsrfForCookieRoute(req: Request, res: Response): boolean {
  if (req.header('x-requested-with') !== 'XMLHttpRequest') {
    res.status(403).json({ error: 'Missing required CSRF verification header.' });
    return false;
  }
  const origin = (req.header('origin') ?? '').trim();
  if (origin) {
    try {
      const originHost = new URL(origin).host.toLowerCase();
      const rawTargetHost = req.header('x-forwarded-host') || req.header('host') || req.hostname || '';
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

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const token = extractBearerToken(req);
  const user = controlPlane.auth.authenticateBearerToken(token);
  if (!user || !token) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  req.user = user;
  req.authToken = token;
  next();
}

function requireWriteAccess(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (!req.user || req.user.role === 'Read Only') {
    res.status(403).json({ error: 'Read Only accounts cannot perform write operations.' });
    return;
  }
  next();
}

function requireAdminAccess(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (
    !req.user ||
    (req.user.role !== 'Super Administrator' && req.user.role !== 'Administrator')
  ) {
    res.status(403).json({ error: 'Administrator privileges required.' });
    return;
  }
  next();
}

function resolveDistDir(): string | null {
  for (const candidate of ['dist', 'frontend/dist']) {
    const abs = path.resolve(process.cwd(), candidate);
    const index = path.join(abs, 'index.html');
    if (fs.existsSync(index) && fs.statSync(index).isFile()) {
      return abs;
    }
  }
  return null;
}

async function startServer() {
  openDatabase();

  const app = express();
  app.set('trust proxy', true);
  app.use(express.json({ limit: '2mb' }));

  /* --- Public Auth Routes --- */
  app.get('/api/auth/status', (req, res) => {
    const cookies = parseCookies(req.header('cookie'));
    res.json(controlPlane.auth.getAuthStatus(cookies[REFRESH_COOKIE_NAME] ?? ''));
  });

  app.post('/api/auth/setup', (req, res) => {
    const body = (req.body ?? {}) as { email?: string; password?: string };
    const result = controlPlane.auth.setupInitialAdmin({
      email: body.email,
      password: body.password,
      ipAddress: getClientIp(req),
    });
    if (result.error || !result.user || !result.accessToken || !result.refreshToken) {
      res.status(400).json({ error: result.error || 'Setup failed.' });
      return;
    }
    setRefreshCookie(req, res, result.refreshToken);
    res.json({ user: result.user, token: result.accessToken });
  });

  app.post('/api/auth/login', (req, res) => {
    const body = (req.body ?? {}) as {
      email?: string;
      password?: string;
      twoFactorCode?: string;
    };
    const result = controlPlane.auth.loginUser({
      email: body.email,
      password: body.password,
      twoFactorCode: body.twoFactorCode,
      ipAddress: getClientIp(req),
    });
    if (result.error || !result.user || !result.accessToken || !result.refreshToken) {
      res.status(401).json({ error: result.error || 'Authentication failed.' });
      return;
    }
    setRefreshCookie(req, res, result.refreshToken);
    res.json({ user: result.user, token: result.accessToken });
  });

  app.post('/api/auth/refresh', (req, res) => {
    if (!verifyCsrfForCookieRoute(req, res)) return;
    const cookies = parseCookies(req.header('cookie'));
    const result = controlPlane.auth.refreshAccessSession(
      cookies[REFRESH_COOKIE_NAME] ?? '',
      getClientIp(req),
    );
    if (result.error || !result.user || !result.accessToken || !result.refreshToken) {
      clearRefreshCookie(req, res);
      res.status(401).json({ error: result.error || 'Session refresh failed.' });
      return;
    }
    setRefreshCookie(req, res, result.refreshToken);
    res.json({ user: result.user, token: result.accessToken });
  });

  /* --- Authenticated Auth Management --- */
  app.post('/api/auth/logout', (req, res) => {
    if (!verifyCsrfForCookieRoute(req, res)) return;
    const cookies = parseCookies(req.header('cookie'));
    const bearer = extractBearerToken(req);
    const actor = controlPlane.auth.authenticateBearerToken(bearer);
    controlPlane.auth.logoutSession(cookies[REFRESH_COOKIE_NAME] ?? '', actor, getClientIp(req));
    clearRefreshCookie(req, res);
    res.json({ ok: true });
  });

  app.post('/api/auth/2fa', requireAuth, requireWriteAccess, (req: AuthedRequest, res) => {
    const body = (req.body ?? {}) as { enabled?: boolean };
    const updated = controlPlane.auth.toggle2fa(req.user!, Boolean(body.enabled), getClientIp(req));
    if (!updated) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }
    res.json({ user: updated });
  });

  /* --- Control Plane State & Telemetry --- */
  app.get('/api/state', requireAuth, async (req: AuthedRequest, res) => {
    res.json(await controlPlane.telemetry.getAppState(req.user!));
  });

  app.get('/api/telemetry', requireAuth, (req, res) => {
    const rawRange = String(req.query.range ?? '5m');
    const validRanges = new Set<TimeRange>(['5m', '15m', '1h', '24h', '7d']);
    const range: TimeRange = validRanges.has(rawRange as TimeRange) ? (rawRange as TimeRange) : '5m';
    res.json(controlPlane.telemetry.getTelemetry(range));
  });

  /* --- Alerts & Thresholds --- */
  app.post('/api/alerts/:id/acknowledge', requireAuth, requireWriteAccess, (req: AuthedRequest, res) => {
    if (!controlPlane.serviceCtl.ackAlert(req.user!, String(req.params.id ?? ''), getClientIp(req))) {
      res.status(404).json({ error: 'Alert not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.patch('/api/alerts/thresholds', requireAuth, requireAdminAccess, (req: AuthedRequest, res) => {
    const thresholds = controlPlane.settings.saveThresholds(req.user!, req.body ?? {}, getClientIp(req));
    res.json({ alertThresholds: thresholds });
  });

  /* --- Linux System Services --- */
  app.post('/api/services', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const result = await controlPlane.serviceCtl.createService(
      req.user!,
      req.body ?? {},
      getClientIp(req),
    );
    if (result.error || !result.service) {
      res.status(400).json({ error: result.error || 'Failed to create service.' });
      return;
    }
    res.status(201).json({ service: result.service });
  });

  app.post('/api/services/:name/:action', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const action = String(req.params.action ?? '');
    const validActions = new Set(['start', 'stop', 'restart', 'reload', 'toggle-boot']);
    if (!validActions.has(action)) {
      res.status(400).json({ error: 'Invalid service action.' });
      return;
    }
    const result = await controlPlane.serviceCtl.serviceAction(
      req.user!,
      String(req.params.name ?? ''),
      action as 'start' | 'stop' | 'restart' | 'reload' | 'toggle-boot',
      getClientIp(req),
    );
    if (result.error || !result.service) {
      res.status(result.status ?? 400).json({ error: result.error || 'Service operation failed.' });
      return;
    }
    res.json({ service: result.service });
  });

  app.delete('/api/services/:name', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const result = await controlPlane.serviceCtl.deleteService(
      req.user!,
      String(req.params.name ?? ''),
      getClientIp(req),
    );
    if (!result.ok) {
      res.status(result.status ?? 400).json({ error: result.error || 'Failed to delete service.' });
      return;
    }
    res.json({ ok: true });
  });

  /* --- Websites --- */
  app.post('/api/websites', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const result = await controlPlane.websites.createWebsite(req.user!, req.body ?? {}, getClientIp(req));
    if (result.error) {
      res.status(400).json({ error: result.error });
      return;
    }
    if (!result.website) {
      res.status(400).json({ error: 'Failed to create website.' });
      return;
    }
    res.status(201).json(result);
  });

  app.patch('/api/websites/:id', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const result = await controlPlane.websites.updateWebsite(
      req.user!,
      String(req.params.id ?? ''),
      req.body ?? {},
      getClientIp(req),
    );
    if (result.error) {
      res.status(result.error === 'Website not found.' ? 404 : 400).json({ error: result.error });
      return;
    }
    res.json({ ok: true });
  });

  app.delete('/api/websites/:id', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    if (!(await controlPlane.websites.deleteWebsite(req.user!, String(req.params.id ?? ''), getClientIp(req)))) {
      res.status(404).json({ error: 'Website not found.' });
      return;
    }
    res.json({ ok: true });
  });

  /* --- PHP & Runtime Processes --- */
  app.post('/api/runtimes/php', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const result = await controlPlane.runtimes.phpAction(req.user!, req.body ?? {}, getClientIp(req));
    if (result.error) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.json(result);
  });

  app.post('/api/runtimes/process/:id/action', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const body = (req.body ?? {}) as { action?: string };
    if (body.action !== 'start' && body.action !== 'stop' && body.action !== 'restart') {
      res.status(400).json({ error: 'Invalid process action.' });
      return;
    }
    const proc = await controlPlane.runtimes.runtimeProcessAction(
      req.user!,
      String(req.params.id ?? ''),
      body.action,
      getClientIp(req),
    );
    if (!proc) {
      res.status(404).json({ error: 'Runtime process not found.' });
      return;
    }
    res.json({ process: proc });
  });

  /* --- Databases --- */
  app.post('/api/databases', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const result = await controlPlane.databases.createDatabase(req.user!, req.body ?? {}, getClientIp(req));
    if (result.error) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.status(201).json({ ok: true });
  });

  app.post('/api/databases/:id/backup', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    if (!(await controlPlane.databases.backupDatabase(req.user!, String(req.params.id ?? ''), getClientIp(req)))) {
      res.status(404).json({ error: 'Database not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.delete('/api/databases/:id', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    if (!(await controlPlane.databases.deleteDatabase(req.user!, String(req.params.id ?? ''), getClientIp(req)))) {
      res.status(404).json({ error: 'Database not found.' });
      return;
    }
    res.json({ ok: true });
  });

  /* --- Firewall, Fail2ban & SSL --- */
  app.post('/api/firewall/toggle', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const result = await controlPlane.security.toggleFirewall(
      req.user!,
      getClientIp(req),
    );
    if (result.error) {
      res.status(result.status ?? 400).json({ error: result.error, enabled: result.enabled });
      return;
    }
    res.json({ enabled: result.enabled });
  });

  app.post('/api/firewall/rules', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const result = await controlPlane.security.addFirewallRule(req.user!, req.body ?? {}, getClientIp(req));
    if (result.error) {
      res.status(result.status ?? 400).json({
        error: result.error,
        requiresConfirmation: result.requiresConfirmation,
        warning: result.warning,
      });
      return;
    }
    res.status(201).json(result);
  });

  app.delete('/api/firewall/rules/:id', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const result = await controlPlane.security.removeFirewallRule(
      req.user!,
      String(req.params.id ?? ''),
      getClientIp(req),
    );
    if (!result.ok) {
      res.status(result.status ?? 404).json({ error: result.error || 'Firewall rule not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.post('/api/fail2ban/:jailId/unban', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const body = (req.body ?? {}) as { ip?: string };
    if (!body.ip) {
      res.status(400).json({ error: 'IP address is required.' });
      return;
    }
    const result = await controlPlane.security.unbanIp(
      req.user!,
      String(req.params.jailId ?? ''),
      body.ip,
      getClientIp(req),
    );
    if (result.error || !result.jail) {
      res.status(result.status ?? 404).json({
        error: result.error || 'Fail2ban jail not found or invalid IP address.',
      });
      return;
    }
    res.json({ jail: result.jail });
  });

  app.post('/api/ssl', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const body = (req.body ?? {}) as { domain?: string; keyType?: string };
    const result = await controlPlane.security.issueSsl(
      req.user!,
      body.domain ?? '',
      body.keyType || 'ECDSA P-256',
      getClientIp(req),
    );
    if (result.error) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.status(201).json(result);
  });

  app.post('/api/ssl/:id/renew', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    if (!(await controlPlane.security.renewSsl(req.user!, String(req.params.id ?? ''), getClientIp(req)))) {
      res.status(404).json({ error: 'SSL certificate not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.delete('/api/ssl/:id', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    if (!(await controlPlane.security.deleteSsl(req.user!, String(req.params.id ?? ''), getClientIp(req)))) {
      res.status(404).json({ error: 'SSL certificate not found.' });
      return;
    }
    res.json({ ok: true });
  });

  /* --- Deployments --- */
  app.get('/api/deployments/:id/stream', requireAuth, (req: AuthedRequest, res) => {
    const id = String(req.params.id ?? '');
    const dep = controlPlane.deployments.getDeploymentById(id);
    if (!dep) {
      res.status(404).json({ error: 'Deployment not found.' });
      return;
    }

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    if (typeof res.flushHeaders === 'function') {
      res.flushHeaders();
    }

    const sendEvent = (event: string, data: unknown) => {
      res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    };

    sendEvent('snapshot', { deployment: dep });

    if (!controlPlane.deployments.isRunning(id) && dep.status !== 'running') {
      sendEvent('done', { deployment: dep });
      res.end();
      return;
    }

    const unsubscribe = controlPlane.deployments.subscribeStream(id, (ev) => {
      if (ev.type === 'snapshot' && ev.deployment) {
        sendEvent('snapshot', { deployment: ev.deployment });
      } else if (ev.type === 'log' && ev.line !== undefined) {
        sendEvent('log', { line: ev.line });
      } else if (ev.type === 'done' && ev.deployment) {
        sendEvent('done', { deployment: ev.deployment });
        clearInterval(heartbeat);
        unsubscribe();
        res.end();
      }
    });

    const heartbeat = setInterval(() => {
      res.write(': keepalive\n\n');
    }, 15_000);

    req.on('close', () => {
      clearInterval(heartbeat);
      unsubscribe();
    });
  });

  app.get('/api/deployments/:id/commits', requireAuth, async (req: AuthedRequest, res) => {
    const id = String(req.params.id ?? '');
    const result = await controlPlane.deployments.getDeploymentCommits(id);
    if (result.notFound) {
      res.status(404).json({ error: result.error || 'Deployment not found.' });
      return;
    }
    res.json({ commits: result.commits, error: result.error });
  });

  app.post('/api/deployments', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const result = await controlPlane.deployments.createDeployment(req.user!, req.body ?? {}, getClientIp(req));
    if (result.error) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.status(201).json(result);
  });

  app.post('/api/deployments/:id/trigger', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const result = await controlPlane.deployments.triggerDeploy(
      req.user!,
      String(req.params.id ?? ''),
      getClientIp(req),
    );
    if (result.notFound) {
      res.status(404).json({ error: result.error || 'Deployment not found.' });
      return;
    }
    if (result.conflict) {
      res.status(409).json({ error: result.error || 'Deployment already running.' });
      return;
    }
    if (result.error) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.status(202).json({ ok: true, deployment: result.deployment });
  });

  app.post('/api/deployments/:id/rollback', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const targetCommit = typeof req.body?.targetCommit === 'string' ? req.body.targetCommit : undefined;
    const result = await controlPlane.deployments.rollbackDeployment(
      req.user!,
      String(req.params.id ?? ''),
      targetCommit,
      getClientIp(req),
    );
    if (result.notFound) {
      res.status(404).json({ error: result.error || 'Deployment not found.' });
      return;
    }
    if (result.conflict) {
      res.status(409).json({ error: result.error || 'Deployment already running.' });
      return;
    }
    if (result.error) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.status(202).json({ ok: true, deployment: result.deployment });
  });

  app.put('/api/deployments/:id/env', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const result = await controlPlane.deployments.updateDeploymentEnv(
      req.user!,
      String(req.params.id ?? ''),
      req.body?.envVars,
      getClientIp(req),
    );
    if (result.notFound) {
      res.status(404).json({ error: result.error || 'Deployment not found.' });
      return;
    }
    if (result.error) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.json({ deployment: result.deployment });
  });

  app.patch('/api/deployments/:id', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const result = await controlPlane.deployments.updateDeploymentConfig(
      req.user!,
      String(req.params.id ?? ''),
      req.body ?? {},
      getClientIp(req),
    );
    if (result.notFound) {
      res.status(404).json({ error: result.error || 'Deployment not found.' });
      return;
    }
    if (result.conflict) {
      res.status(409).json({ error: result.error || 'Deployment is currently running.' });
      return;
    }
    if (result.error) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.json({ deployment: result.deployment });
  });

  app.delete('/api/deployments/:id', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const purgeFiles = req.query.purgeFiles === 'true' || req.query.purgeFiles === '1';
    const result = await controlPlane.deployments.deleteDeployment(
      req.user!,
      String(req.params.id ?? ''),
      purgeFiles,
      getClientIp(req),
    );
    if (result.notFound) {
      res.status(404).json({ error: result.error || 'Deployment not found.' });
      return;
    }
    if (result.conflict) {
      res.status(409).json({ error: result.error || 'Cannot delete running deployment.' });
      return;
    }
    if (!result.ok) {
      res.status(400).json({ error: result.error || 'Failed deleting deployment.' });
      return;
    }
    res.json({ ok: true, purged: Boolean(result.purged) });
  });

  /* --- Cron & Backups --- */
  app.post('/api/cron', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const result = await controlPlane.automation.createCron(req.user!, req.body ?? {}, getClientIp(req));
    if (result.error) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.status(201).json(result);
  });

  app.post('/api/cron/:id/toggle', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const result = await controlPlane.automation.toggleCron(
      req.user!,
      String(req.params.id ?? ''),
      getClientIp(req),
    );
    if (!result.ok) {
      res.status(result.notFound ? 404 : 400).json({ error: result.error || 'Cron job not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.delete('/api/cron/:id', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const result = await controlPlane.automation.deleteCron(
      req.user!,
      String(req.params.id ?? ''),
      getClientIp(req),
    );
    if (!result.ok) {
      res.status(result.notFound ? 404 : 400).json({ error: result.error || 'Cron job not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.post('/api/backups', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const archive = await controlPlane.automation.createBackup(req.user!, req.body ?? {}, getClientIp(req));
    res.status(201).json({ archive });
  });

  app.post('/api/backups/:id/restore', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    const result = await controlPlane.automation.restoreBackup(req.user!, String(req.params.id ?? ''), getClientIp(req));
    if (!result.message) {
      res.status(404).json({ error: 'Backup archive not found.' });
      return;
    }
    res.json(result);
  });

  app.delete('/api/backups/:id', requireAuth, requireWriteAccess, async (req: AuthedRequest, res) => {
    if (!(await controlPlane.automation.deleteBackup(req.user!, String(req.params.id ?? ''), getClientIp(req)))) {
      res.status(404).json({ error: 'Backup archive not found.' });
      return;
    }
    res.json({ ok: true });
  });

  /* --- API Tokens --- */
  app.post('/api/tokens', requireAuth, requireAdminAccess, (req: AuthedRequest, res) => {
    const body = (req.body ?? {}) as { name?: string; role?: string };
    const result = controlPlane.settings.createToken(
      req.user!,
      body.name ?? '',
      body.role || 'Operator',
      getClientIp(req),
    );
    if (result.error) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.status(201).json(result);
  });

  app.delete('/api/tokens/:id', requireAuth, requireAdminAccess, (req: AuthedRequest, res) => {
    if (!controlPlane.settings.revokeToken(req.user!, String(req.params.id ?? ''), getClientIp(req))) {
      res.status(404).json({ error: 'API token not found.' });
      return;
    }
    res.json({ ok: true });
  });

  /* --- File Manager --- */
  app.get('/api/files', requireAuth, (req, res) => {
    const dirPath = String(req.query.path ?? '/var/www');
    const result = controlPlane.files.listFiles(dirPath);
    if (result.error) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.json(result);
  });

  app.get('/api/files/tree', requireAuth, (req, res) => {
    const focusPath = String(req.query.path ?? '/var/www');
    const rawExpanded = String(req.query.expanded ?? '');
    const expanded = rawExpanded
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    res.json({ tree: controlPlane.files.getFileTree(focusPath, expanded) });
  });

  app.get('/api/files/read', requireAuth, (req, res) => {
    const filePath = String(req.query.path ?? '');
    const result = controlPlane.files.readFileContent(filePath);
    if (result.error) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.json(result);
  });

  app.get('/api/files/download', requireAuth, (req, res) => {
    const filePath = String(req.query.path ?? '');
    const result = controlPlane.files.getFileDownload(filePath);
    if (result.error || !result.filePath || !result.fileName) {
      res.status(400).json({ error: result.error || 'File cannot be downloaded.' });
      return;
    }
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.download(result.filePath, result.fileName);
  });

  app.get('/api/files/search', requireAuth, (req, res) => {
    const query = String(req.query.q ?? '');
    const scope = req.query.scope === 'current' ? 'current' : 'all';
    const dirPath = String(req.query.path ?? '/var/www');
    res.json({ entries: controlPlane.files.searchFiles(query, scope, dirPath) });
  });

  app.post('/api/files/mutate', requireAuth, requireWriteAccess, (req: AuthedRequest, res) => {
    const result = controlPlane.files.mutateFiles(req.user!, req.body ?? {}, getClientIp(req));
    if (result.error) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.json(result);
  });

  /* --- Live Linux PTY Web Terminal --- */
  app.get('/api/terminal/sessions', requireAuth, requireAdminAccess, (req: AuthedRequest, res) => {
    res.json(controlPlane.terminal.listSessions(req.user!));
  });

  app.post(
    '/api/terminal/sessions',
    requireAuth,
    requireAdminAccess,
    async (req: AuthedRequest, res) => {
      const body = (req.body ?? {}) as {
        cwd?: string;
        cols?: number;
        rows?: number;
        title?: string;
      };
      const result = await controlPlane.terminal.createSession(req.user!, body, getClientIp(req));
      if (result.error || !result.session) {
        res.status(400).json({ error: result.error || 'Failed to open Linux PTY session.' });
        return;
      }
      res.status(201).json({ session: result.session });
    },
  );

  app.get(
    '/api/terminal/sessions/:id/stream',
    requireAuth,
    requireAdminAccess,
    (req: AuthedRequest, res) => {
      const sessionId = String(req.params.id ?? '');
      const sub = controlPlane.terminal.subscribeSessionStream(req.user!.id, sessionId, (evt) => {
        if (res.writableEnded) return;
        res.write(`event: ${evt.type}\ndata: ${JSON.stringify(evt)}\n\n`);
      });

      if (sub.error || !sub.unsubscribe || !sub.summary) {
        res.status(404).json({ error: sub.error || 'Terminal session not found.' });
        return;
      }

      res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
      res.setHeader('Cache-Control', 'no-cache, no-transform');
      res.setHeader('Connection', 'keep-alive');
      res.setHeader('X-Accel-Buffering', 'no');
      res.flushHeaders?.();

      res.write(
        `event: meta\ndata: ${JSON.stringify({
          type: 'meta',
          pid: sub.summary.pid,
          cwd: sub.summary.cwd,
          status: sub.summary.status,
          code: sub.summary.exitCode,
        })}\n\n`,
      );

      if (sub.replayBase64) {
        res.write(
          `event: output\ndata: ${JSON.stringify({
            type: 'output',
            dataBase64: sub.replayBase64,
          })}\n\n`,
        );
      }

      if (sub.summary.status === 'exited') {
        res.write(
          `event: exit\ndata: ${JSON.stringify({
            type: 'exit',
            code: sub.summary.exitCode ?? 0,
            status: 'exited',
          })}\n\n`,
        );
      }

      const keepalive = setInterval(() => {
        if (!res.writableEnded) {
          res.write(': keepalive\n\n');
        }
      }, 15_000);

      req.on('close', () => {
        clearInterval(keepalive);
        sub.unsubscribe?.();
      });
    },
  );

  app.post(
    '/api/terminal/sessions/:id/input',
    requireAuth,
    requireAdminAccess,
    (req: AuthedRequest, res) => {
      const sessionId = String(req.params.id ?? '');
      const body = (req.body ?? {}) as { data?: string };
      const result = controlPlane.terminal.writeSessionInput(
        req.user!.id,
        sessionId,
        typeof body.data === 'string' ? body.data : '',
      );
      if (!result.ok) {
        res.status(400).json({ error: result.error || 'Failed to write terminal input.' });
        return;
      }
      res.json({ ok: true });
    },
  );

  app.post(
    '/api/terminal/sessions/:id/resize',
    requireAuth,
    requireAdminAccess,
    (req: AuthedRequest, res) => {
      const sessionId = String(req.params.id ?? '');
      const body = (req.body ?? {}) as { cols?: number; rows?: number };
      const result = controlPlane.terminal.resizeSession(
        req.user!.id,
        sessionId,
        Number(body.cols ?? 120),
        Number(body.rows ?? 32),
      );
      if (!result.ok) {
        res.status(404).json({ error: result.error || 'Terminal session not found.' });
        return;
      }
      res.json({ ok: true });
    },
  );

  app.post(
    '/api/terminal/sessions/:id/signal',
    requireAuth,
    requireAdminAccess,
    (req: AuthedRequest, res) => {
      const sessionId = String(req.params.id ?? '');
      const body = (req.body ?? {}) as { signal?: string };
      const result = controlPlane.terminal.sendSessionSignal(
        req.user!.id,
        sessionId,
        String(body.signal ?? 'SIGINT'),
      );
      if (!result.ok) {
        res.status(400).json({ error: result.error || 'Failed to send signal.' });
        return;
      }
      res.json({ ok: true });
    },
  );

  app.delete(
    '/api/terminal/sessions/:id',
    requireAuth,
    requireAdminAccess,
    (req: AuthedRequest, res) => {
      const sessionId = String(req.params.id ?? '');
      const result = controlPlane.terminal.closeSession(req.user!, sessionId, getClientIp(req));
      if (!result.ok) {
        res.status(404).json({ error: result.error || 'Terminal session not found.' });
        return;
      }
      res.json({ ok: true });
    },
  );

  app.post('/api/terminal/exec', requireAuth, requireAdminAccess, async (req: AuthedRequest, res) => {
    const body = (req.body ?? {}) as { command?: string };
    const result = await controlPlane.terminal.execTerminalCommand(
      req.user!,
      body.command ?? '',
      getClientIp(req),
    );
    if (result.error) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.json(result);
  });

  /* --- Server-Side AI / Rule Diagnostics --- */
  app.post('/api/ai/diagnose', requireAuth, async (req, res) => {
    const body = (req.body ?? {}) as { question?: string; focus?: string };
    if (!body.question?.trim()) {
      res.status(400).json({ error: 'Diagnostic question is required.' });
      return;
    }
    const focus =
      body.focus === 'security_hardening' || body.focus === 'webserver_tuning'
        ? body.focus
        : 'infrastructure_root_cause';
    const result = await controlPlane.diagnostics.runDiagnostics({
      question: body.question,
      focus,
    });
    res.json(result);
  });

  /* --- Unknown API Routes --- */
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  /* --- Block Direct HTTP Access to Database, Schema & Server Files --- */
  app.use((req, res, next) => {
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
      res.status(404).send('');
      return;
    }
    next();
  });

  /* --- Frontend Serving (Vite middleware in dev, static dist in production) --- */
  const isProd = process.env.NODE_ENV === 'production';
  const distDir = isProd ? resolveDistDir() : null;

  if (distDir) {
    app.use(express.static(distDir));
    app.use((_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      configFile: path.resolve(process.cwd(), 'frontend', 'vite.config.ts'),
      root: path.resolve(process.cwd(), 'frontend'),
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  /* --- Error Handler --- */
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    console.error('[NEXUS API Error]', err);
    if (!res.headersSent) {
      res.status(500).json({ error: 'Internal server error.' });
    }
  });

  const port = Number(process.env.PORT || 3000);
  const server = app.listen(port, '0.0.0.0', () => {
    console.log(`NEXUS Panel server (Node/Express) listening on http://0.0.0.0:${port}`);
  });

  const shutdown = () => {
    controlPlane.terminal.closeAllSessions();
    server.close(() => {
      closeDatabase();
      process.exit(0);
    });
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

startServer().catch((err) => {
  console.error('Failed to start NEXUS Panel server:', err);
  process.exit(1);
});
