/**
 * Fetch interceptor to redirect all /api/* calls to client-side store
 * This allows existing code to work without modifications
 */

import { api } from './client';

// Store original fetch
const originalFetch = window.fetch;

// Create mock Response
function createResponse(data: any, status = 200): Response {
  const json = JSON.stringify(data);
  const blob = new Blob([json], { type: 'application/json' });
  
  return new Response(blob, {
    status,
    statusText: status === 200 ? 'OK' : 'Error',
    headers: {
      'Content-Type': 'application/json',
    },
  });
}

// Override global fetch
window.fetch = async function (input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
  const method = init?.method?.toUpperCase() || 'GET';

  // Only intercept /api/* routes
  if (!url.startsWith('/api/')) {
    return originalFetch(input, init);
  }

  try {
    // Parse URL and extract parts
    const urlObj = new URL(url, window.location.origin);
    const pathname = urlObj.pathname;
    const searchParams = urlObj.searchParams;

    // Parse body if present
    let body: any = null;
    if (init?.body) {
      try {
        body = JSON.parse(init.body as string);
      } catch {
        body = {};
      }
    }

    // Route requests to appropriate API methods
    // Auth endpoints
    if (pathname === '/api/auth/session' && method === 'GET') {
      const result = await api.getSession();
      return createResponse(result);
    }

    if (pathname === '/api/auth/login' && method === 'POST') {
      try {
        const result = await api.login(body.email, body.password, body.twoFactorCode);
        return createResponse(result);
      } catch (error: any) {
        return createResponse({ error: error.message }, 400);
      }
    }

    if (pathname === '/api/auth/logout' && method === 'POST') {
      const result = await api.logout();
      return createResponse(result);
    }

    if (pathname === '/api/auth/2fa' && method === 'POST') {
      const result = await api.toggle2FA(body.enabled);
      return createResponse(result);
    }

    // State endpoints
    if (pathname === '/api/state' && method === 'GET') {
      const result = await api.getState();
      return createResponse(result);
    }

    if (pathname === '/api/telemetry' && method === 'GET') {
      const serverId = searchParams.get('serverId') || 'srv-prod-01';
      const range = searchParams.get('range') || '1h';
      const result = await api.getTelemetry(serverId, range as any);
      return createResponse(result);
    }

    // Server endpoints
    if (pathname === '/api/servers' && method === 'POST') {
      try {
        const result = await api.addServer(body);
        return createResponse(result, 201);
      } catch (error: any) {
        return createResponse({ error: error.message }, 400);
      }
    }

    if (pathname.match(/^\/api\/servers\/([^/]+)\/enroll$/) && method === 'POST') {
      const id = pathname.split('/')[3];
      try {
        const result = await api.enrollServer(id);
        return createResponse(result);
      } catch (error: any) {
        return createResponse({ error: error.message }, 404);
      }
    }

    if (pathname.match(/^\/api\/servers\/([^/]+)\/health$/) && method === 'POST') {
      const id = pathname.split('/')[3];
      const result = await api.healthCheckServer(id);
      return createResponse(result);
    }

    if (pathname.match(/^\/api\/servers\/([^/]+)\/toggle-connection$/) && method === 'POST') {
      const id = pathname.split('/')[3];
      const result = await api.toggleServerConnection(id);
      return createResponse(result);
    }

    if (pathname.match(/^\/api\/servers\/([^/]+)$/) && method === 'DELETE') {
      const id = pathname.split('/')[3];
      const result = await api.removeServer(id);
      return createResponse(result);
    }

    // Website endpoints
    if (pathname === '/api/websites' && method === 'POST') {
      try {
        const result = await api.addWebsite(body);
        return createResponse(result, 201);
      } catch (error: any) {
        return createResponse({ error: error.message }, 400);
      }
    }

    if (pathname.match(/^\/api\/websites\/([^/]+)$/) && method === 'PATCH') {
      const id = pathname.split('/')[3];
      try {
        const result = await api.updateWebsite(id, body);
        return createResponse(result);
      } catch (error: any) {
        return createResponse({ error: error.message }, 400);
      }
    }

    if (pathname.match(/^\/api\/websites\/([^/]+)$/) && method === 'DELETE') {
      const id = pathname.split('/')[3];
      const result = await api.deleteWebsite(id);
      return createResponse(result);
    }

    // PHP endpoints
    if (pathname === '/api/runtimes/php' && method === 'POST') {
      try {
        const result = await api.updatePhp(body.version || '8.4', body);
        return createResponse(result);
      } catch (error: any) {
        return createResponse({ error: error.message }, 400);
      }
    }

    if (pathname.match(/^\/api\/runtimes\/process\/([^/]+)\/action$/) && method === 'POST') {
      const id = pathname.split('/')[4];
      const result = await api.controlProcess(id, body.action || 'restart');
      return createResponse(result);
    }

    // Database endpoints
    if (pathname === '/api/databases' && method === 'POST') {
      try {
        const result = await api.addDatabase(body);
        return createResponse(result, 201);
      } catch (error: any) {
        return createResponse({ error: error.message }, 400);
      }
    }

    if (pathname.match(/^\/api\/databases\/([^/]+)\/backup$/) && method === 'POST') {
      const id = pathname.split('/')[3];
      const result = await api.backupDatabase(id);
      return createResponse(result);
    }

    if (pathname.match(/^\/api\/databases\/([^/]+)$/) && method === 'DELETE') {
      const id = pathname.split('/')[3];
      const result = await api.deleteDatabase(id);
      return createResponse(result);
    }

    // Firewall endpoints
    if (pathname === '/api/firewall/rules' && method === 'POST') {
      const result = await api.addFirewallRule(body);
      return createResponse(result, 201);
    }

    if (pathname.match(/^\/api\/firewall\/rules\/([^/]+)\/toggle$/) && method === 'POST') {
      const id = pathname.split('/')[4];
      const result = await api.toggleFirewallRule(id);
      return createResponse(result);
    }

    if (pathname.match(/^\/api\/firewall\/rules\/([^/]+)$/) && method === 'DELETE') {
      const id = pathname.split('/')[4];
      const result = await api.deleteFirewallRule(id);
      return createResponse(result);
    }

    if (pathname.match(/^\/api\/firewall\/([^/]+)\/toggle$/) && method === 'POST') {
      const serverId = pathname.split('/')[3];
      const result = await api.toggleFirewall(serverId);
      return createResponse(result);
    }

    // SSL endpoints
    if (pathname.match(/^\/api\/ssl\/([^/]+)\/renew$/) && method === 'POST') {
      const id = pathname.split('/')[3];
      const result = await api.renewSslCert(id);
      return createResponse(result);
    }

    if (pathname.match(/^\/api\/ssl\/([^/]+)$/) && method === 'DELETE') {
      const id = pathname.split('/')[3];
      const result = await api.deleteSslCert(id);
      return createResponse(result);
    }

    // Deployment endpoints
    if (pathname === '/api/deployments' && method === 'POST') {
      const result = await api.triggerDeployment(body);
      return createResponse(result, 201);
    }

    if (pathname.match(/^\/api\/deployments\/([^/]+)\/rollback$/) && method === 'POST') {
      const id = pathname.split('/')[3];
      const result = await api.rollbackDeployment(id);
      return createResponse(result);
    }

    // Service endpoints
    if (pathname.match(/^\/api\/services\/([^/]+)\/([^/]+)$/) && method === 'POST') {
      const id = pathname.split('/')[3];
      const action = pathname.split('/')[4];
      const result = await api.controlService(id, action);
      return createResponse(result);
    }

    // Cron endpoints
    if (pathname === '/api/cron' && method === 'POST') {
      const result = await api.addCronJob(body);
      return createResponse(result, 201);
    }

    if (pathname.match(/^\/api\/cron\/([^/]+)\/toggle$/) && method === 'POST') {
      const id = pathname.split('/')[3];
      const result = await api.toggleCronJob(id);
      return createResponse(result);
    }

    if (pathname.match(/^\/api\/cron\/([^/]+)$/) && method === 'DELETE') {
      const id = pathname.split('/')[3];
      const result = await api.deleteCronJob(id);
      return createResponse(result);
    }

    // Backup endpoints
    if (pathname === '/api/backups' && method === 'POST') {
      const result = await api.createBackup(body);
      return createResponse(result, 201);
    }

    if (pathname.match(/^\/api\/backups\/([^/]+)\/restore$/) && method === 'POST') {
      const id = pathname.split('/')[3];
      const result = await api.restoreBackup(id);
      return createResponse(result);
    }

    if (pathname.match(/^\/api\/backups\/([^/]+)$/) && method === 'DELETE') {
      const id = pathname.split('/')[3];
      const result = await api.deleteBackup(id);
      return createResponse(result);
    }

    // Alert endpoints
    if (pathname.match(/^\/api\/alerts\/([^/]+)\/acknowledge$/) && method === 'POST') {
      const id = pathname.split('/')[3];
      const result = await api.acknowledgeAlert(id);
      return createResponse(result);
    }

    if (pathname === '/api/alerts/thresholds' && method === 'PATCH') {
      const result = await api.updateAlertThresholds(body);
      return createResponse(result);
    }

    // User endpoints
    if (pathname === '/api/users' && method === 'POST') {
      const result = await api.addUser(body);
      return createResponse(result, 201);
    }

    if (pathname.match(/^\/api\/users\/([^/]+)$/) && method === 'PATCH') {
      const id = pathname.split('/')[3];
      const result = await api.updateUser(id, body);
      return createResponse(result);
    }

    if (pathname.match(/^\/api\/users\/([^/]+)$/) && method === 'DELETE') {
      const id = pathname.split('/')[3];
      const result = await api.deleteUser(id);
      return createResponse(result);
    }

    // API Token endpoints
    if (pathname === '/api/tokens' && method === 'POST') {
      const result = await api.generateApiToken(body);
      return createResponse(result, 201);
    }

    if (pathname.match(/^\/api\/tokens\/([^/]+)$/) && method === 'DELETE') {
      const id = pathname.split('/')[3];
      const result = await api.revokeApiToken(id);
      return createResponse(result);
    }

    // File manager endpoints
    if (pathname === '/api/files' && method === 'GET') {
      const path = searchParams.get('path') || '/';
      const result = api.listFiles(path);
      return createResponse({ files: result });
    }

    if (pathname === '/api/files' && method === 'POST') {
      const result = await api.createFile(body.path, body.name, body.type, body.content);
      return createResponse(result, 201);
    }

    if (pathname === '/api/files' && method === 'PATCH') {
      const result = await api.updateFile(body.path, body.content);
      return createResponse(result);
    }

    if (pathname === '/api/files' && method === 'DELETE') {
      const path = searchParams.get('path') || body.path;
      const result = await api.deleteFile(path);
      return createResponse(result);
    }

    // AI Diagnostics endpoint
    if (pathname === '/api/ai/diagnose' && method === 'POST') {
      const result = await api.aiDiagnose(body);
      return createResponse(result);
    }

    // If no route matched, return 404
    console.warn(`Unhandled API route: ${method} ${pathname}`);
    return createResponse({ error: 'Not found' }, 404);

  } catch (error: any) {
    console.error('Fetch interceptor error:', error);
    return createResponse({ error: error.message || 'Internal error' }, 500);
  }
};

// Export for cleanup if needed
export function restoreOriginalFetch() {
  window.fetch = originalFetch;
}
