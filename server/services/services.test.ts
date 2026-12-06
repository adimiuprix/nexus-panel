import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-services-test-'));
const tempDbPath = path.join(tempDir, 'nexus-test.sqlite');
process.env.NEXUS_DB_PATH = tempDbPath;

const {
  AuthService,
  AutomationService,
  DatabaseService,
  DeploymentService,
  DiagnosticsService,
  FileManagerService,
  RuntimeService,
  SecurityService,
  ServerNodeService,
  ServiceControlService,
  SettingsService,
  TelemetryService,
  TerminalService,
  WebsiteService,
} = await import('./index.ts');

test.after(() => {
  fs.rmSync(tempDir, { recursive: true, force: true });
});

test('all feature service classes instantiate and perform core control-plane operations', async () => {
  const auth = new AuthService();
  const telemetry = new TelemetryService();
  const servers = new ServerNodeService();
  const serviceCtrl = new ServiceControlService();
  const websites = new WebsiteService();
  const runtimes = new RuntimeService();
  const databases = new DatabaseService();
  const security = new SecurityService();
  const deployments = new DeploymentService();
  const automation = new AutomationService();
  const settings = new SettingsService();
  const files = new FileManagerService();
  const terminal = new TerminalService();
  const diagnostics = new DiagnosticsService();

  // 1. Auth setup + login + JWT verification + 2FA
  const initStatus = auth.getAuthStatus();
  assert.equal(initStatus.setupRequired, true);

  const setupRes = auth.setupInitialAdmin({
    email: 'admin@nexuspanel.io',
    password: 'StrongPassword123!',
    ipAddress: '127.0.0.1',
  });
  assert.equal(setupRes.error, undefined);
  assert.ok(setupRes.user);
  assert.ok(setupRes.accessToken);
  assert.ok(setupRes.refreshToken);

  const verifiedUser = auth.authenticateBearerToken(setupRes.accessToken);
  assert.equal(verifiedUser?.email, 'admin@nexuspanel.io');

  const actor = setupRes.user!;

  // 2. Telemetry & AppState
  const state = telemetry.getAppState(actor);
  assert.ok(state.servers.length >= 1);
  const tel = telemetry.getTelemetry(state.servers[0].id, '15m');
  assert.equal(tel.series.length, 18);

  // 3. ServerNodeService
  const addedSrv = servers.addServer(
    actor,
    {
      name: 'unit-node-01',
      hostname: 'unit-node-01.internal',
      ipAddress: '10.12.0.99',
      os: 'Ubuntu 24.04.1 LTS',
      region: 'Singapore',
      group: 'Testing',
      tags: 'test,ci',
    },
    '127.0.0.1',
  );
  assert.equal(addedSrv.error, undefined);
  assert.ok(addedSrv.server);
  assert.equal(servers.enrollServer(actor, addedSrv.server.id, '127.0.0.1'), true);
  assert.equal(servers.healthCheckServer(actor, addedSrv.server.id, '127.0.0.1'), true);

  // 4. WebsiteService (Go runtime)
  const siteRoot = path.join(tempDir, 'go-site');
  const createdSite = websites.createWebsite(
    actor,
    {
      serverId: state.servers[0].id,
      domainInput: 'api.unit-test.local',
      documentRoot: siteRoot,
      description: 'Unit test Go site',
      webServer: 'Nginx',
      language: 'go',
      runtimeVersion: '1.24',
      appPort: 8090,
      startCommand: './main',
      phpVersion: 'None (Go Proxy)',
      sitePreset: 'Go Gin / Fiber',
      sslEnabled: false,
      forceHttps: false,
      enableLogs: true,
      ftp: { create: false },
      database: { engine: 'Not create' },
    },
    '127.0.0.1',
  );
  assert.equal(createdSite.error, undefined);
  assert.ok(createdSite.website?.vhostConfig.includes('proxy_pass http://127.0.0.1:8090'));
  assert.ok(fs.existsSync(path.join(siteRoot, 'main.go')));

  // 5. RuntimeService & DatabaseService & SecurityService & DeploymentService & AutomationService & SettingsService
  const phpRes = runtimes.phpAction(actor, { version: '8.4', action: 'reload-fpm' }, '127.0.0.1');
  assert.equal(phpRes.error, undefined);

  const dbRes = databases.createDatabase(
    actor,
    {
      serverId: state.servers[0].id,
      name: 'unit_test_db',
      engine: 'PostgreSQL',
      username: 'unit_user',
      password: 'DbPassword123!',
    },
    '127.0.0.1',
  );
  assert.equal(dbRes.error, undefined);

  const sslRes = security.issueSsl(actor, state.servers[0].id, 'ssl.unit-test.local', 'ECDSA P-256', '127.0.0.1');
  assert.equal(sslRes.error, undefined);

  const depRes = deployments.createDeployment(
    actor,
    {
      serverId: state.servers[0].id,
      appName: 'unit-api',
      framework: 'Go',
      repository: 'https://github.com/example/unit-api.git',
      branch: 'main',
      buildCommand: 'go build -o app .',
      deployCommand: 'systemctl restart unit-api',
    },
    '127.0.0.1',
  );
  assert.equal(depRes.error, undefined);

  const cronRes = automation.createCron(
    actor,
    {
      serverId: state.servers[0].id,
      name: 'unit-cron',
      expression: '*/15 * * * *',
      command: '/usr/bin/echo ok',
      user: 'www-data',
    },
    '127.0.0.1',
  );
  assert.equal(cronRes.error, undefined);

  const tokRes = settings.createToken(actor, 'ci-token', 'Operator', '127.0.0.1');
  assert.ok(tokRes.plaintextOnce?.startsWith('nxp_live_'));

  // 6. ServiceControl, FileManager, Terminal, Diagnostics
  const svcRes = serviceCtrl.serviceAction(actor, 'nginx', state.servers[0].id, 'reload', '127.0.0.1');
  assert.ok(svcRes);

  const fmList = files.listFiles(siteRoot);
  assert.ok((fmList.entries ?? []).some((e) => e.name === 'main.go'));

  const termRes = terminal.execTerminalCommand(actor, state.servers[0].id, 'nginx -t', '127.0.0.1');
  assert.match(termRes.output ?? '', /syntax is ok/);

  const diagRes = await diagnostics.runDiagnostics({
    serverId: state.servers[0].id,
    question: 'Check status',
    focus: 'infrastructure_root_cause',
  });
  assert.match(diagRes.analysis, /Summary/);
});
