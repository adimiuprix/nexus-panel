import test from 'node:test';
import assert from 'node:assert/strict';
import {
  evaluateServerThresholdAlerts,
  filterAuditLogs,
  filterPhpExtensions,
  formatBytes,
  formatPhpSlug,
  formatUptime,
  generateNginxVhostConfig,
  getParentDirectory,
  getWebsiteProjectRoot,
  joinPosixPath,
  parseCronExpression,
  parseRouteFromPath,
  parseWebsiteAliases,
  parseWebsiteDomainLines,
  resolvePhpBySlug,
  sanitizeIdentifierFromDomain,
  summarizePhpExtensions,
  validateDomainName,
  validateFilePath,
  validateNginxConfigSyntax,
  validatePortRule,
} from './nexusRules';
import type {
  AuditLogEntry,
  PhpExtension,
  PhpVersionEntry,
  SslCertificate,
  VpsHost,
} from '../types/nexus';

test('validateDomainName accepts valid hostnames and rejects malformed inputs', () => {
  assert.equal(validateDomainName('api.nexus-cloud.io').valid, true);
  assert.equal(validateDomainName('localhost').valid, false);
  assert.equal(validateDomainName('bad domain!').valid, false);
  assert.equal(validateDomainName('').valid, false);
});

test('parseWebsiteDomainLines parses multi-line domains, wildcard domains, custom ports, and rejects empty input', () => {
  const empty = parseWebsiteDomainLines('   \n  ');
  assert.equal(empty.valid, false);
  assert.equal(empty.error, 'Please enter the domain name');

  const multi = parseWebsiteDomainLines('example.com\n*.example.com\nwww.example.com:88');
  assert.equal(multi.valid, true);
  assert.equal(multi.primaryDomain, 'example.com');
  assert.equal(multi.pathSlug, 'example.com');
  assert.deepEqual(multi.aliases, ['*.example.com', 'www.example.com']);
  assert.deepEqual(multi.ports, [80, 88]);

  const wildcardFirst = parseWebsiteDomainLines('*.shop.io');
  assert.equal(wildcardFirst.valid, true);
  assert.equal(wildcardFirst.primaryDomain, '*.shop.io');
  assert.equal(wildcardFirst.pathSlug, 'shop.io');

  const singleLineMulti = parseWebsiteDomainLines('shop.io, www.shop.io:88');
  assert.equal(singleLineMulti.valid, true);
  assert.equal(singleLineMulti.primaryDomain, 'shop.io');
  assert.deepEqual(singleLineMulti.aliases, ['www.shop.io']);
  assert.deepEqual(singleLineMulti.ports, [80, 88]);

  assert.equal(parseWebsiteDomainLines('bad domain!').valid, false);
  assert.equal(parseWebsiteDomainLines('example.com:99999').valid, false);
  assert.equal(sanitizeIdentifierFromDomain('shop.example-app.io'), 'shop_example_app_io');
});

test('parseWebsiteAliases allows empty input, expands shorthand subdomains, deduplicates, and rejects invalid aliases', () => {
  assert.deepEqual(parseWebsiteAliases('', 'example.com'), { valid: true, aliases: [] });
  assert.deepEqual(parseWebsiteAliases('  ,  ', 'example.com'), { valid: true, aliases: [] });
  assert.deepEqual(parseWebsiteAliases('www, cdn', 'example.com'), {
    valid: true,
    aliases: ['www.example.com', 'cdn.example.com'],
  });
  assert.deepEqual(parseWebsiteAliases('www.example.com, example.com, www', 'example.com'), {
    valid: true,
    aliases: ['www.example.com'],
  });
  assert.equal(parseWebsiteAliases('bad alias!', 'example.com').valid, false);
});

test('validatePortRule prevents accidental SSH or panel lockout without explicit confirmation', () => {
  const blockSsh = validatePortRule('22', 'DENY', 'Anywhere', false);
  assert.equal(blockSsh.valid, false);
  assert.equal(blockSsh.requiresConfirmation, true);

  const overrideSsh = validatePortRule('22', 'DENY', 'Anywhere', true);
  assert.equal(overrideSsh.valid, true);

  const allowHttps = validatePortRule('443', 'ALLOW', '0.0.0.0/0', false);
  assert.equal(allowHttps.valid, true);
  assert.equal(allowHttps.requiresConfirmation, false);
});

test('validateFilePath blocks path traversal and restricted system roots', () => {
  assert.equal(validateFilePath('/var/www', '/var/www/app/index.php').valid, true);
  assert.equal(validateFilePath('/var/www', '/var/www/../../etc/passwd').valid, false);
  assert.equal(validateFilePath('/', '/').valid, true);
  assert.equal(validateFilePath('/', '/').normalizedPath, '/');
  assert.equal(validateFilePath('/', '/etc/nginx/nginx.conf').valid, true);
  assert.equal(validateFilePath('/', '/etc/shadow').valid, false);
  assert.equal(validateFilePath('/', '/root/.ssh/authorized_keys').valid, false);
  assert.equal(validateFilePath('/var/www', '/etc/nginx/nginx.conf').valid, false);
  assert.equal(
    validateFilePath('/var/www/commerce.aurora-labs.io', '/var/www').valid,
    false,
  );
});

test('File Manager path helpers support full traversal up to "/"', () => {
  assert.equal(
    getWebsiteProjectRoot('/var/www/commerce.aurora-labs.io/public'),
    '/var/www/commerce.aurora-labs.io',
  );
  assert.equal(joinPosixPath('/', 'etc'), '/etc');
  assert.equal(joinPosixPath('/etc', 'nginx'), '/etc/nginx');

  assert.equal(getParentDirectory('/var/www/commerce.aurora-labs.io'), '/var/www');
  assert.equal(getParentDirectory('/var/www'), '/var');
  assert.equal(getParentDirectory('/var'), '/');
  assert.equal(getParentDirectory('/'), null);
});

test('generateNginxVhostConfig produces valid Nginx configuration accepted by syntax validator', () => {
  const vhost = generateNginxVhostConfig({
    domain: 'shop.example.com',
    aliases: ['www.shop.example.com'],
    documentRoot: '/var/www/shop.example.com/public',
    phpVersion: '8.3',
    sslEnabled: true,
  });
  const check = validateNginxConfigSyntax(vhost);
  assert.equal(check.valid, true);
  assert.match(vhost, /php8\.3-fpm\.sock/);
  assert.match(vhost, /listen 443 ssl;/);
  assert.match(vhost, /http2 on;/);

  const customPortWildcard = generateNginxVhostConfig({
    domain: 'app.example.com',
    aliases: ['*.app.example.com'],
    ports: [80, 88],
    documentRoot: '/www/wwwroot/app.example.com',
    phpVersion: '8.4',
    sslEnabled: false,
    enableLogs: true,
  });
  assert.equal(validateNginxConfigSyntax(customPortWildcard).valid, true);
  assert.match(customPortWildcard, /listen 88;/);
  assert.match(customPortWildcard, /server_name app\.example\.com \*\.app\.example\.com;/);

  const proxyVhost = generateNginxVhostConfig({
    domain: 'api.example.com',
    documentRoot: '/www/wwwroot/api.example.com',
    phpVersion: 'None (Node.js Proxy)',
    sitePreset: 'Reverse Proxy',
    proxyTarget: 'http://127.0.0.1:4000',
    sslEnabled: true,
    forceHttps: false,
  });
  assert.equal(validateNginxConfigSyntax(proxyVhost).valid, true);
  assert.match(proxyVhost, /proxy_pass http:\/\/127\.0\.0\.1:4000;/);

  const phpCustomPaths = generateNginxVhostConfig({
    domain: 'php-custom.example.com',
    documentRoot: '/www/wwwroot/php-custom.example.com/',
    language: 'php',
    phpVersion: '8.4',
    phpSocketPath: '/var/run/php/php8.4-fpm.sock',
    sslEnabled: true,
    sslCertPath: '/etc/nginx/ssl/php-custom.example.com/fullchain.pem',
    sslKeyPath: '/etc/nginx/ssl/php-custom.example.com/privkey.key',
  });
  assert.equal(validateNginxConfigSyntax(phpCustomPaths).valid, true);
  assert.match(phpCustomPaths, /root \/www\/wwwroot\/php-custom\.example\.com;/);
  assert.match(phpCustomPaths, /index index\.php index\.html index\.htm;/);
  assert.match(phpCustomPaths, /listen \[::\]:443 ssl;/);
  assert.match(phpCustomPaths, /fastcgi_pass unix:\/var\/run\/php\/php8\.4-fpm\.sock;/);
  assert.match(phpCustomPaths, /ssl_certificate \/etc\/nginx\/ssl\/php-custom\.example\.com\/fullchain\.pem;/);
  assert.match(phpCustomPaths, /ssl_certificate_key \/etc\/nginx\/ssl\/php-custom\.example\.com\/privkey\.key;/);
  assert.match(phpCustomPaths, /ssl_prefer_server_ciphers off;/);
  assert.match(phpCustomPaths, /access_log \/var\/log\/nginx\/php-custom\.example\.com-access\.log;/);

  const nodeVhost = generateNginxVhostConfig({
    domain: 'node.example.com',
    documentRoot: '/www/wwwroot/node.example.com',
    language: 'nodejs',
    phpVersion: 'None (Node.js Proxy)',
    sitePreset: 'Express / Fastify',
    sslEnabled: true,
  });
  assert.equal(validateNginxConfigSyntax(nodeVhost).valid, true);
  assert.match(nodeVhost, /index index\.html index\.htm;/);
  assert.match(nodeVhost, /proxy_pass http:\/\/127\.0\.0\.1:3001;/);
  assert.match(nodeVhost, /proxy_set_header X-Forwarded-Host \$host;/);
  assert.match(nodeVhost, /proxy_set_header Upgrade \$http_upgrade;/);
  assert.match(nodeVhost, /ssl_certificate \/etc\/nginx\/ssl\/node\.example\.com\/fullchain\.pem;/);
  assert.match(nodeVhost, /ssl_certificate_key \/etc\/nginx\/ssl\/node\.example\.com\/privkey\.key;/);

  const goVhost = generateNginxVhostConfig({
    domain: 'edge.example.com',
    documentRoot: '/www/wwwroot/edge.example.com',
    language: 'go',
    phpVersion: 'None (Go Proxy)',
    sitePreset: 'Go Gin / Fiber',
    sslEnabled: true,
  });
  assert.equal(validateNginxConfigSyntax(goVhost).valid, true);
  assert.match(goVhost, /index index\.html index\.htm;/);
  assert.match(goVhost, /proxy_pass http:\/\/127\.0\.0\.1:8080;/);
  assert.match(goVhost, /proxy_set_header Upgrade \$http_upgrade;/);
  assert.match(goVhost, /ssl_certificate \/etc\/nginx\/ssl\/edge\.example\.com\/fullchain\.pem;/);
  assert.match(goVhost, /ssl_certificate_key \/etc\/nginx\/ssl\/edge\.example\.com\/privkey\.key;/);
});

test('validateNginxConfigSyntax catches missing semicolons and unclosed braces', () => {
  const broken = `server {\n  listen 80\n  server_name example.com;\n`;
  const result = validateNginxConfigSyntax(broken);
  assert.equal(result.valid, false);
  assert.ok(result.errors.length >= 2);
});

test('evaluateServerThresholdAlerts flags CPU, RAM, Disk, and expiring SSL accurately', () => {
  const host: VpsHost = {
    hostname: 'vps-prod.internal',
    ipAddress: '10.0.1.12',
    publicIp: '138.201.44.18',
    os: 'Ubuntu 24.04 LTS',
    kernelVersion: '6.8.0-45-generic',
    architecture: 'x86_64',
    cpuModel: 'AMD EPYC 7543',
    cpuCores: 8,
    ramTotalGb: 32,
    ramUsedGb: 29.8,
    swapTotalGb: 4,
    swapUsedGb: 0.5,
    diskTotalGb: 200,
    diskUsedGb: 180,
    cpuUsage: 94.2,
    loadAverage: [4.2, 3.8, 3.1],
    networkInMbps: 120,
    networkOutMbps: 240,
    uptimeSeconds: 185400,
    processCount: 162,
    status: 'warning',
    partitions: [],
    interfaces: [],
  };

  const certs: SslCertificate[] = [
    {
      id: 'ssl-1',
      domain: 'shop.example.com',
      issuer: "Let's Encrypt R10",
      validFrom: '2026-09-05',
      validUntil: '2026-12-04',
      daysRemaining: 3,
      autoRenew: true,
      status: 'expiring',
      keyType: 'ECDSA P-256',
    },
  ];

  const alerts = evaluateServerThresholdAlerts(
    host,
    {
      cpuPercent: 90,
      ramPercent: 90,
      diskPercent: 85,
      sslExpiryDays: 14,
      emailEnabled: true,
      telegramEnabled: false,
      inAppEnabled: true,
    },
    certs,
  );

  assert.equal(alerts.length, 4);
  assert.ok(alerts.some((a) => a.code === 'CPU_HIGH'));
  assert.ok(alerts.some((a) => a.code === 'RAM_HIGH'));
  assert.ok(alerts.some((a) => a.code === 'DISK_HIGH'));
  assert.ok(alerts.some((a) => a.code === 'SSL_EXPIRING'));
});

test('parseCronExpression parses standard presets and rejects invalid expressions', () => {
  assert.equal(parseCronExpression('*/5 * * * *').description, 'Every 5 minutes');
  assert.equal(parseCronExpression('0 2 * * *').description, 'Daily at 02:00 UTC');
  assert.equal(parseCronExpression('invalid cron').valid, false);
});

test('formatBytes, formatUptime, and filterAuditLogs format and filter cleanly', () => {
  assert.equal(formatBytes(1536), '1.5 KB');
  assert.equal(formatUptime(90060), '1d 1h 1m');

  const logs: AuditLogEntry[] = [
    {
      id: 'log-1',
      userId: 'u-1',
      userEmail: 'admin@nexus.local',
      serverName: 'prod-edge-01',
      action: 'DELETE_DATABASE',
      resource: 'analytics_prod',
      details: 'Dropped staging database',
      severity: 'high-risk',
      ipAddress: '10.0.0.5',
      createdAt: '2026-12-01T16:00:00Z',
    },
    {
      id: 'log-2',
      userId: 'u-1',
      userEmail: 'admin@nexus.local',
      serverName: 'api-core-02',
      action: 'RELOAD_NGINX',
      resource: 'nginx.service',
      details: 'Reloaded worker pool',
      severity: 'info',
      ipAddress: '10.0.0.5',
      createdAt: '2026-12-01T16:10:00Z',
    },
  ];

  assert.equal(filterAuditLogs(logs, 'analytics', 'high-risk').length, 1);
  assert.equal(filterAuditLogs(logs, 'api-core-02', 'all').length, 1);
});

test('filterPhpExtensions and summarizePhpExtensions filter by query, category, and status', () => {
  const extensions: PhpExtension[] = [
    { name: 'opcache', enabled: true, description: 'Zend OPcache bytecode optimizer', category: 'Core & Performance' },
    { name: 'pdo_mysql', enabled: true, description: 'MySQL PDO driver', category: 'Database' },
    { name: 'pdo_pgsql', enabled: false, description: 'PostgreSQL PDO driver', category: 'Database' },
    { name: 'xdebug', enabled: false, description: 'Step debugger', category: 'System & Dev' },
  ];

  assert.deepEqual(summarizePhpExtensions(extensions), { total: 4, enabled: 2, disabled: 2 });
  assert.equal(filterPhpExtensions(extensions, '', 'Database', 'all').length, 2);
  assert.equal(filterPhpExtensions(extensions, '', 'Database', 'disabled').length, 1);
  assert.equal(filterPhpExtensions(extensions, 'php8.4-xdebug', 'All', 'all')[0]?.name, 'xdebug');
  assert.equal(filterPhpExtensions(extensions, 'mysql', 'All', 'enabled').length, 1);
});

test('parseRouteFromPath and resolvePhpBySlug handle runtime index and PHP 8.4 slug URLs', () => {
  assert.equal(formatPhpSlug('8.4'), 'php-8.4');
  assert.deepEqual(parseRouteFromPath('/runtime'), {
    section: 'runtime',
    runtimeSlug: null,
  });
  assert.deepEqual(parseRouteFromPath('/runtime/php-8.4'), {
    section: 'runtime',
    runtimeSlug: 'php-8.4',
  });
  assert.deepEqual(parseRouteFromPath('/runtime/8.4'), {
    section: 'runtime',
    runtimeSlug: 'php-8.4',
  });
  assert.deepEqual(parseRouteFromPath('/websites'), {
    section: 'websites',
    runtimeSlug: null,
  });

  const phpList: PhpVersionEntry[] = [
    {
      version: '8.4',
      installed: true,
      isDefault: true,
      fpmStatus: 'running',
      memoryLimit: '512M',
      maxExecutionTime: 90,
      uploadMaxFilesize: '128M',
      pmMode: 'dynamic',
      pmMaxChildren: 32,
      extensions: [],
      phpIniSnippet: '',
    },
  ];

  assert.equal(resolvePhpBySlug(phpList, null), null);
  assert.equal(resolvePhpBySlug(phpList, 'php-8.4')?.version, '8.4');
  assert.equal(resolvePhpBySlug(phpList, '8.4')?.version, '8.4');
  assert.equal(resolvePhpBySlug(phpList, 'php-9.0'), null);
});
