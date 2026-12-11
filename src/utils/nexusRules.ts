import type {
  AlertRuleThresholds,
  AuditLogEntry,
  NavSectionId,
  PhpExtension,
  PhpExtensionCategory,
  PhpVersionEntry,
  SitePreset,
  SslCertificate,
  VpsHost,
  WebsiteLanguage,
} from '../types/nexus';

const DOMAIN_REGEX =
  /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

const IPV4_REGEX =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

export function validateDomainName(domain: string): { valid: boolean; error?: string } {
  const trimmed = domain.trim().toLowerCase();
  if (!trimmed) {
    return { valid: false, error: 'Domain name is required.' };
  }
  if (!DOMAIN_REGEX.test(trimmed)) {
    return { valid: false, error: 'Enter a valid domain name (e.g., app.example.com).' };
  }
  return { valid: true };
}

export function parseWebsiteAliases(
  rawAliases: string,
  primaryDomain: string,
): { valid: boolean; aliases: string[]; error?: string } {
  const trimmed = rawAliases.trim();
  if (!trimmed) {
    return { valid: true, aliases: [] };
  }

  const cleanPrimary = primaryDomain.trim().toLowerCase();
  const tokens = trimmed
    .split(/[\s,]+/)
    .map((t) => t.trim().toLowerCase().replace(/^\.+|\.+$/g, ''))
    .filter(Boolean);

  if (tokens.length === 0) {
    return { valid: true, aliases: [] };
  }

  const seen = new Set<string>();
  const aliases: string[] = [];

  for (const token of tokens) {
    const candidate = !token.includes('.') && cleanPrimary ? `${token}.${cleanPrimary}` : token;
    const check = validateDomainName(candidate);
    if (!check.valid) {
      return {
        valid: false,
        aliases: [],
        error: `Invalid subdomain/alias "${token}". Leave empty or enter a subdomain (e.g., www) or full domain.`,
      };
    }
    if (candidate !== cleanPrimary && !seen.has(candidate)) {
      seen.add(candidate);
      aliases.push(candidate);
    }
  }

  return { valid: true, aliases };
}

export interface ParsedDomainLineResult {
  valid: boolean;
  primaryDomain: string;
  pathSlug: string;
  aliases: string[];
  ports: number[];
  rawEntries: string[];
  error?: string;
}

export function validateDomainOrWildcard(host: string): { valid: boolean; error?: string } {
  const clean = host.trim().toLowerCase();
  if (!clean) {
    return { valid: false, error: 'Please enter the domain name' };
  }
  if (clean.startsWith('*.')) {
    const base = clean.slice(2);
    if (!base || !DOMAIN_REGEX.test(base)) {
      return {
        valid: false,
        error: `Invalid wildcard domain "${host}". Use format *.domain.com`,
      };
    }
    return { valid: true };
  }
  return validateDomainName(clean);
}

export function parseWebsiteDomainLines(rawInput: string): ParsedDomainLineResult {
  const lines = rawInput
    .split(/[\r\n,\s]+/)
    .map((line) => line.trim())
    .filter(Boolean);

  if (lines.length === 0) {
    return {
      valid: false,
      primaryDomain: '',
      pathSlug: '',
      aliases: [],
      ports: [80],
      rawEntries: [],
      error: 'Please enter the domain name',
    };
  }

  const seenHosts = new Set<string>();
  const serverNames: string[] = [];
  const portSet = new Set<number>([80]);
  const rawEntries: string[] = [];

  for (const line of lines) {
    const match = /^([^:\s]+)(?::(\d{1,5}))?$/.exec(line);
    if (!match) {
      return {
        valid: false,
        primaryDomain: '',
        pathSlug: '',
        aliases: [],
        ports: [80],
        rawEntries: [],
        error: `Invalid domain line "${line}". Enter one domain per line (e.g., www.domain.com or www.domain.com:88).`,
      };
    }

    const host = match[1].toLowerCase();
    const port = match[2] ? Number(match[2]) : 80;

    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return {
        valid: false,
        primaryDomain: '',
        pathSlug: '',
        aliases: [],
        ports: [80],
        rawEntries: [],
        error: `Invalid port on "${line}". Port must be between 1 and 65535.`,
      };
    }

    const hostCheck = validateDomainOrWildcard(host);
    if (!hostCheck.valid) {
      return {
        valid: false,
        primaryDomain: '',
        pathSlug: '',
        aliases: [],
        ports: [80],
        rawEntries: [],
        error: hostCheck.error,
      };
    }

    portSet.add(port);
    if (!seenHosts.has(host)) {
      seenHosts.add(host);
      serverNames.push(host);
    }
    rawEntries.push(port === 80 ? host : `${host}:${port}`);
  }

  const primaryDomain = serverNames[0];
  const pathSlug = primaryDomain.replace(/^\*\./, '');

  return {
    valid: true,
    primaryDomain,
    pathSlug,
    aliases: serverNames.slice(1),
    ports: Array.from(portSet).sort((a, b) => a - b),
    rawEntries,
  };
}

export function sanitizeIdentifierFromDomain(domain: string): string {
  const clean = domain
    .trim()
    .toLowerCase()
    .replace(/^\*\./, '')
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 32);
  if (!clean) return 'site_db';
  return /^[a-z]/.test(clean) ? clean : `db_${clean}`;
}

export function validateIpAddress(ip: string): { valid: boolean; error?: string } {
  const trimmed = ip.trim();
  if (!trimmed) {
    return { valid: false, error: 'IP address is required.' };
  }
  if (trimmed === '127.0.0.1' || IPV4_REGEX.test(trimmed)) {
    return { valid: true };
  }
  return { valid: false, error: 'Enter a valid IPv4 address (e.g., 192.168.10.24).' };
}

export interface PortRuleValidationResult {
  valid: boolean;
  requiresConfirmation: boolean;
  warning?: string;
  error?: string;
}

export function validatePortRule(
  portInput: string,
  action: 'ALLOW' | 'DENY',
  sourceIp: string,
  allowLockoutRisk = false,
): PortRuleValidationResult {
  const cleaned = portInput.trim();
  if (!cleaned) {
    return { valid: false, requiresConfirmation: false, error: 'Port or port range is required.' };
  }

  const rangeMatch = /^(\d{1,5})(?::(\d{1,5}))?$/.exec(cleaned);
  if (!rangeMatch) {
    return {
      valid: false,
      requiresConfirmation: false,
      error: 'Port must be a number (1-65535) or range (e.g., 8000:8080).',
    };
  }

  const startPort = Number(rangeMatch[1]);
  const endPort = rangeMatch[2] ? Number(rangeMatch[2]) : startPort;

  if (startPort < 1 || endPort > 65535 || startPort > endPort) {
    return {
      valid: false,
      requiresConfirmation: false,
      error: 'Port numbers must be between 1 and 65535.',
    };
  }

  const src = sourceIp.trim();
  if (src && src !== '0.0.0.0/0' && src !== 'Anywhere') {
    const baseIp = src.split('/')[0];
    if (!IPV4_REGEX.test(baseIp)) {
      return {
        valid: false,
        requiresConfirmation: false,
        error: 'Source IP must be "Anywhere", "0.0.0.0/0", or a valid IPv4/CIDR.',
      };
    }
  }

  const coversSsh = startPort <= 22 && endPort >= 22;
  const coversPanel = startPort <= 3000 && endPort >= 3000;

  if (action === 'DENY' && (coversSsh || coversPanel) && !allowLockoutRisk) {
    return {
      valid: false,
      requiresConfirmation: true,
      warning: coversSsh
        ? 'Denying port 22 (SSH) risks locking out administrator access to this server.'
        : 'Denying port 3000 risks disconnecting the NEXUS Panel control plane.',
      error: 'High-risk rule requires explicit confirmation.',
    };
  }

  return { valid: true, requiresConfirmation: action === 'DENY' && (coversSsh || coversPanel) };
}

const RESTRICTED_ROOTS = ['/etc/shadow', '/root/.ssh', '/proc', '/sys', '/dev'];

export function validateFilePath(
  baseRoot: string,
  requestedPath: string,
): { valid: boolean; normalizedPath: string; error?: string } {
  const cleanBase = baseRoot.replace(/\/+$/, '') || '/';
  const raw = requestedPath.trim() || cleanBase;

  if (raw.includes('\0') || raw.includes('..')) {
    return {
      valid: false,
      normalizedPath: cleanBase,
      error: 'Path traversal sequences ("..") are blocked by File Manager security policy.',
    };
  }

  const normalized = '/' + raw.split('/').filter(Boolean).join('/');

  for (const restricted of RESTRICTED_ROOTS) {
    if (normalized === restricted || normalized.startsWith(`${restricted}/`)) {
      return {
        valid: false,
        normalizedPath: cleanBase,
        error: `Access to restricted system directory "${restricted}" is denied.`,
      };
    }
  }

  if (cleanBase !== '/' && normalized !== cleanBase && !normalized.startsWith(`${cleanBase}/`)) {
    return {
      valid: false,
      normalizedPath: cleanBase,
      error: `Path must remain within permitted root "${cleanBase}".`,
    };
  }

  return { valid: true, normalizedPath: normalized };
}

const WEB_ENTRY_DIRS = new Set(['public', 'dist', 'build', 'web', 'htdocs', 'public_html']);

export function normalizePosixPath(rawPath: string): string {
  const parts = rawPath.trim().split('/').filter(Boolean);
  return parts.length === 0 ? '/' : `/${parts.join('/')}`;
}

export function joinPosixPath(dirPath: string, name: string): string {
  const cleanDir = normalizePosixPath(dirPath);
  const cleanName = name.replace(/^\/+|\/+$/g, '');
  if (!cleanName) return cleanDir;
  return cleanDir === '/' ? `/${cleanName}` : `${cleanDir}/${cleanName}`;
}

export function getWebsiteProjectRoot(documentRoot: string): string {
  const normalized = normalizePosixPath(documentRoot || '/var/www');
  if (normalized === '/') return '/var/www';
  const parts = normalized.split('/').filter(Boolean);
  if (parts.length >= 2 && WEB_ENTRY_DIRS.has(parts[parts.length - 1].toLowerCase())) {
    return `/${parts.slice(0, -1).join('/')}`;
  }
  return normalized;
}

export function getParentDirectory(dirPath: string, baseRoot = '/'): string | null {
  const current = normalizePosixPath(dirPath);
  const base = normalizePosixPath(baseRoot);
  if (current === base) return null;
  if (base !== '/' && !current.startsWith(`${base}/`)) return null;
  const parts = current.split('/').filter(Boolean);
  if (parts.length <= 1) {
    return base === '/' ? '/' : null;
  }
  const parent = `/${parts.slice(0, -1).join('/')}`;
  if (base !== '/' && parent !== base && !parent.startsWith(`${base}/`)) {
    return base;
  }
  return parent;
}

export function generateNginxVhostConfig(options: {
  domain: string;
  aliases?: string[];
  ports?: number[];
  documentRoot: string;
  language?: WebsiteLanguage;
  phpVersion: string;
  sslEnabled: boolean;
  sslCertPath?: string;
  sslKeyPath?: string;
  phpSocketPath?: string;
  forceHttps?: boolean;
  enableLogs?: boolean;
  sitePreset?: SitePreset;
  proxyTarget?: string;
}): string {
  const serverNames = [options.domain, ...(options.aliases ?? [])].filter(Boolean).join(' ');
  const certSlug = options.domain.replace(/^\*\./, '');
  const cleanRoot = normalizePosixPath(options.documentRoot || `/www/wwwroot/${certSlug}`);
  const ports = options.ports && options.ports.length > 0 ? options.ports : [80];
  const httpListens = ports
    .map((p) => `    listen ${p};\n    listen [::]:${p};`)
    .join('\n');
  const lang: WebsiteLanguage =
    options.language ?? (options.phpVersion.startsWith('None') ? 'nodejs' : 'php');
  const isStatic = lang === 'php' && options.phpVersion.startsWith('Static');
  const isProxy =
    lang === 'nodejs' ||
    lang === 'go' ||
    options.phpVersion.startsWith('None') ||
    options.sitePreset === 'Reverse Proxy';
  const defaultUpstream = lang === 'go' ? 'http://127.0.0.1:8080' : 'http://127.0.0.1:3001';
  const proxyTarget = (options.proxyTarget || defaultUpstream).replace(/\/+$/, '');
  const phpSocket = options.phpSocketPath || `/run/php/php${options.phpVersion}-fpm.sock`;
  const sslCertPath = options.sslCertPath || `/etc/nginx/ssl/${certSlug}/fullchain.pem`;
  const sslKeyPath = options.sslKeyPath || `/etc/nginx/ssl/${certSlug}/privkey.key`;
  const indexLine =
    lang === 'php' && !isStatic && !isProxy
      ? '    index index.php index.html index.htm;'
      : '    index index.html index.htm;';
  const logsBlock =
    options.enableLogs === false
      ? `    access_log off;\n    error_log /dev/null crit;`
      : `    access_log /var/log/nginx/${certSlug}-access.log;\n    error_log /var/log/nginx/${certSlug}-error.log;`;
  const securityHeadersBlock = options.sslEnabled
    ? `    add_header X-Frame-Options "SAMEORIGIN";
    add_header X-Content-Type-Options "nosniff";
    add_header Referrer-Policy "strict-origin-when-cross-origin";
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;`
    : `    add_header X-Frame-Options "SAMEORIGIN";
    add_header X-Content-Type-Options "nosniff";
    add_header Referrer-Policy "strict-origin-when-cross-origin";`;

  const tryFilesLine =
    options.sitePreset === 'SPA (React / Vue)' || isStatic
      ? 'try_files $uri $uri/ /index.html;'
      : 'try_files $uri $uri/ /index.php?$query_string;';

  const locationBlock = isProxy
    ? `    client_max_body_size 100m;

    location / {
        proxy_pass ${proxyTarget};
        proxy_http_version 1.1;

        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Port $server_port;

        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";

        proxy_connect_timeout 60s;
        proxy_send_timeout 300s;
        proxy_read_timeout 300s;
        proxy_buffering off;
    }`
    : isStatic
      ? `    location / {
        ${tryFilesLine}
    }`
      : `    location / {
        ${tryFilesLine}
    }

    location ~ \\.php$ {
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:${phpSocket};
    }

    location ~ /\\.ht {
        deny all;
    }`;

  if (options.sslEnabled) {
    const redirectServer =
      options.forceHttps !== false
        ? `server {
${httpListens}
    server_name ${serverNames};
    return 301 https://$host$request_uri;
}

`
        : '';

    const extraHttpListen = options.forceHttps === false ? `${httpListens}\n` : '';

    return `${redirectServer}server {
${extraHttpListen}    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name ${serverNames};

    root ${cleanRoot};
${indexLine}

    ssl_certificate ${sslCertPath};
    ssl_certificate_key ${sslKeyPath};
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;
    ssl_prefer_server_ciphers off;

${securityHeadersBlock}

${logsBlock}

${locationBlock}
}`;
  }

  return `server {
${httpListens}
    server_name ${serverNames};

    root ${cleanRoot};
${indexLine}

${securityHeadersBlock}

${logsBlock}

${locationBlock}
}`;
}

export function validateNginxConfigSyntax(config: string): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  const trimmed = config.trim();
  if (!trimmed) {
    return { valid: false, errors: ['Configuration cannot be empty.'] };
  }

  let depth = 0;
  for (const ch of trimmed) {
    if (ch === '{') depth++;
    if (ch === '}') depth--;
    if (depth < 0) {
      errors.push('Unexpected closing brace "}" without matching opening "{".');
      break;
    }
  }
  if (depth > 0) {
    errors.push(`Unclosed configuration block: missing ${depth} closing "}" brace(s).`);
  }

  if (!trimmed.includes('server_name') && !trimmed.includes('worker_processes')) {
    errors.push('Expected at least one server_name or worker_processes directive.');
  }

  const lines = trimmed.split('\n');
  lines.forEach((rawLine, idx) => {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) return;
    if (line.endsWith('{') || line.endsWith('}') || line.endsWith(';')) return;
    errors.push(`Line ${idx + 1}: directive must end with ";" or "{": "${line.slice(0, 48)}"`);
  });

  return { valid: errors.length === 0, errors };
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let val = bytes / 1024;
  let unitIndex = 0;
  while (val >= 1024 && unitIndex < units.length - 1) {
    val /= 1024;
    unitIndex++;
  }
  return `${val.toFixed(val >= 100 ? 0 : 1)} ${units[unitIndex]}`;
}

export function formatUptime(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return '0m';
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${mins}m`;
}

export function evaluateServerThresholdAlerts(
  host: VpsHost,
  thresholds: AlertRuleThresholds,
  certificates: SslCertificate[],
): { code: string; severity: 'critical' | 'warning'; message: string }[] {
  const issues: { code: string; severity: 'critical' | 'warning'; message: string }[] = [];

  if (host.status === 'offline') {
    issues.push({
      code: 'SERVER_OFFLINE',
      severity: 'critical',
      message: `${host.hostname} reported offline.`,
    });
  }

  if (host.cpuUsage >= thresholds.cpuPercent) {
    issues.push({
      code: 'CPU_HIGH',
      severity: 'critical',
      message: `CPU usage at ${host.cpuUsage.toFixed(1)}% (threshold ${thresholds.cpuPercent}%).`,
    });
  }

  const ramPct = host.ramTotalGb > 0 ? (host.ramUsedGb / host.ramTotalGb) * 100 : 0;
  if (ramPct >= thresholds.ramPercent) {
    issues.push({
      code: 'RAM_HIGH',
      severity: 'critical',
      message: `Memory usage at ${ramPct.toFixed(1)}% (threshold ${thresholds.ramPercent}%).`,
    });
  }

  const diskPct = host.diskTotalGb > 0 ? (host.diskUsedGb / host.diskTotalGb) * 100 : 0;
  if (diskPct >= thresholds.diskPercent) {
    issues.push({
      code: 'DISK_HIGH',
      severity: 'warning',
      message: `Disk usage at ${diskPct.toFixed(1)}% (threshold ${thresholds.diskPercent}%).`,
    });
  }

  for (const cert of certificates) {
    if (cert.daysRemaining <= thresholds.sslExpiryDays) {
      issues.push({
        code: 'SSL_EXPIRING',
        severity: cert.daysRemaining <= 3 ? 'critical' : 'warning',
        message: `SSL certificate for ${cert.domain} expires in ${cert.daysRemaining} day(s).`,
      });
    }
  }

  return issues;
}

export function parseCronExpression(expr: string): { valid: boolean; description: string; error?: string } {
  const trimmed = expr.trim().replace(/\s+/g, ' ');
  const parts = trimmed.split(' ');
  if (parts.length !== 5) {
    return {
      valid: false,
      description: '',
      error: 'Cron expression must have exactly 5 fields: minute hour day month weekday.',
    };
  }

  const fieldRegex = /^(\*|\d{1,2}|\*\/\d{1,2}|\d{1,2}-\d{1,2}|\d{1,2}(,\d{1,2})+)$/;
  for (const part of parts) {
    if (!fieldRegex.test(part)) {
      return {
        valid: false,
        description: '',
        error: `Invalid cron token "${part}".`,
      };
    }
  }

  if (trimmed === '* * * * *') return { valid: true, description: 'Every minute' };
  if (trimmed === '0 * * * *') return { valid: true, description: 'Every hour at minute 0' };
  if (trimmed === '0 0 * * *') return { valid: true, description: 'Daily at 00:00 UTC' };
  if (trimmed === '0 0 * * 0') return { valid: true, description: 'Weekly on Sunday at 00:00 UTC' };
  if (trimmed === '0 0 1 * *') return { valid: true, description: 'Monthly on day 1 at 00:00 UTC' };

  if (parts[0].startsWith('*/') && parts.slice(1).every((p) => p === '*')) {
    return { valid: true, description: `Every ${parts[0].slice(2)} minutes` };
  }

  if (/^\d+$/.test(parts[0]) && /^\d+$/.test(parts[1]) && parts[2] === '*' && parts[3] === '*' && parts[4] === '*') {
    return {
      valid: true,
      description: `Daily at ${parts[1].padStart(2, '0')}:${parts[0].padStart(2, '0')} UTC`,
    };
  }

  return { valid: true, description: `Custom schedule (${trimmed})` };
}

export function filterAuditLogs(
  logs: AuditLogEntry[],
  search: string,
  severity: 'all' | 'info' | 'warning' | 'high-risk',
): AuditLogEntry[] {
  const q = search.trim().toLowerCase();
  return logs.filter((entry) => {
    if (severity !== 'all' && entry.severity !== severity) return false;
    if (!q) return true;
    return (
      entry.action.toLowerCase().includes(q) ||
      entry.resource.toLowerCase().includes(q) ||
      entry.details.toLowerCase().includes(q) ||
      entry.userEmail.toLowerCase().includes(q) ||
      entry.serverName.toLowerCase().includes(q)
    );
  });
}

export const PHP_EXTENSION_CATEGORIES: PhpExtensionCategory[] = [
  'Core & Performance',
  'Database',
  'Cache & Queue',
  'Web & Network',
  'Image & Media',
  'Security & Archive',
  'Text & XML',
  'System & Dev',
];

export function filterPhpExtensions(
  extensions: PhpExtension[],
  search: string,
  category: 'All' | PhpExtensionCategory = 'All',
  status: 'all' | 'enabled' | 'disabled' = 'all',
): PhpExtension[] {
  const q = search.trim().toLowerCase();
  return extensions.filter((ext) => {
    if (category !== 'All' && ext.category !== category) return false;
    if (status === 'enabled' && !ext.enabled) return false;
    if (status === 'disabled' && ext.enabled) return false;
    if (!q) return true;
    return (
      ext.name.toLowerCase().includes(q) ||
      `php8.4-${ext.name}`.toLowerCase().includes(q) ||
      ext.description.toLowerCase().includes(q) ||
      (ext.category ?? '').toLowerCase().includes(q)
    );
  });
}

export function summarizePhpExtensions(extensions: PhpExtension[]): {
  total: number;
  enabled: number;
  disabled: number;
} {
  let enabled = 0;
  for (const ext of extensions) {
    if (ext.enabled) enabled++;
  }
  return {
    total: extensions.length,
    enabled,
    disabled: extensions.length - enabled,
  };
}

const VALID_NAV_SECTIONS: ReadonlySet<string> = new Set<NavSectionId>([
  'dashboard',
  'notifications',
  'monitoring',
  'websites',
  'runtime',
  'databases',
  'files',
  'firewall',
  'ssl',
  'security-audit',
  'deployments',
  'services',
  'cron',
  'terminal',
  'backups',
  'settings',
  'audit-logs',
]);

export function formatPhpSlug(version: string): string {
  return `php-${version.replace(/^php-/i, '').trim()}`;
}

export function parseRouteFromPath(pathname: string): {
  section: NavSectionId | null;
  runtimeSlug: string | null;
} {
  const segments = pathname
    .split('/')
    .map((s) => s.trim())
    .filter(Boolean);

  if (segments.length === 0) {
    return { section: null, runtimeSlug: null };
  }

  const [first, second] = segments;
  if (first === 'runtime') {
    if (second) {
      const normalized = second.startsWith('php-') ? second : formatPhpSlug(second);
      return { section: 'runtime', runtimeSlug: normalized };
    }
    return { section: 'runtime', runtimeSlug: null };
  }

  if (VALID_NAV_SECTIONS.has(first)) {
    return { section: first as NavSectionId, runtimeSlug: null };
  }

  return { section: null, runtimeSlug: null };
}

export function resolvePhpBySlug(
  phpVersions: PhpVersionEntry[],
  slug: string | null,
): PhpVersionEntry | null {
  if (!slug) return null;
  const clean = slug.replace(/^php-/i, '').trim();
  return (
    phpVersions.find(
      (p) => p.version === clean || formatPhpSlug(p.version) === slug,
    ) ?? null
  );
}
