import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { createShell, type CommandResult, type SpawnOptions } from '@oxog/shell-core';
import * as tar from 'tar';
import { parseCronExpression } from './nexusRules';
import type {
  CreateServicePayload,
  CronJob,
  Fail2banJail,
  FirewallRule,
  SystemService,
} from './types';

export const vpsShell = createShell({
  silent: true,
  fatal: false,
  timeout: 15_000,
  maxBuffer: 2 * 1024 * 1024,
});

const SAFE_PATH =
  process.env.PATH || '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';

export function buildSanitizedEnv(extra?: Record<string, string>): Record<string, string> {
  return {
    PATH: SAFE_PATH.includes('/usr/sbin') ? SAFE_PATH : `${SAFE_PATH}:/usr/sbin:/sbin`,
    HOME: process.env.HOME || os.homedir() || '/root',
    LANG: process.env.LANG || 'C.UTF-8',
    LC_ALL: 'C.UTF-8',
    DEBIAN_FRONTEND: 'noninteractive',
    ...(extra ?? {}),
  };
}

export interface SafeExecResult {
  available: boolean;
  executed: boolean;
  success: boolean;
  code: number;
  stdout: string;
  stderr: string;
  binaryPath: string | null;
}

export async function findBinary(binary: string): Promise<string | null> {
  if (!/^[a-zA-Z0-9._+-]+$/.test(binary)) return null;
  const fromPath = await vpsShell.which(binary);
  if (fromPath) return fromPath;

  for (const dir of ['/usr/local/sbin', '/usr/local/bin', '/usr/sbin', '/usr/bin', '/sbin', '/bin']) {
    const candidate = path.posix.join(dir, binary);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      return candidate;
    } catch {
      // continue searching
    }
  }
  return null;
}

export function isSystemdAvailable(): boolean {
  try {
    return fs.existsSync('/run/systemd/system');
  } catch {
    return false;
  }
}

export async function runSafeCommand(
  binary: string,
  args: readonly string[],
  options?: Omit<SpawnOptions, 'shell'>,
): Promise<SafeExecResult> {
  const binaryPath = await findBinary(binary);
  if (!binaryPath) {
    return {
      available: false,
      executed: false,
      success: false,
      code: 127,
      stdout: '',
      stderr: `Executable "${binary}" is not installed on this host.`,
      binaryPath: null,
    };
  }

  try {
    const res: CommandResult = await vpsShell.spawn(binaryPath, args, {
      ...options,
      shell: false,
      env: buildSanitizedEnv(options?.env),
    });
    return {
      available: true,
      executed: true,
      success: res.success,
      code: res.code,
      stdout: res.stdout.trim(),
      stderr: res.stderr.trim(),
      binaryPath,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      available: true,
      executed: false,
      success: false,
      code: 1,
      stdout: '',
      stderr: message,
      binaryPath,
    };
  }
}

export interface SslProvisionResult {
  syncedToOs: boolean;
  certPath: string;
  keyPath: string;
  issuer: string;
  keyType: string;
  validFrom: string;
  validUntil: string;
  daysRemaining: number;
  note: string;
}

function resolveSslCertDir(certSlug: string): string {
  const candidates = [
    path.posix.join('/etc/nginx/ssl', certSlug),
    path.posix.join('/etc/letsencrypt/live', certSlug),
    path.resolve(process.cwd(), 'db', 'ssl', certSlug),
  ];

  for (const dir of candidates) {
    try {
      fs.mkdirSync(dir, { recursive: true });
      fs.accessSync(dir, fs.constants.W_OK);
      return dir;
    } catch {
      // try next fallback
    }
  }
  return path.posix.join('/etc/nginx/ssl', certSlug);
}

export interface SslProvisionOptions {
  webroot?: string;
}

export async function readCertificateMetadataOnOs(certPath: string): Promise<{
  issuer?: string;
  validFrom: string;
  validUntil: string;
  daysRemaining: number;
} | null> {
  if (!fs.existsSync(certPath)) return null;
  const opensslBin = await findBinary('openssl');
  if (!opensslBin) return null;

  const res = await runSafeCommand('openssl', [
    'x509',
    '-in',
    certPath,
    '-noout',
    '-startdate',
    '-enddate',
    '-issuer',
  ]);
  if (!res.success || !res.stdout) return null;

  let validFrom = new Date().toISOString().slice(0, 10);
  let validUntil = new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString().slice(0, 10);
  let daysRemaining = 90;
  let issuer: string | undefined;

  for (const line of res.stdout.split(/\r?\n/)) {
    if (line.startsWith('notBefore=')) {
      const parsed = new Date(line.slice('notBefore='.length).trim());
      if (!Number.isNaN(parsed.getTime())) validFrom = parsed.toISOString().slice(0, 10);
    } else if (line.startsWith('notAfter=')) {
      const parsed = new Date(line.slice('notAfter='.length).trim());
      if (!Number.isNaN(parsed.getTime())) {
        validUntil = parsed.toISOString().slice(0, 10);
        daysRemaining = Math.max(0, Math.ceil((parsed.getTime() - Date.now()) / (24 * 3600 * 1000)));
      }
    } else if (line.startsWith('issuer=')) {
      const rawIssuer = line.slice('issuer='.length).trim();
      const cnMatch = rawIssuer.match(/CN\s*=\s*([^,/]+)/i);
      const oMatch = rawIssuer.match(/O\s*=\s*([^,/]+)/i);
      if (oMatch?.[1]?.toLowerCase().includes("let's encrypt")) {
        issuer = cnMatch?.[1] ? `Let's Encrypt (${cnMatch[1].trim()})` : "Let's Encrypt";
      } else if (cnMatch?.[1]) {
        issuer = cnMatch[1].trim();
      }
    }
  }

  return { issuer, validFrom, validUntil, daysRemaining };
}

export function syncCertbotLiveFilesToNginxSsl(
  certSlug: string,
): { synced: boolean; certPath: string; keyPath: string } {
  const certDir = resolveSslCertDir(certSlug);
  const certPath = path.join(certDir, 'fullchain.pem');
  const keyPath = path.join(certDir, 'privkey.key');
  const liveCert = `/etc/letsencrypt/live/${certSlug}/fullchain.pem`;
  const liveKey = `/etc/letsencrypt/live/${certSlug}/privkey.pem`;

  if (!fs.existsSync(liveCert) || !fs.existsSync(liveKey)) {
    return { synced: false, certPath, keyPath };
  }

  try {
    fs.mkdirSync(certDir, { recursive: true });
    for (const target of [certPath, keyPath]) {
      try {
        const st = fs.lstatSync(target);
        if (st.isSymbolicLink() || st.isFile()) fs.unlinkSync(target);
      } catch {
        // target does not exist yet
      }
    }
    try {
      fs.symlinkSync(liveCert, certPath);
      fs.symlinkSync(liveKey, keyPath);
    } catch {
      fs.copyFileSync(liveCert, certPath);
      fs.copyFileSync(liveKey, keyPath);
      fs.chmodSync(keyPath, 0o600);
      fs.chmodSync(certPath, 0o644);
    }
    return { synced: true, certPath, keyPath };
  } catch {
    return { synced: false, certPath, keyPath };
  }
}

export async function provisionSslCertificateOnOs(
  domain: string,
  keyType = 'ECDSA P-256',
  aliases: string[] = [],
  options?: SslProvisionOptions,
): Promise<SslProvisionResult> {
  const certSlug = domain
    .trim()
    .toLowerCase()
    .replace(/^\*\./, '')
    .replace(/[^a-zA-Z0-9._-]/g, '');

  const now = new Date();
  const validFrom = now.toISOString().slice(0, 10);
  const validUntil = new Date(now.getTime() + 90 * 24 * 3600 * 1000).toISOString().slice(0, 10);
  const certDir = resolveSslCertDir(certSlug || 'localhost');
  const certPath = path.join(certDir, 'fullchain.pem');
  const keyPath = path.join(certDir, 'privkey.key');

  if (!certSlug || !certPath.startsWith(`${certDir}${path.sep}`)) {
    return {
      syncedToOs: false,
      certPath: `/etc/nginx/ssl/${certSlug}/fullchain.pem`,
      keyPath: `/etc/nginx/ssl/${certSlug}/privkey.key`,
      issuer: "Let's Encrypt E6",
      keyType,
      validFrom,
      validUntil,
      daysRemaining: 90,
      note: 'Invalid domain identifier for SSL certificate.',
    };
  }

  const isLocalOrWildcard =
    domain.trim().startsWith('*.') ||
    certSlug === 'localhost' ||
    certSlug.endsWith('.local') ||
    certSlug.endsWith('.test') ||
    certSlug.endsWith('.internal');

  const rsaBits = keyType.includes('4096') ? '4096' : '2048';
  const cleanDomainList = Array.from(
    new Set(
      [certSlug, ...aliases]
        .map((d) => d.trim().toLowerCase().replace(/^\*\./, ''))
        .filter((d) => /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(d) && !d.endsWith('.local')),
    ),
  );
  const domainArgs = cleanDomainList.flatMap((d) => ['-d', d]);

  const certbotBin = await findBinary('certbot');
  let certbotFailureNote = '';
  if (certbotBin && !isLocalOrWildcard && domainArgs.length > 0) {
    const keyArgs = keyType.includes('RSA')
      ? ['--key-type', 'rsa', '--rsa-key-size', rsaBits]
      : ['--key-type', 'ecdsa', '--elliptic-curve', 'secp256r1'];

    const baseCertbotArgs = [
      'certonly',
      '--non-interactive',
      '--agree-tos',
      '--register-unsafely-without-email',
      '--cert-name',
      certSlug,
      ...domainArgs,
      ...keyArgs,
    ];

    const attempts: string[][] = [['--nginx', ...baseCertbotArgs]];
    const cleanWebroot = options?.webroot?.trim();
    if (cleanWebroot && cleanWebroot.startsWith('/') && fs.existsSync(cleanWebroot)) {
      attempts.push(['--webroot', '-w', cleanWebroot, ...baseCertbotArgs]);
    } else {
      attempts.push(['--standalone', ...baseCertbotArgs]);
    }

    for (const args of attempts) {
      const certbotRes = await runSafeCommand('certbot', args, { timeout: 60_000 });
      const liveSynced = syncCertbotLiveFilesToNginxSsl(certSlug);
      if (certbotRes.success && liveSynced.synced) {
        const meta = await readCertificateMetadataOnOs(liveSynced.certPath);
        return {
          syncedToOs: true,
          certPath: liveSynced.certPath,
          keyPath: liveSynced.keyPath,
          issuer: meta?.issuer || "Let's Encrypt E6",
          keyType,
          validFrom: meta?.validFrom || validFrom,
          validUntil: meta?.validUntil || validUntil,
          daysRemaining: meta?.daysRemaining ?? 90,
          note: `Issued ACME certificate via certbot (${liveSynced.certPath})`,
        };
      }
      if (certbotRes.stderr) {
        certbotFailureNote = certbotRes.stderr.split(/\r?\n/)[0]?.slice(0, 140) || '';
      }
    }
  }

  const opensslBin = await findBinary('openssl');
  if (opensslBin) {
    const sanEntries = Array.from(
      new Set(
        [certSlug, `*.${certSlug}`, ...aliases]
          .map((d) => d.trim().toLowerCase().replace(/[^a-z0-9.*_-]/g, ''))
          .filter(Boolean)
          .map((d) => `DNS:${d}`),
      ),
    );
    const sanExt = `subjectAltName=${sanEntries.join(',')}`;

    let ok = false;
    if (keyType.includes('RSA')) {
      const rsaRes = await runSafeCommand('openssl', [
        'req',
        '-x509',
        '-nodes',
        '-newkey',
        `rsa:${rsaBits}`,
        '-keyout',
        keyPath,
        '-out',
        certPath,
        '-days',
        '90',
        '-subj',
        `/CN=${certSlug}`,
        '-addext',
        sanExt,
      ]);
      ok = rsaRes.success;
    } else {
      const keyRes = await runSafeCommand('openssl', [
        'ecparam',
        '-name',
        'prime256v1',
        '-genkey',
        '-noout',
        '-out',
        keyPath,
      ]);
      if (keyRes.success) {
        const certRes = await runSafeCommand('openssl', [
          'req',
          '-new',
          '-x509',
          '-key',
          keyPath,
          '-out',
          certPath,
          '-days',
          '90',
          '-subj',
          `/CN=${certSlug}`,
          '-addext',
          sanExt,
        ]);
        ok = certRes.success;
      }
    }

    if (ok && fs.existsSync(certPath) && fs.existsSync(keyPath)) {
      try {
        fs.chmodSync(keyPath, 0o600);
        fs.chmodSync(certPath, 0o644);
      } catch {
        // ignore chmod restrictions if filesystem does not support POSIX modes
      }
      const meta = await readCertificateMetadataOnOs(certPath);
      const fallbackReason = certbotFailureNote ? ` (certbot fallback: ${certbotFailureNote})` : '';
      return {
        syncedToOs: true,
        certPath,
        keyPath,
        issuer: 'NEXUS Local CA (OpenSSL)',
        keyType,
        validFrom: meta?.validFrom || validFrom,
        validUntil: meta?.validUntil || validUntil,
        daysRemaining: meta?.daysRemaining ?? 90,
        note: `Generated X.509 SSL certificate at ${certPath}${fallbackReason}`,
      };
    }
  }

  return {
    syncedToOs: false,
    certPath,
    keyPath,
    issuer: "Let's Encrypt E6",
    keyType,
    validFrom,
    validUntil,
    daysRemaining: 90,
    note: 'OpenSSL/Certbot unavailable; saved SSL metadata in panel DB.',
  };
}

export async function removeSslCertificateOnOs(domain: string): Promise<boolean> {
  const certSlug = domain
    .trim()
    .toLowerCase()
    .replace(/^\*\./, '')
    .replace(/[^a-zA-Z0-9._-]/g, '');
  if (!certSlug) return false;

  const certbotBin = await findBinary('certbot');
  if (certbotBin) {
    await runSafeCommand('certbot', ['delete', '--cert-name', certSlug, '--non-interactive']);
  }

  let removed = false;
  for (const base of ['/etc/letsencrypt/live', '/etc/nginx/ssl', path.resolve(process.cwd(), 'db', 'ssl')]) {
    const targetDir = path.resolve(base, certSlug);
    if (targetDir.startsWith(`${base}${path.sep}`) && fs.existsSync(targetDir)) {
      try {
        await vpsShell.remove(targetDir, { recursive: true, force: true });
        removed = true;
      } catch {
        // ignore non-writable cleanup
      }
    }
  }
  return removed;
}

export function resolvePhpFpmSocketPath(phpVersion: string): string {
  const cleanVer = /^\d+\.\d+$/.test(phpVersion.trim()) ? phpVersion.trim() : '8.4';
  const candidates = [
    `/run/php/php${cleanVer}-fpm.sock`,
    `/var/run/php/php${cleanVer}-fpm.sock`,
  ];
  for (const sock of candidates) {
    if (fs.existsSync(sock)) return sock;
  }
  return candidates[0];
}

export async function syncNginxVhostOnOs(
  domain: string,
  vhostConfig: string,
  enabled: boolean,
): Promise<{ syncedToOs: boolean; confPath?: string; enabledPath?: string; note: string }> {
  const cleanDomain = domain.replace(/^\*\./, '_wildcard_.').replace(/[^a-zA-Z0-9._-]/g, '');
  if (!cleanDomain) {
    return { syncedToOs: false, note: 'Skipped Nginx vhost sync: invalid domain identifier.' };
  }

  const availDir = '/etc/nginx/sites-available';
  const enabledDir = '/etc/nginx/sites-enabled';
  const confName = cleanDomain;
  const availPath = path.resolve(availDir, confName);
  const enabledPath = path.resolve(enabledDir, confName);
  const legacyAvailPath = path.resolve(availDir, `${cleanDomain}.conf`);
  const legacyEnabledPath = path.resolve(enabledDir, `${cleanDomain}.conf`);

  if (
    !availPath.startsWith(`${availDir}${path.sep}`) ||
    !enabledPath.startsWith(`${enabledDir}${path.sep}`)
  ) {
    return { syncedToOs: false, note: 'Rejected unsafe Nginx config path.' };
  }

  try {
    if (!fs.existsSync('/etc/nginx')) {
      return { syncedToOs: false, note: '/etc/nginx directory not present; saved vhost in panel DB.' };
    }
    try {
      await vpsShell.mkdir('/var/log/nginx', { recursive: true });
    } catch {
      // ignore if /var/log/nginx cannot be created
    }
    await vpsShell.mkdir(availDir, { recursive: true });
    await vpsShell.mkdir(enabledDir, { recursive: true });
    await vpsShell.writeFile(availPath, vhostConfig);

    for (const stalePath of [legacyEnabledPath, legacyAvailPath]) {
      if (stalePath.startsWith('/etc/nginx/') && fs.existsSync(stalePath)) {
        try {
          await vpsShell.remove(stalePath, { force: true });
        } catch {
          // ignore stale cleanup failure
        }
      }
    }

    if (enabled) {
      try {
        const existing = fs.lstatSync(enabledPath);
        if (existing.isSymbolicLink() || existing.isFile()) {
          fs.unlinkSync(enabledPath);
        }
      } catch {
        // does not exist yet
      }
      fs.symlinkSync(availPath, enabledPath);
    } else if (fs.existsSync(enabledPath)) {
      fs.unlinkSync(enabledPath);
    }

    const testRes = await runSafeCommand('nginx', ['-t']);
    if (testRes.available && !testRes.success) {
      return {
        syncedToOs: true,
        confPath: availPath,
        enabledPath,
        note: `Wrote ${availPath}, nginx -t warning: ${testRes.stderr || testRes.stdout}`,
      };
    }

    if (isSystemdAvailable()) {
      await runSafeCommand('systemctl', ['reload', 'nginx']);
    } else {
      await runSafeCommand('nginx', ['-s', 'reload']);
    }

    return {
      syncedToOs: true,
      confPath: availPath,
      enabledPath,
      note: `Synced ${availPath} (${enabled ? 'enabled' : 'disabled'}) and reloaded Nginx.`,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { syncedToOs: false, note: `OS Nginx write skipped (${message}); saved in panel DB.` };
  }
}

export async function removeNginxVhostOnOs(domain: string): Promise<{ removedFromOs: boolean; note: string }> {
  const cleanDomain = domain.replace(/^\*\./, '_wildcard_.').replace(/[^a-zA-Z0-9._-]/g, '');
  if (!cleanDomain) return { removedFromOs: false, note: 'Invalid domain identifier.' };

  const availDir = '/etc/nginx/sites-available';
  const enabledDir = '/etc/nginx/sites-enabled';
  const candidates = [cleanDomain, `${cleanDomain}.conf`];
  const pathsToRemove = candidates.flatMap((name) => [
    path.resolve(enabledDir, name),
    path.resolve(availDir, name),
  ]);

  if (
    pathsToRemove.some(
      (p) => !p.startsWith(`${availDir}${path.sep}`) && !p.startsWith(`${enabledDir}${path.sep}`),
    )
  ) {
    return { removedFromOs: false, note: 'Invalid Nginx path.' };
  }

  try {
    let touched = false;
    for (const targetPath of pathsToRemove) {
      try {
        const stat = fs.lstatSync(targetPath);
        if (stat.isSymbolicLink() || stat.isFile()) {
          await vpsShell.remove(targetPath, { force: true });
          touched = true;
        }
      } catch {
        // target does not exist
      }
    }
    if (touched) {
      if (isSystemdAvailable()) {
        await runSafeCommand('systemctl', ['reload', 'nginx']);
      } else {
        await runSafeCommand('nginx', ['-s', 'reload']);
      }
    }
    return { removedFromOs: touched, note: touched ? `Removed ${cleanDomain} from Nginx.` : 'No OS vhost file found.' };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { removedFromOs: false, note: `OS Nginx cleanup skipped (${message}).` };
  }
}

const NEXUS_CROND_FILE = '/etc/cron.d/nexus-panel';
const CRON_D_DIR = '/etc/cron.d';
const CRON_SPOOL_DIRS = ['/var/spool/cron/crontabs', '/var/spool/cron'];
const PERIODIC_CRON_DIRS: Array<{
  dir: string;
  expression: string;
  humanSchedule: string;
}> = [
  { dir: '/etc/cron.hourly', expression: '0 * * * *', humanSchedule: 'Hourly (cron.hourly)' },
  { dir: '/etc/cron.daily', expression: '0 0 * * *', humanSchedule: 'Daily (cron.daily)' },
  { dir: '/etc/cron.weekly', expression: '0 0 * * 0', humanSchedule: 'Weekly (cron.weekly)' },
  { dir: '/etc/cron.monthly', expression: '0 0 1 * *', humanSchedule: 'Monthly (cron.monthly)' },
];

const CRON_MACRO_MAP: Record<string, string> = {
  '@yearly': '0 0 1 1 *',
  '@annually': '0 0 1 1 *',
  '@monthly': '0 0 1 * *',
  '@weekly': '0 0 * * 0',
  '@daily': '0 0 * * *',
  '@midnight': '0 0 * * *',
  '@hourly': '0 * * * *',
};

export function normalizeCronMacro(expr: string): string {
  const trimmed = expr.trim().replace(/\s+/g, ' ');
  const lower = trimmed.toLowerCase();
  return CRON_MACRO_MAP[lower] ?? trimmed;
}

function matchCronFieldToken(token: string, value: number, minVal: number, maxVal: number, allowSevenZero = false): boolean {
  const parts = token.split(',');
  for (const rawPart of parts) {
    const part = rawPart.trim();
    if (!part) continue;
    const [rangePart, stepPart] = part.split('/');
    const step = stepPart ? Number(stepPart) : 1;
    if (!Number.isInteger(step) || step <= 0) continue;

    if (rangePart === '*') {
      if ((value - minVal) % step === 0) return true;
      continue;
    }

    if (rangePart.includes('-')) {
      const [startStr, endStr] = rangePart.split('-');
      let start = Number(startStr);
      let end = Number(endStr);
      if (!Number.isInteger(start) || !Number.isInteger(end)) continue;
      if (allowSevenZero && start === 7) start = 0;
      if (allowSevenZero && end === 7) end = 0;
      if (start <= end && value >= start && value <= end && (value - start) % step === 0) {
        return true;
      }
      continue;
    }

    let exact = Number(rangePart);
    if (!Number.isInteger(exact)) continue;
    if (allowSevenZero && exact === 7) exact = 0;
    if (exact >= minVal && exact <= maxVal && value === exact) {
      return true;
    }
  }
  return false;
}

export function computeNextCronRunIso(expr: string, fromDate = new Date()): string {
  const normalized = normalizeCronMacro(expr);
  if (normalized.toLowerCase() === '@reboot') {
    return 'On next boot';
  }
  const fields = normalized.split(' ');
  if (fields.length !== 5) {
    return new Date(fromDate.getTime() + 60_000).toISOString();
  }

  const [minF, hourF, domF, monF, dowF] = fields;
  const cursor = new Date(fromDate.getTime());
  cursor.setUTCSeconds(0, 0);
  cursor.setUTCMinutes(cursor.getUTCMinutes() + 1);

  const maxIterations = 60 * 24 * 31;
  for (let i = 0; i < maxIterations; i++) {
    const minute = cursor.getUTCMinutes();
    const hour = cursor.getUTCHours();
    const dom = cursor.getUTCDate();
    const month = cursor.getUTCMonth() + 1;
    const dow = cursor.getUTCDay();

    if (
      matchCronFieldToken(minF, minute, 0, 59) &&
      matchCronFieldToken(hourF, hour, 0, 23) &&
      matchCronFieldToken(domF, dom, 1, 31) &&
      matchCronFieldToken(monF, month, 1, 12) &&
      matchCronFieldToken(dowF, dow, 0, 6, true)
    ) {
      return cursor.toISOString();
    }
    cursor.setUTCMinutes(cursor.getUTCMinutes() + 1);
  }

  return new Date(fromDate.getTime() + 86_400_000).toISOString();
}

function describeCronSchedule(expr: string): string {
  const trimmed = expr.trim().replace(/\s+/g, ' ');
  if (trimmed.toLowerCase() === '@reboot') return 'At system startup (@reboot)';
  const expanded = normalizeCronMacro(trimmed);
  const parsed = parseCronExpression(expanded);
  return parsed.valid && parsed.description ? parsed.description : `Schedule (${trimmed})`;
}

interface ParsedNexusMeta {
  id?: string;
  name?: string;
  state?: 'active' | 'paused';
}

function parseNexusCronMetaLine(line: string): ParsedNexusMeta | null {
  const m = /^#\s*nexus-id:\s*([^|]+)\|\s*nexus-name:\s*([^|]+)(?:\|\s*nexus-state:\s*(active|paused))?/i.exec(
    line.trim(),
  );
  if (!m) return null;
  return {
    id: m[1].trim(),
    name: m[2].trim(),
    state: m[3]?.toLowerCase() === 'paused' ? 'paused' : 'active',
  };
}

function deriveCronJobName(command: string, fallbackComment?: string): string {
  if (fallbackComment && fallbackComment.trim()) {
    return fallbackComment.trim().slice(0, 80);
  }
  const normalized = command.trim();
  // If prefixed with a shell guard like `test -e /run/systemd/system || <real_cmd>`, extract <real_cmd>.
  const afterOr = /\|\|\s*(.+)$/.exec(normalized)?.[1] ?? /&&\s*(.+)$/.exec(normalized)?.[1] ?? normalized;
  const cleanTokens = afterOr
    .trim()
    .split(/\s+/)
    .filter(
      (t) =>
        Boolean(t) &&
        !/^[A-Za-z_][A-Za-z0-9_]*=/.test(t) &&
        !['test', '[', ']', '||', '&&', ';'].includes(t),
    );
  const firstBin = cleanTokens[0] ? path.posix.basename(cleanTokens[0]) : 'cron-task';
  const secondArg = cleanTokens[1] && !cleanTokens[1].startsWith('-') ? path.posix.basename(cleanTokens[1]) : '';
  return secondArg && secondArg.length <= 24 ? `${firstBin} ${secondArg}` : firstBin;
}

export function parseSystemCronFileContent(
  content: string,
  options: {
    source: string;
    hasUserField: boolean;
    defaultUser?: string;
    readOnly: boolean;
    nexusManaged?: boolean;
  },
): CronJob[] {
  const jobs: CronJob[] = [];
  const lines = content.split(/\r?\n/);

  let pendingMeta: ParsedNexusMeta | null = null;
  let pendingComment = '';

  for (let idx = 0; idx < lines.length; idx++) {
    const rawLine = lines[idx].trim();
    if (!rawLine) {
      pendingComment = '';
      pendingMeta = null;
      continue;
    }

    const meta = parseNexusCronMetaLine(rawLine);
    if (meta) {
      pendingMeta = meta;
      continue;
    }

    let isPausedNexusLine = false;
    let effectiveLine = rawLine;

    if (rawLine.startsWith('#')) {
      const pausedMatch = /^#\s*\[NEXUS_PAUSED\]\s+(.+)$/i.exec(rawLine);
      if (pausedMatch) {
        isPausedNexusLine = true;
        effectiveLine = pausedMatch[1].trim();
      } else {
        const cleanComment = rawLine.replace(/^#+\s*/, '').trim();
        if (
          cleanComment &&
          !/^(BEGIN|END)\s+NEXUS/i.test(cleanComment) &&
          !/^Managed by NEXUS/i.test(cleanComment) &&
          !/^\/\S+/.test(cleanComment)
        ) {
          pendingComment = cleanComment;
        }
        continue;
      }
    }

    // Skip environment variable declarations like SHELL=/bin/sh, PATH=..., MAILTO=...
    if (/^[A-Za-z_][A-Za-z0-9_]*\s*=/.test(effectiveLine)) {
      pendingComment = '';
      pendingMeta = null;
      continue;
    }

    let expression = '';
    let remainder = '';

    if (effectiveLine.startsWith('@')) {
      const m = /^(@(?:yearly|annually|monthly|weekly|daily|midnight|hourly|reboot))\s+(.+)$/i.exec(
        effectiveLine,
      );
      if (!m) {
        pendingComment = '';
        pendingMeta = null;
        continue;
      }
      expression = m[1].toLowerCase();
      remainder = m[2].trim();
    } else {
      const m = /^(\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+(.+)$/.exec(effectiveLine);
      if (!m) {
        pendingComment = '';
        pendingMeta = null;
        continue;
      }
      expression = m[1].replace(/\s+/g, ' ');
      remainder = m[2].trim();
    }

    let user = options.defaultUser || 'root';
    let command = remainder;

    if (options.hasUserField) {
      const userMatch = /^([a-z_][a-z0-9_.-]{0,31})\s+(.+)$/i.exec(remainder);
      if (!userMatch) {
        pendingComment = '';
        pendingMeta = null;
        continue;
      }
      user = userMatch[1];
      command = userMatch[2].trim();
    }

    if (!command) {
      pendingComment = '';
      pendingMeta = null;
      continue;
    }

    const enabled = !(isPausedNexusLine || pendingMeta?.state === 'paused');
    const stableId = pendingMeta?.id
      ? `nexus:${pendingMeta.id}`
      : `os:${Buffer.from(`${options.source}:${idx + 1}`).toString('base64url')}`;

    const jobName = pendingMeta?.name || deriveCronJobName(command, pendingComment);

    jobs.push({
      id: stableId,
      name: jobName,
      expression,
      humanSchedule: describeCronSchedule(expression),
      command,
      user,
      enabled,
      lastRunAt: enabled ? 'OS Scheduled' : 'Paused',
      lastExitCode: 0,
      nextRunAt: enabled ? computeNextCronRunIso(expression) : 'Paused',
      source: options.source,
      readOnly: options.readOnly,
      custom: Boolean(options.nexusManaged || pendingMeta?.id),
    });

    pendingComment = '';
    pendingMeta = null;
  }

  return jobs;
}

export function parsePeriodicCronDirEntries(
  dirPath: string,
  expression: string,
  humanSchedule: string,
  entries: string[],
): CronJob[] {
  const jobs: CronJob[] = [];
  for (const entry of entries) {
    if (!entry || entry.startsWith('.') || entry.includes('.dpkg-')) continue;
    const fullPath = path.posix.join(dirPath, entry);
    jobs.push({
      id: `periodic:${Buffer.from(fullPath).toString('base64url')}`,
      name: `${entry} (${path.posix.basename(dirPath)})`,
      expression,
      humanSchedule,
      command: fullPath,
      user: 'root',
      enabled: true,
      lastRunAt: 'System Periodic',
      lastExitCode: 0,
      nextRunAt: computeNextCronRunIso(expression),
      source: fullPath,
      readOnly: true,
      custom: false,
    });
  }
  return jobs;
}

export interface ValidatedCronSpec {
  name: string;
  expression: string;
  humanSchedule: string;
  command: string;
  user: string;
}

export function validateNewCronInput(payload: {
  name?: string;
  expression?: string;
  command?: string;
  user?: string;
}): { valid: boolean; spec?: ValidatedCronSpec; error?: string } {
  const rawName = (payload.name ?? '').replace(/[\r\n\0|]+/g, ' ').trim();
  if (!rawName || rawName.length > 80) {
    return { valid: false, error: 'Cron job name must be 1–80 characters.' };
  }

  const rawExpr = (payload.expression ?? '').trim().replace(/\s+/g, ' ');
  const normalizedExpr = normalizeCronMacro(rawExpr);
  const parsed = parseCronExpression(normalizedExpr);
  if (!parsed.valid) {
    return { valid: false, error: parsed.error || 'Invalid 5-field cron expression.' };
  }

  const rawCmd = (payload.command ?? '').trim();
  if (!rawCmd || rawCmd.length > 500 || /[\r\n\0]/.test(rawCmd)) {
    return {
      valid: false,
      error: 'Cron command must be a valid single-line command (max 500 characters).',
    };
  }

  const rawUser = (payload.user ?? '').trim() || 'root';
  if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(rawUser)) {
    return { valid: false, error: 'Invalid Linux username for cron execution.' };
  }

  return {
    valid: true,
    spec: {
      name: rawName,
      expression: normalizedExpr,
      humanSchedule: describeCronSchedule(normalizedExpr),
      command: rawCmd,
      user: rawUser,
    },
  };
}

export function serializeNexusCronFile(entries: CronJob[]): string {
  const lines: string[] = [
    '# Managed by NEXUS Panel - OS Cron Scheduler (/etc/cron.d/nexus-panel)',
    'SHELL=/bin/sh',
    'PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin',
    '',
  ];

  for (const job of entries) {
    const metaId = job.id.startsWith('nexus:') ? job.id.slice('nexus:'.length) : job.id;
    const cleanName = job.name.replace(/[\r\n|]+/g, ' ').trim();
    const state = job.enabled ? 'active' : 'paused';
    lines.push(`# nexus-id: ${metaId} | nexus-name: ${cleanName} | nexus-state: ${state}`);
    const cronLine = `${job.expression} ${job.user} ${job.command}`;
    lines.push(job.enabled ? cronLine : `# [NEXUS_PAUSED] ${cronLine}`);
    lines.push('');
  }

  return lines.join('\n');
}

function writeNexusCrondFile(entries: CronJob[]): void {
  const resolved = path.posix.resolve(CRON_D_DIR, 'nexus-panel');
  if (resolved !== NEXUS_CROND_FILE) {
    throw new Error('Unsafe cron.d target path rejected.');
  }

  if (entries.length === 0) {
    if (fs.existsSync(NEXUS_CROND_FILE)) {
      fs.unlinkSync(NEXUS_CROND_FILE);
    }
    return;
  }

  fs.mkdirSync(CRON_D_DIR, { recursive: true });
  fs.writeFileSync(NEXUS_CROND_FILE, serializeNexusCronFile(entries), {
    encoding: 'utf-8',
    mode: 0o644,
  });
  try {
    fs.chmodSync(NEXUS_CROND_FILE, 0o644);
  } catch {
    // ignore chmod failure on virtual filesystems
  }
}

function readNexusManagedCronJobs(): CronJob[] {
  if (!fs.existsSync(NEXUS_CROND_FILE)) return [];
  try {
    const content = fs.readFileSync(NEXUS_CROND_FILE, 'utf-8');
    return parseSystemCronFileContent(content, {
      source: NEXUS_CROND_FILE,
      hasUserField: true,
      readOnly: false,
      nexusManaged: true,
    });
  } catch {
    return [];
  }
}

export async function readLiveCronJobsOnOs(): Promise<{
  cronJobs: CronJob[];
  cronDaemonInstalled: boolean;
  cronDaemonRunning: boolean;
}> {
  const [cronBin, crondBin, crontabBin, psRes] = await Promise.all([
    findBinary('cron'),
    findBinary('crond'),
    findBinary('crontab'),
    runSafeCommand('ps', ['-eo', 'comm=']),
  ]);

  const cronDaemonInstalled = Boolean(cronBin || crondBin || crontabBin);
  const runningComms = psRes.success
    ? new Set(psRes.stdout.split(/\r?\n/).map((l) => l.trim().toLowerCase()).filter(Boolean))
    : new Set<string>();
  const cronDaemonRunning = runningComms.has('cron') || runningComms.has('crond');

  const collected: CronJob[] = [];

  // 1. /etc/cron.d/* (including /etc/cron.d/nexus-panel and distro drop-ins like e2scrub_all)
  try {
    if (fs.existsSync(CRON_D_DIR)) {
      const files = fs.readdirSync(CRON_D_DIR).sort();
      for (const file of files) {
        if (!file || file.startsWith('.') || file.includes('.dpkg-')) continue;
        const fullPath = path.posix.join(CRON_D_DIR, file);
        try {
          const st = fs.statSync(fullPath);
          if (!st.isFile()) continue;
          const content = fs.readFileSync(fullPath, 'utf-8');
          const isNexusFile = file === 'nexus-panel';
          collected.push(
            ...parseSystemCronFileContent(content, {
              source: fullPath,
              hasUserField: true,
              readOnly: !isNexusFile,
              nexusManaged: isNexusFile,
            }),
          );
        } catch {
          // ignore unreadable drop-in file
        }
      }
    }
  } catch {
    // ignore /etc/cron.d error
  }

  // 2. /etc/crontab
  try {
    if (fs.existsSync('/etc/crontab')) {
      const content = fs.readFileSync('/etc/crontab', 'utf-8');
      collected.push(
        ...parseSystemCronFileContent(content, {
          source: '/etc/crontab',
          hasUserField: true,
          readOnly: true,
          nexusManaged: false,
        }),
      );
    }
  } catch {
    // ignore /etc/crontab read error
  }

  // 3. User spool crontabs (/var/spool/cron/crontabs/<user> and /var/spool/cron/<user>)
  const seenSpoolUsers = new Set<string>();
  for (const spoolDir of CRON_SPOOL_DIRS) {
    try {
      if (!fs.existsSync(spoolDir)) continue;
      for (const userEntry of fs.readdirSync(spoolDir).sort()) {
        if (!userEntry || userEntry.startsWith('.')) continue;
        const fullPath = path.posix.join(spoolDir, userEntry);
        try {
          const st = fs.statSync(fullPath);
          if (!st.isFile()) continue;
          const content = fs.readFileSync(fullPath, 'utf-8');
          seenSpoolUsers.add(userEntry);
          collected.push(
            ...parseSystemCronFileContent(content, {
              source: fullPath,
              hasUserField: false,
              defaultUser: userEntry,
              readOnly: true,
              nexusManaged: false,
            }),
          );
        } catch {
          // ignore unreadable spool entry
        }
      }
    } catch {
      // ignore spool dir error
    }
  }

  // Fallback via `crontab -l` for current user if crontab CLI is installed and spool wasn't readable directly
  if (crontabBin) {
    const whoamiRes = await runSafeCommand('id', ['-un']);
    const currentUser = whoamiRes.success ? whoamiRes.stdout.trim() || 'root' : 'root';
    if (!seenSpoolUsers.has(currentUser)) {
      const listRes = await runSafeCommand('crontab', ['-l']);
      if (listRes.success && listRes.stdout.trim()) {
        collected.push(
          ...parseSystemCronFileContent(listRes.stdout, {
            source: `crontab:${currentUser}`,
            hasUserField: false,
            defaultUser: currentUser,
            readOnly: true,
            nexusManaged: false,
          }),
        );
      }
    }
  }

  // 4. Periodic OS cron directories (/etc/cron.hourly, daily, weekly, monthly)
  for (const p of PERIODIC_CRON_DIRS) {
    try {
      if (!fs.existsSync(p.dir)) continue;
      const entries = fs
        .readdirSync(p.dir)
        .filter((entry) => {
          try {
            const full = path.posix.join(p.dir, entry);
            return fs.statSync(full).isFile();
          } catch {
            return false;
          }
        })
        .sort();
      collected.push(...parsePeriodicCronDirEntries(p.dir, p.expression, p.humanSchedule, entries));
    } catch {
      // ignore periodic dir read error
    }
  }

  collected.sort((a, b) => {
    if (Boolean(a.custom) !== Boolean(b.custom)) return a.custom ? -1 : 1;
    if (a.enabled !== b.enabled) return a.enabled ? -1 : 1;
    return a.name.localeCompare(b.name);
  });

  return {
    cronJobs: collected,
    cronDaemonInstalled,
    cronDaemonRunning,
  };
}

export async function createCronJobOnOs(payload: {
  name?: string;
  expression?: string;
  command?: string;
  user?: string;
}): Promise<{ ok: boolean; cronJob?: CronJob; note: string; error?: string }> {
  const validation = validateNewCronInput(payload);
  if (!validation.valid || !validation.spec) {
    return { ok: false, note: '', error: validation.error || 'Invalid cron job specification.' };
  }
  const spec = validation.spec;

  if (!systemUserExists(spec.user)) {
    return {
      ok: false,
      note: '',
      error: `Linux user "${spec.user}" does not exist in /etc/passwd.`,
    };
  }

  const existing = readNexusManagedCronJobs();
  const rawId = `cron_${crypto.randomBytes(4).toString('hex')}`;
  const newJob: CronJob = {
    id: `nexus:${rawId}`,
    name: spec.name,
    expression: spec.expression,
    humanSchedule: spec.humanSchedule,
    command: spec.command,
    user: spec.user,
    enabled: true,
    lastRunAt: 'OS Scheduled',
    lastExitCode: 0,
    nextRunAt: computeNextCronRunIso(spec.expression),
    source: NEXUS_CROND_FILE,
    readOnly: false,
    custom: true,
  };

  try {
    writeNexusCrondFile([newJob, ...existing]);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, note: '', error: `Failed to write ${NEXUS_CROND_FILE}: ${msg}` };
  }

  return {
    ok: true,
    cronJob: newJob,
    note: `Registered schedule in ${NEXUS_CROND_FILE} (${spec.expression} ${spec.user})`,
  };
}

export async function toggleCronJobOnOs(id: string): Promise<{
  ok: boolean;
  cronJob?: CronJob;
  note: string;
  error?: string;
  notFound?: boolean;
}> {
  const cleanId = id.trim();
  if (!cleanId) return { ok: false, note: '', error: 'Cron job ID is required.', notFound: true };

  if (cleanId.startsWith('nexus:')) {
    const existing = readNexusManagedCronJobs();
    const idx = existing.findIndex((j) => j.id === cleanId);
    if (idx === -1) {
      return { ok: false, note: '', error: 'Cron job not found.', notFound: true };
    }
    const target = existing[idx];
    const nextEnabled = !target.enabled;
    const updated: CronJob = {
      ...target,
      enabled: nextEnabled,
      lastRunAt: nextEnabled ? 'OS Scheduled' : 'Paused',
      nextRunAt: nextEnabled ? computeNextCronRunIso(target.expression) : 'Paused',
    };
    const nextList = [...existing];
    nextList[idx] = updated;
    writeNexusCrondFile(nextList);
    return {
      ok: true,
      cronJob: updated,
      note: `${nextEnabled ? 'Enabled' : 'Paused'} schedule in ${NEXUS_CROND_FILE}`,
    };
  }

  const live = await readLiveCronJobsOnOs();
  const systemMatch = live.cronJobs.find((j) => j.id === cleanId);
  if (!systemMatch) {
    return { ok: false, note: '', error: 'Cron job not found.', notFound: true };
  }
  return {
    ok: false,
    note: '',
    error: `OS-managed cron entry (${systemMatch.source || 'system'}) is read-only from the panel.`,
  };
}

export async function deleteCronJobOnOs(id: string): Promise<{
  ok: boolean;
  removed?: CronJob;
  note: string;
  error?: string;
  notFound?: boolean;
}> {
  const cleanId = id.trim();
  if (!cleanId) return { ok: false, note: '', error: 'Cron job ID is required.', notFound: true };

  if (cleanId.startsWith('nexus:')) {
    const existing = readNexusManagedCronJobs();
    const idx = existing.findIndex((j) => j.id === cleanId);
    if (idx === -1) {
      return { ok: false, note: '', error: 'Cron job not found.', notFound: true };
    }
    const removed = existing[idx];
    const remaining = existing.filter((j) => j.id !== cleanId);
    writeNexusCrondFile(remaining);
    return {
      ok: true,
      removed,
      note: `Removed schedule from ${NEXUS_CROND_FILE}`,
    };
  }

  const live = await readLiveCronJobsOnOs();
  const systemMatch = live.cronJobs.find((j) => j.id === cleanId);
  if (!systemMatch) {
    return { ok: false, note: '', error: 'Cron job not found.', notFound: true };
  }
  return {
    ok: false,
    note: '',
    error: `OS-managed cron entry (${systemMatch.source || 'system'}) cannot be deleted from NEXUS.`,
  };
}

export function resolveBackupStorageDir(): string {
  const systemDir = '/var/backups/nexus';
  try {
    fs.mkdirSync(systemDir, { recursive: true });
    fs.accessSync(systemDir, fs.constants.W_OK);
    return systemDir;
  } catch {
    const localDir = path.resolve(process.cwd(), 'db', 'backups');
    fs.mkdirSync(localDir, { recursive: true });
    return localDir;
  }
}

export async function createBackupArchiveOnDisk(
  archiveName: string,
  backupType: string,
): Promise<{ filePath: string; sizeGb: number; sha256: string; usedTarCli: boolean }> {
  const backupDir = resolveBackupStorageDir();
  const safeName = path.basename(archiveName).replace(/[^a-zA-Z0-9._-]/g, '_');
  const destPath = path.resolve(backupDir, safeName);
  if (!destPath.startsWith(`${backupDir}${path.sep}`)) {
    throw new Error('Invalid backup archive path.');
  }

  const sourceTargets: string[] = [];
  if (backupType === 'Website' || backupType === 'Full Server') {
    if (fs.existsSync('/www/wwwroot')) sourceTargets.push('/www/wwwroot');
  }
  if (backupType === 'Configuration' || backupType === 'Full Server') {
    if (fs.existsSync('/etc/nginx')) sourceTargets.push('/etc/nginx');
  }
  if (backupType === 'Database' || backupType === 'Full Server' || sourceTargets.length === 0) {
    const sqlitePath = path.resolve(process.cwd(), 'db', 'nexus-panel.sqlite');
    if (fs.existsSync(sqlitePath)) sourceTargets.push(sqlitePath);
  }

  let usedTarCli = false;
  const tarBin = await findBinary('tar');
  if (tarBin && sourceTargets.length > 0) {
    const res = await runSafeCommand('tar', ['-czf', destPath, ...sourceTargets], { timeout: 60_000 });
    if (res.success && fs.existsSync(destPath)) {
      usedTarCli = true;
    }
  }

  if (!usedTarCli) {
    const relCwd = process.cwd();
    const fallbackEntries = sourceTargets
      .map((t) => path.relative(relCwd, t))
      .filter((r) => r && !r.startsWith('..'));
    const safeTargets =
      fallbackEntries.length > 0
        ? fallbackEntries
        : [fs.existsSync(path.resolve(relCwd, 'db', 'schema.sql')) ? 'db/schema.sql' : 'package.json'];
    await tar.create(
      {
        gzip: true,
        file: destPath,
        cwd: relCwd,
      },
      safeTargets,
    );
  }

  const stat = await vpsShell.stat(destPath);
  const bytes = stat?.size ?? 0;
  const sha256 = crypto.createHash('sha256').update(fs.readFileSync(destPath)).digest('hex');
  const sizeGb = Math.max(0.01, Math.round((bytes / (1024 * 1024 * 1024)) * 1000) / 1000);
  return { filePath: destPath, sizeGb, sha256, usedTarCli };
}

export async function verifyBackupArchiveOnDisk(
  archiveName: string,
): Promise<{ exists: boolean; verified: boolean; entryCount: number; filePath: string }> {
  const backupDir = resolveBackupStorageDir();
  const safeName = path.basename(archiveName).replace(/[^a-zA-Z0-9._-]/g, '_');
  const filePath = path.resolve(backupDir, safeName);
  if (!filePath.startsWith(`${backupDir}${path.sep}`) || !fs.existsSync(filePath)) {
    return { exists: false, verified: false, entryCount: 0, filePath };
  }

  const tarRes = await runSafeCommand('tar', ['-tzf', filePath], { timeout: 30_000 });
  if (tarRes.available && tarRes.success) {
    const count = tarRes.stdout ? tarRes.stdout.split(/\r?\n/).filter(Boolean).length : 0;
    return { exists: true, verified: true, entryCount: count, filePath };
  }

  let entryCount = 0;
  try {
    await tar.list({
      file: filePath,
      onReadEntry: () => {
        entryCount += 1;
      },
    });
    return { exists: true, verified: true, entryCount, filePath };
  } catch {
    return { exists: true, verified: false, entryCount: 0, filePath };
  }
}

export async function deleteBackupArchiveOnDisk(archiveName: string): Promise<boolean> {
  const backupDir = resolveBackupStorageDir();
  const safeName = path.basename(archiveName).replace(/[^a-zA-Z0-9._-]/g, '_');
  const filePath = path.resolve(backupDir, safeName);
  if (!filePath.startsWith(`${backupDir}${path.sep}`) || !fs.existsSync(filePath)) {
    return false;
  }
  await vpsShell.remove(filePath, { force: true });
  return true;
}

export type SupportedDbEngine = 'MySQL' | 'MariaDB' | 'PostgreSQL';

export function normalizeDatabaseEngine(raw?: string): SupportedDbEngine | null {
  const key = (raw ?? '').trim().toLowerCase().replace(/[\s_-]+/g, '');
  if (!key) return null;
  if (key === 'mysql') return 'MySQL';
  if (key === 'mariadb' || key === 'mariadbsql') return 'MariaDB';
  if (key === 'postgresql' || key === 'postgres' || key === 'pgsql') return 'PostgreSQL';
  return null;
}

export function resolveDatabaseDefaults(engine: SupportedDbEngine, rawCharset?: string): {
  engine: SupportedDbEngine;
  version: string;
  port: number;
  charset: string;
  collation: string;
  envConnection: 'mysql' | 'pgsql';
  dsnProtocol: 'mysql' | 'postgresql';
} {
  const cleaned = (rawCharset ?? '').trim();
  if (engine === 'PostgreSQL') {
    const upper = cleaned.toUpperCase();
    const charset =
      upper === 'LATIN1' || upper === 'SQL_ASCII'
        ? upper
        : 'UTF8';
    return {
      engine,
      version: '16.4',
      port: 5432,
      charset,
      collation: 'en_US.UTF-8',
      envConnection: 'pgsql',
      dsnProtocol: 'postgresql',
    };
  }

  const lower = cleaned.toLowerCase();
  const charset =
    lower === 'utf8mb3' || lower === 'utf8' || lower === 'latin1' || lower === 'ascii'
      ? lower
      : 'utf8mb4';
  const collation =
    charset === 'utf8mb4'
      ? 'utf8mb4_unicode_ci'
      : charset === 'utf8' || charset === 'utf8mb3'
        ? `${charset}_unicode_ci`
        : charset === 'latin1'
          ? 'latin1_swedish_ci'
          : 'ascii_general_ci';

  return {
    engine,
    version: engine === 'MariaDB' ? '11.4.3' : '8.0.40',
    port: 3306,
    charset,
    collation,
    envConnection: 'mysql',
    dsnProtocol: 'mysql',
  };
}

function escapeMySqlLiteral(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

function escapePgLiteral(value: string): string {
  return value.replace(/'/g, "''");
}

async function runPsqlCommand(
  database: string,
  sql: string,
): Promise<SafeExecResult> {
  const psqlBin = await findBinary('psql');
  if (!psqlBin) {
    return {
      available: false,
      executed: false,
      success: false,
      code: 127,
      stdout: '',
      stderr: 'Executable "psql" is not installed on this host.',
      binaryPath: null,
    };
  }

  const cleanDb = /^[a-zA-Z][a-zA-Z0-9_]{0,62}$/.test(database) ? database : 'postgres';
  const isRoot = typeof process.getuid === 'function' && process.getuid() === 0;
  if (isRoot) {
    const runuserBin = await findBinary('runuser');
    if (runuserBin) {
      const asPostgres = await runSafeCommand(
        'runuser',
        ['-u', 'postgres', '--', psqlBin, '-v', 'ON_ERROR_STOP=1', '-tA', '-d', cleanDb],
        { input: sql, timeout: 20_000 },
      );
      if (asPostgres.success || !asPostgres.stderr.includes('user postgres does not exist')) {
        return asPostgres;
      }
    }
  }

  return runSafeCommand(
    psqlBin,
    ['-v', 'ON_ERROR_STOP=1', '-tA', '-d', cleanDb],
    { input: sql, timeout: 20_000 },
  );
}

export async function provisionDatabaseOnOs(opts: {
  engine: SupportedDbEngine;
  name: string;
  username?: string;
  password: string;
  charset?: string;
}): Promise<{
  syncedToOs: boolean;
  engine: SupportedDbEngine;
  version: string;
  port: number;
  charset: string;
  note: string;
}> {
  const defaults = resolveDatabaseDefaults(opts.engine, opts.charset);
  const cleanName = opts.name.trim();
  const cleanUser = (opts.username ?? '').trim();

  if (!/^[a-zA-Z][a-zA-Z0-9_]{1,48}$/.test(cleanName)) {
    return { ...defaults, syncedToOs: false, note: 'Invalid database name identifier.' };
  }
  if (cleanUser && !/^[a-zA-Z][a-zA-Z0-9_]{1,32}$/.test(cleanUser)) {
    return { ...defaults, syncedToOs: false, note: 'Invalid database username identifier.' };
  }
  if (!opts.password || opts.password.length < 8 || /[\0\r\n]/.test(opts.password)) {
    return { ...defaults, syncedToOs: false, note: 'Invalid database password.' };
  }

  if (defaults.engine === 'PostgreSQL') {
    const ready = await runSafeCommand('pg_isready', ['-q']);
    if (!ready.available || !ready.success) {
      return {
        ...defaults,
        syncedToOs: false,
        note: 'PostgreSQL daemon unavailable on host; saved configuration in panel DB.',
      };
    }

    const escPass = escapePgLiteral(opts.password);
    if (cleanUser) {
      const roleSql = `DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${cleanUser}') THEN
    CREATE ROLE "${cleanUser}" WITH LOGIN PASSWORD '${escPass}';
  ELSE
    ALTER ROLE "${cleanUser}" WITH LOGIN PASSWORD '${escPass}';
  END IF;
END
$$;\n`;
      const roleRes = await runPsqlCommand('postgres', roleSql);
      if (!roleRes.success) {
        return {
          ...defaults,
          syncedToOs: false,
          note: `PostgreSQL role setup warning (${roleRes.stderr || `code ${roleRes.code}`}); saved in panel DB.`,
        };
      }
    }

    const existsRes = await runPsqlCommand(
      'postgres',
      `SELECT 1 FROM pg_database WHERE datname = '${cleanName}';\n`,
    );
    if (existsRes.success && !existsRes.stdout.includes('1')) {
      const ownerClause = cleanUser ? ` OWNER "${cleanUser}"` : '';
      const createRes = await runPsqlCommand(
        'postgres',
        `CREATE DATABASE "${cleanName}" WITH${ownerClause} ENCODING '${defaults.charset}' TEMPLATE template0;\n`,
      );
      if (!createRes.success) {
        return {
          ...defaults,
          syncedToOs: false,
          note: `PostgreSQL database creation failed (${createRes.stderr || `code ${createRes.code}`}); saved in panel DB.`,
        };
      }
    }

    if (cleanUser) {
      await runPsqlCommand(
        cleanName,
        `GRANT ALL PRIVILEGES ON DATABASE "${cleanName}" TO "${cleanUser}";\nALTER SCHEMA public OWNER TO "${cleanUser}";\nGRANT ALL ON SCHEMA public TO "${cleanUser}";\n`,
      );
    }

    let detectedVersion = defaults.version;
    const verRes = await runPsqlCommand('postgres', 'SHOW server_version;\n');
    if (verRes.success && verRes.stdout) {
      const match = verRes.stdout.match(/\d+\.\d+/);
      if (match) detectedVersion = match[0];
    }

    return {
      ...defaults,
      version: detectedVersion,
      syncedToOs: true,
      note: `Provisioned PostgreSQL database "${cleanName}" (${defaults.charset})${cleanUser ? ` and role "${cleanUser}"` : ''}.`,
    };
  }

  const adminBin =
    defaults.engine === 'MariaDB'
      ? (await findBinary('mariadb-admin')) || (await findBinary('mysqladmin'))
      : (await findBinary('mysqladmin')) || (await findBinary('mariadb-admin'));
  const cliBin =
    defaults.engine === 'MariaDB'
      ? (await findBinary('mariadb')) || (await findBinary('mysql'))
      : (await findBinary('mysql')) || (await findBinary('mariadb'));

  if (!adminBin || !cliBin) {
    return {
      ...defaults,
      syncedToOs: false,
      note: `${defaults.engine} client/daemon unavailable on host; saved configuration in panel DB.`,
    };
  }

  const ping = await runSafeCommand(adminBin, ['ping', '--silent']);
  if (!ping.success) {
    return {
      ...defaults,
      syncedToOs: false,
      note: `${defaults.engine} service is stopped/unreachable; saved configuration in panel DB.`,
    };
  }

  const escPass = escapeMySqlLiteral(opts.password);
  const statements = [
    `CREATE DATABASE IF NOT EXISTS \`${cleanName}\` CHARACTER SET ${defaults.charset} COLLATE ${defaults.collation};`,
  ];
  if (cleanUser) {
    statements.push(
      `CREATE USER IF NOT EXISTS '${cleanUser}'@'127.0.0.1' IDENTIFIED BY '${escPass}';`,
      `CREATE USER IF NOT EXISTS '${cleanUser}'@'localhost' IDENTIFIED BY '${escPass}';`,
      `ALTER USER '${cleanUser}'@'127.0.0.1' IDENTIFIED BY '${escPass}';`,
      `ALTER USER '${cleanUser}'@'localhost' IDENTIFIED BY '${escPass}';`,
      `GRANT ALL PRIVILEGES ON \`${cleanName}\`.* TO '${cleanUser}'@'127.0.0.1';`,
      `GRANT ALL PRIVILEGES ON \`${cleanName}\`.* TO '${cleanUser}'@'localhost';`,
      'FLUSH PRIVILEGES;',
    );
  }

  const execRes = await runSafeCommand(cliBin, ['--batch'], {
    input: `${statements.join('\n')}\n`,
    timeout: 20_000,
  });

  if (!execRes.success) {
    return {
      ...defaults,
      syncedToOs: false,
      note: `${defaults.engine} provisioning warning (${execRes.stderr || `code ${execRes.code}`}); saved in panel DB.`,
    };
  }

  let detectedVersion = defaults.version;
  const verRes = await runSafeCommand(cliBin, ['-Nse', 'SELECT VERSION();']);
  if (verRes.success && verRes.stdout) {
    const match = verRes.stdout.match(/\d+\.\d+\.\d+/);
    if (match) detectedVersion = match[0];
  }

  return {
    ...defaults,
    version: detectedVersion,
    syncedToOs: true,
    note: `Provisioned ${defaults.engine} database "${cleanName}" (${defaults.charset})${cleanUser ? ` and user "${cleanUser}"@127.0.0.1/localhost` : ''}.`,
  };
}

export async function dropDatabaseOnOs(
  name: string,
  engine: SupportedDbEngine,
): Promise<{ removedFromOs: boolean; note: string }> {
  const cleanName = name.trim();
  if (!/^[a-zA-Z][a-zA-Z0-9_]{1,48}$/.test(cleanName)) {
    return { removedFromOs: false, note: 'Invalid database identifier.' };
  }

  if (engine === 'PostgreSQL') {
    const ready = await runSafeCommand('pg_isready', ['-q']);
    if (!ready.available || !ready.success) {
      return { removedFromOs: false, note: 'PostgreSQL unavailable on host.' };
    }
    const dropRes = await runPsqlCommand('postgres', `DROP DATABASE IF EXISTS "${cleanName}";\n`);
    return {
      removedFromOs: dropRes.success,
      note: dropRes.success ? `Dropped PostgreSQL database ${cleanName}.` : dropRes.stderr || 'Drop skipped.',
    };
  }

  const adminBin =
    engine === 'MariaDB'
      ? (await findBinary('mariadb-admin')) || (await findBinary('mysqladmin'))
      : (await findBinary('mysqladmin')) || (await findBinary('mariadb-admin'));
  const cliBin =
    engine === 'MariaDB'
      ? (await findBinary('mariadb')) || (await findBinary('mysql'))
      : (await findBinary('mysql')) || (await findBinary('mariadb'));

  if (!adminBin || !cliBin) {
    return { removedFromOs: false, note: `${engine} CLI unavailable on host.` };
  }

  const ping = await runSafeCommand(adminBin, ['ping', '--silent']);
  if (!ping.success) {
    return { removedFromOs: false, note: `${engine} daemon not running.` };
  }

  const dropRes = await runSafeCommand(cliBin, ['--batch'], {
    input: `DROP DATABASE IF EXISTS \`${cleanName}\`;\n`,
    timeout: 15_000,
  });
  return {
    removedFromOs: dropRes.success,
    note: dropRes.success ? `Dropped ${engine} database ${cleanName}.` : dropRes.stderr || 'Drop skipped.',
  };
}

export interface LiveFirewallState {
  installed: boolean;
  enabled: boolean;
  defaultPolicy: string;
  rules: FirewallRule[];
  note?: string;
}

export interface LiveFail2banState {
  installed: boolean;
  running: boolean;
  jails: Fail2banJail[];
  note?: string;
}

export function parseUfwVerboseDefaultPolicy(verboseStdout: string): string {
  const match = /^Default:\s*(.+)$/im.exec(verboseStdout);
  if (!match?.[1]) return '';
  return match[1].trim();
}

function splitUfwPortAndProto(rawTarget: string): {
  port: string;
  protocol: FirewallRule['protocol'];
  isV6: boolean;
} {
  let isV6 = false;
  let cleaned = rawTarget.trim();
  if (/\(v6\)/i.test(cleaned)) {
    isV6 = true;
    cleaned = cleaned.replace(/\(v6\)/gi, '').trim();
  }
  cleaned = cleaned.replace(/\s+on\s+[a-zA-Z0-9._:-]+$/i, '').trim();

  const protoMatch = /^(.+?)\/(tcp|udp)$/i.exec(cleaned);
  if (protoMatch) {
    return {
      port: protoMatch[1].trim(),
      protocol: protoMatch[2].toUpperCase() as 'TCP' | 'UDP',
      isV6,
    };
  }
  return {
    port: cleaned || 'ANY',
    protocol: 'ANY',
    isV6,
  };
}

function isProtectedPort(portSpec: string, action: FirewallRule['action']): boolean {
  if (action !== 'ALLOW') return false;
  const parts = portSpec.split(',').map((p) => p.trim());
  return parts.some((part) => {
    if (part === '22' || part === '3000' || part.toLowerCase() === 'openssh') return true;
    const range = /^(\d+):(\d+)$/.exec(part);
    if (!range) return false;
    const start = Number(range[1]);
    const end = Number(range[2]);
    return (start <= 22 && end >= 22) || (start <= 3000 && end >= 3000);
  });
}

export function parseUfwStatusOutput(
  numberedStdout: string,
  verboseStdout = '',
): { enabled: boolean; defaultPolicy: string; rules: FirewallRule[] } {
  const combined = `${verboseStdout}\n${numberedStdout}`;
  const enabled = /^Status:\s*active\b/im.test(combined);
  const defaultPolicy = parseUfwVerboseDefaultPolicy(verboseStdout || numberedStdout);
  const rules: FirewallRule[] = [];

  for (const rawLine of numberedStdout.split(/\r?\n/)) {
    const numMatch = /^\[\s*(\d+)\]\s+(.+?)\s*$/.exec(rawLine);
    if (!numMatch) continue;

    const id = numMatch[1];
    let body = numMatch[2];
    let comment = '';

    const commentMatch = /^(.*?)\s+#\s*(.+)$/.exec(body);
    if (commentMatch) {
      body = commentMatch[1].trim();
      comment = commentMatch[2].trim();
    }

    const ruleMatch =
      /^(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)(?:\s+(?:IN|OUT|FWD))?\s+(.+?)\s*$/i.exec(body);
    if (!ruleMatch) continue;

    const rawTo = ruleMatch[1].trim();
    const rawAction = ruleMatch[2].toUpperCase();
    const rawFrom = ruleMatch[3].trim();

    const { port, protocol, isV6 } = splitUfwPortAndProto(rawTo);
    const action: FirewallRule['action'] =
      rawAction === 'DENY' || rawAction === 'REJECT' ? 'DENY' : 'ALLOW';
    const hasV6Source = /\(v6\)/i.test(rawFrom);
    const notes: string[] = [];
    if (rawAction === 'LIMIT') notes.push('Rate-limited');
    if (rawAction === 'REJECT') notes.push('Reject');
    if (isV6 || hasV6Source) notes.push('IPv6');
    const resolvedComment = comment || (notes.length > 0 ? notes.join(' · ') : 'UFW live rule');

    rules.push({
      id,
      port,
      protocol,
      action,
      sourceIp: rawFrom || 'Anywhere',
      comment: resolvedComment,
      protected: isProtectedPort(port, action),
    });
  }

  return { enabled, defaultPolicy, rules };
}

function tokenizeShellLikeLine(line: string): string[] {
  const tokens: string[] = [];
  const regex = /'([^']*)'|"([^"]*)"|(\S+)/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(line)) !== null) {
    tokens.push(match[1] ?? match[2] ?? match[3]);
  }
  return tokens;
}

export function parseUfwShowAddedOutput(showAddedStdout: string): FirewallRule[] {
  const rules: FirewallRule[] = [];
  let idx = 0;

  for (const rawLine of showAddedStdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line.startsWith('ufw ')) continue;

    const tokens = tokenizeShellLikeLine(line);
    if (tokens.length < 3) continue;

    const verb = tokens[1]?.toLowerCase();
    if (verb !== 'allow' && verb !== 'deny' && verb !== 'limit' && verb !== 'reject') {
      continue;
    }

    idx += 1;
    const action: FirewallRule['action'] =
      verb === 'deny' || verb === 'reject' ? 'DENY' : 'ALLOW';

    let comment = '';
    let sourceIp = 'Anywhere';
    let port = '';
    let protocol: FirewallRule['protocol'] = 'ANY';

    for (let i = 2; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok === 'comment' && i + 1 < tokens.length) {
        comment = tokens[i + 1];
        i += 1;
      } else if (tok === 'from' && i + 1 < tokens.length) {
        sourceIp = tokens[i + 1] === 'any' ? 'Anywhere' : tokens[i + 1];
        i += 1;
      } else if (tok === 'port' && i + 1 < tokens.length) {
        port = tokens[i + 1];
        i += 1;
      } else if (tok === 'proto' && i + 1 < tokens.length) {
        const p = tokens[i + 1].toUpperCase();
        protocol = p === 'TCP' || p === 'UDP' ? p : 'ANY';
        i += 1;
      } else if (tok === 'to' || tok === 'in' || tok === 'out' || tok === 'on') {
        if (i + 1 < tokens.length && (tok === 'to' || tok === 'on')) {
          i += 1;
        }
      } else if (!port && !tok.startsWith('-')) {
        const parsed = splitUfwPortAndProto(tok);
        port = parsed.port;
        protocol = parsed.protocol;
      }
    }

    if (!port) port = 'ANY';
    const notes: string[] = [];
    if (verb === 'limit') notes.push('Rate-limited');
    if (verb === 'reject') notes.push('Reject');

    rules.push({
      id: `added-${idx}`,
      port,
      protocol,
      action,
      sourceIp,
      comment: comment || (notes.length > 0 ? notes.join(' · ') : 'Queued UFW rule (inactive)'),
      protected: isProtectedPort(port, action),
    });
  }

  return rules;
}

export function extractAddedUfwDeleteTokens(
  showAddedStdout: string,
  addedId: string,
): string[] | null {
  const m = /^added-(\d+)$/.exec(addedId.trim());
  if (!m) return null;
  const targetIdx = Number(m[1]);
  if (!Number.isInteger(targetIdx) || targetIdx < 1) return null;

  let idx = 0;
  for (const rawLine of showAddedStdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line.startsWith('ufw ')) continue;
    const tokens = tokenizeShellLikeLine(line);
    const verb = tokens[1]?.toLowerCase();
    if (verb !== 'allow' && verb !== 'deny' && verb !== 'limit' && verb !== 'reject') {
      continue;
    }
    idx += 1;
    if (idx !== targetIdx) continue;

    const specTokens: string[] = [];
    for (let i = 1; i < tokens.length; i++) {
      if (tokens[i] === 'comment') {
        i += 1;
        continue;
      }
      if (!/^[a-zA-Z0-9.:/_-]+$/.test(tokens[i])) {
        return null;
      }
      specTokens.push(tokens[i]);
    }
    return specTokens.length >= 2 ? specTokens : null;
  }

  return null;
}

export function parseFail2banJailListOutput(statusStdout: string): string[] {
  const match = /Jail list:\s*(.+)/i.exec(statusStdout);
  if (!match?.[1]) return [];
  return match[1]
    .split(',')
    .map((s) => s.trim())
    .filter((name) => /^[a-zA-Z0-9._-]+$/.test(name));
}

export function parseFail2banJailDetailOutput(
  jailName: string,
  statusJailStdout: string,
  maxRetryStdout = '',
  banTimeSecStdout = '',
): Fail2banJail {
  const totalFailedMatch = /Total failed:\s*(\d+)/i.exec(statusJailStdout);
  const currentFailedMatch = /Currently failed:\s*(\d+)/i.exec(statusJailStdout);
  const failedAttempts24h = Number(totalFailedMatch?.[1] ?? currentFailedMatch?.[1] ?? 0);

  const bannedMatch = /Banned IP list:\s*(.*)/i.exec(statusJailStdout);
  const bannedIps = (bannedMatch?.[1] ?? '')
    .trim()
    .split(/\s+/)
    .map((ip) => ip.trim())
    .filter((ip) => ip.length > 0 && net.isIP(ip) !== 0);

  const parsedRetry = Number.parseInt(maxRetryStdout.trim(), 10);
  const maxRetry = Number.isInteger(parsedRetry) && parsedRetry > 0 ? parsedRetry : 5;

  const parsedBanSec = Number.parseInt(banTimeSecStdout.trim(), 10);
  const banTimeMinutes = Number.isInteger(parsedBanSec)
    ? parsedBanSec < 0
      ? -1
      : Math.max(1, Math.round(parsedBanSec / 60))
    : 10;

  return {
    id: jailName,
    jail: jailName,
    status: 'active',
    failedAttempts24h: Number.isFinite(failedAttempts24h) ? failedAttempts24h : 0,
    bannedIps,
    maxRetry,
    banTimeMinutes,
  };
}

export async function readLiveFirewallStateOnOs(): Promise<LiveFirewallState> {
  const ufwBin = await findBinary('ufw');
  if (!ufwBin) {
    return {
      installed: false,
      enabled: false,
      defaultPolicy: '',
      rules: [],
      note: 'UFW is not installed on this Linux host.',
    };
  }

  const [numberedRes, verboseRes] = await Promise.all([
    runSafeCommand('ufw', ['status', 'numbered']),
    runSafeCommand('ufw', ['status', 'verbose']),
  ]);

  if (!numberedRes.success && !verboseRes.success) {
    return {
      installed: true,
      enabled: false,
      defaultPolicy: '',
      rules: [],
      note: numberedRes.stderr || verboseRes.stderr || 'Unable to query UFW status on host.',
    };
  }

  const parsed = parseUfwStatusOutput(numberedRes.stdout, verboseRes.stdout);
  let rules = parsed.rules;

  if (!parsed.enabled && rules.length === 0) {
    const addedRes = await runSafeCommand('ufw', ['show', 'added']);
    if (addedRes.success && addedRes.stdout) {
      rules = parseUfwShowAddedOutput(addedRes.stdout);
    }
  }

  return {
    installed: true,
    enabled: parsed.enabled,
    defaultPolicy: parsed.defaultPolicy,
    rules,
  };
}

export async function readLiveFail2banJailOnOs(jailName: string): Promise<Fail2banJail | null> {
  if (!/^[a-zA-Z0-9._-]+$/.test(jailName)) return null;
  const f2bBin = await findBinary('fail2ban-client');
  if (!f2bBin) return null;

  const [statusRes, maxRetryRes, banTimeRes] = await Promise.all([
    runSafeCommand('fail2ban-client', ['status', jailName]),
    runSafeCommand('fail2ban-client', ['get', jailName, 'maxretry']),
    runSafeCommand('fail2ban-client', ['get', jailName, 'bantime']),
  ]);

  if (!statusRes.success) return null;
  return parseFail2banJailDetailOutput(
    jailName,
    statusRes.stdout,
    maxRetryRes.success ? maxRetryRes.stdout : '',
    banTimeRes.success ? banTimeRes.stdout : '',
  );
}

export async function readLiveFail2banStateOnOs(): Promise<LiveFail2banState> {
  const f2bBin = await findBinary('fail2ban-client');
  if (!f2bBin) {
    return {
      installed: false,
      running: false,
      jails: [],
      note: 'Fail2ban is not installed on this Linux host.',
    };
  }

  const statusRes = await runSafeCommand('fail2ban-client', ['status']);
  if (!statusRes.success) {
    return {
      installed: true,
      running: false,
      jails: [],
      note: statusRes.stderr || 'Fail2ban service is not running on this host.',
    };
  }

  const jailNames = parseFail2banJailListOutput(statusRes.stdout);
  const jailResults = await Promise.all(jailNames.map((name) => readLiveFail2banJailOnOs(name)));
  const jails = jailResults.filter((j): j is Fail2banJail => j !== null);

  return {
    installed: true,
    running: true,
    jails,
  };
}

/* ============================================================================
 * Live Linux Service Discovery, Lifecycle Control & Custom Service Creation
 * ========================================================================== */

const NEXUS_SERVICE_MARKER = '# Managed by NEXUS Service Manager';
const SYSTEMD_UNIT_DIR = '/etc/systemd/system';
const SYSV_INIT_DIR = '/etc/init.d';

const VALID_SERVICE_CATEGORIES = new Set<SystemService['category']>([
  'Web',
  'Database',
  'Cache',
  'Container',
  'Security',
  'System',
]);

const RESERVED_SYSTEM_SERVICES = new Set([
  'rc',
  'rcs',
  'functions',
  'halt',
  'reboot',
  'single',
  'killprocs',
  'udev',
  'systemd-udevd',
  'networking',
  'ssh',
  'sshd',
  'openssh',
  'nginx',
  'cron',
  'crond',
  'mysql',
  'mysqld',
  'mariadb',
  'mariadbd',
  'postgres',
  'postgresql',
  'redis',
  'redis-server',
  'fail2ban',
  'ufw',
  'docker',
  'containerd',
  'dbus',
  'uuidd',
  'procps',
  'hwclock.sh',
  'x11-common',
]);

const IGNORED_INIT_SCRIPTS = new Set([
  'readme',
  'rc',
  'rcs',
  'functions',
  'skeleton',
  'halt',
  'reboot',
  'single',
  'killprocs',
  'sendsigs',
  'umountfs',
  'umountnfs.sh',
  'umountroot',
]);

const NOISY_ONESHOT_SYSTEMD_PREFIXES = [
  'apt-daily',
  'dpkg-db-backup',
  'e2scrub',
  'fstrim',
  'motd-news',
  'pam_namespace',
  'systemd-fsck',
  'systemd-tmpfiles',
];

export interface LiveProcessSample {
  pid: number;
  cpuPercent: number;
  memoryMb: number;
  etime: string;
  comm: string;
  args: string;
}

export interface ParsedSystemdUnitRow {
  name: string;
  load: string;
  active: string;
  sub: string;
  description: string;
}

export interface ParsedServiceStatusRow {
  name: string;
  state: 'active' | 'inactive' | 'unknown';
}

export interface ParsedUnitFileDetails {
  displayName?: string;
  description?: string;
  execStart?: string;
  workingDirectory?: string;
  runAsUser?: string;
  category?: SystemService['category'];
  custom: boolean;
}

export interface ValidatedNewServiceSpec {
  name: string;
  displayName: string;
  description: string;
  execStart: string;
  execTokens: string[];
  workingDirectory: string;
  runAsUser: string;
  category: SystemService['category'];
  autoStart: boolean;
  enabledOnBoot: boolean;
}

function isDirReadWriteDeletable(dir: string): boolean {
  const probe = path.join(dir, `.nexus-rw-probe-${process.pid}`);
  try {
    fs.mkdirSync(dir, { recursive: true });
    fs.accessSync(dir, fs.constants.W_OK | fs.constants.R_OK);
    fs.writeFileSync(probe, 'nexus-ok', 'utf-8');
    const back = fs.readFileSync(probe, 'utf-8');
    fs.unlinkSync(probe);
    return back === 'nexus-ok';
  } catch {
    try {
      if (fs.existsSync(probe)) fs.unlinkSync(probe);
    } catch {
      // ignore
    }
    return false;
  }
}

function resolveServiceRuntimeDir(
  systemDir: string,
  localSubdir: string,
  fallbackSystemDir?: string,
): string {
  if (isDirReadWriteDeletable(systemDir)) {
    return systemDir;
  }
  if (fallbackSystemDir && isDirReadWriteDeletable(fallbackSystemDir)) {
    return fallbackSystemDir;
  }
  const localDir = path.resolve(process.cwd(), 'db', localSubdir);
  fs.mkdirSync(localDir, { recursive: true });
  return localDir;
}

export function inferServiceCategory(name: string, description = ''): SystemService['category'] {
  const hay = `${name} ${description}`.toLowerCase();
  if (/(nginx|apache|httpd|caddy|php|fpm|haproxy|traefik|gunicorn|uvicorn|node|puma)/.test(hay)) {
    return 'Web';
  }
  if (/(mysql|mariadb|postgres|postgresql|mongod|mongodb|clickhouse|sqlite)/.test(hay)) {
    return 'Database';
  }
  if (/(redis|valkey|memcached|varnish)/.test(hay)) {
    return 'Cache';
  }
  if (/(docker|containerd|podman|kubelet|lxc)/.test(hay)) {
    return 'Container';
  }
  if (/(ufw|fail2ban|ssh|sshd|openssh|firewall|certbot|clamav|iptables|nftables)/.test(hay)) {
    return 'Security';
  }
  return 'System';
}

export function formatServiceDisplayName(name: string, description = ''): string {
  const desc = description.trim();
  if (desc) {
    return desc.slice(0, 72);
  }
  const clean = name.replace(/\.service$/i, '');
  const special: Record<string, string> = {
    nginx: 'Nginx HTTP Server',
    ssh: 'OpenSSH Daemon',
    sshd: 'OpenSSH Daemon',
    postgresql: 'PostgreSQL Server',
    mariadb: 'MariaDB Server',
    mysql: 'MySQL Server',
    'redis-server': 'Redis In-Memory Store',
    fail2ban: 'Fail2ban Intrusion Prevention',
    ufw: 'Uncomplicated Firewall',
    cron: 'Cron Task Scheduler',
    docker: 'Docker Engine',
    uuidd: 'UUID Generation Daemon',
  };
  if (special[clean.toLowerCase()]) return special[clean.toLowerCase()];
  return clean
    .split(/[-_.]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ');
}

export function formatProcessEtime(etime: string): string {
  const trimmed = etime.trim();
  if (!trimmed) return '0m';

  let days = 0;
  let rest = trimmed;
  if (rest.includes('-')) {
    const [dayStr, timePart] = rest.split('-');
    days = Number.parseInt(dayStr, 10) || 0;
    rest = timePart || '00:00';
  }
  const parts = rest.split(':').map((p) => Number.parseInt(p, 10) || 0);
  if (parts.length === 3) {
    const [hours, mins] = parts;
    if (days > 0) return `${days}d ${hours}h`;
    if (hours > 0) return `${hours}h ${mins}m`;
    return `${mins}m`;
  }
  if (parts.length === 2) {
    const [mins, secs] = parts;
    if (days > 0) return `${days}d`;
    if (mins > 0) return `${mins}m ${secs}s`;
    return `${secs}s`;
  }
  return trimmed;
}

export function formatTimestampUptime(timestamp: string): string {
  const clean = timestamp.trim();
  if (!clean || clean === 'n/a' || clean === '0') return '0m';
  const startedMs = Date.parse(clean);
  if (Number.isNaN(startedMs)) return 'Active';
  const diffSec = Math.max(0, Math.floor((Date.now() - startedMs) / 1000));
  const days = Math.floor(diffSec / 86400);
  const hours = Math.floor((diffSec % 86400) / 3600);
  const mins = Math.floor((diffSec % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${mins}m`;
  if (mins > 0) return `${mins}m`;
  return `${diffSec}s`;
}

export function parsePsProcessTableOutput(psStdout: string): LiveProcessSample[] {
  const samples: LiveProcessSample[] = [];
  for (const rawLine of psStdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const match = /^(\d+)\s+([0-9.]+)\s+(\d+)\s+(\S+)\s+(\S+)(?:\s+(.*))?$/.exec(line);
    if (!match) continue;
    const pid = Number.parseInt(match[1], 10);
    const cpuPercent = Math.round((Number.parseFloat(match[2]) || 0) * 10) / 10;
    const rssKb = Number.parseInt(match[3], 10) || 0;
    const memoryMb = Math.round((rssKb / 1024) * 10) / 10;
    samples.push({
      pid,
      cpuPercent,
      memoryMb,
      etime: match[4],
      comm: match[5],
      args: (match[6] ?? match[5]).trim(),
    });
  }
  return samples;
}

export function parseSystemctlListUnitsOutput(stdout: string): ParsedSystemdUnitRow[] {
  const rows: ParsedSystemdUnitRow[] = [];
  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.replace(/^●\s*/, '').trim();
    if (!line) continue;
    const match = /^(\S+\.service)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(.*))?$/.exec(line);
    if (!match) continue;
    const rawUnit = match[1];
    if (rawUnit.includes('@')) continue;
    rows.push({
      name: rawUnit.replace(/\.service$/, ''),
      load: match[2],
      active: match[3],
      sub: match[4],
      description: (match[5] ?? '').trim(),
    });
  }
  return rows;
}

export function parseSystemctlUnitFilesOutput(stdout: string): Record<string, string> {
  const states: Record<string, string> = {};
  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const match = /^(\S+\.service)\s+(\S+)/.exec(line);
    if (!match) continue;
    const unit = match[1];
    if (unit.includes('@')) continue;
    states[unit.replace(/\.service$/, '')] = match[2].toLowerCase();
  }
  return states;
}

export function parseSystemctlShowOutput(stdout: string): Record<string, Record<string, string>> {
  const map: Record<string, Record<string, string>> = {};
  const blocks = stdout.split(/\r?\n\s*\r?\n/);
  for (const block of blocks) {
    const props: Record<string, string> = {};
    for (const line of block.split(/\r?\n/)) {
      const idx = line.indexOf('=');
      if (idx <= 0) continue;
      const key = line.slice(0, idx).trim();
      const val = line.slice(idx + 1).trim();
      props[key] = val;
    }
    const id = props.Id?.replace(/\.service$/, '');
    if (id) map[id] = props;
  }
  return map;
}

export function parseServiceStatusAllOutput(output: string): ParsedServiceStatusRow[] {
  const rows: ParsedServiceStatusRow[] = [];
  for (const rawLine of output.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const match = /^\[\s*([+\-?])\s*\]\s+(\S+)$/.exec(line);
    if (!match) continue;
    const symbol = match[1];
    const name = match[2].trim();
    if (!/^[a-zA-Z0-9._-]+$/.test(name)) continue;
    rows.push({
      name,
      state: symbol === '+' ? 'active' : symbol === '-' ? 'inactive' : 'unknown',
    });
  }
  return rows;
}

export function parseSystemdUnitFileContent(unitName: string, content: string): ParsedUnitFileDetails {
  const details: ParsedUnitFileDetails = {
    custom: content.includes(NEXUS_SERVICE_MARKER),
  };

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.startsWith('# NEXUS-DisplayName:')) {
      details.displayName = line.slice('# NEXUS-DisplayName:'.length).trim();
    } else if (line.startsWith('# NEXUS-Category:')) {
      const cat = line.slice('# NEXUS-Category:'.length).trim() as SystemService['category'];
      if (VALID_SERVICE_CATEGORIES.has(cat)) details.category = cat;
    } else if (line.startsWith('Description=')) {
      details.description = line.slice('Description='.length).trim();
    } else if (line.startsWith('ExecStart=')) {
      details.execStart = line.slice('ExecStart='.length).trim();
    } else if (line.startsWith('WorkingDirectory=')) {
      details.workingDirectory = line.slice('WorkingDirectory='.length).trim();
    } else if (line.startsWith('User=')) {
      details.runAsUser = line.slice('User='.length).trim();
    }
  }

  if (!details.displayName && details.description) {
    details.displayName = details.description;
  } else if (!details.displayName) {
    details.displayName = formatServiceDisplayName(unitName);
  }
  return details;
}

export function validateNewServiceInput(raw: CreateServicePayload): {
  valid: boolean;
  error?: string;
  spec?: ValidatedNewServiceSpec;
} {
  let cleanName = String(raw.name ?? '')
    .trim()
    .toLowerCase()
    .replace(/\.service$/i, '');

  if (!/^[a-z0-9][a-z0-9._-]{1,62}$/.test(cleanName) || cleanName.includes('..')) {
    return {
      valid: false,
      error:
        'Service name must be 2-63 characters using lowercase letters, numbers, dots, underscores, or hyphens.',
    };
  }

  if (RESERVED_SYSTEM_SERVICES.has(cleanName)) {
    return {
      valid: false,
      error: `Service name "${cleanName}" is reserved by core Linux OS packages.`,
    };
  }

  const rawExec = String(raw.execStart ?? '').trim();
  if (!rawExec || rawExec.length > 500) {
    return { valid: false, error: 'ExecStart command is required (max 500 characters).' };
  }
  if (/[\r\n\0;|&`$><]/.test(rawExec)) {
    return {
      valid: false,
      error: 'ExecStart cannot contain shell chaining, subshells, or redirection characters (;, |, &, `, $, >, <).',
    };
  }

  const execTokens = tokenizeShellLikeLine(rawExec);
  if (execTokens.length === 0) {
    return { valid: false, error: 'ExecStart must include an executable binary path.' };
  }
  if (!/^[a-zA-Z0-9._/@:+-]+$/.test(execTokens[0])) {
    return { valid: false, error: 'Executable binary token contains invalid characters.' };
  }

  let workingDirectory = String(raw.workingDirectory ?? '').trim();
  if (workingDirectory) {
    if (/[\r\n\0;|&`$><]/.test(workingDirectory) || workingDirectory.includes('..')) {
      return { valid: false, error: 'Working directory contains unsafe characters or path traversal.' };
    }
    if (!workingDirectory.startsWith('/')) {
      return { valid: false, error: 'Working directory must be an absolute Linux path (e.g. /www/wwwroot/app).' };
    }
    workingDirectory = path.posix.resolve(workingDirectory);
  } else {
    workingDirectory = '/tmp';
  }

  const runAsUser = String(raw.runAsUser ?? 'root').trim() || 'root';
  if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(runAsUser)) {
    return { valid: false, error: 'Invalid Linux system user name.' };
  }

  const category: SystemService['category'] = VALID_SERVICE_CATEGORIES.has(raw.category)
    ? raw.category
    : inferServiceCategory(cleanName, raw.description);

  const cleanDesc = String(raw.description ?? '')
    .replace(/[\r\n\0]+/g, ' ')
    .trim()
    .slice(0, 140);
  const cleanDisplay = String(raw.displayName ?? '')
    .replace(/[\r\n\0]+/g, ' ')
    .trim()
    .slice(0, 72);

  return {
    valid: true,
    spec: {
      name: cleanName,
      displayName: cleanDisplay || formatServiceDisplayName(cleanName, cleanDesc),
      description: cleanDesc || cleanDisplay || `Custom Linux service ${cleanName}`,
      execStart: rawExec,
      execTokens,
      workingDirectory,
      runAsUser,
      category,
      autoStart: Boolean(raw.autoStart),
      enabledOnBoot: Boolean(raw.enabledOnBoot),
    },
  };
}

function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export function generateSystemdUnitContent(
  spec: ValidatedNewServiceSpec,
  resolvedExecStart: string,
  logFilePath: string,
): string {
  return [
    NEXUS_SERVICE_MARKER,
    `# NEXUS-DisplayName: ${spec.displayName}`,
    `# NEXUS-Category: ${spec.category}`,
    '[Unit]',
    `Description=${spec.description}`,
    'After=network.target',
    '',
    '[Service]',
    'Type=simple',
    `User=${spec.runAsUser}`,
    `WorkingDirectory=${spec.workingDirectory}`,
    `ExecStart=${resolvedExecStart}`,
    'Restart=on-failure',
    'RestartSec=5',
    `StandardOutput=append:${logFilePath}`,
    `StandardError=append:${logFilePath}`,
    '',
    '[Install]',
    'WantedBy=multi-user.target',
    '',
  ].join('\n');
}

export function generateSysvInitScriptContent(
  spec: ValidatedNewServiceSpec,
  resolvedBinaryPath: string,
  execArgs: string[],
  pidFilePath: string,
  logFilePath: string,
): string {
  const escapedBinary = shellSingleQuote(resolvedBinaryPath);
  const escapedArgs = execArgs.map((arg) => shellSingleQuote(arg)).join(' ');
  const startArgsSuffix = escapedArgs ? ` -- ${escapedArgs}` : '';
  const descClean = spec.description.replace(/[\r\n]/g, ' ');

  return `#!/bin/sh
### BEGIN INIT INFO
# Provides:          ${spec.name}
# Required-Start:    $remote_fs $syslog
# Required-Stop:     $remote_fs $syslog
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: ${descClean}
### END INIT INFO
${NEXUS_SERVICE_MARKER}

NAME=${shellSingleQuote(spec.name)}
DAEMON=${escapedBinary}
WORKDIR=${shellSingleQuote(spec.workingDirectory)}
RUN_USER=${shellSingleQuote(spec.runAsUser)}
PIDFILE=${shellSingleQuote(pidFilePath)}
LOGFILE=${shellSingleQuote(logFilePath)}

mkdir -p "$(dirname "$PIDFILE")" "$(dirname "$LOGFILE")"
touch "$LOGFILE"
chown "$RUN_USER" "$LOGFILE" 2>/dev/null || true

case "$1" in
  start)
    if start-stop-daemon --status --pidfile "$PIDFILE" --exec "$DAEMON" >/dev/null 2>&1; then
      echo "$NAME is already running."
      exit 0
    fi
    start-stop-daemon --start --background --make-pidfile \\
      --pidfile "$PIDFILE" \\
      --chdir "$WORKDIR" \\
      --chuid "$RUN_USER" \\
      --output "$LOGFILE" \\
      --exec "$DAEMON"${startArgsSuffix}
    ;;
  stop)
    start-stop-daemon --stop --retry=TERM/5/KILL/2 --pidfile "$PIDFILE" --remove-pidfile --oknodo
    ;;
  restart)
    "$0" stop
    "$0" start
    ;;
  reload|force-reload)
    start-stop-daemon --stop --signal HUP --pidfile "$PIDFILE" --oknodo
    ;;
  status)
    start-stop-daemon --status --pidfile "$PIDFILE" --exec "$DAEMON"
    ;;
  *)
    echo "Usage: /etc/init.d/$NAME {start|stop|restart|reload|status}" >&2
    exit 3
    ;;
esac
exit $?
`;
}

function readServiceLogTail(filePath: string, limit = 25): string[] {
  try {
    if (!fs.existsSync(filePath)) return [];
    const content = fs.readFileSync(filePath, 'utf-8');
    return content
      .split(/\r?\n/)
      .map((l) => l.trimEnd())
      .filter(Boolean)
      .slice(-limit)
      .reverse();
  } catch {
    return [];
  }
}

function checkSysvBootEnabled(name: string): boolean {
  for (const level of ['2', '3', '4', '5']) {
    const dir = `/etc/rc${level}.d`;
    try {
      const entries = fs.readdirSync(dir);
      if (entries.some((entry) => /^S\d+/.test(entry) && entry.slice(3) === name)) {
        return true;
      }
    } catch {
      // ignore missing runlevel dir
    }
  }
  return false;
}

function readPidFileNumber(pidPath: string): number | null {
  try {
    if (!fs.existsSync(pidPath)) return null;
    const raw = fs.readFileSync(pidPath, 'utf-8').trim();
    const pid = Number.parseInt(raw, 10);
    if (!Number.isInteger(pid) || pid <= 0) return null;
    if (!fs.existsSync(`/proc/${pid}`)) return null;
    return pid;
  } catch {
    return null;
  }
}

function matchProcessesForService(
  name: string,
  processes: LiveProcessSample[],
  execStart?: string,
  mainPid?: number,
  custom = false,
): LiveProcessSample[] {
  if (mainPid && mainPid > 0) {
    const byPid = processes.filter((p) => p.pid === mainPid);
    if (byPid.length > 0) return byPid;
  }

  const runDir = resolveServiceRuntimeDir('/run/nexus-services', 'service-run');
  const nexusPid = readPidFileNumber(path.join(runDir, `${name}.pid`));
  if (nexusPid) {
    const byNexusPid = processes.filter((p) => p.pid === nexusPid);
    if (byNexusPid.length > 0) return byNexusPid;
  }

  const varRunPid = readPidFileNumber(`/run/${name}.pid`) ?? readPidFileNumber(`/var/run/${name}.pid`);
  if (varRunPid) {
    const byVarPid = processes.filter((p) => p.pid === varRunPid);
    if (byVarPid.length > 0) return byVarPid;
  }

  // Custom NEXUS services use authoritative PID files; never fuzzy-match arbitrary processes by CLI args.
  if (custom) {
    return [];
  }

  const clean = name.toLowerCase();
  const aliases = new Set<string>([clean]);
  if (clean === 'ssh' || clean === 'openssh') aliases.add('sshd');
  if (clean === 'cron' || clean === 'crond') aliases.add('cron');
  if (clean === 'postgresql') aliases.add('postgres');
  if (clean === 'mariadb') aliases.add('mariadbd');
  if (clean === 'mysql') aliases.add('mysqld');
  if (clean === 'fail2ban') aliases.add('fail2ban-server');
  if (clean === 'docker') aliases.add('dockerd');

  if (execStart) {
    const firstToken = tokenizeShellLikeLine(execStart)[0];
    if (firstToken) {
      aliases.add(path.posix.basename(firstToken).toLowerCase());
    }
  }

  return processes.filter((p) => aliases.has(p.comm.toLowerCase()));
}

function getSysvServiceLogs(name: string): string[] {
  const logDir = resolveServiceRuntimeDir('/var/log/nexus-services', 'service-logs', '/var/lib/nexus-services/logs');
  const customLogs = readServiceLogTail(path.join(logDir, `${name}.log`), 25);
  if (customLogs.length > 0) return customLogs;

  if (name === 'nginx') {
    const errLogs = readServiceLogTail('/var/log/nginx/error.log', 20);
    if (errLogs.length > 0) return errLogs;
  }
  if (name === 'fail2ban') {
    const f2bLogs = readServiceLogTail('/var/log/fail2ban.log', 20);
    if (f2bLogs.length > 0) return f2bLogs;
  }
  if (name === 'cron') {
    const syslog = readServiceLogTail('/var/log/syslog', 20).filter((l) => l.includes('CRON'));
    if (syslog.length > 0) return syslog;
  }
  return [];
}

function readCustomUnitMetadataMap(): Map<string, ParsedUnitFileDetails> {
  const result = new Map<string, ParsedUnitFileDetails>();
  for (const dir of [SYSTEMD_UNIT_DIR, '/lib/systemd/system']) {
    try {
      if (!fs.existsSync(dir)) continue;
      for (const entry of fs.readdirSync(dir)) {
        if (!entry.endsWith('.service') || entry.includes('@')) continue;
        const unitName = entry.slice(0, -'.service'.length);
        const fullPath = path.posix.join(dir, entry);
        try {
          const stat = fs.lstatSync(fullPath);
          if (stat.isSymbolicLink()) {
            const target = fs.readlinkSync(fullPath);
            if (target === '/dev/null') continue;
          }
          if (!stat.isFile() && !stat.isSymbolicLink()) continue;
          const content = fs.readFileSync(fullPath, 'utf-8');
          const parsed = parseSystemdUnitFileContent(unitName, content);
          if (dir === SYSTEMD_UNIT_DIR || !result.has(unitName)) {
            result.set(unitName, parsed);
          }
        } catch {
          // ignore unreadable unit file
        }
      }
    } catch {
      // ignore inaccessible directory
    }
  }
  return result;
}

function isCustomServiceFile(name: string): boolean {
  const unitPath = path.posix.resolve(SYSTEMD_UNIT_DIR, `${name}.service`);
  const initPath = path.posix.resolve(SYSV_INIT_DIR, name);
  for (const candidate of [unitPath, initPath]) {
    try {
      if (fs.existsSync(candidate)) {
        const text = fs.readFileSync(candidate, 'utf-8');
        if (text.includes(NEXUS_SERVICE_MARKER)) return true;
      }
    } catch {
      // ignore read failure
    }
  }
  return false;
}

export async function readLiveServicesOnOs(): Promise<{
  initSystem: 'systemd' | 'sysvinit';
  services: SystemService[];
}> {
  const systemd = isSystemdAvailable();
  const psRes = await runSafeCommand('ps', ['-eo', 'pid,pcpu,rss,etime,comm,args', '--no-headers']);
  const processes = psRes.success ? parsePsProcessTableOutput(psRes.stdout) : [];
  const unitMetaMap = readCustomUnitMetadataMap();

  if (systemd) {
    const [unitsRes, filesRes] = await Promise.all([
      runSafeCommand('systemctl', ['list-units', '--type=service', '--all', '--no-pager', '--no-legend', '--plain']),
      runSafeCommand('systemctl', ['list-unit-files', '--type=service', '--no-pager', '--no-legend']),
    ]);

    const parsedUnits = parseSystemctlListUnitsOutput(unitsRes.stdout);
    const unitFileStates = parseSystemctlUnitFilesOutput(filesRes.stdout);
    const unitMap = new Map<string, ParsedSystemdUnitRow>();
    for (const u of parsedUnits) {
      unitMap.set(u.name, u);
    }

    for (const [name, state] of Object.entries(unitFileStates)) {
      if (state === 'masked') continue;
      if (!unitMap.has(name)) {
        const meta = unitMetaMap.get(name);
        if (
          meta?.custom ||
          !NOISY_ONESHOT_SYSTEMD_PREFIXES.some((prefix) => name.startsWith(prefix))
        ) {
          unitMap.set(name, {
            name,
            load: 'loaded',
            active: 'inactive',
            sub: 'dead',
            description: meta?.description || '',
          });
        }
      }
    }

    const candidateNames = Array.from(unitMap.keys()).filter((name) => {
      const row = unitMap.get(name)!;
      const meta = unitMetaMap.get(name);
      if (meta?.custom) return true;
      if (row.active === 'active' || row.active === 'failed') return true;
      return !NOISY_ONESHOT_SYSTEMD_PREFIXES.some((prefix) => name.startsWith(prefix));
    });

    const showNames = candidateNames.slice(0, 60).map((n) => `${n}.service`);
    let showMap: Record<string, Record<string, string>> = {};
    if (showNames.length > 0) {
      const showRes = await runSafeCommand('systemctl', [
        'show',
        ...showNames,
        '--property=Id,Description,ActiveState,SubState,UnitFileState,MainPID,MemoryCurrent,ExecMainStartTimestamp',
      ]);
      if (showRes.success && showRes.stdout) {
        showMap = parseSystemctlShowOutput(showRes.stdout);
      }
    }

    const services: SystemService[] = candidateNames.map((name) => {
      const row = unitMap.get(name)!;
      const show = showMap[name] ?? {};
      const meta = unitMetaMap.get(name);
      const activeRaw = (show.ActiveState || row.active || 'inactive').toLowerCase();
      const status: SystemService['status'] =
        activeRaw === 'active' ? 'active' : activeRaw === 'failed' ? 'failed' : 'inactive';
      const fileState = (show.UnitFileState || unitFileStates[name] || 'disabled').toLowerCase();
      const enabledOnBoot = fileState === 'enabled' || fileState === 'enabled-runtime' || fileState === 'static';

      const mainPid = Number.parseInt(show.MainPID || '0', 10) || 0;
      const matchedProcs = status === 'active' ? matchProcessesForService(name, processes, meta?.execStart, mainPid) : [];
      let memoryMb = Math.round(matchedProcs.reduce((sum, p) => sum + p.memoryMb, 0) * 10) / 10;
      if (memoryMb === 0 && show.MemoryCurrent && /^\d+$/.test(show.MemoryCurrent)) {
        const bytes = Number(show.MemoryCurrent);
        if (bytes > 0 && bytes < 1e15) {
          memoryMb = Math.round((bytes / (1024 * 1024)) * 10) / 10;
        }
      }
      const cpuPercent = Math.round(matchedProcs.reduce((sum, p) => sum + p.cpuPercent, 0) * 10) / 10;

      const uptime =
        status === 'active'
          ? show.ExecMainStartTimestamp && show.ExecMainStartTimestamp !== 'n/a'
            ? formatTimestampUptime(show.ExecMainStartTimestamp)
            : matchedProcs[0]
              ? formatProcessEtime(matchedProcs[0].etime)
              : 'Active'
          : status === 'failed'
            ? 'Failed'
            : 'Stopped';

      const description = show.Description || meta?.description || row.description || '';
      return {
        name,
        displayName: meta?.displayName || formatServiceDisplayName(name, description),
        category: meta?.category || inferServiceCategory(name, description),
        status,
        enabledOnBoot,
        memoryMb,
        cpuPercent,
        uptime,
        recentLogs: [],
        description: description || undefined,
        execStart: meta?.execStart,
        workingDirectory: meta?.workingDirectory,
        runAsUser: meta?.runAsUser,
        pid: mainPid > 0 ? mainPid : matchedProcs[0]?.pid,
        custom: Boolean(meta?.custom),
        initSystem: 'systemd',
      };
    });

    // Fetch live journalctl tails for top/custom services (bounded to stay fast)
    await Promise.all(
      services.slice(0, 20).map(async (svc) => {
        const jRes = await runSafeCommand('journalctl', ['-u', svc.name, '-n', '15', '--no-pager']);
        if (jRes.success && jRes.stdout) {
          svc.recentLogs = jRes.stdout
            .split(/\r?\n/)
            .filter(Boolean)
            .reverse();
        }
      }),
    );

    services.sort((a, b) => {
      if (Boolean(a.custom) !== Boolean(b.custom)) return a.custom ? -1 : 1;
      if (a.status !== b.status) return a.status === 'active' ? -1 : b.status === 'active' ? 1 : 0;
      return a.name.localeCompare(b.name);
    });

    return { initSystem: 'systemd', services };
  }

  // Non-systemd Linux host (SysVinit / container): inspect `service --status-all`, `/etc/init.d/*`, and `/etc/systemd/system/*.service`
  const statusRes = await runSafeCommand('service', ['--status-all']);
  const combinedStatusOut = [statusRes.stdout, statusRes.stderr].filter(Boolean).join('\n');
  const parsedStatusRows = parseServiceStatusAllOutput(combinedStatusOut);
  const serviceStateMap = new Map<string, 'active' | 'inactive' | 'unknown'>();
  for (const row of parsedStatusRows) {
    serviceStateMap.set(row.name, row.state);
  }

  const discoveredNames = new Set<string>(parsedStatusRows.map((r) => r.name));
  try {
    if (fs.existsSync(SYSV_INIT_DIR)) {
      for (const entry of fs.readdirSync(SYSV_INIT_DIR)) {
        if (
          entry.startsWith('.') ||
          entry.includes('.dpkg-') ||
          IGNORED_INIT_SCRIPTS.has(entry.toLowerCase()) ||
          !/^[a-zA-Z0-9._-]+$/.test(entry)
        ) {
          continue;
        }
        const fullPath = path.posix.join(SYSV_INIT_DIR, entry);
        try {
          if (fs.statSync(fullPath).isFile()) discoveredNames.add(entry);
        } catch {
          // ignore
        }
      }
    }
  } catch {
    // ignore
  }

  // Also include custom .service files in /etc/systemd/system even if not in /etc/init.d
  try {
    if (fs.existsSync(SYSTEMD_UNIT_DIR)) {
      for (const entry of fs.readdirSync(SYSTEMD_UNIT_DIR)) {
        if (!entry.endsWith('.service') || entry.includes('@')) continue;
        const unitName = entry.slice(0, -'.service'.length);
        const fullPath = path.posix.join(SYSTEMD_UNIT_DIR, entry);
        try {
          const st = fs.lstatSync(fullPath);
          if (st.isFile() && !st.isSymbolicLink()) {
            discoveredNames.add(unitName);
          }
        } catch {
          // ignore
        }
      }
    }
  } catch {
    // ignore
  }

  const services: SystemService[] = [];
  for (const name of discoveredNames) {
    const meta = unitMetaMap.get(name);
    const custom = Boolean(meta?.custom) || isCustomServiceFile(name);
    const matchedProcs = matchProcessesForService(name, processes, meta?.execStart, undefined, custom);
    const osState = serviceStateMap.get(name) ?? 'unknown';

    let status: SystemService['status'] = 'inactive';
    if (custom) {
      if (matchedProcs.length > 0) {
        status = 'active';
      } else {
        const initPath = path.posix.join(SYSV_INIT_DIR, name);
        if (fs.existsSync(initPath)) {
          const stRes = await runSafeCommand('service', [name, 'status']);
          status = stRes.success ? 'active' : 'inactive';
        }
      }
    } else if (osState === 'active' || matchedProcs.length > 0) {
      status = 'active';
    } else if (osState === 'inactive') {
      status = 'inactive';
    }

    const memoryMb =
      status === 'active'
        ? Math.round(matchedProcs.reduce((sum, p) => sum + p.memoryMb, 0) * 10) / 10
        : 0;
    const cpuPercent =
      status === 'active'
        ? Math.round(matchedProcs.reduce((sum, p) => sum + p.cpuPercent, 0) * 10) / 10
        : 0;
    const uptime =
      status === 'active'
        ? matchedProcs[0]
          ? formatProcessEtime(matchedProcs[0].etime)
          : 'Active'
        : 'Stopped';

    const logs = getSysvServiceLogs(name);
    if (logs.length === 0 && fs.existsSync(path.posix.join(SYSV_INIT_DIR, name))) {
      logs.push(`Init unit /etc/init.d/${name} · status: ${status}`);
    }

    services.push({
      name,
      displayName: meta?.displayName || formatServiceDisplayName(name, meta?.description),
      category: meta?.category || inferServiceCategory(name, meta?.description),
      status,
      enabledOnBoot: checkSysvBootEnabled(name),
      memoryMb,
      cpuPercent,
      uptime,
      recentLogs: logs,
      description: meta?.description,
      execStart: meta?.execStart,
      workingDirectory: meta?.workingDirectory,
      runAsUser: meta?.runAsUser,
      pid: matchedProcs[0]?.pid,
      custom,
      initSystem: 'sysvinit',
    });
  }

  services.sort((a, b) => {
    if (Boolean(a.custom) !== Boolean(b.custom)) return a.custom ? -1 : 1;
    if (a.status !== b.status) return a.status === 'active' ? -1 : b.status === 'active' ? 1 : 0;
    return a.name.localeCompare(b.name);
  });

  return { initSystem: 'sysvinit', services };
}

export async function readSingleLiveServiceOnOs(name: string): Promise<SystemService | null> {
  const cleanName = name.trim().replace(/\.service$/i, '');
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$/.test(cleanName)) return null;
  const { services } = await readLiveServicesOnOs();
  return services.find((s) => s.name === cleanName) ?? null;
}

export async function controlLinuxServiceOnOs(
  name: string,
  action: 'start' | 'stop' | 'restart' | 'reload' | 'toggle-boot',
): Promise<{ ok: boolean; service?: SystemService; note: string; error?: string }> {
  const cleanName = name.trim().replace(/\.service$/i, '');
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$/.test(cleanName) || cleanName.includes('..')) {
    return { ok: false, note: '', error: 'Invalid service name identifier.' };
  }

  const current = await readSingleLiveServiceOnOs(cleanName);
  if (!current) {
    return { ok: false, note: '', error: `Service "${cleanName}" was not found on this Linux host.` };
  }

  const systemd = isSystemdAvailable();

  if (action === 'toggle-boot') {
    const nextEnabled = !current.enabledOnBoot;
    if (systemd) {
      const cmdVerb = nextEnabled ? 'enable' : 'disable';
      const res = await runSafeCommand('systemctl', [cmdVerb, cleanName]);
      if (!res.success) {
        return {
          ok: false,
          note: '',
          error: res.stderr || res.stdout || `systemctl ${cmdVerb} ${cleanName} failed (code ${res.code}).`,
        };
      }
      const updated = (await readSingleLiveServiceOnOs(cleanName)) ?? {
        ...current,
        enabledOnBoot: nextEnabled,
      };
      return {
        ok: true,
        service: updated,
        note: `systemctl ${cmdVerb} ${cleanName}`,
      };
    }

    const initPath = path.posix.resolve(SYSV_INIT_DIR, cleanName);
    if (!fs.existsSync(initPath)) {
      return {
        ok: false,
        note: '',
        error: `SysV init script /etc/init.d/${cleanName} not found for boot policy update.`,
      };
    }

    const cmdVerb = nextEnabled ? 'enable' : 'disable';
    let res = await runSafeCommand('update-rc.d', [cleanName, cmdVerb]);
    if (!res.success && nextEnabled) {
      await runSafeCommand('update-rc.d', [cleanName, 'defaults']);
      res = await runSafeCommand('update-rc.d', [cleanName, 'enable']);
    }
    if (!res.success) {
      return {
        ok: false,
        note: '',
        error: res.stderr || res.stdout || `update-rc.d ${cleanName} ${cmdVerb} failed (code ${res.code}).`,
      };
    }

    const updated = (await readSingleLiveServiceOnOs(cleanName)) ?? {
      ...current,
      enabledOnBoot: nextEnabled,
    };
    return {
      ok: true,
      service: updated,
      note: `update-rc.d ${cleanName} ${cmdVerb}`,
    };
  }

  if (systemd) {
    const res = await runSafeCommand('systemctl', [action, cleanName], { timeout: 20_000 });
    if (!res.success) {
      return {
        ok: false,
        note: '',
        error: res.stderr || res.stdout || `systemctl ${action} ${cleanName} failed (code ${res.code}).`,
      };
    }
    const updated = (await readSingleLiveServiceOnOs(cleanName)) ?? current;
    return {
      ok: true,
      service: updated,
      note: `systemctl ${action} ${cleanName}`,
    };
  }

  // Non-systemd host (`service <name> <action>`)
  if (cleanName === 'nginx' && action === 'reload') {
    const testRes = await runSafeCommand('nginx', ['-t']);
    if (testRes.available && !testRes.success) {
      return {
        ok: false,
        note: '',
        error: testRes.stderr || testRes.stdout || 'nginx -t failed.',
      };
    }
    const reloadRes = await runSafeCommand('nginx', ['-s', 'reload']);
    if (reloadRes.success) {
      const updated = (await readSingleLiveServiceOnOs(cleanName)) ?? current;
      return {
        ok: true,
        service: updated,
        note: 'nginx -t && nginx -s reload',
      };
    }
  }

  const initPath = path.posix.resolve(SYSV_INIT_DIR, cleanName);
  if (!fs.existsSync(initPath)) {
    return {
      ok: false,
      note: '',
      error: `Cannot ${action} "${cleanName}" without systemd PID 1 or /etc/init.d/${cleanName}.`,
    };
  }

  const res = await runSafeCommand('service', [cleanName, action], { timeout: 20_000 });
  if (!res.success) {
    return {
      ok: false,
      note: '',
      error: res.stderr || res.stdout || `service ${cleanName} ${action} failed (code ${res.code}).`,
    };
  }

  // Allow newly spawned daemon a brief moment to register PID / RSS
  if (action === 'start' || action === 'restart') {
    await new Promise((resolve) => setTimeout(resolve, 150));
  }

  if (isCustomServiceFile(cleanName)) {
    try {
      const logDir = resolveServiceRuntimeDir('/var/log/nexus-services', 'service-logs', '/var/lib/nexus-services/logs');
      const logPath = path.join(logDir, `${cleanName}.log`);
      fs.appendFileSync(
        logPath,
        `${new Date().toISOString()} [nexus] Executed service ${cleanName} ${action}\n`,
        { encoding: 'utf-8', mode: 0o644 },
      );
    } catch {
      // ignore log append errors
    }
  }

  const updated = (await readSingleLiveServiceOnOs(cleanName)) ?? current;
  return {
    ok: true,
    service: updated,
    note: `service ${cleanName} ${action}`,
  };
}

function systemUserExists(username: string): boolean {
  try {
    const passwd = fs.readFileSync('/etc/passwd', 'utf-8');
    return passwd.split(/\r?\n/).some((line) => line.startsWith(`${username}:`));
  } catch {
    return username === 'root';
  }
}

export async function createLinuxServiceOnOs(
  payload: CreateServicePayload,
): Promise<{ ok: boolean; service?: SystemService; note: string; error?: string }> {
  const validation = validateNewServiceInput(payload);
  if (!validation.valid || !validation.spec) {
    return { ok: false, note: '', error: validation.error || 'Invalid service specification.' };
  }
  const spec = validation.spec;

  const rawBinToken = spec.execTokens[0];
  let resolvedBinaryPath: string | null = null;
  if (rawBinToken.startsWith('/')) {
    const normalizedBin = path.posix.resolve(rawBinToken);
    try {
      fs.accessSync(normalizedBin, fs.constants.X_OK);
      resolvedBinaryPath = normalizedBin;
    } catch {
      return {
        ok: false,
        note: '',
        error: `Executable binary "${normalizedBin}" was not found or is not executable on this host.`,
      };
    }
  } else {
    resolvedBinaryPath = await findBinary(rawBinToken);
    if (!resolvedBinaryPath) {
      return {
        ok: false,
        note: '',
        error: `Executable "${rawBinToken}" was not found in PATH on this Linux host.`,
      };
    }
  }

  try {
    const st = fs.statSync(spec.workingDirectory);
    if (!st.isDirectory()) {
      return { ok: false, note: '', error: `Working directory "${spec.workingDirectory}" is not a directory.` };
    }
  } catch {
    return {
      ok: false,
      note: '',
      error: `Working directory "${spec.workingDirectory}" does not exist on this Linux host.`,
    };
  }

  if (!systemUserExists(spec.runAsUser)) {
    return {
      ok: false,
      note: '',
      error: `Linux user "${spec.runAsUser}" does not exist in /etc/passwd.`,
    };
  }

  const unitPath = path.posix.resolve(SYSTEMD_UNIT_DIR, `${spec.name}.service`);
  const initPath = path.posix.resolve(SYSV_INIT_DIR, spec.name);

  if (!unitPath.startsWith(`${SYSTEMD_UNIT_DIR}${path.posix.sep}`) || !initPath.startsWith(`${SYSV_INIT_DIR}${path.posix.sep}`)) {
    return { ok: false, note: '', error: 'Rejected unsafe service unit path.' };
  }

  if (fs.existsSync(unitPath) || fs.existsSync(initPath)) {
    return {
      ok: false,
      note: '',
      error: `Service "${spec.name}" already exists on this Linux host.`,
    };
  }

  const logDir = resolveServiceRuntimeDir('/var/log/nexus-services', 'service-logs', '/var/lib/nexus-services/logs');
  const runDir = resolveServiceRuntimeDir('/run/nexus-services', 'service-run');
  const logFilePath = path.join(logDir, `${spec.name}.log`);
  const pidFilePath = path.join(runDir, `${spec.name}.pid`);

  const execArgs = spec.execTokens.slice(1);
  const resolvedExecLine = [resolvedBinaryPath, ...execArgs].join(' ');
  const unitContent = generateSystemdUnitContent(spec, resolvedExecLine, logFilePath);
  const initContent = generateSysvInitScriptContent(
    spec,
    resolvedBinaryPath,
    execArgs,
    pidFilePath,
    logFilePath,
  );

  try {
    fs.mkdirSync(SYSTEMD_UNIT_DIR, { recursive: true });
    fs.writeFileSync(unitPath, unitContent, { encoding: 'utf-8', mode: 0o644 });

    fs.mkdirSync(SYSV_INIT_DIR, { recursive: true });
    fs.writeFileSync(initPath, initContent, { encoding: 'utf-8', mode: 0o755 });
    fs.chmodSync(initPath, 0o755);

    const createdStamp = new Date().toISOString();
    fs.appendFileSync(
      logFilePath,
      `${createdStamp} [nexus] Created service unit ${spec.name} (ExecStart=${resolvedExecLine})\n`,
      { encoding: 'utf-8', mode: 0o644 },
    );
  } catch (err) {
    // Roll back partial files on failure
    for (const p of [unitPath, initPath]) {
      try {
        if (fs.existsSync(p)) fs.unlinkSync(p);
      } catch {
        // ignore rollback cleanup
      }
    }
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, note: '', error: `Failed to write service unit files: ${msg}` };
  }

  const systemd = isSystemdAvailable();
  if (systemd) {
    await runSafeCommand('systemctl', ['daemon-reload']);
    if (spec.enabledOnBoot) {
      await runSafeCommand('systemctl', ['enable', spec.name]);
    }
    if (spec.autoStart) {
      const startRes = await runSafeCommand('systemctl', ['start', spec.name], { timeout: 20_000 });
      if (!startRes.success) {
        return {
          ok: false,
          note: '',
          error: `Created unit ${unitPath}, but start failed: ${startRes.stderr || startRes.stdout}`,
        };
      }
    }
  } else {
    await runSafeCommand('update-rc.d', [spec.name, 'defaults']);
    if (!spec.enabledOnBoot) {
      await runSafeCommand('update-rc.d', [spec.name, 'disable']);
    }
    if (spec.autoStart) {
      const startRes = await runSafeCommand('service', [spec.name, 'start'], { timeout: 20_000 });
      if (!startRes.success) {
        return {
          ok: false,
          note: '',
          error: `Created init script ${initPath}, but start failed: ${startRes.stderr || startRes.stdout}`,
        };
      }
      await new Promise((resolve) => setTimeout(resolve, 150));
      try {
        fs.appendFileSync(
          logFilePath,
          `${new Date().toISOString()} [nexus] Started custom service ${spec.name} (ExecStart=${resolvedExecLine})\n`,
          { encoding: 'utf-8', mode: 0o644 },
        );
      } catch {
        // ignore log append errors
      }
    }
  }

  const service = await readSingleLiveServiceOnOs(spec.name);
  if (!service) {
    return {
      ok: false,
      note: '',
      error: `Service unit was written to ${unitPath}, but could not be read back from OS.`,
    };
  }

  return {
    ok: true,
    service,
    note: `Created ${unitPath} and ${initPath}${spec.autoStart ? ' (started)' : ''}.`,
  };
}

export async function deleteCustomLinuxServiceOnOs(
  name: string,
): Promise<{ ok: boolean; note: string; error?: string }> {
  const cleanName = name.trim().replace(/\.service$/i, '');
  if (
    !/^[a-z0-9][a-z0-9._-]{1,62}$/.test(cleanName) ||
    cleanName.includes('..') ||
    RESERVED_SYSTEM_SERVICES.has(cleanName)
  ) {
    return { ok: false, note: '', error: 'Cannot delete protected or invalid system service.' };
  }

  if (!isCustomServiceFile(cleanName)) {
    return {
      ok: false,
      note: '',
      error: `Service "${cleanName}" is an OS-managed package service and cannot be deleted from NEXUS.`,
    };
  }

  const unitPath = path.posix.resolve(SYSTEMD_UNIT_DIR, `${cleanName}.service`);
  const initPath = path.posix.resolve(SYSV_INIT_DIR, cleanName);
  const logDir = resolveServiceRuntimeDir('/var/log/nexus-services', 'service-logs', '/var/lib/nexus-services/logs');
  const runDir = resolveServiceRuntimeDir('/run/nexus-services', 'service-run');
  const logPath = path.resolve(logDir, `${cleanName}.log`);
  const pidPath = path.resolve(runDir, `${cleanName}.pid`);

  if (!unitPath.startsWith(`${SYSTEMD_UNIT_DIR}${path.posix.sep}`) || !initPath.startsWith(`${SYSV_INIT_DIR}${path.posix.sep}`)) {
    return { ok: false, note: '', error: 'Rejected unsafe service deletion path.' };
  }

  if (isSystemdAvailable()) {
    await runSafeCommand('systemctl', ['stop', cleanName]);
    await runSafeCommand('systemctl', ['disable', cleanName]);
  } else {
    if (fs.existsSync(initPath)) {
      await runSafeCommand('service', [cleanName, 'stop']);
    }
    await runSafeCommand('update-rc.d', ['-f', cleanName, 'remove']);
  }

  for (const target of [unitPath, initPath, pidPath, logPath]) {
    try {
      if (fs.existsSync(target)) await vpsShell.remove(target, { force: true });
    } catch {
      // ignore individual cleanup errors
    }
  }

  if (isSystemdAvailable()) {
    await runSafeCommand('systemctl', ['daemon-reload']);
  }

  return {
    ok: true,
    note: `Stopped and removed custom service ${cleanName} (${unitPath}, ${initPath}).`,
  };
}


