import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createShell, type CommandResult, type SpawnOptions } from '@oxog/shell-core';
import * as tar from 'tar';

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

export async function syncCrontabOnOs(
  jobs: { name: string; expression: string; command: string; enabled: boolean }[],
): Promise<{ syncedToOs: boolean; note: string }> {
  const cronBin = await findBinary('crontab');
  if (!cronBin) {
    return { syncedToOs: false, note: 'crontab binary not installed; saved schedule in panel DB.' };
  }

  const startMarker = '# BEGIN NEXUS_PANEL_CRON';
  const endMarker = '# END NEXUS_PANEL_CRON';

  const currentRes = await runSafeCommand('crontab', ['-l']);
  const existingLines = currentRes.success ? currentRes.stdout.split(/\r?\n/) : [];
  const filteredLines: string[] = [];
  let insideBlock = false;
  for (const line of existingLines) {
    if (line.trim() === startMarker) {
      insideBlock = true;
      continue;
    }
    if (line.trim() === endMarker) {
      insideBlock = false;
      continue;
    }
    if (!insideBlock && line.trim() !== '') {
      filteredLines.push(line);
    }
  }

  const managedLines: string[] = [startMarker];
  for (const job of jobs) {
    if (!job.enabled) continue;
    const cleanExpr = job.expression.replace(/[\r\n]/g, ' ').trim();
    const cleanCmd = job.command.replace(/[\r\n]/g, ' ').trim();
    const cleanName = job.name.replace(/[\r\n]/g, ' ').trim();
    managedLines.push(`# ${cleanName}`);
    managedLines.push(`${cleanExpr} ${cleanCmd}`);
  }
  managedLines.push(endMarker);

  const nextCrontab = [...filteredLines, ...managedLines].join('\n') + '\n';
  const applyRes = await runSafeCommand('crontab', ['-'], { input: nextCrontab });
  if (!applyRes.success) {
    return {
      syncedToOs: false,
      note: `OS crontab update failed (${applyRes.stderr || `code ${applyRes.code}`}); saved in panel DB.`,
    };
  }
  return { syncedToOs: true, note: 'Synced active jobs to OS crontab.' };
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
