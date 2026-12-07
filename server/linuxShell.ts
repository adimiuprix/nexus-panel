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

export async function provisionSslCertificateOnOs(
  domain: string,
  keyType = 'ECDSA P-256',
  aliases: string[] = [],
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
  const keyPath = path.join(certDir, 'privkey.pem');

  if (!certSlug || !certPath.startsWith(`${certDir}${path.sep}`)) {
    return {
      syncedToOs: false,
      certPath: `/etc/nginx/ssl/${certSlug}/fullchain.pem`,
      keyPath: `/etc/nginx/ssl/${certSlug}/privkey.pem`,
      issuer: "Let's Encrypt E6",
      keyType,
      validFrom,
      validUntil,
      daysRemaining: 90,
      note: 'Invalid domain identifier for SSL certificate.',
    };
  }

  const isLocalOrWildcard =
    domain.startsWith('*.') ||
    certSlug === 'localhost' ||
    certSlug.endsWith('.local') ||
    certSlug.endsWith('.test') ||
    certSlug.endsWith('.internal');

  const certbotBin = await findBinary('certbot');
  if (certbotBin && !isLocalOrWildcard) {
    const keyArgs = keyType.includes('RSA')
      ? ['--key-type', 'rsa', '--rsa-key-size', '2048']
      : ['--key-type', 'ecdsa'];
    const certbotRes = await runSafeCommand(
      'certbot',
      [
        'certonly',
        '--nginx',
        '--non-interactive',
        '--agree-tos',
        '--register-unsafely-without-email',
        '-d',
        certSlug,
        ...keyArgs,
      ],
      { timeout: 60_000 },
    );
    const liveCert = `/etc/letsencrypt/live/${certSlug}/fullchain.pem`;
    const liveKey = `/etc/letsencrypt/live/${certSlug}/privkey.pem`;
    if (certbotRes.success && fs.existsSync(liveCert) && fs.existsSync(liveKey)) {
      try {
        fs.mkdirSync(certDir, { recursive: true });
        if (fs.existsSync(certPath) || fs.lstatSync(certPath).isSymbolicLink()) fs.unlinkSync(certPath);
      } catch {
        // ignore missing target before linking
      }
      try {
        if (fs.existsSync(keyPath) || fs.lstatSync(keyPath).isSymbolicLink()) fs.unlinkSync(keyPath);
      } catch {
        // ignore missing target before linking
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
      return {
        syncedToOs: true,
        certPath,
        keyPath,
        issuer: "Let's Encrypt E6",
        keyType,
        validFrom,
        validUntil,
        daysRemaining: 90,
        note: `Issued ACME certificate via certbot (${certPath})`,
      };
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
        'rsa:2048',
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
      return {
        syncedToOs: true,
        certPath,
        keyPath,
        issuer: 'NEXUS Local CA (OpenSSL)',
        keyType,
        validFrom,
        validUntil,
        daysRemaining: 90,
        note: `Generated X.509 SSL certificate at ${certPath}`,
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
  const confName = `${cleanDomain}.conf`;
  const availPath = path.resolve(availDir, confName);
  const enabledPath = path.resolve(enabledDir, confName);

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
  const confName = `${cleanDomain}.conf`;
  const availPath = path.resolve(availDir, confName);
  const enabledPath = path.resolve(enabledDir, confName);

  if (
    !availPath.startsWith(`${availDir}${path.sep}`) ||
    !enabledPath.startsWith(`${enabledDir}${path.sep}`)
  ) {
    return { removedFromOs: false, note: 'Invalid Nginx path.' };
  }

  try {
    let touched = false;
    if (fs.existsSync(enabledPath)) {
      await vpsShell.remove(enabledPath, { force: true });
      touched = true;
    }
    if (fs.existsSync(availPath)) {
      await vpsShell.remove(availPath, { force: true });
      touched = true;
    }
    if (touched) {
      if (isSystemdAvailable()) {
        await runSafeCommand('systemctl', ['reload', 'nginx']);
      } else {
        await runSafeCommand('nginx', ['-s', 'reload']);
      }
    }
    return { removedFromOs: touched, note: touched ? `Removed ${confName} from Nginx.` : 'No OS vhost file found.' };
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
