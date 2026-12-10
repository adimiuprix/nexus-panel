import fs from 'node:fs';
import path from 'node:path';
import { buildSanitizedEnv, runSafeCommand, vpsShell } from './linuxShell';
import type { DeploymentCommit, DeploymentEnvVar } from './types';

export interface ParsedCommandStep {
  binary: string;
  args: string[];
  display: string;
}

const ALLOWED_TARGET_BASE_PREFIXES = ['/www/', '/var/www/', '/opt/apps/', '/srv/', '/home/', '/tmp/'];

const FORBIDDEN_TARGET_PATHS = [
  '/app',
  '/etc',
  '/usr',
  '/bin',
  '/sbin',
  '/lib',
  '/lib64',
  '/proc',
  '/sys',
  '/dev',
  '/root',
  '/boot',
  '/var/log',
  '/var/lib',
  '/run',
];

const ALLOWED_FILE_REPO_PREFIXES = ['/www/', '/srv/', '/opt/', '/tmp/'];

const ALLOWED_DEPLOY_BINARIES = new Set([
  'git',
  'npm',
  'npx',
  'pnpm',
  'yarn',
  'bun',
  'node',
  'tsx',
  'php',
  'composer',
  'python',
  'python3',
  'pip',
  'pip3',
  'go',
  'cargo',
  'make',
  'systemctl',
  'service',
  'nginx',
  'pm2',
  'supervisorctl',
  'mkdir',
  'cp',
  'mv',
  'ln',
  'chmod',
  'touch',
  'echo',
  'true',
  'test',
  'ls',
  'cat',
  'uvicorn',
  'gunicorn',
  'hugo',
  'jekyll',
  'rm',
  'rsync',
]);

const BLOCKED_PROTECTED_ENV_KEYS = new Set([
  'PATH',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'IFS',
  'BASH_ENV',
  'ENV',
  'SHELL',
]);

export function slugifyAppName(appName: string): string {
  const cleaned = appName
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return cleaned || 'app';
}

export function isPathInsideForbiddenDir(resolvedPath: string): boolean {
  if (resolvedPath === '/') return true;
  return FORBIDDEN_TARGET_PATHS.some(
    (prefix) => resolvedPath === prefix || resolvedPath.startsWith(`${prefix}/`),
  );
}

export function validateDeploymentTargetPath(
  rawPath: string | undefined,
  appNameOrSlug: string,
): { valid: boolean; path?: string; error?: string } {
  const slug = slugifyAppName(appNameOrSlug);
  const candidate = (rawPath ?? '').trim() || `/www/deployments/${slug}`;

  if (!candidate || /[\0\r\n]/.test(candidate)) {
    return { valid: false, error: 'Target deployment directory contains invalid control characters.' };
  }
  if (!candidate.startsWith('/')) {
    return { valid: false, error: 'Target deployment directory must be an absolute Linux path (e.g. /www/deployments/my-app).' };
  }
  if (candidate.split('/').some((seg) => seg === '..')) {
    return { valid: false, error: 'Target deployment directory must not contain path traversal (..).' };
  }

  const resolved = path.posix.resolve(candidate);
  if (isPathInsideForbiddenDir(resolved)) {
    return { valid: false, error: `Target directory "${resolved}" is a protected system path.` };
  }

  const inAllowedBase = ALLOWED_TARGET_BASE_PREFIXES.some(
    (base) => resolved.startsWith(base) && resolved.length > base.length,
  );
  if (!inAllowedBase) {
    return {
      valid: false,
      error: 'Target directory must be inside /www/, /var/www/, /opt/apps/, /srv/, /home/, or /tmp/.',
    };
  }

  return { valid: true, path: resolved };
}

export function isSafeNonWebsitePurgePath(targetPath: string): boolean {
  const resolved = path.posix.resolve(targetPath);
  if (isPathInsideForbiddenDir(resolved)) return false;
  return resolved.startsWith('/www/deployments/') && resolved.length > '/www/deployments/'.length;
}

export function validateDeploymentRepoUrl(
  rawRepo: string,
): { valid: boolean; repository?: string; error?: string } {
  const repo = rawRepo.trim();
  if (!repo) {
    return { valid: false, error: 'Git repository URL is required.' };
  }
  if (repo.startsWith('-') || /[\s;|&`$<>()\r\n\0'"]/.test(repo)) {
    return { valid: false, error: 'Git repository URL contains disallowed characters.' };
  }

  if (/^https:\/\/[a-zA-Z0-9.-]+(?::\d+)?\/.+$/.test(repo)) {
    return { valid: true, repository: repo };
  }
  if (/^ssh:\/\/[a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+(?::\d+)?\/.+$/.test(repo)) {
    return { valid: true, repository: repo };
  }
  if (/^git@[a-zA-Z0-9._-]+:[a-zA-Z0-9._/@~+-]+$/.test(repo)) {
    return { valid: true, repository: repo };
  }
  if (repo.startsWith('file:///')) {
    const filePart = repo.slice('file://'.length);
    if (filePart.split('/').some((seg) => seg === '..')) {
      return { valid: false, error: 'Local file:// repository path must not contain .. traversal.' };
    }
    const resolved = path.posix.resolve(filePart);
    if (isPathInsideForbiddenDir(resolved)) {
      return { valid: false, error: 'Local file:// repository cannot point inside protected system paths.' };
    }
    const allowedFileRepo = ALLOWED_FILE_REPO_PREFIXES.some(
      (prefix) => resolved.startsWith(prefix) && resolved.length > prefix.length,
    );
    if (!allowedFileRepo) {
      return {
        valid: false,
        error: 'Local file:// repository path must reside inside /www/, /srv/, /opt/, or /tmp/.',
      };
    }
    return { valid: true, repository: `file://${resolved}` };
  }

  return {
    valid: false,
    error: 'Enter a valid Git repository URL (https://..., ssh://..., git@host:repo, or file:///...).',
  };
}

export function validateGitBranchOrRef(rawRef: string): boolean {
  const ref = rawRef.trim();
  if (!ref || ref.length > 120) return false;
  if (ref.startsWith('-') || ref.startsWith('.') || ref.startsWith('/')) return false;
  if (ref.includes('..') || ref.includes('//') || ref.includes('@{')) return false;
  return /^[a-zA-Z0-9._/-]+$/.test(ref);
}

function splitAndAndSegments(input: string): { ok: boolean; segments: string[]; error?: string } {
  const segments: string[] = [];
  let current = '';
  let quote: "'" | '"' | null = null;
  let escaped = false;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    const next = i + 1 < input.length ? input[i + 1] : '';

    if (ch === '\0' || ch === '\r' || ch === '\n') {
      return { ok: false, segments: [], error: 'Multiline or control characters are not allowed in deployment commands.' };
    }

    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }

    if (ch === '\\' && quote !== "'") {
      current += ch;
      escaped = true;
      continue;
    }

    if (quote) {
      if (quote === '"' && (ch === '`' || (ch === '$' && next === '('))) {
        return { ok: false, segments: [], error: 'Subshell execution ($(...) or backticks) is forbidden.' };
      }
      if (ch === quote) {
        quote = null;
      }
      current += ch;
      continue;
    }

    if (ch === "'" || ch === '"') {
      quote = ch;
      current += ch;
      continue;
    }

    if (ch === '`' || (ch === '$' && next === '(')) {
      return { ok: false, segments: [], error: 'Subshell execution ($(...) or backticks) is forbidden.' };
    }

    if (ch === '|' || ch === ';' || ch === '>' || ch === '<' || ch === '(' || ch === ')') {
      return {
        ok: false,
        segments: [],
        error: `Shell metacharacter "${ch}" is not allowed; chain allowed commands with && only.`,
      };
    }

    if (ch === '&') {
      if (next === '&') {
        const trimmed = current.trim();
        if (!trimmed) {
          return { ok: false, segments: [], error: 'Empty command segment around && operator.' };
        }
        segments.push(trimmed);
        current = '';
        i += 1;
        continue;
      }
      return { ok: false, segments: [], error: 'Background & operator is not allowed; use && to chain steps.' };
    }

    current += ch;
  }

  if (escaped) {
    return { ok: false, segments: [], error: 'Trailing escape character in command.' };
  }
  if (quote) {
    return { ok: false, segments: [], error: `Unclosed ${quote} quote in command.` };
  }

  const tail = current.trim();
  if (!tail && segments.length > 0) {
    return { ok: false, segments: [], error: 'Trailing && with no following command.' };
  }
  if (tail) {
    segments.push(tail);
  }
  return { ok: true, segments };
}

function tokenizeCommandSegment(segment: string): { ok: boolean; tokens: string[]; error?: string } {
  const tokens: string[] = [];
  let current = '';
  let hasToken = false;
  let quote: "'" | '"' | null = null;
  let escaped = false;

  for (let i = 0; i < segment.length; i += 1) {
    const ch = segment[i];

    if (escaped) {
      current += ch;
      escaped = false;
      hasToken = true;
      continue;
    }

    if (ch === '\\' && quote !== "'") {
      escaped = true;
      hasToken = true;
      continue;
    }

    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      hasToken = true;
      continue;
    }

    if (ch === "'" || ch === '"') {
      quote = ch;
      hasToken = true;
      continue;
    }

    if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push(current);
        current = '';
        hasToken = false;
      }
      continue;
    }

    current += ch;
    hasToken = true;
  }

  if (hasToken) {
    tokens.push(current);
  }

  if (tokens.length === 0) {
    return { ok: false, tokens: [], error: 'Empty command segment.' };
  }
  return { ok: true, tokens };
}

export function parseDeploymentCommandChain(rawCommand: string): {
  valid: boolean;
  steps: ParsedCommandStep[];
  error?: string;
} {
  const trimmed = (rawCommand ?? '').trim();
  if (!trimmed) {
    return { valid: true, steps: [] };
  }

  const split = splitAndAndSegments(trimmed);
  if (!split.ok) {
    return { valid: false, steps: [], error: split.error };
  }

  const steps: ParsedCommandStep[] = [];
  for (const segment of split.segments) {
    const tokRes = tokenizeCommandSegment(segment);
    if (!tokRes.ok || tokRes.tokens.length === 0) {
      return { valid: false, steps: [], error: tokRes.error || 'Invalid command segment.' };
    }

    const [binary, ...args] = tokRes.tokens;
    const isWorkspaceRelative = /^\.\/[a-zA-Z0-9._/-]+$/.test(binary) && !binary.includes('..');
    if (!isWorkspaceRelative && !ALLOWED_DEPLOY_BINARIES.has(binary)) {
      return {
        valid: false,
        steps: [],
        error: `Executable "${binary}" is not in the deployment allowlist.`,
      };
    }

    if (binary === 'rm') {
      const pathArgs = args.filter((a) => !a.startsWith('-'));
      if (pathArgs.length === 0) {
        return { valid: false, steps: [], error: 'rm command requires explicit relative workspace paths.' };
      }
      for (const target of pathArgs) {
        if (
          !target ||
          target === '.' ||
          target === '..' ||
          target.startsWith('/') ||
          target.startsWith('~') ||
          target.split('/').some((seg) => seg === '..')
        ) {
          return {
            valid: false,
            steps: [],
            error: `Unsafe rm target "${target}": only relative subdirectories/files inside workspace are allowed.`,
          };
        }
      }
    }

    if (binary === 'chmod') {
      for (const arg of args) {
        if (arg === '/' || isPathInsideForbiddenDir(arg)) {
          return { valid: false, steps: [], error: `Unsafe chmod target "${arg}".` };
        }
      }
    }

    steps.push({ binary, args, display: segment });
  }

  return { valid: true, steps };
}

export function validateDeploymentEnvVars(input: unknown): {
  valid: boolean;
  envVars: DeploymentEnvVar[];
  error?: string;
} {
  if (input === undefined || input === null) {
    return { valid: true, envVars: [] };
  }
  if (!Array.isArray(input)) {
    return { valid: false, envVars: [], error: 'Environment variables payload must be an array.' };
  }

  const seen = new Map<string, DeploymentEnvVar>();
  for (const item of input) {
    if (!item || typeof item !== 'object') {
      return { valid: false, envVars: [], error: 'Invalid environment variable entry.' };
    }
    const rawKey = String((item as { key?: unknown }).key ?? '').trim();
    if (!/^[A-Z_][A-Z0-9_]{0,127}$/.test(rawKey)) {
      return {
        valid: false,
        envVars: [],
        error: `Invalid env key "${rawKey}". Keys must match /^[A-Z_][A-Z0-9_]*$/ (uppercase letters, digits, underscores).`,
      };
    }
    const rawValue = String((item as { value?: unknown }).value ?? '')
      .replace(/[\r\n\0]/g, '')
      .slice(0, 8192);
    const masked = Boolean((item as { masked?: unknown }).masked);
    seen.set(rawKey, { key: rawKey, value: rawValue, masked });
  }

  return { valid: true, envVars: Array.from(seen.values()) };
}

export function serializeDotEnvFile(envVars: DeploymentEnvVar[]): string {
  if (envVars.length === 0) return '';
  const lines = ['# Managed by NEXUS Git Deployment'];
  for (const ev of envVars) {
    const cleanVal = ev.value.replace(/[\r\n\0]/g, '');
    const needsQuotes = cleanVal === '' || /[\s#"'`$=\\]/.test(cleanVal);
    if (needsQuotes) {
      const escaped = cleanVal.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
      lines.push(`${ev.key}="${escaped}"`);
    } else {
      lines.push(`${ev.key}=${cleanVal}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

export function parseGitLogCommitsOutput(stdout: string): DeploymentCommit[] {
  if (!stdout.trim()) return [];
  const commits: DeploymentCommit[] = [];
  for (const line of stdout.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const parts = trimmed.split('\x1f');
    if (parts.length < 5) continue;
    const [hash, shortHash, message, author, relativeDate] = parts;
    commits.push({
      hash: hash.trim(),
      shortHash: shortHash.trim(),
      message: message.trim(),
      author: author.trim(),
      relativeDate: relativeDate.trim(),
    });
  }
  return commits;
}

export async function syncDeploymentDotEnvOnOs(
  targetPath: string,
  envVars: DeploymentEnvVar[],
): Promise<{ ok: boolean; envPath: string; error?: string }> {
  try {
    await vpsShell.mkdir(targetPath, { recursive: true });
    const envPath = path.posix.join(targetPath, '.env');
    const content = serializeDotEnvFile(envVars);
    fs.writeFileSync(envPath, content, { encoding: 'utf-8', mode: 0o600 });
    fs.chmodSync(envPath, 0o600);
    return { ok: true, envPath };
  } catch (err) {
    return {
      ok: false,
      envPath: path.posix.join(targetPath, '.env'),
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function readGitHeadInfoOnOs(targetPath: string): Promise<{
  ok: boolean;
  commitHash: string;
  fullHash: string;
  commitMessage: string;
}> {
  const shortRes = await runSafeCommand('git', ['rev-parse', '--short', 'HEAD'], {
    cwd: targetPath,
    timeout: 10_000,
  });
  const fullRes = await runSafeCommand('git', ['rev-parse', 'HEAD'], {
    cwd: targetPath,
    timeout: 10_000,
  });
  const msgRes = await runSafeCommand('git', ['log', '-1', '--pretty=%s'], {
    cwd: targetPath,
    timeout: 10_000,
  });

  return {
    ok: shortRes.success && Boolean(shortRes.stdout),
    commitHash: shortRes.stdout.trim(),
    fullHash: fullRes.stdout.trim(),
    commitMessage: msgRes.stdout.trim(),
  };
}

export async function readGitCommitsOnOs(
  targetPath: string,
  limit = 12,
): Promise<{ ok: boolean; commits: DeploymentCommit[]; error?: string }> {
  if (!fs.existsSync(path.posix.join(targetPath, '.git'))) {
    return { ok: false, commits: [], error: 'Git repository has not been cloned into target directory yet.' };
  }
  const safeLimit = Math.max(1, Math.min(30, Math.trunc(limit)));
  const res = await runSafeCommand(
    'git',
    ['log', `-n`, String(safeLimit), '--pretty=format:%H%x1f%h%x1f%s%x1f%an%x1f%cr'],
    { cwd: targetPath, timeout: 10_000 },
  );
  if (!res.success) {
    return {
      ok: false,
      commits: [],
      error: res.stderr || `git log failed with exit code ${res.code}`,
    };
  }
  return { ok: true, commits: parseGitLogCommitsOutput(res.stdout) };
}

export function buildPipelineCommandEnv(envVars: DeploymentEnvVar[]): Record<string, string> {
  const extra: Record<string, string> = {};
  for (const ev of envVars) {
    if (BLOCKED_PROTECTED_ENV_KEYS.has(ev.key)) continue;
    extra[ev.key] = ev.value;
  }
  return buildSanitizedEnv(extra);
}

export async function runParsedCommandChainOnOs(
  steps: ParsedCommandStep[],
  options: {
    cwd: string;
    envVars: DeploymentEnvVar[];
    onLine: (line: string) => void;
    timeoutMs?: number;
  },
): Promise<{ ok: boolean; error?: string }> {
  const stepTimeout = options.timeoutMs ?? 120_000;
  const cmdEnv = buildPipelineCommandEnv(options.envVars);
  const resolvedCwd = path.posix.resolve(options.cwd);

  for (const step of steps) {
    const ts = new Date().toISOString().slice(11, 19);
    options.onLine(`[${ts}] $ ${step.display}`);

    let success = false;
    let code = 1;
    let stdout = '';
    let stderr = '';

    if (step.binary.startsWith('./')) {
      const localBin = path.posix.resolve(resolvedCwd, step.binary);
      if (!localBin.startsWith(`${resolvedCwd}/`) || !fs.existsSync(localBin)) {
        const msg = `Workspace executable "${step.binary}" not found inside ${resolvedCwd}.`;
        options.onLine(`[${ts}] ERROR: ${msg}`);
        return { ok: false, error: msg };
      }
      try {
        const res = await vpsShell.spawn(localBin, step.args, {
          cwd: resolvedCwd,
          env: cmdEnv,
          shell: false,
          timeout: stepTimeout,
        });
        success = res.success;
        code = res.code;
        stdout = res.stdout.trim();
        stderr = res.stderr.trim();
      } catch (err) {
        success = false;
        stderr = err instanceof Error ? err.message : String(err);
      }
    } else {
      const res = await runSafeCommand(step.binary, step.args, {
        cwd: resolvedCwd,
        env: cmdEnv,
        timeout: stepTimeout,
      });
      success = res.success;
      code = res.code;
      stdout = res.stdout;
      stderr = res.stderr;
    }

    if (stdout) {
      for (const line of stdout.split('\n')) {
        if (line.trim()) options.onLine(`  ${line}`);
      }
    }
    if (stderr) {
      for (const line of stderr.split('\n')) {
        if (line.trim()) options.onLine(`  [stderr] ${line}`);
      }
    }

    if (!success) {
      const errMsg = `Command "${step.display}" exited with code ${code}${stderr ? `: ${stderr.split('\n')[0]}` : ''}`;
      options.onLine(`[${new Date().toISOString().slice(11, 19)}] FAILED: ${errMsg}`);
      return { ok: false, error: errMsg };
    }
  }

  return { ok: true };
}
