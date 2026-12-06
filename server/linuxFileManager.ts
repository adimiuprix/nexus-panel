import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import type { FileEntry } from '../src/types/nexus.ts';
import { joinPosixPath, normalizePosixPath, validateFilePath } from '../src/utils/nexusRules.ts';

const TRASH_DIR = '/.trash';
const TRASH_META_PATH = '/.trash/.nexus-trash-meta.json';
const MAX_EDITABLE_BYTES = 2 * 1024 * 1024;
const MAX_TREE_CHILDREN = 200;
const MAX_SEARCH_RESULTS = 250;
const SKIP_WALK_DIRS = new Set(['/proc', '/sys', '/dev', '/run']);

const PROTECTED_SYSTEM_PATHS = new Set([
  '/',
  '/bin',
  '/boot',
  '/dev',
  '/etc',
  '/home',
  '/lib',
  '/lib32',
  '/lib64',
  '/libx32',
  '/media',
  '/mnt',
  '/opt',
  '/proc',
  '/root',
  '/run',
  '/sbin',
  '/srv',
  '/sys',
  '/tmp',
  '/usr',
  '/var',
  '/app',
  '/app/applet',
  '/app/applet/db',
  TRASH_DIR,
]);

let idMapsCache: {
  expiresAt: number;
  users: Map<number, string>;
  groups: Map<number, string>;
} | null = null;

function getPosixIdMaps(): { users: Map<number, string>; groups: Map<number, string> } {
  const now = Date.now();
  if (idMapsCache && idMapsCache.expiresAt > now) {
    return idMapsCache;
  }
  const users = new Map<number, string>();
  const groups = new Map<number, string>();

  try {
    const passwd = fs.readFileSync('/etc/passwd', 'utf8');
    for (const line of passwd.split('\n')) {
      const parts = line.split(':');
      if (parts.length >= 3) {
        const uid = Number(parts[2]);
        if (Number.isInteger(uid)) users.set(uid, parts[0]);
      }
    }
  } catch {
    // Fallback to numeric UIDs if /etc/passwd cannot be read
  }

  try {
    const groupFile = fs.readFileSync('/etc/group', 'utf8');
    for (const line of groupFile.split('\n')) {
      const parts = line.split(':');
      if (parts.length >= 3) {
        const gid = Number(parts[2]);
        if (Number.isInteger(gid)) groups.set(gid, parts[0]);
      }
    }
  } catch {
    // Fallback to numeric GIDs if /etc/group cannot be read
  }

  idMapsCache = { expiresAt: now + 30_000, users, groups };
  return idMapsCache;
}

function formatOwner(uid: number, gid: number): string {
  const { users, groups } = getPosixIdMaps();
  return `${users.get(uid) ?? String(uid)}:${groups.get(gid) ?? String(gid)}`;
}

function formatTimestamp(date: Date): string {
  const yyyy = date.getUTCFullYear();
  const mm = String(date.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(date.getUTCDate()).padStart(2, '0');
  const hh = String(date.getUTCHours()).padStart(2, '0');
  const min = String(date.getUTCMinutes()).padStart(2, '0');
  return `${yyyy}-${mm}-${dd} ${hh}:${min}`;
}

function formatOctalPerms(mode: number): string {
  return `0${(mode & 0o777).toString(8).padStart(3, '0')}`;
}

function isArchiveName(name: string): boolean {
  const lower = name.toLowerCase();
  return (
    lower.endsWith('.zip') ||
    lower.endsWith('.tar.gz') ||
    lower.endsWith('.tgz') ||
    lower.endsWith('.tar') ||
    lower.endsWith('.gz') ||
    lower.endsWith('.bz2') ||
    lower.endsWith('.xz')
  );
}

function isProtectedPath(targetPath: string): boolean {
  const normalized = normalizePosixPath(targetPath);
  if (PROTECTED_SYSTEM_PATHS.has(normalized)) return true;
  if (
    normalized.startsWith('/app/applet/db/') ||
    normalized.endsWith('.sqlite') ||
    normalized.endsWith('.sqlite3')
  ) {
    return true;
  }
  return false;
}

function resolveNearestExistingRealPath(targetPath: string): string | null {
  let cursor = targetPath;
  while (true) {
    try {
      return fs.realpathSync(cursor);
    } catch {
      if (cursor === '/') return '/';
      const parent = path.posix.dirname(cursor);
      if (parent === cursor) return null;
      cursor = parent;
    }
  }
}

export function validateLinuxPath(
  requestedPath: string,
  options: { checkRealTarget?: boolean } = {},
): { valid: boolean; normalizedPath: string; error?: string } {
  const check = validateFilePath('/', requestedPath);
  if (!check.valid) return check;

  const normalized = check.normalizedPath;
  const realAncestor = resolveNearestExistingRealPath(normalized);
  if (realAncestor) {
    const ancestorCheck = validateFilePath('/', realAncestor);
    if (!ancestorCheck.valid) {
      return {
        valid: false,
        normalizedPath: normalized,
        error: ancestorCheck.error,
      };
    }
  }

  if (options.checkRealTarget && fs.existsSync(normalized)) {
    try {
      const real = fs.realpathSync(normalized);
      const realCheck = validateFilePath('/', real);
      if (!realCheck.valid) {
        return {
          valid: false,
          normalizedPath: normalized,
          error: realCheck.error,
        };
      }
    } catch (err) {
      return {
        valid: false,
        normalizedPath: normalized,
        error: err instanceof Error ? err.message : 'Unable to resolve path.',
      };
    }
  }

  return { valid: true, normalizedPath: normalized };
}

function readTrashMeta(): Record<string, { originalDir: string }> {
  try {
    if (!fs.existsSync(TRASH_META_PATH)) return {};
    const parsed = JSON.parse(fs.readFileSync(TRASH_META_PATH, 'utf8')) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, { originalDir: string }>;
    }
  } catch {
    // Ignore malformed metadata
  }
  return {};
}

function writeTrashMeta(meta: Record<string, { originalDir: string }>): void {
  fs.mkdirSync(TRASH_DIR, { recursive: true });
  fs.writeFileSync(TRASH_META_PATH, JSON.stringify(meta, null, 2), 'utf8');
}

function statToFileEntry(
  fullPath: string,
  name: string,
  trashMeta?: Record<string, { originalDir: string }>,
): FileEntry | null {
  try {
    const lst = fs.lstatSync(fullPath);
    let st = lst;
    let isDir = lst.isDirectory();

    if (lst.isSymbolicLink()) {
      try {
        const real = fs.realpathSync(fullPath);
        if (!validateFilePath('/', real).valid) {
          return null;
        }
        st = fs.statSync(fullPath);
        isDir = st.isDirectory();
      } catch {
        // Broken symlink: represent as file entry without following target
        isDir = false;
      }
    }

    const type: FileEntry['type'] = isDir
      ? 'dir'
      : isArchiveName(name)
        ? 'archive'
        : 'file';

    return {
      name,
      path: fullPath,
      type,
      sizeBytes: isDir ? 4096 : st.size,
      permissions: formatOctalPerms(st.mode),
      owner: formatOwner(st.uid, st.gid),
      modifiedAt: formatTimestamp(st.mtime),
      originalDir: trashMeta?.[name]?.originalDir,
    };
  } catch {
    return null;
  }
}

export function listLinuxDirectory(dirPath: string): FileEntry[] {
  const normalized = normalizePosixPath(dirPath);
  const trashMeta = normalized === TRASH_DIR ? readTrashMeta() : undefined;
  const dirents = fs.readdirSync(normalized, { withFileTypes: true });
  const results: FileEntry[] = [];

  for (const dirent of dirents) {
    if (normalized === TRASH_DIR && dirent.name === '.nexus-trash-meta.json') {
      continue;
    }
    const fullPath = joinPosixPath(normalized, dirent.name);
    if (!validateFilePath('/', fullPath).valid) continue;
    const entry = statToFileEntry(fullPath, dirent.name, trashMeta);
    if (entry) results.push(entry);
  }

  return results.sort((a, b) => {
    if (a.type === 'dir' && b.type !== 'dir') return -1;
    if (a.type !== 'dir' && b.type === 'dir') return 1;
    return a.name.localeCompare(b.name);
  });
}

export function listLinuxFiles(requestedDir: string): {
  path?: string;
  entries?: FileEntry[];
  error?: string;
} {
  const check = validateLinuxPath((requestedDir || '/var/www').trim(), {
    checkRealTarget: true,
  });
  if (!check.valid) return { error: check.error };

  const dir = check.normalizedPath;
  if (dir === TRASH_DIR && !fs.existsSync(TRASH_DIR)) {
    try {
      fs.mkdirSync(TRASH_DIR, { recursive: true });
    } catch {
      // Ignore if unable to initialize trash
    }
  }

  try {
    const st = fs.statSync(dir);
    if (!st.isDirectory()) {
      return { error: `"${dir}" is not a directory.` };
    }
    return {
      path: dir,
      entries: listLinuxDirectory(dir),
    };
  } catch (err) {
    return {
      error: err instanceof Error ? err.message : `Cannot open directory "${dir}".`,
    };
  }
}

function readSubdirectories(dirPath: string): { name: string; path: string }[] {
  const normalized = normalizePosixPath(dirPath);
  if (normalized !== '/' && SKIP_WALK_DIRS.has(normalized)) return [];
  try {
    const dirents = fs.readdirSync(normalized, { withFileTypes: true });
    const children: { name: string; path: string }[] = [];
    for (const dirent of dirents) {
      if (normalized === TRASH_DIR && dirent.name === '.nexus-trash-meta.json') continue;
      const fullPath = joinPosixPath(normalized, dirent.name);
      if (!validateFilePath('/', fullPath).valid) continue;
      if (SKIP_WALK_DIRS.has(fullPath)) continue;

      let isDir = dirent.isDirectory();
      if (!isDir && dirent.isSymbolicLink()) {
        try {
          const real = fs.realpathSync(fullPath);
          if (!validateFilePath('/', real).valid) continue;
          isDir = fs.statSync(fullPath).isDirectory();
        } catch {
          isDir = false;
        }
      }
      if (isDir) {
        children.push({ name: dirent.name, path: fullPath });
      }
    }
    children.sort((a, b) => a.name.localeCompare(b.name));
    return children.slice(0, MAX_TREE_CHILDREN);
  } catch {
    return [];
  }
}

export function getLinuxFileTree(
  focusDir = '/var/www',
  extraPaths: string[] = [],
): Record<string, { name: string; path: string }[]> {
  const tree: Record<string, { name: string; path: string }[]> = {};
  const toPopulate = new Set<string>(['/']);

  const addWithAncestors = (rawPath: string) => {
    const check = validateLinuxPath(rawPath);
    if (!check.valid) return;
    const parts = check.normalizedPath.split('/').filter(Boolean);
    let acc = '';
    for (const part of parts) {
      acc += `/${part}`;
      toPopulate.add(acc);
    }
  };

  addWithAncestors('/var/www');
  addWithAncestors(focusDir);
  for (const extra of extraPaths) {
    addWithAncestors(extra);
  }

  const peekChildren = new Set<string>();
  for (const dirPath of toPopulate) {
    const subs = readSubdirectories(dirPath);
    tree[dirPath] = subs;
    for (const sub of subs) {
      peekChildren.add(sub.path);
    }
  }

  for (const childPath of peekChildren) {
    if (!tree[childPath]) {
      tree[childPath] = readSubdirectories(childPath);
    }
  }

  return tree;
}

export function searchLinuxFiles(
  query: string,
  scope: 'all' | 'current',
  dirPath: string,
): FileEntry[] {
  const q = query.trim().toLowerCase();
  const check = validateLinuxPath(dirPath || '/var/www', { checkRealTarget: true });
  if (!check.valid) return [];
  const currentDir = check.normalizedPath;

  if (!q) {
    return listLinuxDirectory(currentDir);
  }

  if (scope === 'current') {
    return listLinuxDirectory(currentDir).filter(
      (entry) =>
        entry.name.toLowerCase().includes(q) || entry.path.toLowerCase().includes(q),
    );
  }

  const results: FileEntry[] = [];
  const queue: { dir: string; depth: number }[] =
    currentDir === '/'
      ? [
          { dir: '/var/www', depth: 0 },
          { dir: '/etc/nginx', depth: 0 },
          { dir: '/srv', depth: 0 },
          { dir: '/home', depth: 0 },
          { dir: '/tmp', depth: 0 },
          { dir: '/app/applet', depth: 0 },
        ].filter((item) => fs.existsSync(item.dir))
      : [{ dir: currentDir, depth: 0 }];

  const visited = new Set<string>();
  while (queue.length > 0 && results.length < MAX_SEARCH_RESULTS) {
    const next = queue.shift()!;
    if (visited.has(next.dir) || SKIP_WALK_DIRS.has(next.dir)) continue;
    visited.add(next.dir);

    let items: FileEntry[];
    try {
      items = listLinuxDirectory(next.dir);
    } catch {
      continue;
    }

    for (const item of items) {
      if (item.name.toLowerCase().includes(q) || item.path.toLowerCase().includes(q)) {
        results.push(item);
        if (results.length >= MAX_SEARCH_RESULTS) break;
      }
      if (
        item.type === 'dir' &&
        next.depth < 4 &&
        item.name !== 'node_modules' &&
        item.name !== '.git' &&
        !SKIP_WALK_DIRS.has(item.path)
      ) {
        queue.push({ dir: item.path, depth: next.depth + 1 });
      }
    }
  }

  return results;
}

export function readLinuxFileContent(requestedPath: string): {
  entry?: FileEntry;
  content?: string;
  error?: string;
} {
  const check = validateLinuxPath(requestedPath, { checkRealTarget: true });
  if (!check.valid) return { error: check.error };
  const targetPath = check.normalizedPath;

  try {
    const st = fs.statSync(targetPath);
    if (st.isDirectory()) {
      return { error: 'Cannot open a directory in the file editor.' };
    }
    if (st.size > MAX_EDITABLE_BYTES) {
      return {
        error: `File exceeds the ${Math.round(MAX_EDITABLE_BYTES / (1024 * 1024))} MB editor limit. Use Download instead.`,
      };
    }

    const buf = fs.readFileSync(targetPath);
    const probeLen = Math.min(buf.length, 8192);
    for (let i = 0; i < probeLen; i++) {
      if (buf[i] === 0) {
        return {
          error: 'Binary files cannot be edited as text. Use Download instead.',
        };
      }
    }

    const entry = statToFileEntry(targetPath, path.posix.basename(targetPath));
    if (!entry) return { error: 'Unable to stat file.' };
    return {
      entry: { ...entry, content: buf.toString('utf8') },
      content: buf.toString('utf8'),
    };
  } catch (err) {
    return {
      error: err instanceof Error ? err.message : 'Unable to read file.',
    };
  }
}

export function getLinuxFileForDownload(requestedPath: string): {
  filePath?: string;
  fileName?: string;
  error?: string;
} {
  const check = validateLinuxPath(requestedPath, { checkRealTarget: true });
  if (!check.valid) return { error: check.error };
  try {
    const st = fs.statSync(check.normalizedPath);
    if (st.isDirectory()) {
      return { error: 'Compress the folder into an archive before downloading.' };
    }
    return {
      filePath: check.normalizedPath,
      fileName: path.posix.basename(check.normalizedPath),
    };
  } catch (err) {
    return {
      error: err instanceof Error ? err.message : 'File not found.',
    };
  }
}

/* --- Pure-Node Standard ZIP Archive Builder (no external zip binary required) --- */
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function collectZipEntries(
  baseDir: string,
  relNames: string[],
): { zipPath: string; data: Buffer; isDir: boolean; mode: number }[] {
  const collected: { zipPath: string; data: Buffer; isDir: boolean; mode: number }[] = [];

  const walk = (diskPath: string, zipRel: string) => {
    const lst = fs.lstatSync(diskPath);
    if (lst.isSymbolicLink()) return;
    if (lst.isDirectory()) {
      const dirName = zipRel.endsWith('/') ? zipRel : `${zipRel}/`;
      collected.push({
        zipPath: dirName,
        data: Buffer.alloc(0),
        isDir: true,
        mode: lst.mode,
      });
      for (const child of fs.readdirSync(diskPath)) {
        walk(path.posix.join(diskPath, child), path.posix.join(zipRel, child));
      }
    } else if (lst.isFile()) {
      collected.push({
        zipPath: zipRel,
        data: fs.readFileSync(diskPath),
        isDir: false,
        mode: lst.mode,
      });
    }
  };

  for (const name of relNames) {
    const full = joinPosixPath(baseDir, name);
    if (fs.existsSync(full)) {
      walk(full, name);
    }
  }
  return collected;
}

export function buildZipArchiveBuffer(baseDir: string, relNames: string[]): Buffer {
  const items = collectZipEntries(baseDir, relNames);
  const localChunks: Buffer[] = [];
  const centralChunks: Buffer[] = [];
  let offset = 0;

  const now = new Date();
  const dosTime =
    ((now.getUTCHours() & 0x1f) << 11) |
    ((now.getUTCMinutes() & 0x3f) << 5) |
    ((now.getUTCSeconds() >> 1) & 0x1f);
  const dosDate =
    ((Math.max(1980, now.getUTCFullYear()) - 1980) << 9) |
    (((now.getUTCMonth() + 1) & 0x0f) << 5) |
    (now.getUTCDate() & 0x1f);

  for (const item of items) {
    const nameBuf = Buffer.from(item.zipPath, 'utf8');
    const uncompressed = item.data;
    const compressed = item.isDir ? Buffer.alloc(0) : zlib.deflateRawSync(uncompressed);
    const method = item.isDir ? 0 : 8;
    const crc = item.isDir ? 0 : crc32(uncompressed);

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 flag
    localHeader.writeUInt16LE(method, 8);
    localHeader.writeUInt16LE(dosTime, 10);
    localHeader.writeUInt16LE(dosDate, 12);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(uncompressed.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localChunks.push(localHeader, nameBuf, compressed);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE((3 << 8) | 20, 4); // UNIX + PKZIP 2.0
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0x0800, 8);
    centralHeader.writeUInt16LE(method, 10);
    centralHeader.writeUInt16LE(dosTime, 12);
    centralHeader.writeUInt16LE(dosDate, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(uncompressed.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(((item.mode & 0xffff) << 16) >>> 0, 38);
    centralHeader.writeUInt32LE(offset, 42);

    centralChunks.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + compressed.length;
  }

  const centralDirBuf = Buffer.concat(centralChunks);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(items.length, 8);
  eocd.writeUInt16LE(items.length, 10);
  eocd.writeUInt32LE(centralDirBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localChunks, centralDirBuf, eocd]);
}

function assertCleanEntryName(rawName: unknown): string | null {
  const clean = String(rawName ?? '').trim();
  if (!clean || clean === '.' || clean === '..' || clean.includes('/') || clean.includes('\0')) {
    return null;
  }
  return clean;
}

function moveEntryCrossDeviceSafe(srcPath: string, destPath: string): void {
  try {
    fs.renameSync(srcPath, destPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code !== 'EXDEV') throw err;
    fs.cpSync(srcPath, destPath, { recursive: true, force: true });
    fs.rmSync(srcPath, { recursive: true, force: true });
  }
}

export function validateArchiveMemberPaths(
  memberPaths: string[],
  destDir: string,
): { valid: boolean; error?: string } {
  const normalizedDest = normalizePosixPath(destDir);
  for (const rawMember of memberPaths) {
    const member = rawMember.trim();
    if (!member) continue;
    if (member.includes('\0') || member.startsWith('/') || member.split('/').includes('..')) {
      return {
        valid: false,
        error: `Unsafe archive entry path "${member}" blocked by extraction security check.`,
      };
    }
    const resolved = path.posix.resolve(normalizedDest, member);
    if (resolved !== normalizedDest && !resolved.startsWith(`${normalizedDest}/`)) {
      return {
        valid: false,
        error: `Archive entry "${member}" escapes destination directory.`,
      };
    }
  }
  return { valid: true };
}

export interface LinuxMutationAudit {
  action: string;
  resource: string;
  details: string;
  severity: 'info' | 'warning' | 'high-risk';
}

export function mutateLinuxFiles(payload: {
  action: string;
  dirPath?: string;
  name?: string;
  names?: string[];
  newName?: string;
  targetDir?: string;
  type?: 'file' | 'dir';
  content?: string;
  permissions?: string;
  files?: { name: string; sizeBytes?: number; content?: string; contentBase64?: string }[];
  format?: 'zip' | 'tar.gz';
  archiveName?: string;
  permanent?: boolean;
}): { entries?: FileEntry[]; audits?: LinuxMutationAudit[]; error?: string } {
  const {
    action,
    dirPath,
    name,
    names,
    newName,
    targetDir,
    type,
    content,
    permissions,
    files,
    format,
    archiveName,
    permanent,
  } = payload;

  const check = validateLinuxPath(String(dirPath || '/var/www'), { checkRealTarget: true });
  if (!check.valid) return { error: check.error };
  const dir = check.normalizedPath;
  const audits: LinuxMutationAudit[] = [];

  try {
    if (action === 'create') {
      const cleanName = assertCleanEntryName(name);
      if (!cleanName) return { error: 'Invalid file or directory name.' };
      const fullPath = joinPosixPath(dir, cleanName);
      const targetCheck = validateLinuxPath(fullPath);
      if (!targetCheck.valid) return { error: targetCheck.error };
      if (isProtectedPath(fullPath)) {
        return { error: `Path "${fullPath}" is protected.` };
      }
      if (fs.existsSync(fullPath)) {
        return { error: `"${cleanName}" already exists in this directory.` };
      }

      if (type === 'dir') {
        fs.mkdirSync(fullPath, { recursive: false, mode: 0o755 });
        audits.push({
          action: 'FILE_CREATE',
          resource: fullPath,
          details: 'Created directory (0755)',
          severity: 'info',
        });
      } else {
        fs.writeFileSync(fullPath, String(content ?? ''), {
          encoding: 'utf8',
          mode: 0o644,
          flag: 'wx',
        });
        audits.push({
          action: 'FILE_CREATE',
          resource: fullPath,
          details: 'Created file (0644)',
          severity: 'info',
        });
      }
      return { entries: listLinuxDirectory(dir), audits };
    }

    if (action === 'upload') {
      const incoming = Array.isArray(files) ? files : [];
      if (incoming.length === 0) return { error: 'Select at least one file to upload.' };

      for (const rawFile of incoming) {
        const cleanName = assertCleanEntryName(rawFile?.name);
        if (!cleanName) {
          return { error: `Invalid uploaded filename "${String(rawFile?.name ?? '')}".` };
        }
        const fullPath = joinPosixPath(dir, cleanName);
        const targetCheck = validateLinuxPath(fullPath);
        if (!targetCheck.valid) return { error: targetCheck.error };
        if (isProtectedPath(fullPath)) {
          return { error: `Path "${fullPath}" is protected.` };
        }

        const buf =
          typeof rawFile?.contentBase64 === 'string' && rawFile.contentBase64.length > 0
            ? Buffer.from(rawFile.contentBase64, 'base64')
            : Buffer.from(String(rawFile?.content ?? ''), 'utf8');

        fs.writeFileSync(fullPath, buf, { mode: 0o644 });
        audits.push({
          action: 'FILE_UPLOAD',
          resource: fullPath,
          details: `Uploaded ${cleanName} (${buf.length} bytes)`,
          severity: 'info',
        });
      }
      return { entries: listLinuxDirectory(dir), audits };
    }

    if (action === 'save') {
      const cleanName = assertCleanEntryName(name);
      if (!cleanName) return { error: 'Invalid file name.' };
      const fullPath = joinPosixPath(dir, cleanName);
      const targetCheck = validateLinuxPath(fullPath, { checkRealTarget: true });
      if (!targetCheck.valid) return { error: targetCheck.error };
      if (isProtectedPath(fullPath)) {
        return { error: `Path "${fullPath}" is protected.` };
      }
      if (!fs.existsSync(fullPath)) return { error: 'File not found.' };
      if (fs.statSync(fullPath).isDirectory()) {
        return { error: 'Cannot save text content to a directory.' };
      }

      const nextContent = String(content ?? '');
      fs.writeFileSync(fullPath, nextContent, 'utf8');
      audits.push({
        action: 'FILE_EDIT',
        resource: fullPath,
        details: `Saved file contents (${Buffer.byteLength(nextContent, 'utf8')} bytes)`,
        severity: 'info',
      });
      return { entries: listLinuxDirectory(dir), audits };
    }

    if (action === 'rename') {
      const oldClean = assertCleanEntryName(name);
      const newClean = assertCleanEntryName(newName);
      if (!oldClean || !newClean) return { error: 'Invalid name.' };

      const oldPath = joinPosixPath(dir, oldClean);
      const newPath = joinPosixPath(dir, newClean);
      const oldCheck = validateLinuxPath(oldPath, { checkRealTarget: true });
      const newCheck = validateLinuxPath(newPath);
      if (!oldCheck.valid) return { error: oldCheck.error };
      if (!newCheck.valid) return { error: newCheck.error };
      if (isProtectedPath(oldPath) || isProtectedPath(newPath)) {
        return { error: 'Cannot rename protected system directory or database file.' };
      }
      if (!fs.existsSync(oldPath)) return { error: 'Entry not found.' };
      if (oldClean !== newClean && fs.existsSync(newPath)) {
        return { error: `"${newClean}" already exists in this directory.` };
      }

      fs.renameSync(oldPath, newPath);
      audits.push({
        action: 'FILE_RENAME',
        resource: oldPath,
        details: `Renamed to ${newPath}`,
        severity: 'info',
      });
      return { entries: listLinuxDirectory(dir), audits };
    }

    if (action === 'copy' || action === 'move') {
      const selectedNames: string[] = Array.isArray(names)
        ? names.map(String)
        : name
          ? [String(name)]
          : [];
      if (selectedNames.length === 0) return { error: 'Select at least one item.' };

      const destCheck = validateLinuxPath(String(targetDir || ''), { checkRealTarget: true });
      if (!destCheck.valid) return { error: destCheck.error };
      const destPath = destCheck.normalizedPath;
      fs.mkdirSync(destPath, { recursive: true });

      for (const rawItem of selectedNames) {
        const cleanItem = assertCleanEntryName(rawItem);
        if (!cleanItem) continue;
        const srcPath = joinPosixPath(dir, cleanItem);
        if (!validateLinuxPath(srcPath, { checkRealTarget: true }).valid) {
          return {
            error: `Restricted entry "${srcPath}" cannot be ${action === 'copy' ? 'copied' : 'moved'}.`,
          };
        }
        if (!fs.existsSync(srcPath)) continue;
        if (action === 'move' && isProtectedPath(srcPath)) {
          return { error: `Protected system path "${srcPath}" cannot be moved.` };
        }

        const nextEntryPath = joinPosixPath(destPath, cleanItem);
        if (!validateLinuxPath(nextEntryPath).valid || isProtectedPath(nextEntryPath)) {
          return { error: `Destination "${nextEntryPath}" is restricted.` };
        }

        const isDir = fs.statSync(srcPath).isDirectory();
        if (isDir && (destPath === srcPath || destPath.startsWith(`${srcPath}/`))) {
          return {
            error: `Cannot ${action} folder "${cleanItem}" into itself or a subdirectory.`,
          };
        }

        if (srcPath === nextEntryPath) continue;

        if (action === 'copy') {
          fs.cpSync(srcPath, nextEntryPath, { recursive: true, force: true });
        } else {
          moveEntryCrossDeviceSafe(srcPath, nextEntryPath);
        }
        audits.push({
          action: action === 'copy' ? 'FILE_COPY' : 'FILE_MOVE',
          resource: srcPath,
          details: `${action === 'copy' ? 'Copied' : 'Moved'} to ${nextEntryPath}`,
          severity: 'info',
        });
      }
      return { entries: listLinuxDirectory(dir), audits };
    }

    if (action === 'chmod') {
      const selectedNames: string[] = Array.isArray(names)
        ? names.map(String)
        : name
          ? [String(name)]
          : [];
      if (!/^0?[0-7]{3}$/.test(String(permissions ?? ''))) {
        return { error: 'Permissions must be valid octal mode (e.g., 0644 or 0755).' };
      }
      const modeStr = String(permissions).padStart(4, '0');
      const modeInt = parseInt(modeStr, 8);
      let updated = 0;

      for (const rawItem of selectedNames) {
        const cleanItem = assertCleanEntryName(rawItem);
        if (!cleanItem) continue;
        const targetPath = joinPosixPath(dir, cleanItem);
        const targetCheck = validateLinuxPath(targetPath, { checkRealTarget: true });
        if (!targetCheck.valid) return { error: targetCheck.error };
        if (isProtectedPath(targetPath)) {
          return { error: `Protected system path "${targetPath}" cannot be modified.` };
        }
        if (!fs.existsSync(targetPath)) continue;

        fs.chmodSync(targetPath, modeInt);
        audits.push({
          action: 'FILE_CHMOD',
          resource: targetPath,
          details: `Changed permissions to ${modeStr}`,
          severity: 'info',
        });
        updated++;
      }

      if (updated === 0) return { error: 'Entry not found.' };
      return { entries: listLinuxDirectory(dir), audits };
    }

    if (action === 'compress') {
      const selectedNames: string[] = (
        Array.isArray(names) ? names.map(String) : name ? [String(name)] : []
      )
        .map((item) => assertCleanEntryName(item))
        .filter((item): item is string => Boolean(item));
      if (selectedNames.length === 0) return { error: 'Select at least one item to compress.' };

      const ext = format === 'zip' ? '.zip' : '.tar.gz';
      const rawArchive = String(
        archiveName || (selectedNames.length === 1 ? selectedNames[0] : 'archive'),
      ).trim();
      const baseArchive = rawArchive.replace(/\.(tar\.gz|tgz|zip)$/i, '') || 'archive';
      const finalArchiveName = assertCleanEntryName(`${baseArchive}${ext}`);
      if (!finalArchiveName) return { error: 'Invalid archive name.' };

      const fullArchivePath = joinPosixPath(dir, finalArchiveName);
      const targetCheck = validateLinuxPath(fullArchivePath);
      if (!targetCheck.valid) return { error: targetCheck.error };
      if (isProtectedPath(fullArchivePath)) {
        return { error: `Path "${fullArchivePath}" is protected.` };
      }

      for (const item of selectedNames) {
        const srcPath = joinPosixPath(dir, item);
        if (!validateLinuxPath(srcPath, { checkRealTarget: true }).valid) {
          return { error: `Restricted entry "${srcPath}" cannot be archived.` };
        }
        if (!fs.existsSync(srcPath)) {
          return { error: `Source entry "${item}" does not exist.` };
        }
      }

      if (format === 'zip') {
        const zipBuf = buildZipArchiveBuffer(dir, selectedNames);
        fs.writeFileSync(fullArchivePath, zipBuf, { mode: 0o644 });
      } else {
        const tarEntries = selectedNames.map((entry) => `./${entry}`);
        execFileSync('tar', ['-czf', fullArchivePath, '-C', dir, '--', ...tarEntries], {
          stdio: 'pipe',
        });
      }

      audits.push({
        action: 'FILE_COMPRESS',
        resource: fullArchivePath,
        details: `Compressed ${selectedNames.join(', ')} into ${finalArchiveName}`,
        severity: 'info',
      });
      return { entries: listLinuxDirectory(dir), audits };
    }

    if (action === 'extract') {
      const cleanArchive = assertCleanEntryName(name);
      if (!cleanArchive) return { error: 'Invalid archive name.' };
      const archivePath = joinPosixPath(dir, cleanArchive);
      const archiveCheck = validateLinuxPath(archivePath, { checkRealTarget: true });
      if (!archiveCheck.valid) return { error: archiveCheck.error };
      if (!fs.existsSync(archivePath)) return { error: 'Archive not found.' };

      const destCheck = validateLinuxPath(String(targetDir || dir), { checkRealTarget: true });
      if (!destCheck.valid) return { error: destCheck.error };
      const destPath = destCheck.normalizedPath;
      fs.mkdirSync(destPath, { recursive: true });

      const lower = cleanArchive.toLowerCase();
      if (lower.endsWith('.zip')) {
        const listing = execFileSync('unzip', ['-Z1', archivePath], {
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        const memberCheck = validateArchiveMemberPaths(listing.split(/\r?\n/), destPath);
        if (!memberCheck.valid) return { error: memberCheck.error };
        execFileSync('unzip', ['-o', '-q', archivePath, '-d', destPath], { stdio: 'pipe' });
      } else if (lower.endsWith('.tar.gz') || lower.endsWith('.tgz') || lower.endsWith('.tar')) {
        const listFlag = lower.endsWith('.tar') ? '-tf' : '-tzf';
        const verboseFlag = lower.endsWith('.tar') ? '-tvf' : '-tvzf';
        const listing = execFileSync('tar', [listFlag, archivePath], {
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        const memberCheck = validateArchiveMemberPaths(listing.split(/\r?\n/), destPath);
        if (!memberCheck.valid) return { error: memberCheck.error };
        const verboseListing = execFileSync('tar', [verboseFlag, archivePath], {
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        if (verboseListing.split(/\r?\n/).some((line) => line.startsWith('l'))) {
          return { error: 'Archive contains symbolic links which are blocked during extraction.' };
        }
        const extractFlag = lower.endsWith('.tar') ? '-xf' : '-xzf';
        execFileSync('tar', [extractFlag, archivePath, '-C', destPath], { stdio: 'pipe' });
      } else {
        return { error: 'Unsupported archive format. Supported formats: .zip, .tar.gz, .tgz, .tar.' };
      }

      audits.push({
        action: 'FILE_EXTRACT',
        resource: archivePath,
        details: `Extracted archive into ${destPath}`,
        severity: 'info',
      });
      return { entries: listLinuxDirectory(dir), audits };
    }

    if (action === 'delete') {
      const selectedNames: string[] = Array.isArray(names)
        ? names.map(String)
        : name
          ? [String(name)]
          : [];
      if (selectedNames.length === 0) return { error: 'Select at least one item to delete.' };
      const skipTrash = Boolean(permanent) || dir === TRASH_DIR;
      const trashMeta = skipTrash ? null : readTrashMeta();

      for (const rawItem of selectedNames) {
        const cleanItem = assertCleanEntryName(rawItem);
        if (!cleanItem) continue;
        if (dir === TRASH_DIR && cleanItem === '.nexus-trash-meta.json') continue;

        const targetPath = joinPosixPath(dir, cleanItem);
        const targetCheck = validateLinuxPath(targetPath, { checkRealTarget: true });
        if (!targetCheck.valid) return { error: targetCheck.error };
        if (isProtectedPath(targetPath)) {
          return { error: `Protected system path "${targetPath}" cannot be deleted.` };
        }
        if (!fs.existsSync(targetPath)) continue;

        if (!skipTrash) {
          fs.mkdirSync(TRASH_DIR, { recursive: true });
          const trashPath = joinPosixPath(TRASH_DIR, cleanItem);
          if (fs.existsSync(trashPath)) {
            fs.rmSync(trashPath, { recursive: true, force: true });
          }
          moveEntryCrossDeviceSafe(targetPath, trashPath);
          if (trashMeta) {
            trashMeta[cleanItem] = { originalDir: dir };
          }
          audits.push({
            action: 'FILE_TRASH',
            resource: targetPath,
            details: `Moved entry to ${TRASH_DIR}`,
            severity: 'warning',
          });
        } else {
          fs.rmSync(targetPath, { recursive: true, force: true });
          if (dir === TRASH_DIR) {
            const meta = readTrashMeta();
            delete meta[cleanItem];
            writeTrashMeta(meta);
          }
          audits.push({
            action: 'FILE_DELETE_PERMANENT',
            resource: targetPath,
            details: 'Permanently deleted filesystem entry',
            severity: 'high-risk',
          });
        }
      }

      if (trashMeta) {
        writeTrashMeta(trashMeta);
      }
      return { entries: listLinuxDirectory(dir), audits };
    }

    if (action === 'restore') {
      const selectedNames: string[] = Array.isArray(names)
        ? names.map(String)
        : name
          ? [String(name)]
          : [];
      const trashMeta = readTrashMeta();

      for (const rawItem of selectedNames) {
        const cleanItem = assertCleanEntryName(rawItem);
        if (!cleanItem || cleanItem === '.nexus-trash-meta.json') continue;
        const trashPath = joinPosixPath(TRASH_DIR, cleanItem);
        if (!fs.existsSync(trashPath)) continue;

        const restoreDir = trashMeta[cleanItem]?.originalDir || '/var/www';
        const restoreCheck = validateLinuxPath(restoreDir, { checkRealTarget: true });
        if (!restoreCheck.valid) continue;

        fs.mkdirSync(restoreCheck.normalizedPath, { recursive: true });
        const restoredPath = joinPosixPath(restoreCheck.normalizedPath, cleanItem);
        if (fs.existsSync(restoredPath)) {
          return {
            error: `Cannot restore "${cleanItem}": destination "${restoredPath}" already exists.`,
          };
        }
        moveEntryCrossDeviceSafe(trashPath, restoredPath);
        delete trashMeta[cleanItem];
        audits.push({
          action: 'FILE_RESTORE',
          resource: restoredPath,
          details: `Restored from ${TRASH_DIR} to ${restoreCheck.normalizedPath}`,
          severity: 'info',
        });
      }
      writeTrashMeta(trashMeta);
      return { entries: listLinuxDirectory(dir), audits };
    }

    if (action === 'empty-trash') {
      if (fs.existsSync(TRASH_DIR)) {
        for (const item of fs.readdirSync(TRASH_DIR)) {
          fs.rmSync(joinPosixPath(TRASH_DIR, item), { recursive: true, force: true });
        }
      }
      writeTrashMeta({});
      audits.push({
        action: 'FILE_EMPTY_TRASH',
        resource: TRASH_DIR,
        details: 'Emptied Trash permanently',
        severity: 'high-risk',
      });
      return { entries: listLinuxDirectory(dir), audits };
    }

    return { error: 'Unsupported file manager action.' };
  } catch (err) {
    return {
      error: err instanceof Error ? err.message : 'Filesystem operation failed.',
    };
  }
}

export function scaffoldWebsiteRootOnLinux(
  rootDir: string,
  starterFiles: { name: string; content: string }[],
): void {
  const check = validateLinuxPath(rootDir);
  if (!check.valid || isProtectedPath(check.normalizedPath)) return;
  try {
    fs.mkdirSync(check.normalizedPath, { recursive: true, mode: 0o755 });
    for (const file of starterFiles) {
      const filePath = joinPosixPath(check.normalizedPath, file.name);
      if (!fs.existsSync(filePath)) {
        fs.writeFileSync(filePath, file.content, { encoding: 'utf8', mode: 0o644 });
      }
    }
  } catch {
    // Ignore disk write failure on read-only environments
  }
}
