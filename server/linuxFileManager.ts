import fs from 'node:fs';
import path from 'node:path';
import AdmZip from 'adm-zip';
import * as tar from 'tar';
import { joinPosixPath, normalizePosixPath, validateFilePath } from './nexusRules';
import type { FileEntry } from './types';

export const TRASH_DIR = '/.trash';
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

function formatFileTimestamp(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
}

function formatOctalPerms(mode: number): string {
  return `0${(mode & 0o777).toString(8).padStart(3, '0')}`;
}

function isArchiveName(name: string): boolean {
  const lower = name.toLowerCase();
  return ['.zip', '.tar.gz', '.tgz', '.tar', '.gz', '.bz2', '.xz'].some((ext) => lower.endsWith(ext));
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

export function validateLinuxPath(requestedPath: string) {
  return validateFilePath('/', requestedPath);
}

function readTrashMeta(): Record<string, string> {
  const out: Record<string, string> = {};
  try {
    const raw = fs.readFileSync(TRASH_META_PATH, 'utf-8');
    const parsed = JSON.parse(raw) as Record<string, { originalDir?: string }>;
    for (const [k, v] of Object.entries(parsed)) {
      if (v?.originalDir) out[k] = v.originalDir;
    }
  } catch {
    // ignore missing or corrupt trash meta
  }
  return out;
}

function writeTrashMeta(meta: Record<string, string>): void {
  fs.mkdirSync(TRASH_DIR, { recursive: true });
  const full: Record<string, { originalDir: string }> = {};
  for (const [k, v] of Object.entries(meta)) {
    full[k] = { originalDir: v };
  }
  fs.writeFileSync(TRASH_META_PATH, JSON.stringify(full, null, 2));
}

function statToFileEntry(
  fullPath: string,
  name: string,
  trashMeta?: Record<string, string>,
): FileEntry | null {
  try {
    const st = fs.statSync(fullPath);
    const type: FileEntry['type'] = st.isDirectory()
      ? 'dir'
      : isArchiveName(name)
        ? 'archive'
        : 'file';
    const entry: FileEntry = {
      name,
      path: fullPath,
      type,
      sizeBytes: Number(st.size),
      permissions: formatOctalPerms(st.mode),
      owner: `${st.uid}:${st.gid}`,
      modifiedAt: formatFileTimestamp(st.mtime),
    };
    if (trashMeta?.[name]) entry.originalDir = trashMeta[name];
    return entry;
  } catch {
    try {
      const lst = fs.lstatSync(fullPath);
      const entry: FileEntry = {
        name,
        path: fullPath,
        type: 'file',
        sizeBytes: 0,
        permissions: formatOctalPerms(lst.mode),
        owner: `${lst.uid}:${lst.gid}`,
        modifiedAt: formatFileTimestamp(lst.mtime),
      };
      if (trashMeta?.[name]) entry.originalDir = trashMeta[name];
      return entry;
    } catch {
      return null;
    }
  }
}

export function listLinuxDirectory(dirPath: string): FileEntry[] {
  const normalized = normalizePosixPath(dirPath);
  const trashMeta = normalized === TRASH_DIR ? readTrashMeta() : undefined;
  let dirents: fs.Dirent[];
  try {
    dirents = fs.readdirSync(normalized, { withFileTypes: true });
  } catch {
    return [];
  }
  const results: FileEntry[] = [];
  for (const dirent of dirents) {
    if (normalized === TRASH_DIR && dirent.name === '.nexus-trash-meta.json') continue;
    const fullPath = joinPosixPath(normalized, dirent.name);
    if (!validateFilePath('/', fullPath).valid) continue;
    const entry = statToFileEntry(fullPath, dirent.name, trashMeta);
    if (entry) results.push(entry);
  }
  results.sort((a, b) => {
    if (a.type === 'dir' && b.type !== 'dir') return -1;
    if (a.type !== 'dir' && b.type === 'dir') return 1;
    return a.name.localeCompare(b.name);
  });
  return results;
}

export function listLinuxFiles(requestedDir: string): { path?: string; entries?: FileEntry[]; error?: string } {
  const trimmed = requestedDir.trim();
  const check = trimmed ? validateLinuxPath(trimmed) : validateFilePath('/', '/var/www');
  if (!check.valid) return { error: check.error };
  const dir = check.normalizedPath || '/var/www';
  if (dir === TRASH_DIR) {
    fs.mkdirSync(TRASH_DIR, { recursive: true });
  }
  try {
    const st = fs.statSync(dir);
    if (!st.isDirectory()) return { error: `"${dir}" is not a directory.` };
    return { path: dir, entries: listLinuxDirectory(dir) };
  } catch {
    return { error: `Cannot open directory "${dir}".` };
  }
}

function readSubdirectories(dirPath: string): { name: string; path: string }[] {
  const normalized = normalizePosixPath(dirPath);
  if (normalized !== '/' && SKIP_WALK_DIRS.has(normalized)) return [];
  let dirents: fs.Dirent[];
  try {
    dirents = fs.readdirSync(normalized, { withFileTypes: true });
  } catch {
    return [];
  }
  const children: { name: string; path: string }[] = [];
  for (const dirent of dirents) {
    if (normalized === TRASH_DIR && dirent.name === '.nexus-trash-meta.json') continue;
    const fullPath = joinPosixPath(normalized, dirent.name);
    if (!validateFilePath('/', fullPath).valid || SKIP_WALK_DIRS.has(fullPath)) continue;
    let isDir = dirent.isDirectory();
    if (!isDir && dirent.isSymbolicLink()) {
      try {
        isDir = fs.statSync(fullPath).isDirectory();
      } catch {
        isDir = false;
      }
    }
    if (isDir) children.push({ name: dirent.name, path: fullPath });
  }
  children.sort((a, b) => a.name.localeCompare(b.name));
  return children.slice(0, MAX_TREE_CHILDREN);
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
    let acc = '';
    for (const part of check.normalizedPath.split('/').filter(Boolean)) {
      acc += `/${part}`;
      toPopulate.add(acc);
    }
  };

  addWithAncestors('/var/www');
  addWithAncestors(focusDir || '/var/www');
  for (const extra of extraPaths) addWithAncestors(extra);

  const peekChildren = new Set<string>();
  for (const dirPath of toPopulate) {
    const subs = readSubdirectories(dirPath);
    tree[dirPath] = subs;
    for (const sub of subs) peekChildren.add(sub.path);
  }
  for (const childPath of peekChildren) {
    if (!(childPath in tree)) {
      tree[childPath] = readSubdirectories(childPath);
    }
  }
  return tree;
}

export function searchLinuxFiles(query: string, scope: string, dirPath: string): FileEntry[] {
  const q = query.trim().toLowerCase();
  const reqDir = dirPath || '/var/www';
  const check = validateLinuxPath(reqDir);
  if (!check.valid) return [];
  const currentDir = check.normalizedPath || '/var/www';

  if (!q) return listLinuxDirectory(currentDir);
  if (scope === 'current') {
    return listLinuxDirectory(currentDir).filter(
      (entry) => entry.name.toLowerCase().includes(q) || entry.path.toLowerCase().includes(q),
    );
  }

  const queue: { dir: string; depth: number }[] = [];
  if (currentDir === '/') {
    for (const r of ['/var/www', '/etc/nginx', '/srv', '/home', '/tmp', '/app/applet']) {
      if (fs.existsSync(r)) queue.push({ dir: r, depth: 0 });
    }
  } else {
    queue.push({ dir: currentDir, depth: 0 });
  }

  const results: FileEntry[] = [];
  const visited = new Set<string>();
  while (queue.length > 0 && results.length < MAX_SEARCH_RESULTS) {
    const next = queue.shift()!;
    if (visited.has(next.dir) || SKIP_WALK_DIRS.has(next.dir)) continue;
    visited.add(next.dir);
    for (const item of listLinuxDirectory(next.dir)) {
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

export function readLinuxFileContent(requestedPath: string): { entry?: FileEntry; content?: string; error?: string } {
  const check = validateLinuxPath(requestedPath);
  if (!check.valid) return { error: check.error };
  const targetPath = check.normalizedPath;
  let st: fs.Stats;
  try {
    st = fs.statSync(targetPath);
  } catch {
    return { error: 'Unable to read file.' };
  }
  if (st.isDirectory()) return { error: 'Cannot open a directory in the file editor.' };
  if (st.size > MAX_EDITABLE_BYTES) {
    return { error: `File exceeds the ${MAX_EDITABLE_BYTES / (1024 * 1024)} MB editor limit. Use Download instead.` };
  }
  let buf: Buffer;
  try {
    buf = fs.readFileSync(targetPath);
  } catch (err) {
    return { error: err instanceof Error ? err.message : 'Unable to read file.' };
  }
  const probeLen = Math.min(buf.length, 8192);
  for (let i = 0; i < probeLen; i++) {
    if (buf[i] === 0) {
      return { error: 'Binary files cannot be edited as text. Use Download instead.' };
    }
  }
  const entry = statToFileEntry(targetPath, path.posix.basename(targetPath));
  if (!entry) return { error: 'Unable to stat file.' };
  const content = buf.toString('utf-8');
  entry.content = content;
  return { entry, content };
}

export function getLinuxFileForDownload(requestedPath: string): { filePath?: string; fileName?: string; error?: string } {
  const check = validateLinuxPath(requestedPath);
  if (!check.valid) return { error: check.error };
  try {
    const st = fs.statSync(check.normalizedPath);
    if (st.isDirectory()) return { error: 'Compress the folder into an archive before downloading.' };
    return {
      filePath: check.normalizedPath,
      fileName: path.posix.basename(check.normalizedPath),
    };
  } catch {
    return { error: 'File not found.' };
  }
}

function assertCleanEntryName(rawName?: string): string | null {
  const clean = (rawName ?? '').trim();
  if (!clean || clean === '.' || clean === '..' || clean.includes('/') || clean.includes('\0')) {
    return null;
  }
  return clean;
}

function validateArchiveMemberPaths(memberPaths: string[], destDir: string): string | null {
  const normalizedDest = normalizePosixPath(destDir);
  for (const rawMember of memberPaths) {
    const member = rawMember.trim();
    if (!member) continue;
    if (
      member.includes('\0') ||
      member.startsWith('/') ||
      member.split('/').some((seg) => seg === '..')
    ) {
      return `Unsafe archive entry path "${member}" blocked by extraction security check.`;
    }
    const resolved = path.posix.resolve(normalizedDest, member);
    if (resolved !== normalizedDest && !resolved.startsWith(`${normalizedDest}/`)) {
      return `Archive entry "${member}" escapes destination directory.`;
    }
  }
  return null;
}

function copyPathRecursive(src: string, dst: string): void {
  const st = fs.statSync(src);
  if (st.isDirectory()) {
    fs.mkdirSync(dst, { recursive: true });
    for (const child of fs.readdirSync(src)) {
      copyPathRecursive(path.posix.join(src, child), path.posix.join(dst, child));
    }
    return;
  }
  fs.copyFileSync(src, dst);
}

function moveEntryCrossDeviceSafe(srcPath: string, destPath: string): void {
  try {
    fs.renameSync(srcPath, destPath);
  } catch {
    copyPathRecursive(srcPath, destPath);
    fs.rmSync(srcPath, { recursive: true, force: true });
  }
}

export interface LinuxMutationAudit {
  action: string;
  resource: string;
  details: string;
  severity: 'info' | 'warning' | 'high-risk';
}

export interface FileMutationRequest {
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
}

function selectedNames(payload: FileMutationRequest): string[] {
  if (Array.isArray(payload.names) && payload.names.length > 0) {
    return payload.names
      .map((n) => assertCleanEntryName(n))
      .filter((n): n is string => Boolean(n));
  }
  const single = assertCleanEntryName(payload.name);
  return single ? [single] : [];
}

export function mutateLinuxFiles(payload: FileMutationRequest): {
  entries: FileEntry[];
  audits: LinuxMutationAudit[];
  error?: string;
} {
  const dir = payload.dirPath?.trim() || '/var/www';
  const check = validateLinuxPath(dir);
  if (!check.valid) return { entries: [], audits: [], error: check.error };
  const baseDir = check.normalizedPath;
  const audits: LinuxMutationAudit[] = [];

  try {
    switch (payload.action) {
      case 'create': {
        const cleanName = assertCleanEntryName(payload.name);
        if (!cleanName) return { entries: [], audits, error: 'Invalid file or directory name.' };
        const fullPath = joinPosixPath(baseDir, cleanName);
        if (isProtectedPath(fullPath)) return { entries: [], audits, error: `Path "${fullPath}" is protected.` };
        if (fs.existsSync(fullPath)) {
          return { entries: [], audits, error: `"${cleanName}" already exists in this directory.` };
        }
        if (payload.type === 'dir') {
          fs.mkdirSync(fullPath, { mode: 0o755 });
          audits.push({ action: 'FILE_CREATE', resource: fullPath, details: 'Created directory (0755)', severity: 'info' });
        } else {
          fs.writeFileSync(fullPath, payload.content ?? '', { mode: 0o644 });
          audits.push({ action: 'FILE_CREATE', resource: fullPath, details: 'Created file (0644)', severity: 'info' });
        }
        return { entries: listLinuxDirectory(baseDir), audits };
      }

      case 'upload': {
        if (!payload.files || payload.files.length === 0) {
          return { entries: [], audits, error: 'Select at least one file to upload.' };
        }
        for (const rawFile of payload.files) {
          const cleanName = assertCleanEntryName(rawFile.name);
          if (!cleanName) {
            return { entries: [], audits, error: `Invalid uploaded filename "${rawFile.name}".` };
          }
          const fullPath = joinPosixPath(baseDir, cleanName);
          if (isProtectedPath(fullPath)) return { entries: [], audits, error: `Path "${fullPath}" is protected.` };
          const data = rawFile.contentBase64
            ? Buffer.from(rawFile.contentBase64, 'base64')
            : Buffer.from(rawFile.content ?? '', 'utf-8');
          fs.writeFileSync(fullPath, data, { mode: 0o644 });
          audits.push({
            action: 'FILE_UPLOAD',
            resource: fullPath,
            details: `Uploaded ${cleanName} (${data.length} bytes)`,
            severity: 'info',
          });
        }
        return { entries: listLinuxDirectory(baseDir), audits };
      }

      case 'save': {
        const cleanName = assertCleanEntryName(payload.name);
        if (!cleanName) return { entries: [], audits, error: 'Invalid file name.' };
        const fullPath = joinPosixPath(baseDir, cleanName);
        if (isProtectedPath(fullPath)) return { entries: [], audits, error: `Path "${fullPath}" is protected.` };
        if (!fs.existsSync(fullPath)) return { entries: [], audits, error: 'File not found.' };
        if (fs.statSync(fullPath).isDirectory()) {
          return { entries: [], audits, error: 'Cannot save text content to a directory.' };
        }
        const content = payload.content ?? '';
        fs.writeFileSync(fullPath, content, { mode: 0o644 });
        audits.push({
          action: 'FILE_EDIT',
          resource: fullPath,
          details: `Saved file contents (${Buffer.byteLength(content)} bytes)`,
          severity: 'info',
        });
        return { entries: listLinuxDirectory(baseDir), audits };
      }

      case 'rename': {
        const oldClean = assertCleanEntryName(payload.name);
        const newClean = assertCleanEntryName(payload.newName);
        if (!oldClean || !newClean) return { entries: [], audits, error: 'Invalid name.' };
        const oldPath = joinPosixPath(baseDir, oldClean);
        const newPath = joinPosixPath(baseDir, newClean);
        if (isProtectedPath(oldPath) || isProtectedPath(newPath)) {
          return { entries: [], audits, error: 'Cannot rename protected system directory or database file.' };
        }
        if (!fs.existsSync(oldPath)) return { entries: [], audits, error: 'Entry not found.' };
        if (oldClean !== newClean && fs.existsSync(newPath)) {
          return { entries: [], audits, error: `"${newClean}" already exists in this directory.` };
        }
        fs.renameSync(oldPath, newPath);
        audits.push({ action: 'FILE_RENAME', resource: oldPath, details: `Renamed to ${newPath}`, severity: 'info' });
        return { entries: listLinuxDirectory(baseDir), audits };
      }

      case 'copy':
      case 'move': {
        const selected = selectedNames(payload);
        if (selected.length === 0) return { entries: [], audits, error: 'Select at least one item.' };
        const destCheck = validateLinuxPath(payload.targetDir ?? '');
        if (!destCheck.valid) return { entries: [], audits, error: destCheck.error };
        const destPath = destCheck.normalizedPath;
        fs.mkdirSync(destPath, { recursive: true });
        for (const cleanItem of selected) {
          const srcPath = joinPosixPath(baseDir, cleanItem);
          if (!validateLinuxPath(srcPath).valid) {
            return { entries: [], audits, error: `Restricted entry "${srcPath}" cannot be ${payload.action}d.` };
          }
          if (!fs.existsSync(srcPath)) continue;
          if (payload.action === 'move' && isProtectedPath(srcPath)) {
            return { entries: [], audits, error: `Protected system path "${srcPath}" cannot be moved.` };
          }
          const nextEntryPath = joinPosixPath(destPath, cleanItem);
          if (!validateLinuxPath(nextEntryPath).valid || isProtectedPath(nextEntryPath)) {
            return { entries: [], audits, error: `Destination "${nextEntryPath}" is restricted.` };
          }
          if (
            fs.statSync(srcPath).isDirectory() &&
            (destPath === srcPath || destPath.startsWith(`${srcPath}/`))
          ) {
            return { entries: [], audits, error: `Cannot ${payload.action} folder "${cleanItem}" into itself or a subdirectory.` };
          }
          if (srcPath === nextEntryPath) continue;
          if (payload.action === 'copy') {
            copyPathRecursive(srcPath, nextEntryPath);
            audits.push({ action: 'FILE_COPY', resource: srcPath, details: `Copied to ${nextEntryPath}`, severity: 'info' });
          } else {
            moveEntryCrossDeviceSafe(srcPath, nextEntryPath);
            audits.push({ action: 'FILE_MOVE', resource: srcPath, details: `Moved to ${nextEntryPath}`, severity: 'info' });
          }
        }
        return { entries: listLinuxDirectory(baseDir), audits };
      }

      case 'chmod': {
        const selected = selectedNames(payload);
        const perms = payload.permissions ?? '';
        if (!/^0?[0-7]{3}$/.test(perms)) {
          return { entries: [], audits, error: 'Permissions must be valid octal mode (e.g., 0644 or 0755).' };
        }
        const modeStr = perms.padStart(4, '0');
        const modeInt = parseInt(modeStr, 8);
        let updated = 0;
        for (const cleanItem of selected) {
          const targetPath = joinPosixPath(baseDir, cleanItem);
          if (isProtectedPath(targetPath)) {
            return { entries: [], audits, error: `Protected system path "${targetPath}" cannot be modified.` };
          }
          if (!fs.existsSync(targetPath)) continue;
          fs.chmodSync(targetPath, modeInt);
          audits.push({ action: 'FILE_CHMOD', resource: targetPath, details: `Changed permissions to ${modeStr}`, severity: 'info' });
          updated++;
        }
        if (updated === 0) return { entries: [], audits, error: 'Entry not found.' };
        return { entries: listLinuxDirectory(baseDir), audits };
      }

      case 'compress': {
        const selected = selectedNames(payload);
        if (selected.length === 0) return { entries: [], audits, error: 'Select at least one item to compress.' };
        const ext = payload.format === 'zip' ? '.zip' : '.tar.gz';
        const rawArchive = payload.archiveName?.trim() || (selected.length === 1 ? selected[0] : 'archive');
        const baseArchive = rawArchive.replace(/\.(tar\.gz|tgz|zip)$/i, '') || 'archive';
        const finalName = assertCleanEntryName(baseArchive + ext);
        if (!finalName) return { entries: [], audits, error: 'Invalid archive name.' };
        const fullArchivePath = joinPosixPath(baseDir, finalName);
        if (isProtectedPath(fullArchivePath)) return { entries: [], audits, error: `Path "${fullArchivePath}" is protected.` };

        for (const item of selected) {
          const srcPath = joinPosixPath(baseDir, item);
          if (!validateLinuxPath(srcPath).valid) {
            return { entries: [], audits, error: `Restricted entry "${srcPath}" cannot be archived.` };
          }
          if (!fs.existsSync(srcPath)) {
            return { entries: [], audits, error: `Source entry "${item}" does not exist.` };
          }
        }

        if (ext === '.zip') {
          const zip = new AdmZip();
          for (const item of selected) {
            const full = joinPosixPath(baseDir, item);
            if (fs.statSync(full).isDirectory()) {
              zip.addLocalFolder(full, item);
            } else {
              zip.addLocalFile(full);
            }
          }
          zip.writeZip(fullArchivePath);
        } else {
          tar.create({ gzip: true, file: fullArchivePath, cwd: baseDir, sync: true }, selected);
        }

        audits.push({
          action: 'FILE_COMPRESS',
          resource: fullArchivePath,
          details: `Compressed ${selected.join(', ')} into ${finalName}`,
          severity: 'info',
        });
        return { entries: listLinuxDirectory(baseDir), audits };
      }

      case 'extract': {
        const cleanArchive = assertCleanEntryName(payload.name);
        if (!cleanArchive) return { entries: [], audits, error: 'Invalid archive name.' };
        const archivePath = joinPosixPath(baseDir, cleanArchive);
        if (!fs.existsSync(archivePath)) return { entries: [], audits, error: 'Archive not found.' };

        let targetDir = baseDir;
        if (payload.targetDir) {
          const destCheck = validateLinuxPath(payload.targetDir);
          if (!destCheck.valid) return { entries: [], audits, error: destCheck.error };
          targetDir = destCheck.normalizedPath;
        }
        fs.mkdirSync(targetDir, { recursive: true });

        const lower = cleanArchive.toLowerCase();
        if (lower.endsWith('.zip')) {
          const zip = new AdmZip(archivePath);
          const entries = zip.getEntries();
          const pathErr = validateArchiveMemberPaths(entries.map((e) => e.entryName), targetDir);
          if (pathErr) return { entries: [], audits, error: pathErr };
          zip.extractAllTo(targetDir, true);
        } else if (lower.endsWith('.tar.gz') || lower.endsWith('.tgz') || lower.endsWith('.tar')) {
          const memberPaths: string[] = [];
          let hasSymlink = false;
          tar.list({
            file: archivePath,
            sync: true,
            onReadEntry: (entry) => {
              memberPaths.push(entry.path);
              if (entry.type === 'SymbolicLink' || entry.type === 'Link') {
                hasSymlink = true;
              }
            },
          });
          if (hasSymlink) {
            return { entries: [], audits, error: 'Archive contains symbolic links which are blocked during extraction.' };
          }
          const pathErr = validateArchiveMemberPaths(memberPaths, targetDir);
          if (pathErr) return { entries: [], audits, error: pathErr };
          tar.extract({ file: archivePath, cwd: targetDir, sync: true });
        } else {
          return { entries: [], audits, error: 'Unsupported archive format. Supported formats: .zip, .tar.gz, .tgz, .tar.' };
        }

        audits.push({
          action: 'FILE_EXTRACT',
          resource: archivePath,
          details: `Extracted archive into ${targetDir}`,
          severity: 'info',
        });
        return { entries: listLinuxDirectory(baseDir), audits };
      }

      case 'delete': {
        const selected = selectedNames(payload);
        if (selected.length === 0) return { entries: [], audits, error: 'Select at least one item to delete.' };
        const skipTrash = Boolean(payload.permanent) || baseDir === TRASH_DIR;
        const trashMeta = !skipTrash ? readTrashMeta() : null;

        for (const cleanItem of selected) {
          if (baseDir === TRASH_DIR && cleanItem === '.nexus-trash-meta.json') continue;
          const targetPath = joinPosixPath(baseDir, cleanItem);
          if (isProtectedPath(targetPath)) {
            return { entries: [], audits, error: `Protected system path "${targetPath}" cannot be deleted.` };
          }
          if (!fs.existsSync(targetPath)) continue;

          if (!skipTrash) {
            fs.mkdirSync(TRASH_DIR, { recursive: true });
            const trashPath = joinPosixPath(TRASH_DIR, cleanItem);
            if (fs.existsSync(trashPath)) fs.rmSync(trashPath, { recursive: true, force: true });
            moveEntryCrossDeviceSafe(targetPath, trashPath);
            if (trashMeta) trashMeta[cleanItem] = baseDir;
            audits.push({ action: 'FILE_TRASH', resource: targetPath, details: `Moved entry to ${TRASH_DIR}`, severity: 'warning' });
          } else {
            fs.rmSync(targetPath, { recursive: true, force: true });
            if (baseDir === TRASH_DIR) {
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
        if (trashMeta) writeTrashMeta(trashMeta);
        return { entries: listLinuxDirectory(baseDir), audits };
      }

      case 'restore': {
        const selected = selectedNames(payload);
        const trashMeta = readTrashMeta();
        for (const cleanItem of selected) {
          if (cleanItem === '.nexus-trash-meta.json') continue;
          const trashPath = joinPosixPath(TRASH_DIR, cleanItem);
          if (!fs.existsSync(trashPath)) continue;
          const restoreDir = trashMeta[cleanItem] || '/var/www';
          const restoreCheck = validateLinuxPath(restoreDir);
          if (!restoreCheck.valid) continue;
          fs.mkdirSync(restoreCheck.normalizedPath, { recursive: true });
          const restoredPath = joinPosixPath(restoreCheck.normalizedPath, cleanItem);
          if (fs.existsSync(restoredPath)) {
            return { entries: [], audits, error: `Cannot restore "${cleanItem}": destination "${restoredPath}" already exists.` };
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
        return { entries: listLinuxDirectory(baseDir), audits };
      }

      case 'empty-trash': {
        if (fs.existsSync(TRASH_DIR)) {
          for (const item of fs.readdirSync(TRASH_DIR)) {
            fs.rmSync(joinPosixPath(TRASH_DIR, item), { recursive: true, force: true });
          }
        }
        writeTrashMeta({});
        audits.push({ action: 'FILE_EMPTY_TRASH', resource: TRASH_DIR, details: 'Emptied Trash permanently', severity: 'high-risk' });
        return { entries: listLinuxDirectory(baseDir), audits };
      }
    }
  } catch (err) {
    return { entries: [], audits, error: err instanceof Error ? err.message : 'File operation failed.' };
  }

  return { entries: [], audits, error: 'Unsupported file manager action.' };
}

export function scaffoldWebsiteRootOnLinux(
  rootDir: string,
  starterFiles: { name: string; content: string; mode?: number }[],
): void {
  const check = validateLinuxPath(rootDir);
  if (!check.valid || isProtectedPath(check.normalizedPath)) return;
  try {
    fs.mkdirSync(check.normalizedPath, { recursive: true });
    for (const file of starterFiles) {
      const filePath = joinPosixPath(check.normalizedPath, file.name);
      if (!fs.existsSync(filePath)) {
        fs.writeFileSync(filePath, file.content, { mode: file.mode ?? 0o644 });
      }
    }
  } catch {
    // ignore if non-writable in container
  }
}
