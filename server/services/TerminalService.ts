import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildSanitizedEnv, findBinary, runSafeCommand } from '../linuxShell';
import { buildLiveVpsHost } from '../metrics';
import type { UserAccount } from '../types';
import { BaseService } from './BaseService';

export interface TerminalSessionSummary {
  id: string;
  title: string;
  shell: string;
  pid: number | null;
  cwd: string;
  cols: number;
  rows: number;
  status: 'running' | 'exited';
  exitCode: number | null;
  createdAt: string;
  lastActivityAt: string;
}

export interface TerminalSessionStreamEvent {
  type: 'output' | 'meta' | 'exit';
  dataBase64?: string;
  cwd?: string;
  pid?: number | null;
  status?: 'running' | 'exited';
  code?: number | null;
}

interface InternalPtySession {
  id: string;
  ownerUserId: number;
  title: string;
  shell: string;
  initialCwd: string;
  pid: number | null;
  cols: number;
  rows: number;
  status: 'running' | 'exited';
  exitCode: number | null;
  createdAt: string;
  lastActivityAt: number;
  proc: ChildProcessWithoutNullStreams;
  emitter: EventEmitter;
  replayChunks: Buffer[];
  replayBytes: number;
  stdoutRemainder: string;
}

const MAX_SESSIONS_PER_USER = 8;
const MAX_REPLAY_BYTES = 64 * 1024;
const IDLE_SESSION_TTL_MS = 30 * 60 * 1000;
const ALLOWED_SHELL_CANDIDATES = ['/bin/bash', '/usr/bin/bash', '/bin/sh', '/usr/bin/sh'];

function clampCols(raw: unknown): number {
  const n = Number(raw);
  if (!Number.isFinite(n)) return 120;
  return Math.max(20, Math.min(300, Math.trunc(n)));
}

function clampRows(raw: unknown): number {
  const n = Number(raw);
  if (!Number.isFinite(n)) return 32;
  return Math.max(8, Math.min(120, Math.trunc(n)));
}

function buildTerminalChildEnv(shellPath: string, currentUser: string): Record<string, string> {
  const base = buildSanitizedEnv({
    TERM: 'xterm-256color',
    COLORTERM: 'truecolor',
    SHELL: shellPath,
    USER: currentUser,
    LOGNAME: currentUser,
    PS1: '\\[\\e[1;38;5;208m\\]\\u@\\h\\[\\e[0m\\]:\\[\\e[1;34m\\]\\w\\[\\e[0m\\]\\$ ',
  });
  return base;
}

export class TerminalService extends BaseService {
  private sessions = new Map<string, InternalPtySession>();
  private cleanupTimer: NodeJS.Timeout | null = null;

  constructor() {
    super();
    this.cleanupTimer = setInterval(() => {
      this.reapIdleSessions();
    }, 60_000);
    this.cleanupTimer.unref();
  }

  private resolveDefaultShell(): string {
    for (const candidate of ALLOWED_SHELL_CANDIDATES) {
      try {
        fs.accessSync(candidate, fs.constants.X_OK);
        const real = fs.realpathSync(candidate);
        if (fs.existsSync(real)) {
          return candidate;
        }
      } catch {
        // skip unavailable shell
      }
    }
    return '/bin/sh';
  }

  getDefaultCwd(): string {
    const candidates = ['/www', '/root', os.homedir(), process.cwd()];
    for (const dir of candidates) {
      if (!dir) continue;
      try {
        if (fs.statSync(dir).isDirectory()) return dir;
      } catch {
        // skip
      }
    }
    return '/';
  }

  private resolveSafeCwd(requested?: string): { cwd?: string; error?: string } {
    const trimmed = (requested ?? '').trim();
    if (!trimmed) {
      return { cwd: this.getDefaultCwd() };
    }
    if (!trimmed.startsWith('/')) {
      return { error: 'Working directory must be an absolute Linux path.' };
    }
    const resolved = path.posix.resolve(trimmed);
    try {
      const st = fs.statSync(resolved);
      if (!st.isDirectory()) {
        return { error: `Path is not a directory: ${resolved}` };
      }
      return { cwd: resolved };
    } catch {
      return { error: `Directory does not exist on host: ${resolved}` };
    }
  }

  private readLiveProcessCwd(session: InternalPtySession): string {
    if (session.status !== 'running' || !session.pid) {
      return session.initialCwd;
    }
    try {
      return fs.readlinkSync(`/proc/${session.pid}/cwd`);
    } catch {
      return session.initialCwd;
    }
  }

  private toSummary(session: InternalPtySession): TerminalSessionSummary {
    return {
      id: session.id,
      title: session.title,
      shell: session.shell,
      pid: session.pid,
      cwd: this.readLiveProcessCwd(session),
      cols: session.cols,
      rows: session.rows,
      status: session.status,
      exitCode: session.exitCode,
      createdAt: session.createdAt,
      lastActivityAt: new Date(session.lastActivityAt).toISOString(),
    };
  }

  private appendReplayChunk(session: InternalPtySession, chunk: Buffer): void {
    session.replayChunks.push(chunk);
    session.replayBytes += chunk.length;
    while (session.replayBytes > MAX_REPLAY_BYTES && session.replayChunks.length > 1) {
      const dropped = session.replayChunks.shift();
      if (dropped) {
        session.replayBytes -= dropped.length;
      }
    }
  }

  private sendBridgeMessage(session: InternalPtySession, payload: Record<string, unknown>): boolean {
    if (session.status !== 'running' || !session.proc.stdin.writable) {
      return false;
    }
    try {
      session.proc.stdin.write(`${JSON.stringify(payload)}\n`);
      return true;
    } catch {
      return false;
    }
  }

  private reapIdleSessions(): void {
    const now = Date.now();
    for (const [id, session] of this.sessions.entries()) {
      if (now - session.lastActivityAt > IDLE_SESSION_TTL_MS) {
        this.terminateSessionInternal(session);
        this.sessions.delete(id);
      }
    }
  }

  private terminateSessionInternal(session: InternalPtySession): void {
    if (session.status === 'running') {
      this.sendBridgeMessage(session, { type: 'close' });
      setTimeout(() => {
        try {
          if (!session.proc.killed) {
            session.proc.kill('SIGTERM');
          }
        } catch {
          // ignore
        }
      }, 300);
    }
  }

  listSessions(actor: UserAccount): {
    sessions: TerminalSessionSummary[];
    defaultCwd: string;
    hostUser: string;
  } {
    const userSessions: TerminalSessionSummary[] = [];
    for (const session of this.sessions.values()) {
      if (session.ownerUserId === actor.id) {
        userSessions.push(this.toSummary(session));
      }
    }
    userSessions.sort((a, b) => a.createdAt.localeCompare(b.createdAt));

    let hostUser = 'root';
    try {
      hostUser = os.userInfo().username || 'root';
    } catch {
      hostUser = 'root';
    }

    return {
      sessions: userSessions,
      defaultCwd: this.getDefaultCwd(),
      hostUser,
    };
  }

  async createSession(
    actor: UserAccount,
    options: { cwd?: string; cols?: number; rows?: number; title?: string },
    ipAddress: string,
  ): Promise<{ session?: TerminalSessionSummary; error?: string }> {
    const pythonBin = await findBinary('python3');
    if (!pythonBin) {
      return { error: 'python3 runtime is required for interactive Linux PTY sessions.' };
    }

    const bridgeScript = path.resolve(process.cwd(), 'server', 'linuxPtyBridge.py');
    if (!fs.existsSync(bridgeScript)) {
      return { error: 'Linux PTY bridge script is missing on server.' };
    }

    let userRunningCount = 0;
    for (const s of this.sessions.values()) {
      if (s.ownerUserId === actor.id && s.status === 'running') {
        userRunningCount += 1;
      }
    }
    if (userRunningCount >= MAX_SESSIONS_PER_USER) {
      return {
        error: `Maximum ${MAX_SESSIONS_PER_USER} concurrent terminal sessions reached. Close an existing tab first.`,
      };
    }

    const shellPath = this.resolveDefaultShell();
    const cwdCheck = this.resolveSafeCwd(options.cwd);
    if (cwdCheck.error || !cwdCheck.cwd) {
      return { error: cwdCheck.error || 'Invalid working directory.' };
    }

    const cols = clampCols(options.cols);
    const rows = clampRows(options.rows);
    const id = `pty_${crypto.randomBytes(6).toString('hex')}`;
    const existingCount = Array.from(this.sessions.values()).filter(
      (s) => s.ownerUserId === actor.id,
    ).length;
    const rawTitle = (options.title ?? '').trim().slice(0, 40);
    const title = rawTitle || `Session #${existingCount + 1}`;

    let hostUser = 'root';
    try {
      hostUser = os.userInfo().username || 'root';
    } catch {
      hostUser = 'root';
    }

    const proc = spawn(
      pythonBin,
      [bridgeScript, shellPath, cwdCheck.cwd, String(cols), String(rows)],
      {
        cwd: cwdCheck.cwd,
        env: buildTerminalChildEnv(shellPath, hostUser),
        shell: false,
        stdio: ['pipe', 'pipe', 'pipe'],
      },
    );

    const session: InternalPtySession = {
      id,
      ownerUserId: actor.id,
      title,
      shell: shellPath,
      initialCwd: cwdCheck.cwd,
      pid: null,
      cols,
      rows,
      status: 'running',
      exitCode: null,
      createdAt: new Date().toISOString(),
      lastActivityAt: Date.now(),
      proc,
      emitter: new EventEmitter(),
      replayChunks: [],
      replayBytes: 0,
      stdoutRemainder: '',
    };

    proc.stdout.on('data', (chunk: Buffer) => {
      session.stdoutRemainder += chunk.toString('utf-8');
      const lines = session.stdoutRemainder.split('\n');
      session.stdoutRemainder = lines.pop() ?? '';

      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const msg = JSON.parse(trimmed) as {
            type?: string;
            pid?: number;
            data?: string;
            code?: number;
            message?: string;
          };
          if (msg.type === 'ready' && typeof msg.pid === 'number') {
            session.pid = msg.pid;
            session.emitter.emit('event', {
              type: 'meta',
              pid: msg.pid,
              cwd: this.readLiveProcessCwd(session),
              status: session.status,
            } satisfies TerminalSessionStreamEvent);
          } else if (msg.type === 'output' && typeof msg.data === 'string') {
            const rawBuf = Buffer.from(msg.data, 'base64');
            session.lastActivityAt = Date.now();
            this.appendReplayChunk(session, rawBuf);
            session.emitter.emit('event', {
              type: 'output',
              dataBase64: msg.data,
            } satisfies TerminalSessionStreamEvent);
          } else if (msg.type === 'error' && msg.message) {
            const errBuf = Buffer.from(`\r\n[PTY Error] ${msg.message}\r\n`, 'utf-8');
            this.appendReplayChunk(session, errBuf);
            session.emitter.emit('event', {
              type: 'output',
              dataBase64: errBuf.toString('base64'),
            } satisfies TerminalSessionStreamEvent);
          } else if (msg.type === 'exit') {
            session.status = 'exited';
            session.exitCode = typeof msg.code === 'number' ? msg.code : 0;
            session.emitter.emit('event', {
              type: 'exit',
              code: session.exitCode,
              status: 'exited',
            } satisfies TerminalSessionStreamEvent);
          }
        } catch {
          // ignore malformed bridge line
        }
      }
    });

    proc.stderr.on('data', (chunk: Buffer) => {
      const msg = chunk.toString('utf-8').trim();
      if (!msg) return;
      const errBuf = Buffer.from(`\r\n[stderr] ${msg}\r\n`, 'utf-8');
      this.appendReplayChunk(session, errBuf);
      session.emitter.emit('event', {
        type: 'output',
        dataBase64: errBuf.toString('base64'),
      } satisfies TerminalSessionStreamEvent);
    });

    proc.on('exit', (code) => {
      if (session.status === 'running') {
        session.status = 'exited';
        session.exitCode = typeof code === 'number' ? code : 0;
        session.emitter.emit('event', {
          type: 'exit',
          code: session.exitCode,
          status: 'exited',
        } satisfies TerminalSessionStreamEvent);
      }
    });

    this.sessions.set(id, session);

    // Wait briefly for `ready` PID if available
    await new Promise<void>((resolve) => {
      if (session.pid !== null || session.status !== 'running') {
        resolve();
        return;
      }
      const timer = setTimeout(resolve, 300);
      const onEvt = (evt: TerminalSessionStreamEvent) => {
        if (evt.type === 'meta' || evt.type === 'exit') {
          clearTimeout(timer);
          session.emitter.off('event', onEvt);
          resolve();
        }
      };
      session.emitter.on('event', onEvt);
    });

    const host = buildLiveVpsHost();
    this.appendAudit(
      actor,
      'TERMINAL_SESSION_START',
      host.hostname,
      `Opened live Linux PTY session ${title} (${shellPath} in ${cwdCheck.cwd})`,
      'info',
      ipAddress,
    );

    return { session: this.toSummary(session) };
  }

  getOwnedSessionSummary(actorId: number, sessionId: string): TerminalSessionSummary | null {
    const session = this.sessions.get(sessionId);
    if (!session || session.ownerUserId !== actorId) return null;
    return this.toSummary(session);
  }

  subscribeSessionStream(
    actorId: number,
    sessionId: string,
    onEvent: (evt: TerminalSessionStreamEvent) => void,
  ): { unsubscribe?: () => void; replayBase64?: string; summary?: TerminalSessionSummary; error?: string } {
    const session = this.sessions.get(sessionId);
    if (!session || session.ownerUserId !== actorId) {
      return { error: 'Terminal session not found.' };
    }

    const replayBase64 =
      session.replayChunks.length > 0
        ? Buffer.concat(session.replayChunks).toString('base64')
        : '';

    session.emitter.on('event', onEvent);
    return {
      replayBase64,
      summary: this.toSummary(session),
      unsubscribe: () => {
        session.emitter.off('event', onEvent);
      },
    };
  }

  writeSessionInput(actorId: number, sessionId: string, data: string): { ok: boolean; error?: string } {
    const session = this.sessions.get(sessionId);
    if (!session || session.ownerUserId !== actorId) {
      return { ok: false, error: 'Terminal session not found.' };
    }
    if (session.status !== 'running') {
      return { ok: false, error: 'Terminal session has already exited.' };
    }
    if (typeof data !== 'string' || data.length === 0) {
      return { ok: true };
    }
    if (data.length > 64 * 1024) {
      return { ok: false, error: 'Input chunk exceeds 64 KB limit.' };
    }

    session.lastActivityAt = Date.now();
    const b64 = Buffer.from(data, 'utf-8').toString('base64');
    const sent = this.sendBridgeMessage(session, { type: 'input', data: b64 });
    return sent ? { ok: true } : { ok: false, error: 'Failed to write to Linux PTY.' };
  }

  resizeSession(
    actorId: number,
    sessionId: string,
    cols: number,
    rows: number,
  ): { ok: boolean; error?: string } {
    const session = this.sessions.get(sessionId);
    if (!session || session.ownerUserId !== actorId) {
      return { ok: false, error: 'Terminal session not found.' };
    }
    const nextCols = clampCols(cols);
    const nextRows = clampRows(rows);
    session.cols = nextCols;
    session.rows = nextRows;
    session.lastActivityAt = Date.now();

    if (session.status === 'running') {
      this.sendBridgeMessage(session, { type: 'resize', cols: nextCols, rows: nextRows });
    }
    return { ok: true };
  }

  sendSessionSignal(
    actorId: number,
    sessionId: string,
    sig: string,
  ): { ok: boolean; error?: string } {
    const session = this.sessions.get(sessionId);
    if (!session || session.ownerUserId !== actorId) {
      return { ok: false, error: 'Terminal session not found.' };
    }
    const cleanSig = sig.trim().toUpperCase();
    if (!['SIGINT', 'SIGTERM', 'SIGHUP'].includes(cleanSig)) {
      return { ok: false, error: 'Unsupported signal.' };
    }
    if (session.status !== 'running') {
      return { ok: false, error: 'Terminal session has exited.' };
    }
    session.lastActivityAt = Date.now();
    this.sendBridgeMessage(session, { type: 'signal', sig: cleanSig });
    return { ok: true };
  }

  closeSession(actor: UserAccount, sessionId: string, ipAddress: string): { ok: boolean; error?: string } {
    const session = this.sessions.get(sessionId);
    if (!session || session.ownerUserId !== actor.id) {
      return { ok: false, error: 'Terminal session not found.' };
    }

    this.terminateSessionInternal(session);
    this.sessions.delete(sessionId);

    const host = buildLiveVpsHost();
    this.appendAudit(
      actor,
      'TERMINAL_SESSION_CLOSE',
      host.hostname,
      `Closed Linux PTY session ${session.title} (${session.shell})`,
      'info',
      ipAddress,
    );
    return { ok: true };
  }

  closeAllSessions(): void {
    if (this.cleanupTimer) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = null;
    }
    for (const session of this.sessions.values()) {
      this.terminateSessionInternal(session);
    }
    this.sessions.clear();
  }

  async execTerminalCommand(actor: UserAccount, command: string, ipAddress: string) {
    const cmd = (command ?? '').trim();
    if (!cmd) return { error: 'Empty command.' };

    const shellPath = this.resolveDefaultShell();
    const cwd = this.getDefaultCwd();
    const res = await runSafeCommand(shellPath, ['-c', cmd], {
      cwd,
      timeout: 15_000,
    });
    const combined = [res.stdout, res.stderr].filter(Boolean).join('\n').trim();
    const output = combined || (res.success ? '' : `Command exited with code ${res.code}`);

    const host = buildLiveVpsHost();
    this.appendAudit(actor, 'TERMINAL_EXEC', host.hostname, `Executed Linux command: ${cmd}`, 'info', ipAddress);
    return { output, exitCode: res.code };
  }
}
