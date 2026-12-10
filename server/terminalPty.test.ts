import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import type { TerminalSessionStreamEvent } from './services/TerminalService';

const tmpDb = path.join(os.tmpdir(), `nexus-pty-test-${process.pid}.sqlite`);
process.env.NEXUS_DB_PATH = tmpDb;

const { openDatabase, closeDatabase } = await import('./db');
const { TerminalService } = await import('./services/TerminalService');

const mockAdmin = {
  id: 1,
  name: 'Test Admin',
  email: 'admin@nexuspanel.io',
  role: 'Super Administrator' as const,
  status: 'Active' as const,
  twoFactorEnabled: false,
  lastLoginAt: new Date().toISOString(),
};

test('TerminalService spawns real Linux PTY, runs interactive bash commands, resizes, signals, and closes cleanly', async () => {
  openDatabase();
  const svc = new TerminalService();

  try {
    const created = await svc.createSession(
      mockAdmin,
      { cols: 100, rows: 30, title: 'Integration PTY' },
      '127.0.0.1',
    );
    assert.equal(created.error, undefined);
    assert.ok(created.session);
    const sid = created.session.id;
    assert.ok(created.session.pid && created.session.pid > 0);
    assert.equal(created.session.status, 'running');

    let collected = '';
    const sub = svc.subscribeSessionStream(mockAdmin.id, sid, (evt: TerminalSessionStreamEvent) => {
      if (evt.type === 'output' && evt.dataBase64) {
        collected += Buffer.from(evt.dataBase64, 'base64').toString('utf-8');
      }
    });
    assert.equal(sub.error, undefined);
    if (sub.replayBase64) {
      collected += Buffer.from(sub.replayBase64, 'base64').toString('utf-8');
    }

    const waitFor = async (pattern: RegExp, timeoutMs = 4000) => {
      const start = Date.now();
      while (Date.now() - start < timeoutMs) {
        if (pattern.test(collected)) return;
        await new Promise((r) => setTimeout(r, 50));
      }
      assert.fail(`Timed out waiting for ${pattern}; output was:\n${collected}`);
    };

    // 1. Real tty, persistent cd, and piped command inside bash PTY
    const writeRes = svc.writeSessionInput(
      mockAdmin.id,
      sid,
      'tty && cd /etc && pwd && echo "MARKER_ONE_123" | tr "a-z" "A-Z"\r',
    );
    assert.equal(writeRes.ok, true);
    await waitFor(/\/dev\/pts\/\d+/);
    await waitFor(/\/etc/);
    await waitFor(/MARKER_ONE_123/);

    // 2. Live resize updates PTY winsize
    const resizeRes = svc.resizeSession(mockAdmin.id, sid, 132, 42);
    assert.equal(resizeRes.ok, true);
    svc.writeSessionInput(mockAdmin.id, sid, 'stty size\r');
    await waitFor(/42 132/);

    // 3. Interrupt long-running process with SIGINT
    svc.writeSessionInput(mockAdmin.id, sid, 'sleep 30\r');
    await new Promise((r) => setTimeout(r, 200));
    const sigRes = svc.sendSessionSignal(mockAdmin.id, sid, 'SIGINT');
    assert.equal(sigRes.ok, true);
    svc.writeSessionInput(mockAdmin.id, sid, 'echo AFTER_SIGINT_OK\r');
    await waitFor(/AFTER_SIGINT_OK/);

    // 4. Clean close
    sub.unsubscribe?.();
    const closed = svc.closeSession(mockAdmin, sid, '127.0.0.1');
    assert.equal(closed.ok, true);
    assert.equal(svc.getOwnedSessionSummary(mockAdmin.id, sid), null);
  } finally {
    svc.closeAllSessions();
    closeDatabase();
    for (const f of [tmpDb, `${tmpDb}-journal`, `${tmpDb}-wal`, `${tmpDb}-shm`]) {
      try {
        if (fs.existsSync(f)) fs.unlinkSync(f);
      } catch {
        // ignore
      }
    }
  }
});
