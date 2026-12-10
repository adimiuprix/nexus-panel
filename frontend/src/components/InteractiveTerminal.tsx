import { FitAddon } from '@xterm/addon-fit';
import { Terminal } from '@xterm/xterm';
import '@xterm/xterm/css/xterm.css';
import { useCallback, useEffect, useRef, useState } from 'react';
import {
  closeTerminalSessionApi,
  createTerminalSessionApi,
  listTerminalSessionsApi,
  resizeTerminalSessionApi,
  sendTerminalInputApi,
  sendTerminalSignalApi,
  streamTerminalSession,
  type TerminalSessionSummary,
} from '../api/nexusApi';
import { FaIcon } from './FaIcon';
import { ActionButton, BannerAlert, PageHeader } from './ui';

interface InteractiveTerminalProps {
  hostname: string;
  onSessionActivity?: () => Promise<void>;
}

const QUICK_COMMANDS = [
  { label: 'uname -a', cmd: 'uname -a\r' },
  { label: 'df -h', cmd: 'df -h\r' },
  { label: 'free -m', cmd: 'free -m\r' },
  { label: 'ps aux', cmd: 'ps aux\r' },
  { label: 'ss -tulpn', cmd: 'ss -tulpn\r' },
  { label: 'nginx -t', cmd: 'nginx -t\r' },
  { label: 'uptime', cmd: 'uptime\r' },
];

function decodeBase64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

export function InteractiveTerminal({ hostname, onSessionActivity }: InteractiveTerminalProps) {
  const [sessions, setSessions] = useState<TerminalSessionSummary[]>([]);
  const [activeSessionId, setActiveSessionId] = useState<string>('');
  const [hostUser, setHostUser] = useState<string>('root');
  const [loading, setLoading] = useState<boolean>(true);
  const [creating, setCreating] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [termDims, setTermDims] = useState<{ cols: number; rows: number }>({ cols: 120, rows: 32 });

  const containerRef = useRef<HTMLDivElement | null>(null);
  const xtermRef = useRef<Terminal | null>(null);
  const fitAddonRef = useRef<FitAddon | null>(null);
  const activeSessionIdRef = useRef<string>('');
  const pendingInputRef = useRef<string>('');
  const flushTimerRef = useRef<number | null>(null);
  const writeQueueRef = useRef<Promise<void>>(Promise.resolve());

  const activeSession = sessions.find((s) => s.id === activeSessionId) ?? sessions[0] ?? null;

  useEffect(() => {
    activeSessionIdRef.current = activeSession?.id ?? '';
  }, [activeSession?.id]);

  const enqueueInput = useCallback((sessionId: string, chunk: string) => {
    if (!sessionId || !chunk) return;
    pendingInputRef.current += chunk;

    const flush = () => {
      if (flushTimerRef.current !== null) {
        window.clearTimeout(flushTimerRef.current);
        flushTimerRef.current = null;
      }
      const data = pendingInputRef.current;
      pendingInputRef.current = '';
      if (!data) return;

      writeQueueRef.current = writeQueueRef.current
        .then(async () => {
          const res = await sendTerminalInputApi(sessionId, data);
          if (res.error) {
            setError(res.error);
          }
        })
        .catch(() => {
          // ignore cancelled write
        });
    };

    if (
      chunk.includes('\r') ||
      chunk.includes('\n') ||
      chunk.includes('\x03') ||
      chunk.includes('\x04') ||
      chunk.length > 32
    ) {
      flush();
    } else if (flushTimerRef.current === null) {
      flushTimerRef.current = window.setTimeout(flush, 10);
    }
  }, []);

  // Initialize xterm instance once
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const term = new Terminal({
      cursorBlink: true,
      cursorStyle: 'block',
      fontFamily: '"JetBrains Mono", "Fira Code", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
      fontSize: 13,
      lineHeight: 1.35,
      scrollback: 5000,
      convertEol: false,
      theme: {
        background: '#0B0B0C',
        foreground: '#F3F1EE',
        cursor: '#EA4C18',
        cursorAccent: '#0B0B0C',
        selectionBackground: 'rgba(234, 76, 24, 0.32)',
        black: '#18181B',
        red: '#EF4444',
        green: '#22C55E',
        yellow: '#EAB308',
        blue: '#3B82F6',
        magenta: '#A855F7',
        cyan: '#06B6D4',
        white: '#E7E5E4',
        brightBlack: '#52525B',
        brightRed: '#F87171',
        brightGreen: '#4ADE80',
        brightYellow: '#FACC15',
        brightBlue: '#60A5FA',
        brightMagenta: '#C084FC',
        brightCyan: '#22D3EE',
        brightWhite: '#FAFAF9',
      },
    });

    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.open(el);
    fitAddon.fit();

    xtermRef.current = term;
    fitAddonRef.current = fitAddon;
    setTermDims({ cols: term.cols, rows: term.rows });

    const dataSub = term.onData((data) => {
      const sid = activeSessionIdRef.current;
      if (sid) enqueueInput(sid, data);
    });

    const resizeObserver = new ResizeObserver(() => {
      if (!fitAddonRef.current || !xtermRef.current) return;
      try {
        fitAddonRef.current.fit();
        const cols = xtermRef.current.cols;
        const rows = xtermRef.current.rows;
        setTermDims({ cols, rows });
        const sid = activeSessionIdRef.current;
        if (sid) {
          void resizeTerminalSessionApi(sid, cols, rows);
        }
      } catch {
        // ignore transient layout errors
      }
    });
    resizeObserver.observe(el);

    return () => {
      if (flushTimerRef.current !== null) {
        window.clearTimeout(flushTimerRef.current);
        flushTimerRef.current = null;
      }
      resizeObserver.disconnect();
      dataSub.dispose();
      term.dispose();
      xtermRef.current = null;
      fitAddonRef.current = null;
    };
  }, [enqueueInput]);

  const refreshSessionsList = useCallback(async () => {
    const res = await listTerminalSessionsApi();
    if (res.error) {
      setError(res.error);
      return null;
    }
    setSessions(res.sessions);
    if (res.hostUser) setHostUser(res.hostUser);
    return res;
  }, []);

  const createNewSession = useCallback(async () => {
    setCreating(true);
    setError(null);
    try {
      const cols = xtermRef.current?.cols ?? 120;
      const rows = xtermRef.current?.rows ?? 32;
      const res = await createTerminalSessionApi({ cols, rows });
      if (res.error || !res.session) {
        setError(res.error || 'Failed to start Linux PTY session.');
        return;
      }
      setSessions((prev) => [...prev, res.session!]);
      setActiveSessionId(res.session.id);
      if (onSessionActivity) {
        void onSessionActivity();
      }
    } finally {
      setCreating(false);
    }
  }, [onSessionActivity]);

  // Bootstrap initial live Linux PTY session
  useEffect(() => {
    let cancelled = false;
    (async () => {
      setLoading(true);
      const list = await refreshSessionsList();
      if (cancelled || !list) {
        setLoading(false);
        return;
      }
      if (list.sessions.length > 0) {
        setActiveSessionId(list.sessions[0].id);
        setLoading(false);
        return;
      }
      const cols = xtermRef.current?.cols ?? 120;
      const rows = xtermRef.current?.rows ?? 32;
      const created = await createTerminalSessionApi({ cols, rows });
      if (cancelled) return;
      if (created.error || !created.session) {
        setError(created.error || 'Failed to initialize Linux PTY session.');
      } else {
        setSessions([created.session]);
        setActiveSessionId(created.session.id);
        if (onSessionActivity) {
          void onSessionActivity();
        }
      }
      setLoading(false);
    })();
    return () => {
      cancelled = true;
    };
  }, [onSessionActivity, refreshSessionsList]);

  // Connect live SSE stream whenever active session changes
  useEffect(() => {
    const sid = activeSession?.id;
    const term = xtermRef.current;
    if (!sid || !term) return;

    term.reset();
    setError(null);
    const abort = new AbortController();

    // Sync dimensions with active PTY
    try {
      fitAddonRef.current?.fit();
      void resizeTerminalSessionApi(sid, term.cols, term.rows);
    } catch {
      // ignore
    }
    term.focus();

    void streamTerminalSession(
      sid,
      {
        onEvent: (evt) => {
          if (evt.type === 'output' && evt.dataBase64) {
            try {
              term.write(decodeBase64ToBytes(evt.dataBase64));
            } catch {
              // ignore invalid base64 chunk
            }
          } else if (evt.type === 'meta') {
            setSessions((prev) =>
              prev.map((s) =>
                s.id === sid
                  ? {
                      ...s,
                      pid: evt.pid ?? s.pid,
                      cwd: evt.cwd ?? s.cwd,
                      status: evt.status ?? s.status,
                    }
                  : s,
              ),
            );
          } else if (evt.type === 'exit') {
            const exitCode = evt.code ?? 0;
            term.write(`\r\n\x1b[33m[Process exited with code ${exitCode}]\x1b[0m\r\n`);
            setSessions((prev) =>
              prev.map((s) =>
                s.id === sid ? { ...s, status: 'exited', exitCode } : s,
              ),
            );
          }
        },
        onError: (msg) => {
          setError(msg);
        },
      },
      abort.signal,
    );

    return () => {
      abort.abort();
    };
  }, [activeSession?.id]);

  const handleCloseSession = async (sessionId: string) => {
    const res = await closeTerminalSessionApi(sessionId);
    if (res.error) {
      setError(res.error);
      return;
    }
    setSessions((prev) => {
      const remaining = prev.filter((s) => s.id !== sessionId);
      if (activeSessionId === sessionId) {
        setActiveSessionId(remaining[0]?.id ?? '');
      }
      return remaining;
    });
    if (onSessionActivity) {
      void onSessionActivity();
    }
  };

  const handleInterrupt = async () => {
    if (!activeSession) return;
    await sendTerminalSignalApi(activeSession.id, 'SIGINT');
    xtermRef.current?.focus();
  };

  const handleClearScreen = () => {
    if (!xtermRef.current) return;
    xtermRef.current.clear();
    if (activeSession?.status === 'running') {
      enqueueInput(activeSession.id, '\x0c');
    }
    xtermRef.current.focus();
  };

  const handleRunSnippet = (cmd: string) => {
    if (!activeSession || activeSession.status !== 'running') return;
    enqueueInput(activeSession.id, cmd);
    xtermRef.current?.focus();
  };

  return (
    <div className="space-y-4">
      <PageHeader
        title="Interactive Linux Terminal"
        description="Real Linux pseudo-terminal (PTY) running live interactive shells on this VPS."
        actions={
          <ActionButton
            variant="primary"
            size="sm"
            icon="plus"
            disabled={creating}
            onClick={() => void createNewSession()}
          >
            {creating ? 'Starting...' : 'New Session'}
          </ActionButton>
        }
      />

      {error && (
        <BannerAlert tone="error" title="Terminal Error">
          {error}
        </BannerAlert>
      )}

      {/* Session Tabs */}
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <div className="flex items-center gap-1.5 flex-wrap" role="tablist" aria-label="Linux PTY sessions">
          {sessions.map((sess) => {
            const isActive = sess.id === activeSession?.id;
            return (
              <div
                key={sess.id}
                className={`inline-flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs font-mono transition-colors ${
                  isActive
                    ? 'border-[#EA4C18] bg-[#EA4C18]/12 text-stone-900 dark:text-[#F3F1EE]'
                    : 'border-stone-200 dark:border-white/[0.08] bg-white dark:bg-[#151517] text-stone-600 dark:text-[#A1A09C] hover:border-stone-300 dark:hover:border-white/[0.16]'
                }`}
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={isActive}
                  onClick={() => setActiveSessionId(sess.id)}
                  className="inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <span
                    className={`w-2 h-2 rounded-full ${
                      sess.status === 'running' ? 'bg-emerald-500' : 'bg-amber-500'
                    }`}
                  />
                  <span>{sess.title}</span>
                  <span className="text-[10px] opacity-70">
                    {sess.shell.split('/').pop()}
                    {sess.pid ? ` · #${sess.pid}` : ''}
                  </span>
                </button>
                {sessions.length > 1 && (
                  <button
                    type="button"
                    aria-label={`Close ${sess.title}`}
                    onClick={() => void handleCloseSession(sess.id)}
                    className="p-0.5 rounded hover:bg-stone-200 dark:hover:bg-white/[0.1] text-stone-400 hover:text-red-500 cursor-pointer"
                  >
                    <FaIcon icon="xmark" className="w-3 h-3" />
                  </button>
                )}
              </div>
            );
          })}
        </div>

        <div className="flex items-center gap-1.5">
          <ActionButton
            variant="secondary"
            size="xs"
            icon="stop"
            disabled={!activeSession || activeSession.status !== 'running'}
            onClick={() => void handleInterrupt()}
          >
            Ctrl+C
          </ActionButton>
          <ActionButton
            variant="secondary"
            size="xs"
            icon="trash"
            disabled={!activeSession}
            onClick={handleClearScreen}
          >
            Clear
          </ActionButton>
          <ActionButton
            variant="secondary"
            size="xs"
            icon="rotate-right"
            onClick={() => void refreshSessionsList()}
          >
            Sync Info
          </ActionButton>
        </div>
      </div>

      {/* Live Terminal Window */}
      <div className="rounded-2xl border border-stone-200 dark:border-white/[0.08] bg-[#0B0B0C] overflow-hidden shadow-sm">
        {/* Terminal Status Chrome */}
        <div className="flex items-center justify-between gap-3 px-4 py-2 border-b border-white/[0.08] bg-[#121214] text-[11px] font-mono text-stone-400">
          <div className="flex items-center gap-3 min-w-0">
            <span className="inline-flex items-center gap-1.5 text-[#FF6D3B] font-semibold shrink-0">
              <FaIcon icon="terminal" className="w-3 h-3" />
              {hostUser}@{hostname || 'localhost'}
            </span>
            <span className="inline-flex items-center gap-1 truncate text-stone-300">
              <FaIcon icon="folder" className="w-3 h-3 text-stone-500 shrink-0" />
              {activeSession?.cwd || '/www'}
            </span>
          </div>
          <div className="flex items-center gap-3 shrink-0">
            <span>
              {termDims.cols}×{termDims.rows}
            </span>
            <span
              className={`inline-flex items-center gap-1 ${
                activeSession?.status === 'running' ? 'text-emerald-400' : 'text-amber-400'
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  activeSession?.status === 'running' ? 'bg-emerald-400' : 'bg-amber-400'
                }`}
              />
              {activeSession
                ? activeSession.status === 'running'
                  ? `PTY Connected (${activeSession.shell})`
                  : `Exited (${activeSession.exitCode ?? 0})`
                : loading
                  ? 'Connecting...'
                  : 'Disconnected'}
            </span>
          </div>
        </div>

        {/* xterm.js Canvas Viewport */}
        <div
          className="p-3 bg-[#0B0B0C]"
          onClick={() => xtermRef.current?.focus()}
        >
          <div
            ref={containerRef}
            aria-label="Linux interactive terminal viewport"
            className="w-full h-[460px]"
          />
        </div>

        {/* Quick Linux Command Chips */}
        <div className="flex items-center justify-between gap-2 px-4 py-2.5 border-t border-white/[0.08] bg-[#121214] flex-wrap">
          <div className="flex items-center gap-1.5 flex-wrap">
            <span className="text-[11px] text-stone-500 mr-1 inline-flex items-center gap-1">
              <FaIcon icon="bolt" className="w-3 h-3 text-[#EA4C18]" />
              Quick run:
            </span>
            {QUICK_COMMANDS.map((item) => (
              <button
                key={item.label}
                type="button"
                disabled={!activeSession || activeSession.status !== 'running'}
                onClick={() => handleRunSnippet(item.cmd)}
                className="px-2 py-0.5 rounded-md border border-white/[0.08] bg-white/[0.03] hover:bg-white/[0.08] hover:border-[#EA4C18]/50 text-[11px] font-mono text-stone-300 transition-colors cursor-pointer disabled:opacity-40"
              >
                {item.label}
              </button>
            ))}
          </div>
          {activeSession?.status === 'exited' && (
            <ActionButton
              variant="primary"
              size="xs"
              icon="rotate-right"
              onClick={() => void createNewSession()}
            >
              Start Fresh Shell
            </ActionButton>
          )}
        </div>
      </div>
    </div>
  );
}
