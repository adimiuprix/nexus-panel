import { useState, type FormEvent } from 'react';
import { execTerminalCommandStatic } from '../../data/staticControlPlane';
import type { CronJob, SystemService } from '../../types/nexus';
import { ConfirmDangerModal } from '../ConfirmDangerModal';
import {
  ActionButton,
  DataTable,
  IconActionButton,
  LogViewerPanel,
  PageHeader,
  PanelCard,
  SegmentedTabs,
  StatusBadge,
  TextInput,
  type DataTableColumn,
} from '../ui';

interface SystemViewProps {
  mode: 'services' | 'cron' | 'terminal';
  serverId: string;
  serverName: string;
  services: SystemService[];
  cronJobs: CronJob[];
  onServiceAction: (
    name: string,
    action: 'start' | 'stop' | 'restart' | 'reload' | 'toggle-boot',
  ) => Promise<void>;
  onCreateCron: (payload: {
    serverId: string;
    name: string;
    expression: string;
    command: string;
    user: string;
  }) => Promise<{ error?: string }>;
  onToggleCron: (id: string) => Promise<void>;
  onDeleteCron: (id: string) => Promise<void>;
  onCommandExecuted?: () => Promise<void>;
}

const CRON_PRESETS = [
  { label: 'Every Minute', expr: '* * * * *' },
  { label: 'Every 5 Minutes', expr: '*/5 * * * *' },
  { label: 'Hourly', expr: '0 * * * *' },
  { label: 'Daily (02:00 UTC)', expr: '0 2 * * *' },
  { label: 'Weekly (Sunday)', expr: '0 0 * * 0' },
  { label: 'Monthly (1st)', expr: '0 0 1 * *' },
];

export function SystemView({
  mode,
  serverId,
  serverName,
  services,
  cronJobs,
  onServiceAction,
  onCreateCron,
  onToggleCron,
  onDeleteCron,
  onCommandExecuted,
}: SystemViewProps) {
  const [selectedSvcLogs, setSelectedSvcLogs] = useState<SystemService | null>(null);
  const [sshStopTarget, setSshStopTarget] = useState<SystemService | null>(null);

  const [cronName, setCronName] = useState('');
  const [cronExpr, setCronExpr] = useState('0 2 * * *');
  const [cronCmd, setCronCmd] = useState('');
  const [cronUser, setCronUser] = useState('www-data');
  const [cronError, setCronError] = useState<string | null>(null);

  const [sessions, setSessions] = useState<
    { id: string; title: string; history: { cmd: string; out: string }[] }[]
  >([
    {
      id: 'term-1',
      title: 'Session #1',
      history: [
        {
          cmd: 'uname -a',
          out: `NEXUS Secure WebSocket Shell connected to ${serverName}. Type "help" for allowlisted diagnostics.`,
        },
      ],
    },
  ]);
  const [activeSessionId, setActiveSessionId] = useState('term-1');
  const [cmdInput, setCmdInput] = useState('');

  const activeSession = sessions.find((s) => s.id === activeSessionId) ?? sessions[0];

  const runTerminalCommand = async (e: FormEvent) => {
    e.preventDefault();
    const cmd = cmdInput.trim();
    if (!cmd) return;
    setCmdInput('');

    const data = execTerminalCommandStatic(serverId, cmd);
    const output = data.output || data.error || '';

    setSessions((prev) =>
      prev.map((s) =>
        s.id === activeSession.id
          ? { ...s, history: [...s.history, { cmd, out: output }] }
          : s,
      ),
    );
    if (onCommandExecuted) {
      await onCommandExecuted();
    }
  };

  if (mode === 'terminal') {
    return (
      <div className="space-y-4">
        <PageHeader
          title={`Interactive Web Terminal · ${serverName}`}
          description="Audited multi-session console enforcing strict NEXUS Agent command allowlisting."
          actions={
            <ActionButton
              variant="secondary"
              size="sm"
              icon="plus"
              onClick={() => {
                const id = `term-${Date.now()}`;
                setSessions((prev) => [
                  ...prev,
                  { id, title: `Session #${prev.length + 1}`, history: [] },
                ]);
                setActiveSessionId(id);
              }}
            >
              New Session
            </ActionButton>
          }
        />

        <SegmentedTabs
          ariaLabel="Terminal sessions"
          mono
          size="xs"
          value={activeSession.id}
          onChange={setActiveSessionId}
          options={sessions.map((s) => ({ value: s.id, label: s.title }))}
        />

        <div className="rounded-2xl border border-stone-200 dark:border-white/[0.08] bg-[#0B0B0C] text-[#F3F1EE] p-4 font-mono text-xs space-y-3">
          <div className="min-h-[280px] max-h-[420px] overflow-y-auto space-y-3">
            {activeSession.history.map((item, idx) => (
              <div key={idx} className="space-y-1">
                <div className="text-[#FF6D3B]">
                  nexus-admin@{serverName}:~$ {item.cmd}
                </div>
                <pre className="whitespace-pre-wrap text-stone-300 leading-relaxed">
                  {item.out}
                </pre>
              </div>
            ))}
          </div>

          <form
            onSubmit={runTerminalCommand}
            className="flex items-center gap-2 pt-2 border-t border-white/[0.08]"
          >
            <span className="text-[#FF6D3B] shrink-0">nexus-admin@{serverName}:~$</span>
            <input
              type="text"
              value={cmdInput}
              onChange={(e) => setCmdInput(e.target.value)}
              placeholder="uptime, df -h, free -m, nginx -t, systemctl status, help..."
              aria-label="Terminal command input"
              className="flex-1 bg-transparent text-slate-100 placeholder:text-slate-600 focus:outline-none"
            />
            <ActionButton type="submit" variant="primary" size="xs">
              Run
            </ActionButton>
          </form>
        </div>
      </div>
    );
  }

  if (mode === 'cron') {
    const handleAddCron = async (e: FormEvent) => {
      e.preventDefault();
      setCronError(null);
      const res = await onCreateCron({
        serverId,
        name: cronName,
        expression: cronExpr,
        command: cronCmd,
        user: cronUser,
      });
      if (res.error) {
        setCronError(res.error);
        return;
      }
      setCronName('');
      setCronCmd('');
    };

    const cronColumns: DataTableColumn<CronJob>[] = [
      {
        key: 'job',
        header: 'Job',
        render: (job) => (
          <>
            <div className="font-semibold text-slate-900 dark:text-slate-100 text-xs">
              {job.name}
            </div>
            <div className="text-xs font-mono text-slate-500">{job.user}</div>
          </>
        ),
      },
      {
        key: 'schedule',
        header: 'Schedule',
        cellClassName: 'text-xs',
        render: (job) => (
          <>
            <div className="font-mono text-slate-800 dark:text-slate-200">{job.expression}</div>
            <div className="text-slate-500">{job.humanSchedule}</div>
          </>
        ),
      },
      {
        key: 'command',
        header: 'Command',
        cellClassName: 'font-mono text-xs text-slate-600 dark:text-slate-300 max-w-xs truncate',
        render: (job) => job.command,
      },
      {
        key: 'status',
        header: 'Status',
        render: (job) => (
          <StatusBadge
            tone={job.enabled ? 'success' : 'neutral'}
            label={job.enabled ? 'Enabled' : 'Paused'}
          />
        ),
      },
      {
        key: 'actions',
        header: 'Actions',
        align: 'right',
        render: (job) => (
          <div className="inline-flex items-center gap-1.5">
            <ActionButton variant="secondary" size="xs" onClick={() => onToggleCron(job.id)}>
              {job.enabled ? 'Pause' : 'Enable'}
            </ActionButton>
            <IconActionButton
              icon="trash"
              tone="danger"
              label={`Delete ${job.name}`}
              onClick={() => onDeleteCron(job.id)}
            />
          </div>
        ),
      },
    ];

    return (
      <div className="space-y-6">
        <PageHeader
          title={`Cron Job Scheduler · ${serverName}`}
          description="Build recurring Linux crontab schedules with execution status tracking."
        />

        <PanelCard>
          <form onSubmit={handleAddCron} className="space-y-4">
            <div className="flex flex-wrap items-center gap-1.5">
              {CRON_PRESETS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  onClick={() => setCronExpr(p.expr)}
                  className={`px-2.5 py-1 text-xs rounded-md border cursor-pointer ${
                    cronExpr === p.expr
                      ? 'border-[#EA4C18] text-[#EA4C18] dark:text-[#FF6D3B] bg-[#EA4C18]/[0.08]'
                      : 'border-stone-200 dark:border-white/[0.1] text-stone-600 dark:text-[#B8B6B2]'
                  }`}
                >
                  {p.label}
                </button>
              ))}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              <TextInput
                id="cron-name"
                label="Job Label"
                required
                placeholder="Queue Prune"
                value={cronName}
                onChange={(e) => setCronName(e.target.value)}
              />
              <TextInput
                id="cron-expr"
                label="Expression (5 fields)"
                required
                mono
                value={cronExpr}
                onChange={(e) => setCronExpr(e.target.value)}
              />
              <TextInput
                id="cron-user"
                label="System User"
                mono
                value={cronUser}
                onChange={(e) => setCronUser(e.target.value)}
              />
              <TextInput
                id="cron-cmd"
                label="Command"
                required
                mono
                placeholder="/usr/bin/php artisan queue:prune"
                value={cronCmd}
                onChange={(e) => setCronCmd(e.target.value)}
              />
            </div>

            {cronError && <p className="text-xs text-red-600 dark:text-red-400">{cronError}</p>}

            <div className="flex justify-end">
              <ActionButton type="submit" variant="primary" size="sm">
                Add Cron Job
              </ActionButton>
            </div>
          </form>
        </PanelCard>

        <DataTable
          columns={cronColumns}
          data={cronJobs}
          keyExtractor={(job) => job.id}
          emptyMessage="No scheduled cron jobs configured."
        />
      </div>
    );
  }

  // Systemd Service Manager
  const nodeServices = services.filter((s) => s.serverId === serverId);
  const displayServices = nodeServices.length > 0 ? nodeServices : services;

  const serviceColumns: DataTableColumn<SystemService>[] = [
    {
      key: 'unit',
      header: 'Service Unit',
      render: (svc) => (
        <>
          <div className="font-semibold text-slate-900 dark:text-slate-100 text-xs sm:text-sm">
            {svc.displayName}
          </div>
          <div className="font-mono text-xs text-slate-500">
            {svc.name}.service · {svc.category}
          </div>
        </>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      render: (svc) => (
        <StatusBadge
          tone={svc.status === 'active' ? 'success' : 'neutral'}
          label={`${svc.status} (${svc.uptime})`}
        />
      ),
    },
    {
      key: 'boot',
      header: 'Boot Policy',
      render: (svc) => (
        <button
          type="button"
          onClick={() => onServiceAction(svc.name, 'toggle-boot')}
          className="text-xs font-mono text-[#EA4C18] dark:text-[#FF6D3B] hover:underline cursor-pointer"
        >
          {svc.enabledOnBoot ? 'Enabled on boot' : 'Manual start'}
        </button>
      ),
    },
    {
      key: 'resources',
      header: 'Resources',
      align: 'right',
      cellClassName: 'font-mono tabular-nums text-xs text-slate-600 dark:text-slate-300',
      render: (svc) => `${svc.memoryMb} MB · ${svc.cpuPercent}%`,
    },
    {
      key: 'actions',
      header: 'Actions',
      align: 'right',
      render: (svc) => (
        <div className="inline-flex items-center gap-1.5">
          <ActionButton
            variant="secondary"
            size="xs"
            onClick={() => setSelectedSvcLogs(svc)}
          >
            Logs
          </ActionButton>
          <ActionButton
            variant="secondary"
            size="xs"
            onClick={() => onServiceAction(svc.name, 'restart')}
          >
            Restart
          </ActionButton>
          <ActionButton
            variant={svc.status === 'active' ? 'danger' : 'primary'}
            size="xs"
            onClick={() => {
              if (svc.name === 'ssh' && svc.status === 'active') {
                setSshStopTarget(svc);
              } else {
                onServiceAction(svc.name, svc.status === 'active' ? 'stop' : 'start');
              }
            }}
          >
            {svc.status === 'active' ? 'Stop' : 'Start'}
          </ActionButton>
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        title={`Systemd Service Manager · ${serverName}`}
        description="Start, stop, reload, configure boot policies, and inspect journald logs with allowlisted systemd controls."
      />

      <DataTable
        columns={serviceColumns}
        data={displayServices}
        keyExtractor={(svc) => `${svc.serverId}-${svc.name}`}
        emptyMessage="No systemd services detected."
      />

      {selectedSvcLogs && (
        <LogViewerPanel
          title={`Journald Output · ${selectedSvcLogs.name}.service`}
          content={selectedSvcLogs.recentLogs.join('\n')}
          onClose={() => setSelectedSvcLogs(null)}
        />
      )}

      <ConfirmDangerModal
        open={Boolean(sshStopTarget)}
        title="Stop OpenSSH Daemon"
        targetName="ssh.service"
        serverName={serverName}
        impactDescription="Stopping the OpenSSH daemon terminates remote SSH administrative access to this server. Ensure you have console or NEXUS Agent recovery access before continuing."
        confirmWord="STOP-SSH"
        confirmLabel="Stop SSH Service"
        onCancel={() => setSshStopTarget(null)}
        onConfirm={async () => {
          if (!sshStopTarget) return;
          await onServiceAction(sshStopTarget.name, 'stop');
          setSshStopTarget(null);
        }}
      />
    </div>
  );
}
