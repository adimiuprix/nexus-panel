import { useState, type FormEvent } from 'react';
import { execTerminalCommandApi } from '../../api/nexusApi';
import type { CreateServicePayload, CronJob, SystemService } from '../../types/nexus';
import { ConfirmDangerModal } from '../ConfirmDangerModal';
import { FaIcon } from '../FaIcon';
import {
  ActionButton,
  BannerAlert,
  CheckboxField,
  DataTable,
  IconActionButton,
  LogViewerPanel,
  PageHeader,
  PanelCard,
  SearchInput,
  SegmentedTabs,
  SelectInput,
  StatusBadge,
  TextInput,
  type DataTableColumn,
} from '../ui';

interface SystemViewProps {
  mode: 'services' | 'cron' | 'terminal';
  hostname: string;
  initSystem?: 'systemd' | 'sysvinit';
  services: SystemService[];
  cronJobs: CronJob[];
  cronDaemonInstalled?: boolean;
  cronDaemonRunning?: boolean;
  onServiceAction: (
    name: string,
    action: 'start' | 'stop' | 'restart' | 'reload' | 'toggle-boot',
  ) => Promise<void>;
  onCreateService?: (payload: CreateServicePayload) => Promise<{ error?: string }>;
  onDeleteService?: (name: string) => Promise<{ error?: string }>;
  onRefreshServices?: () => Promise<void>;
  onCreateCron: (payload: {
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
  hostname,
  initSystem = 'systemd',
  services,
  cronJobs,
  cronDaemonInstalled = false,
  cronDaemonRunning = false,
  onServiceAction,
  onCreateService,
  onDeleteService,
  onRefreshServices,
  onCreateCron,
  onToggleCron,
  onDeleteCron,
  onCommandExecuted,
}: SystemViewProps) {
  const [selectedSvcLogs, setSelectedSvcLogs] = useState<SystemService | null>(null);
  const [sshStopTarget, setSshStopTarget] = useState<SystemService | null>(null);
  const [deleteSvcTarget, setDeleteSvcTarget] = useState<SystemService | null>(null);
  const [busySvcName, setBusySvcName] = useState<string | null>(null);
  const [isRefreshingServices, setIsRefreshingServices] = useState(false);

  const [svcSearch, setSvcSearch] = useState('');
  const [svcCategoryFilter, setSvcCategoryFilter] = useState<string>('ALL');
  const [showAddServiceForm, setShowAddServiceForm] = useState(false);

  const [newSvcName, setNewSvcName] = useState('');
  const [newSvcDisplayName, setNewSvcDisplayName] = useState('');
  const [newSvcExecStart, setNewSvcExecStart] = useState('');
  const [newSvcWorkDir, setNewSvcWorkDir] = useState('/tmp');
  const [newSvcUser, setNewSvcUser] = useState('root');
  const [newSvcCategory, setNewSvcCategory] = useState<SystemService['category']>('Web');
  const [newSvcDescription, setNewSvcDescription] = useState('');
  const [newSvcAutoStart, setNewSvcAutoStart] = useState(true);
  const [newSvcEnableOnBoot, setNewSvcEnableOnBoot] = useState(true);
  const [newSvcError, setNewSvcError] = useState<string | null>(null);
  const [isCreatingService, setIsCreatingService] = useState(false);

  const [cronName, setCronName] = useState('');
  const [cronExpr, setCronExpr] = useState('0 2 * * *');
  const [cronCmd, setCronCmd] = useState('');
  const [cronUser, setCronUser] = useState('root');
  const [cronError, setCronError] = useState<string | null>(null);
  const [cronSearch, setCronSearch] = useState('');
  const [cronSourceFilter, setCronSourceFilter] = useState<'ALL' | 'CUSTOM' | 'SYSTEM'>('ALL');
  const [busyCronId, setBusyCronId] = useState<string | null>(null);
  const [isRefreshingCron, setIsRefreshingCron] = useState(false);
  const [deleteCronTarget, setDeleteCronTarget] = useState<CronJob | null>(null);

  const [sessions, setSessions] = useState<
    { id: string; title: string; history: { cmd: string; out: string }[] }[]
  >([
    {
      id: 'term-1',
      title: 'Session #1',
      history: [
        {
          cmd: 'uname -a',
          out: `Connected to local VPS (${hostname || 'localhost'}). Type "help" for allowlisted diagnostic commands.`,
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

    const data = await execTerminalCommandApi(cmd);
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
          title="Interactive Web Terminal"
          description="Audited multi-session console enforcing allowlisted VPS diagnostic commands."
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
                  nexus-admin@{hostname || 'localhost'}:~$ {item.cmd}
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
            <span className="text-[#FF6D3B] shrink-0">nexus-admin@{hostname || 'localhost'}:~$</span>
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

    const runCronToggle = async (id: string) => {
      setBusyCronId(id);
      try {
        await onToggleCron(id);
      } finally {
        setBusyCronId(null);
      }
    };

    const filteredCronJobs = cronJobs.filter((job) => {
      if (cronSourceFilter === 'CUSTOM' && !job.custom) return false;
      if (cronSourceFilter === 'SYSTEM' && job.custom) return false;
      const q = cronSearch.trim().toLowerCase();
      if (!q) return true;
      return (
        job.name.toLowerCase().includes(q) ||
        job.command.toLowerCase().includes(q) ||
        job.user.toLowerCase().includes(q) ||
        (job.source ?? '').toLowerCase().includes(q)
      );
    });

    const activeCronCount = cronJobs.filter((j) => j.enabled).length;
    const customCronCount = cronJobs.filter((j) => j.custom).length;

    const formatNextRun = (raw: string) => {
      if (!raw || raw === 'Paused' || raw === 'On next boot') return raw || 'Scheduled';
      const parsedDate = new Date(raw);
      if (Number.isNaN(parsedDate.getTime())) return raw;
      return parsedDate.toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
    };

    const cronColumns: DataTableColumn<CronJob>[] = [
      {
        key: 'job',
        header: 'Job',
        render: (job) => (
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-semibold text-stone-900 dark:text-[#F3F1EE] text-xs sm:text-sm">
                {job.name}
              </span>
              {job.custom ? (
                <span className="px-1.5 py-0.5 rounded text-[10px] font-mono font-medium bg-[#EA4C18]/12 text-[#EA4C18] dark:text-[#FF8C66]">
                  Custom
                </span>
              ) : (
                <span className="px-1.5 py-0.5 rounded text-[10px] font-mono font-medium bg-stone-100 dark:bg-white/[0.06] text-stone-600 dark:text-[#B8B6B2]">
                  OS System
                </span>
              )}
            </div>
            <div className="text-xs font-mono text-stone-500 dark:text-[#8E8D8A] truncate max-w-[180px] sm:max-w-[220px]">
              {job.user} · {job.source || '/etc/cron.d/nexus-panel'}
            </div>
          </div>
        ),
      },
      {
        key: 'schedule',
        header: 'Schedule',
        cellClassName: 'text-xs whitespace-nowrap',
        render: (job) => (
          <>
            <div className="inline-flex items-center gap-1.5 font-mono text-stone-800 dark:text-stone-200">
              <FaIcon icon="clock" className="w-3 h-3 text-[#EA4C18] dark:text-[#FF6D3B] shrink-0" />
              <span>{job.expression}</span>
            </div>
            <div className="text-stone-500 dark:text-[#8E8D8A]">
              {job.humanSchedule} · Next: {formatNextRun(job.nextRunAt)}
            </div>
          </>
        ),
      },
      {
        key: 'command',
        header: 'Command',
        cellClassName: 'font-mono text-xs text-stone-600 dark:text-stone-300 max-w-[170px] xl:max-w-[230px] truncate',
        render: (job) => job.command,
      },
      {
        key: 'status',
        header: 'Status',
        cellClassName: 'whitespace-nowrap',
        render: (job) => (
          <StatusBadge
            tone={job.enabled ? 'success' : 'neutral'}
            icon={job.enabled ? 'circle-check' : 'pause'}
            label={job.enabled ? 'Enabled' : 'Paused'}
          />
        ),
      },
      {
        key: 'actions',
        header: 'Actions',
        align: 'right',
        cellClassName: 'whitespace-nowrap',
        render: (job) => {
          if (job.readOnly) {
            return (
              <span className="inline-flex items-center gap-1.5 text-xs font-mono text-stone-400 dark:text-[#6B6A68]">
                <FaIcon icon="lock" className="w-3 h-3 shrink-0" />
                OS Managed
              </span>
            );
          }
          const busy = busyCronId === job.id;
          return (
            <div className="inline-flex items-center justify-end gap-1.5 whitespace-nowrap">
              <ActionButton
                variant="secondary"
                size="xs"
                icon={job.enabled ? 'pause' : 'play'}
                disabled={busy}
                onClick={() => runCronToggle(job.id)}
              >
                {job.enabled ? 'Pause' : 'Enable'}
              </ActionButton>
              <IconActionButton
                icon="trash"
                tone="danger"
                disabled={busy}
                label={`Delete ${job.name}`}
                onClick={() => setDeleteCronTarget(job)}
              />
            </div>
          );
        },
      },
    ];

    return (
      <div className="space-y-6">
        <PageHeader
          title="Cron Job Scheduler"
          description="Live Linux cron jobs read directly from /etc/cron.d, /etc/crontab, user crontabs, and /etc/cron.* schedules."
          actions={
            onRefreshServices ? (
              <ActionButton
                variant="secondary"
                size="sm"
                icon="rotate"
                iconSpin={isRefreshingCron}
                disabled={isRefreshingCron}
                onClick={async () => {
                  setIsRefreshingCron(true);
                  try {
                    await onRefreshServices();
                  } finally {
                    setIsRefreshingCron(false);
                  }
                }}
              >
                Refresh
              </ActionButton>
            ) : undefined
          }
        />

        {!cronDaemonRunning && (
          <BannerAlert tone="warning">
            {cronDaemonInstalled
              ? 'Daemon cron terpasang namun belum berjalan di host Linux ini. Jadwal tetap dibaca dan disimpan langsung di /etc/cron.d/nexus-panel.'
              : 'Daemon cron belum terpasang atau tidak berjalan di container Linux ini. Jadwal tetap dibaca langsung dari /etc/cron.d/ dan /etc/cron.*, serta siap dijalankan saat service cron aktif.'}
          </BannerAlert>
        )}

        <PanelCard
          title="Add OS Cron Schedule"
          subtitle="Writes validated cron entries directly to /etc/cron.d/nexus-panel without database storage."
        >
          <form onSubmit={handleAddCron} className="space-y-4">
            <div className="flex flex-wrap items-center gap-1.5">
              {CRON_PRESETS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  onClick={() => setCronExpr(p.expr)}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-xs rounded-md border cursor-pointer ${
                    cronExpr === p.expr
                      ? 'border-[#EA4C18] text-[#EA4C18] dark:text-[#FF6D3B] bg-[#EA4C18]/[0.08]'
                      : 'border-stone-200 dark:border-white/[0.1] text-stone-600 dark:text-[#B8B6B2]'
                  }`}
                >
                  <FaIcon icon="clock" className="w-3 h-3 shrink-0" />
                  <span>{p.label}</span>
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
                placeholder="/usr/bin/php /var/www/artisan schedule:run"
                value={cronCmd}
                onChange={(e) => setCronCmd(e.target.value)}
              />
            </div>

            {cronError && <BannerAlert tone="error">{cronError}</BannerAlert>}

            <div className="flex justify-end">
              <ActionButton type="submit" variant="primary" size="sm" icon="plus">
                Add Cron Job
              </ActionButton>
            </div>
          </form>
        </PanelCard>

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5 flex-1">
            <SearchInput
              value={cronSearch}
              onChange={setCronSearch}
              placeholder="Filter OS cron schedules..."
              ariaLabel="Filter OS cron schedules"
              className="max-w-sm"
            />
            <SelectInput
              id="cron-source-filter"
              aria-label="Filter cron jobs by source"
              value={cronSourceFilter}
              onChange={(e) => setCronSourceFilter(e.target.value as 'ALL' | 'CUSTOM' | 'SYSTEM')}
              className="!w-auto !py-2 !text-xs"
              options={[
                { value: 'ALL', label: 'All Schedules' },
                { value: 'CUSTOM', label: 'Custom (/etc/cron.d/nexus-panel)' },
                { value: 'SYSTEM', label: 'OS System (/etc/cron.*)' },
              ]}
            />
          </div>
          <div className="flex flex-wrap items-center gap-3 text-xs font-mono text-stone-500 dark:text-[#8E8D8A]">
            <span className="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400">
              <FaIcon icon="circle-check" className="w-3.5 h-3.5" />
              {activeCronCount} enabled
            </span>
            <span>{customCronCount} custom</span>
            <span>{cronJobs.length} total</span>
          </div>
        </div>

        <DataTable
          columns={cronColumns}
          data={filteredCronJobs}
          keyExtractor={(job) => job.id}
          emptyMessage="No Linux cron jobs found on this host."
        />

        <ConfirmDangerModal
          open={Boolean(deleteCronTarget)}
          title="Delete OS Cron Schedule"
          targetName={deleteCronTarget?.name ?? ''}
          impactDescription={`Removes "${deleteCronTarget?.expression ?? ''} ${deleteCronTarget?.user ?? ''} ${deleteCronTarget?.command ?? ''}" directly from /etc/cron.d/nexus-panel.`}
          confirmLabel="Delete Cron Job"
          onCancel={() => setDeleteCronTarget(null)}
          onConfirm={async () => {
            if (!deleteCronTarget) return;
            const targetId = deleteCronTarget.id;
            setDeleteCronTarget(null);
            setBusyCronId(targetId);
            try {
              await onDeleteCron(targetId);
            } finally {
              setBusyCronId(null);
            }
          }}
        />
      </div>
    );
  }

  // Dynamic Linux Service Manager
  const filteredServices = services.filter((svc) => {
    const matchesCat = svcCategoryFilter === 'ALL' || svc.category === svcCategoryFilter;
    if (!matchesCat) return false;
    const q = svcSearch.trim().toLowerCase();
    if (!q) return true;
    return (
      svc.name.toLowerCase().includes(q) ||
      svc.displayName.toLowerCase().includes(q) ||
      (svc.description ?? '').toLowerCase().includes(q) ||
      (svc.execStart ?? '').toLowerCase().includes(q)
    );
  });

  const activeCount = services.filter((s) => s.status === 'active').length;
  const inactiveCount = services.length - activeCount;
  const customCount = services.filter((s) => s.custom).length;

  const runSvcAction = async (
    name: string,
    action: 'start' | 'stop' | 'restart' | 'reload' | 'toggle-boot',
  ) => {
    setBusySvcName(name);
    try {
      await onServiceAction(name, action);
    } finally {
      setBusySvcName(null);
    }
  };

  const handleCreateServiceSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!onCreateService) return;
    setNewSvcError(null);

    const cleanName = newSvcName.trim().toLowerCase().replace(/\.service$/i, '');
    if (!/^[a-z0-9][a-z0-9._-]{1,62}$/.test(cleanName)) {
      setNewSvcError(
        'Service name must be 2-63 characters using lowercase letters, numbers, dots, underscores, or hyphens.',
      );
      return;
    }
    if (!newSvcExecStart.trim()) {
      setNewSvcError('ExecStart command is required (e.g. /usr/bin/node /www/wwwroot/app/server.js).');
      return;
    }

    setIsCreatingService(true);
    try {
      const res = await onCreateService({
        name: cleanName,
        displayName: newSvcDisplayName.trim() || undefined,
        description: newSvcDescription.trim() || undefined,
        execStart: newSvcExecStart.trim(),
        workingDirectory: newSvcWorkDir.trim() || '/tmp',
        runAsUser: newSvcUser.trim() || 'root',
        category: newSvcCategory,
        autoStart: newSvcAutoStart,
        enabledOnBoot: newSvcEnableOnBoot,
      });
      if (res.error) {
        setNewSvcError(res.error);
        return;
      }
      setNewSvcName('');
      setNewSvcDisplayName('');
      setNewSvcExecStart('');
      setNewSvcDescription('');
      setShowAddServiceForm(false);
    } finally {
      setIsCreatingService(false);
    }
  };

  const serviceColumns: DataTableColumn<SystemService>[] = [
    {
      key: 'unit',
      header: 'Service Unit',
      render: (svc) => (
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-semibold text-stone-900 dark:text-[#F3F1EE] text-xs sm:text-sm">
              {svc.displayName}
            </span>
            {svc.custom && (
              <span className="px-1.5 py-0.5 rounded text-[10px] font-mono font-medium bg-[#EA4C18]/12 text-[#EA4C18] dark:text-[#FF8C66]">
                Custom
              </span>
            )}
          </div>
          <div className="font-mono text-xs text-stone-500 dark:text-[#8E8D8A] truncate max-w-[220px] sm:max-w-[320px]">
            {svc.name}.service · {svc.category}
            {svc.pid ? ` · PID ${svc.pid}` : ''}
          </div>
          {svc.execStart && (
            <div className="font-mono text-[11px] text-stone-400 dark:text-[#6B6A68] truncate max-w-[220px] sm:max-w-[340px]">
              {svc.execStart}
            </div>
          )}
        </div>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      cellClassName: 'whitespace-nowrap',
      render: (svc) => (
        <StatusBadge
          tone={
            svc.status === 'active'
              ? 'success'
              : svc.status === 'failed'
                ? 'danger'
                : 'neutral'
          }
          icon={svc.status === 'active' ? 'circle-check' : 'circle-xmark'}
          label={`${svc.status} (${svc.uptime})`}
        />
      ),
    },
    {
      key: 'boot',
      header: 'Boot Policy',
      cellClassName: 'whitespace-nowrap',
      render: (svc) => (
        <button
          type="button"
          disabled={busySvcName === svc.name}
          onClick={() => runSvcAction(svc.name, 'toggle-boot')}
          className="inline-flex items-center gap-1.5 text-xs font-mono text-[#EA4C18] dark:text-[#FF6D3B] hover:underline disabled:opacity-50 cursor-pointer whitespace-nowrap"
        >
          <FaIcon icon="power-off" className="w-3 h-3 shrink-0" />
          <span>{svc.enabledOnBoot ? 'Enabled on boot' : 'Manual start'}</span>
        </button>
      ),
    },
    {
      key: 'resources',
      header: 'Resources',
      align: 'right',
      cellClassName: 'font-mono tabular-nums text-xs text-stone-600 dark:text-[#B8B6B2] whitespace-nowrap',
      render: (svc) => `${svc.memoryMb.toFixed(1)} MB · ${svc.cpuPercent.toFixed(1)}%`,
    },
    {
      key: 'actions',
      header: 'Actions',
      align: 'right',
      cellClassName: 'whitespace-nowrap',
      render: (svc) => {
        const busy = busySvcName === svc.name;
        return (
          <div className="inline-flex items-center justify-end gap-1.5 whitespace-nowrap">
            <ActionButton
              variant="secondary"
              size="xs"
              icon="file-lines"
              onClick={() => setSelectedSvcLogs(svc)}
            >
              Logs
            </ActionButton>
            <ActionButton
              variant="secondary"
              size="xs"
              icon="rotate-right"
              iconSpin={busy}
              disabled={busy}
              onClick={() => runSvcAction(svc.name, 'restart')}
            >
              Restart
            </ActionButton>
            <ActionButton
              variant={svc.status === 'active' ? 'danger' : 'primary'}
              size="xs"
              icon={svc.status === 'active' ? 'stop' : 'play'}
              disabled={busy}
              onClick={() => {
                if (svc.name === 'ssh' && svc.status === 'active') {
                  setSshStopTarget(svc);
                } else {
                  runSvcAction(svc.name, svc.status === 'active' ? 'stop' : 'start');
                }
              }}
            >
              {svc.status === 'active' ? 'Stop' : 'Start'}
            </ActionButton>
            {svc.custom && onDeleteService && (
              <IconActionButton
                icon="trash"
                tone="danger"
                disabled={busy}
                label={`Delete custom service ${svc.name}`}
                onClick={() => setDeleteSvcTarget(svc)}
              />
            )}
          </div>
        );
      },
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Service Manager"
        description={`Live Linux host services (${
          initSystem === 'systemd' ? 'systemd / systemctl' : 'SysVinit / service'
        }). Start, stop, restart, inspect runtime logs, and register new service units directly on the OS.`}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {onRefreshServices && (
              <ActionButton
                variant="secondary"
                size="sm"
                icon="rotate"
                iconSpin={isRefreshingServices}
                disabled={isRefreshingServices}
                onClick={async () => {
                  setIsRefreshingServices(true);
                  try {
                    await onRefreshServices();
                  } finally {
                    setIsRefreshingServices(false);
                  }
                }}
              >
                Refresh
              </ActionButton>
            )}
            {onCreateService && (
              <ActionButton
                variant="primary"
                size="sm"
                icon={showAddServiceForm ? 'xmark' : 'plus'}
                onClick={() => {
                  setShowAddServiceForm((prev) => !prev);
                  setNewSvcError(null);
                }}
              >
                {showAddServiceForm ? 'Close Form' : 'Add Service'}
              </ActionButton>
            )}
          </div>
        }
      />

      {showAddServiceForm && onCreateService && (
        <PanelCard
          title="Create New Linux Service"
          subtitle="Writes a real /etc/systemd/system/<name>.service unit and SysV /etc/init.d/<name> controller, then registers it with the OS."
        >
          <form onSubmit={handleCreateServiceSubmit} className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <TextInput
                id="svc-name"
                label="Service Name"
                required
                mono
                placeholder="nexus-worker"
                value={newSvcName}
                onChange={(e) => {
                  setNewSvcName(e.target.value);
                  if (newSvcError) setNewSvcError(null);
                }}
              />
              <TextInput
                id="svc-display-name"
                label="Display Name"
                placeholder="Background Queue Worker"
                value={newSvcDisplayName}
                onChange={(e) => setNewSvcDisplayName(e.target.value)}
              />
              <SelectInput
                id="svc-category"
                label="Category"
                value={newSvcCategory}
                onChange={(e) =>
                  setNewSvcCategory(e.target.value as SystemService['category'])
                }
                options={[
                  { value: 'Web', label: 'Web' },
                  { value: 'Database', label: 'Database' },
                  { value: 'Cache', label: 'Cache' },
                  { value: 'Container', label: 'Container' },
                  { value: 'Security', label: 'Security' },
                  { value: 'System', label: 'System' },
                ]}
              />
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <TextInput
                id="svc-exec-start"
                label="ExecStart Command"
                required
                mono
                wrapperClassName="md:col-span-2"
                placeholder="/usr/bin/node /www/wwwroot/app/server.js"
                value={newSvcExecStart}
                onChange={(e) => {
                  setNewSvcExecStart(e.target.value);
                  if (newSvcError) setNewSvcError(null);
                }}
              />
              <TextInput
                id="svc-user"
                label="Run As Linux User"
                mono
                placeholder="root"
                value={newSvcUser}
                onChange={(e) => setNewSvcUser(e.target.value)}
              />
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <TextInput
                id="svc-workdir"
                label="Working Directory"
                mono
                placeholder="/www/wwwroot"
                value={newSvcWorkDir}
                onChange={(e) => setNewSvcWorkDir(e.target.value)}
              />
              <TextInput
                id="svc-description"
                label="Description (Optional)"
                placeholder="Custom background daemon managed by NEXUS"
                value={newSvcDescription}
                onChange={(e) => setNewSvcDescription(e.target.value)}
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <div className="flex flex-wrap items-center gap-4">
                <CheckboxField
                  id="svc-autostart"
                  label="Start service immediately"
                  checked={newSvcAutoStart}
                  onChange={(e) => setNewSvcAutoStart(e.target.checked)}
                />
                <CheckboxField
                  id="svc-boot"
                  label="Enable on system boot"
                  checked={newSvcEnableOnBoot}
                  onChange={(e) => setNewSvcEnableOnBoot(e.target.checked)}
                />
              </div>
              <div className="flex items-center gap-2">
                <ActionButton
                  variant="secondary"
                  size="sm"
                  onClick={() => {
                    setShowAddServiceForm(false);
                    setNewSvcError(null);
                  }}
                >
                  Cancel
                </ActionButton>
                <ActionButton
                  type="submit"
                  variant="primary"
                  size="sm"
                  icon="plus"
                  disabled={isCreatingService}
                >
                  {isCreatingService ? 'Creating Unit…' : 'Create Linux Service'}
                </ActionButton>
              </div>
            </div>

            {newSvcError && <BannerAlert tone="error">{newSvcError}</BannerAlert>}
          </form>
        </PanelCard>
      )}

      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5 flex-1">
          <SearchInput
            value={svcSearch}
            onChange={setSvcSearch}
            placeholder="Filter installed Linux services..."
            ariaLabel="Filter Linux services"
            className="max-w-sm"
          />
          <SelectInput
            id="svc-category-filter"
            aria-label="Filter services by category"
            value={svcCategoryFilter}
            onChange={(e) => setSvcCategoryFilter(e.target.value)}
            className="!w-auto !py-2 !text-xs"
            options={[
              { value: 'ALL', label: 'All Categories' },
              { value: 'Web', label: 'Web' },
              { value: 'Database', label: 'Database' },
              { value: 'Cache', label: 'Cache' },
              { value: 'Container', label: 'Container' },
              { value: 'Security', label: 'Security' },
              { value: 'System', label: 'System' },
            ]}
          />
        </div>
        <div className="flex flex-wrap items-center gap-3 text-xs font-mono text-stone-500 dark:text-[#8E8D8A]">
          <span className="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400">
            <FaIcon icon="circle-check" className="w-3.5 h-3.5" />
            {activeCount} active
          </span>
          <span>{inactiveCount} inactive</span>
          <span>{customCount} custom</span>
          <span>init: {initSystem}</span>
        </div>
      </div>

      <DataTable
        columns={serviceColumns}
        data={filteredServices}
        keyExtractor={(svc) => svc.name}
        emptyMessage="No installed Linux services match your filter."
      />

      {selectedSvcLogs && (
        <LogViewerPanel
          title={`Service Output · ${selectedSvcLogs.name}.service`}
          content={
            selectedSvcLogs.recentLogs.length > 0
              ? selectedSvcLogs.recentLogs.join('\n')
              : `No recent log entries recorded for ${selectedSvcLogs.name}.`
          }
          onClose={() => setSelectedSvcLogs(null)}
        />
      )}

      <ConfirmDangerModal
        open={Boolean(sshStopTarget)}
        title="Stop OpenSSH Daemon"
        targetName="ssh.service"
        impactDescription="Stopping the OpenSSH daemon terminates remote SSH administrative access to this VPS. Ensure you have console recovery access before continuing."
        confirmWord="STOP-SSH"
        confirmLabel="Stop SSH Service"
        onCancel={() => setSshStopTarget(null)}
        onConfirm={async () => {
          if (!sshStopTarget) return;
          await runSvcAction(sshStopTarget.name, 'stop');
          setSshStopTarget(null);
        }}
      />

      <ConfirmDangerModal
        open={Boolean(deleteSvcTarget)}
        title="Delete Custom Linux Service"
        targetName={deleteSvcTarget ? `${deleteSvcTarget.name}.service` : ''}
        impactDescription={`Stops ${deleteSvcTarget?.name ?? ''} and removes /etc/systemd/system/${deleteSvcTarget?.name ?? ''}.service and /etc/init.d/${deleteSvcTarget?.name ?? ''} from this Linux host.`}
        confirmLabel="Delete Service"
        onCancel={() => setDeleteSvcTarget(null)}
        onConfirm={async () => {
          if (!deleteSvcTarget || !onDeleteService) return;
          const targetName = deleteSvcTarget.name;
          setDeleteSvcTarget(null);
          setBusySvcName(targetName);
          try {
            await onDeleteService(targetName);
          } finally {
            setBusySvcName(null);
          }
        }}
      />
    </div>
  );
}
