import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import type { IconProp } from '@fortawesome/fontawesome-svg-core';
import {
  fetchDeploymentCommitsApi,
  streamDeploymentLogsApi,
} from '../../api/nexusApi';
import type {
  CreateDeploymentPayload,
  DeploymentCommit,
  DeploymentEnvVar,
  DeploymentRecord,
  UpdateDeploymentPayload,
  Website,
} from '../../types/nexus';
import { FaIcon } from '../FaIcon';
import {
  ActionButton,
  BannerAlert,
  CheckboxField,
  IconActionButton,
  PageHeader,
  PanelCard,
  SegmentedTabs,
  SelectInput,
  StatCard,
  StatusBadge,
  TextInput,
  type StatusTone,
} from '../ui';

interface DeploymentViewProps {
  deployments: DeploymentRecord[];
  websites: Website[];
  onCreateDeployment: (
    payload: CreateDeploymentPayload,
  ) => Promise<{ deployment?: DeploymentRecord; error?: string }>;
  onTriggerDeploy: (
    id: string,
  ) => Promise<{ deployment?: DeploymentRecord; error?: string }>;
  onRollback: (
    id: string,
    targetCommit?: string,
  ) => Promise<{ deployment?: DeploymentRecord; error?: string }>;
  onUpdateEnv: (id: string, envVars: DeploymentEnvVar[]) => Promise<{ error?: string }>;
  onUpdateConfig: (id: string, patch: UpdateDeploymentPayload) => Promise<{ error?: string }>;
  onDeleteDeployment: (id: string, purgeFiles?: boolean) => Promise<{ error?: string }>;
  onPatchDeployment: (dep: DeploymentRecord) => void;
  onRefreshState: () => Promise<void>;
}

type FrameworkType = DeploymentRecord['framework'];
type InspectorTab = 'console' | 'env' | 'commits' | 'config';

const FRAMEWORK_PRESETS: Record<FrameworkType, { build: string; deploy: string }> = {
  'Next.js': { build: 'npm ci && npm run build', deploy: 'systemctl reload app.service' },
  Laravel: {
    build: 'composer install --no-dev --optimize-autoloader && php artisan config:cache',
    deploy: 'php artisan migrate --force && systemctl reload php8.4-fpm',
  },
  'Node.js': { build: 'npm ci && npm run build', deploy: 'pm2 reload ecosystem.config.js' },
  PHP: { build: 'composer install --no-dev', deploy: 'systemctl reload php8.4-fpm' },
  Python: { build: 'pip install -r requirements.txt', deploy: 'systemctl reload app.service' },
  Go: { build: 'go build -o ./bin/app .', deploy: 'systemctl restart app.service' },
};

function frameworkIcon(fw: FrameworkType): IconProp {
  switch (fw) {
    case 'Next.js':
    case 'Node.js':
      return ['fab', 'node-js'];
    case 'Laravel':
    case 'PHP':
      return ['fab', 'php'];
    case 'Python':
      return ['fab', 'python'];
    case 'Go':
      return ['fab', 'golang'];
    default:
      return ['fab', 'git-alt'];
  }
}

function slugifyClientAppName(name: string): string {
  return (
    name
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, '-')
      .replace(/^-+|-+$/g, '') || 'my-app'
  );
}

function statusBadgeInfo(status: DeploymentRecord['status']): {
  tone: StatusTone;
  label: string;
  icon: IconProp;
} {
  switch (status) {
    case 'succeeded':
      return { tone: 'success', label: 'Succeeded', icon: 'circle-check' };
    case 'running':
      return { tone: 'teal', label: 'Running', icon: 'rotate' };
    case 'failed':
      return { tone: 'danger', label: 'Failed', icon: 'circle-xmark' };
    case 'rolled_back':
      return { tone: 'warning', label: 'Rolled Back', icon: 'arrow-rotate-left' };
  }
}

export function DeploymentView({
  deployments,
  websites,
  onCreateDeployment,
  onTriggerDeploy,
  onRollback,
  onUpdateEnv,
  onUpdateConfig,
  onDeleteDeployment,
  onPatchDeployment,
  onRefreshState,
}: DeploymentViewProps) {
  const [showCreate, setShowCreate] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  // Create form fields
  const [appName, setAppName] = useState('');
  const [framework, setFramework] = useState<FrameworkType>('Node.js');
  const [repository, setRepository] = useState('');
  const [branch, setBranch] = useState('main');
  const [websiteId, setWebsiteId] = useState('0');
  const [targetPath, setTargetPath] = useState('/www/deployments/my-app');
  const [targetPathTouched, setTargetPathTouched] = useState(false);
  const [buildCommand, setBuildCommand] = useState('npm ci && npm run build');
  const [deployCommand, setDeployCommand] = useState('pm2 reload ecosystem.config.js');
  const [commandsTouched, setCommandsTouched] = useState(false);
  const [initialEnvVars, setInitialEnvVars] = useState<DeploymentEnvVar[]>([
    { key: 'NODE_ENV', value: 'production', masked: false },
  ]);

  // Selection & inspector state
  const [selectedId, setSelectedId] = useState<string | null>(deployments[0]?.id ?? null);
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>('console');
  const [copiedLogs, setCopiedLogs] = useState(false);
  const [streamError, setStreamError] = useState<string | null>(null);

  // .env editor state for selected deployment
  const [envDraft, setEnvDraft] = useState<DeploymentEnvVar[]>([]);
  const [revealedKeys, setRevealedKeys] = useState<Record<string, boolean>>({});
  const [envError, setEnvError] = useState<string | null>(null);
  const [savingEnv, setSavingEnv] = useState(false);

  // Commits tab state
  const [commits, setCommits] = useState<DeploymentCommit[]>([]);
  const [commitsLoading, setCommitsLoading] = useState(false);
  const [commitsError, setCommitsError] = useState<string | null>(null);

  // Config tab state
  const [cfgBranch, setCfgBranch] = useState('');
  const [cfgWebsiteId, setCfgWebsiteId] = useState('0');
  const [cfgTargetPath, setCfgTargetPath] = useState('');
  const [cfgBuild, setCfgBuild] = useState('');
  const [cfgDeploy, setCfgDeploy] = useState('');
  const [cfgError, setCfgError] = useState<string | null>(null);
  const [savingCfg, setSavingCfg] = useState(false);

  // Delete modal state
  const [deleteTarget, setDeleteTarget] = useState<DeploymentRecord | null>(null);
  const [purgeOnDelete, setPurgeOnDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const consoleEndRef = useRef<HTMLDivElement | null>(null);
  const activeDepRef = useRef<DeploymentRecord | null>(null);

  const activeDep = useMemo(
    () => deployments.find((d) => d.id === selectedId) ?? deployments[0] ?? null,
    [deployments, selectedId],
  );
  activeDepRef.current = activeDep;

  // Keep selectedId valid when deployments list updates
  useEffect(() => {
    if (!selectedId && deployments[0]) {
      setSelectedId(deployments[0].id);
    } else if (selectedId && !deployments.some((d) => d.id === selectedId)) {
      setSelectedId(deployments[0]?.id ?? null);
    }
  }, [deployments, selectedId]);

  // Sync Env & Config drafts when switching selected deployment
  useEffect(() => {
    if (!activeDep) return;
    setEnvDraft(activeDep.envVars.map((ev) => ({ ...ev })));
    setRevealedKeys({});
    setEnvError(null);
    setCfgBranch(activeDep.branch);
    setCfgWebsiteId(activeDep.websiteId || '0');
    setCfgTargetPath(activeDep.targetPath || '');
    setCfgBuild(activeDep.buildCommand);
    setCfgDeploy(activeDep.deployCommand);
    setCfgError(null);
  }, [activeDep?.id, activeDep?.envVars, activeDep?.branch, activeDep?.targetPath, activeDep?.buildCommand, activeDep?.deployCommand, activeDep?.websiteId]);

  // Live SSE streaming when active deployment is running
  const activeDepId = activeDep?.id ?? null;
  const activeDepStatus = activeDep?.status ?? null;

  useEffect(() => {
    if (!activeDepId || activeDepStatus !== 'running') {
      setStreamError(null);
      return;
    }

    const controller = new AbortController();
    setStreamError(null);

    void streamDeploymentLogsApi(
      activeDepId,
      {
        onSnapshot: (dep) => {
          onPatchDeployment(dep);
        },
        onLog: (line) => {
          const cur = activeDepRef.current;
          if (!cur || cur.id !== activeDepId) return;
          if (cur.logLines[cur.logLines.length - 1] === line) return;
          onPatchDeployment({
            ...cur,
            logLines: [...cur.logLines, line],
          });
        },
        onDone: (dep) => {
          onPatchDeployment(dep);
          void onRefreshState();
        },
        onError: (msg) => {
          setStreamError(msg);
        },
      },
      controller.signal,
    );

    return () => {
      controller.abort();
    };
  }, [activeDepId, activeDepStatus, onPatchDeployment, onRefreshState]);

  // Auto-scroll live console when new lines arrive while running
  useEffect(() => {
    if (inspectorTab === 'console' && activeDepStatus === 'running') {
      consoleEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
  }, [activeDep?.logLines.length, activeDepStatus, inspectorTab]);

  // Load commits when switching to Commits tab or after run completes
  const loadCommits = useCallback(async (id: string) => {
    setCommitsLoading(true);
    setCommitsError(null);
    const res = await fetchDeploymentCommitsApi(id);
    setCommitsLoading(false);
    if (res.error) {
      setCommitsError(res.error);
      setCommits([]);
      return;
    }
    setCommits(res.commits ?? []);
  }, []);

  useEffect(() => {
    if (inspectorTab === 'commits' && activeDepId && activeDepStatus !== 'running') {
      void loadCommits(activeDepId);
    }
  }, [inspectorTab, activeDepId, activeDepStatus, loadCommits]);

  // Summary metrics
  const stats = useMemo(() => {
    const succeeded = deployments.filter((d) => d.status === 'succeeded').length;
    const running = deployments.filter((d) => d.status === 'running').length;
    const failed = deployments.filter((d) => d.status === 'failed').length;
    return { total: deployments.length, succeeded, running, failed };
  }, [deployments]);

  const websiteMap = useMemo(() => {
    const map = new Map<string, Website>();
    for (const w of websites) map.set(w.id, w);
    return map;
  }, [websites]);

  // Create form handlers
  const handleAppNameChange = (value: string) => {
    setAppName(value);
    if (!targetPathTouched && websiteId === '0') {
      setTargetPath(`/www/deployments/${slugifyClientAppName(value)}`);
    }
  };

  const handleFrameworkChange = (nextFw: FrameworkType) => {
    setFramework(nextFw);
    if (!commandsTouched) {
      setBuildCommand(FRAMEWORK_PRESETS[nextFw].build);
      setDeployCommand(FRAMEWORK_PRESETS[nextFw].deploy);
    }
  };

  const handleWebsiteSelectChange = (nextSiteId: string) => {
    setWebsiteId(nextSiteId);
    if (nextSiteId === '0') {
      setTargetPath(`/www/deployments/${slugifyClientAppName(appName)}`);
      setTargetPathTouched(false);
    } else {
      const site = websiteMap.get(nextSiteId);
      if (site) {
        setTargetPath(site.documentRoot);
        setTargetPathTouched(true);
      }
    }
  };

  const handleCreateSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setCreateError(null);
    setCreating(true);
    const cleanedEnv = initialEnvVars
      .filter((ev) => ev.key.trim() !== '')
      .map((ev) => ({ ...ev, key: ev.key.trim().toUpperCase() }));

    const res = await onCreateDeployment({
      appName,
      framework,
      repository,
      branch,
      websiteId,
      targetPath,
      buildCommand,
      deployCommand,
      envVars: cleanedEnv,
    });
    setCreating(false);

    if (res.error) {
      setCreateError(res.error);
      return;
    }

    if (res.deployment) {
      setSelectedId(res.deployment.id);
      setInspectorTab('console');
    }
    setAppName('');
    setRepository('');
    setTargetPath('/www/deployments/my-app');
    setTargetPathTouched(false);
    setWebsiteId('0');
    setInitialEnvVars([{ key: 'NODE_ENV', value: 'production', masked: false }]);
    setShowCreate(false);
  };

  // .env handlers
  const handleSaveEnv = async () => {
    if (!activeDep) return;
    setEnvError(null);
    setSavingEnv(true);
    const cleaned = envDraft
      .filter((ev) => ev.key.trim() !== '')
      .map((ev) => ({ ...ev, key: ev.key.trim().toUpperCase() }));
    const res = await onUpdateEnv(activeDep.id, cleaned);
    setSavingEnv(false);
    if (res.error) {
      setEnvError(res.error);
    }
  };

  // Config handlers
  const handleSaveConfig = async (e: FormEvent) => {
    e.preventDefault();
    if (!activeDep) return;
    setCfgError(null);
    setSavingCfg(true);
    const res = await onUpdateConfig(activeDep.id, {
      branch: cfgBranch,
      websiteId: cfgWebsiteId,
      targetPath: cfgTargetPath,
      buildCommand: cfgBuild,
      deployCommand: cfgDeploy,
    });
    setSavingCfg(false);
    if (res.error) {
      setCfgError(res.error);
    }
  };

  const handleCopyLogs = async () => {
    if (!activeDep) return;
    try {
      await navigator.clipboard.writeText(activeDep.logLines.join('\n'));
      setCopiedLogs(true);
      setTimeout(() => setCopiedLogs(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const canPurgeTarget = (dep: DeploymentRecord | null): boolean => {
    if (!dep || !dep.targetPath) return false;
    if (!dep.targetPath.startsWith('/www/deployments/')) return false;
    return !websites.some((w) => w.documentRoot === dep.targetPath);
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    const allowPurge = purgeOnDelete && canPurgeTarget(deleteTarget);
    const res = await onDeleteDeployment(deleteTarget.id, allowPurge);
    setDeleting(false);
    if (!res.error) {
      setDeleteTarget(null);
      setPurgeOnDelete(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Git & Application Deployment"
        description="Real Linux Git pipelines: clone/pull repositories, execute build & reload commands with live SSE console output, sync .env files, and roll back commits."
        actions={
          <ActionButton
            variant="primary"
            size="md"
            icon={showCreate ? 'xmark' : 'rocket'}
            onClick={() => {
              setCreateError(null);
              setShowCreate((p) => !p);
            }}
          >
            {showCreate ? 'Close Form' : 'New Git Pipeline'}
          </ActionButton>
        }
      />

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          label="Pipelines"
          value={stats.total}
          icon={['fab', 'git-alt']}
          iconClassName="text-[#EA4C18]"
          subtext="Configured Linux repos"
        />
        <StatCard
          label="Succeeded"
          value={stats.succeeded}
          icon="circle-check"
          iconClassName="text-emerald-600 dark:text-emerald-400"
          subtext="Healthy releases"
        />
        <StatCard
          label="Running"
          value={stats.running}
          icon="rotate"
          iconClassName="text-[#EA4C18]"
          subtext="Active build / deploy"
        />
        <StatCard
          label="Failed"
          value={stats.failed}
          icon="circle-xmark"
          iconClassName="text-red-600 dark:text-red-400"
          subtext="Requires attention"
        />
      </div>

      {showCreate && (
        <PanelCard
          title={
            <span className="inline-flex items-center gap-2">
              <FaIcon icon={['fab', 'git-alt']} className="w-4 h-4 text-[#EA4C18]" />
              <span>Create Real Linux Git Pipeline</span>
            </span>
          }
          subtitle="Clones repository onto the Linux host, writes .env (0600), runs allowlisted build/deploy chains, and streams output live."
        >
          <form onSubmit={handleCreateSubmit} className="space-y-4">
            {createError && (
              <BannerAlert tone="error" title="Pipeline Validation Failed">
                {createError}
              </BannerAlert>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
              <TextInput
                id="dep-app"
                label="Application Name"
                required
                placeholder="customer-portal"
                value={appName}
                onChange={(e) => handleAppNameChange(e.target.value)}
              />
              <SelectInput
                id="dep-fw"
                label="Runtime / Framework"
                value={framework}
                onChange={(e) => handleFrameworkChange(e.target.value as FrameworkType)}
                options={[
                  { value: 'Node.js', label: 'Node.js' },
                  { value: 'Next.js', label: 'Next.js' },
                  { value: 'Laravel', label: 'Laravel' },
                  { value: 'PHP', label: 'PHP Application' },
                  { value: 'Python', label: 'Python Application' },
                  { value: 'Go', label: 'Go Application' },
                ]}
              />
              <TextInput
                id="dep-branch"
                label="Git Branch"
                mono
                required
                value={branch}
                onChange={(e) => setBranch(e.target.value)}
              />

              <TextInput
                id="dep-repo"
                label="Git Repository URL"
                required
                mono
                placeholder="https://github.com/org/repo.git or file:///tmp/repo.git"
                value={repository}
                onChange={(e) => setRepository(e.target.value)}
                wrapperClassName="sm:col-span-2 lg:col-span-3"
              />

              <SelectInput
                id="dep-website"
                label="Target Website (Optional)"
                value={websiteId}
                onChange={(e) => handleWebsiteSelectChange(e.target.value)}
                options={[
                  { value: '0', label: '-- Custom Linux Directory --' },
                  ...websites.map((w) => ({
                    value: w.id,
                    label: `${w.domain} (${w.documentRoot})`,
                  })),
                ]}
              />

              <TextInput
                id="dep-target-path"
                label="Target Linux Directory"
                required
                mono
                placeholder="/www/deployments/customer-portal"
                value={targetPath}
                onChange={(e) => {
                  setTargetPathTouched(true);
                  setTargetPath(e.target.value);
                }}
                wrapperClassName="sm:col-span-1 lg:col-span-2"
              />

              <TextInput
                id="dep-build"
                label="Build Command (&& chain)"
                mono
                className="text-xs"
                placeholder="npm ci && npm run build"
                value={buildCommand}
                onChange={(e) => {
                  setCommandsTouched(true);
                  setBuildCommand(e.target.value);
                }}
                wrapperClassName="sm:col-span-2 lg:col-span-3"
              />

              <TextInput
                id="dep-cmd"
                label="Deploy / Reload Command (&& chain)"
                mono
                className="text-xs"
                placeholder="systemctl reload app.service"
                value={deployCommand}
                onChange={(e) => {
                  setCommandsTouched(true);
                  setDeployCommand(e.target.value);
                }}
                wrapperClassName="sm:col-span-2 lg:col-span-3"
              />
            </div>

            <div className="rounded-xl border border-stone-200 dark:border-white/[0.08] bg-stone-50/70 dark:bg-[#0E0E10] p-3.5 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-stone-700 dark:text-[#E2DFDA]">
                  <FaIcon icon="key" className="w-3.5 h-3.5 text-[#EA4C18]" />
                  <span>Initial .env Variables</span>
                </div>
                <ActionButton
                  variant="secondary"
                  size="xs"
                  icon="plus"
                  onClick={() =>
                    setInitialEnvVars((prev) => [
                      ...prev,
                      { key: '', value: '', masked: false },
                    ])
                  }
                >
                  Add Variable
                </ActionButton>
              </div>
              <div className="space-y-2">
                {initialEnvVars.map((ev, idx) => (
                  <div key={idx} className="grid grid-cols-12 gap-2 items-center">
                    <input
                      type="text"
                      aria-label={`Initial env key ${idx + 1}`}
                      placeholder="KEY_NAME"
                      value={ev.key}
                      onChange={(e) =>
                        setInitialEnvVars((prev) =>
                          prev.map((item, i) =>
                            i === idx ? { ...item, key: e.target.value.toUpperCase() } : item,
                          ),
                        )
                      }
                      className="col-span-4 px-2.5 py-1.5 text-xs font-mono rounded-lg border border-stone-200 dark:border-white/[0.1] bg-white dark:bg-[#151517] text-stone-900 dark:text-[#F3F1EE]"
                    />
                    <input
                      type={ev.masked ? 'password' : 'text'}
                      aria-label={`Initial env value ${idx + 1}`}
                      placeholder="value"
                      value={ev.value}
                      onChange={(e) =>
                        setInitialEnvVars((prev) =>
                          prev.map((item, i) =>
                            i === idx ? { ...item, value: e.target.value } : item,
                          ),
                        )
                      }
                      className="col-span-6 px-2.5 py-1.5 text-xs font-mono rounded-lg border border-stone-200 dark:border-white/[0.1] bg-white dark:bg-[#151517] text-stone-900 dark:text-[#F3F1EE]"
                    />
                    <div className="col-span-2 flex items-center justify-end gap-1">
                      <IconActionButton
                        icon={ev.masked ? 'eye-slash' : 'eye'}
                        label={ev.masked ? 'Show secret value' : 'Mask secret value'}
                        onClick={() =>
                          setInitialEnvVars((prev) =>
                            prev.map((item, i) =>
                              i === idx ? { ...item, masked: !item.masked } : item,
                            ),
                          )
                        }
                      />
                      <IconActionButton
                        icon="trash"
                        tone="danger"
                        label="Remove variable"
                        onClick={() =>
                          setInitialEnvVars((prev) => prev.filter((_, i) => i !== idx))
                        }
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="flex justify-end gap-2">
              <ActionButton
                variant="secondary"
                size="sm"
                icon="xmark"
                onClick={() => setShowCreate(false)}
              >
                Cancel
              </ActionButton>
              <ActionButton
                type="submit"
                variant="primary"
                size="sm"
                icon="rocket"
                iconSpin={creating}
                disabled={creating}
              >
                {creating ? 'Starting Pipeline...' : 'Create & Deploy'}
              </ActionButton>
            </div>
          </form>
        </PanelCard>
      )}

      {deployments.length === 0 ? (
        <PanelCard className="py-10 text-center space-y-3">
          <div className="mx-auto w-11 h-11 rounded-2xl bg-[#EA4C18]/10 text-[#EA4C18] flex items-center justify-center">
            <FaIcon icon={['fab', 'git-alt']} className="w-5 h-5" />
          </div>
          <div className="space-y-1">
            <h3 className="text-sm font-semibold text-stone-900 dark:text-[#F3F1EE]">
              No Git Deployment Pipelines Configured
            </h3>
            <p className="text-xs text-stone-500 dark:text-[#8E8D8A] max-w-md mx-auto">
              Create your first pipeline to clone a Git repository onto this Linux server, sync its
              .env file, and run real build and deploy commands with live SSE output.
            </p>
          </div>
          <div className="pt-1">
            <ActionButton
              variant="primary"
              size="sm"
              icon="rocket"
              onClick={() => setShowCreate(true)}
            >
              Create First Pipeline
            </ActionButton>
          </div>
        </PanelCard>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
          {/* Pipeline list */}
          <div className="xl:col-span-5 space-y-3">
            {deployments.map((dep) => {
              const badge = statusBadgeInfo(dep.status);
              const linkedSite = dep.websiteId && dep.websiteId !== '0' ? websiteMap.get(dep.websiteId) : null;
              const isSelected = activeDep?.id === dep.id;
              const isRunning = dep.status === 'running';

              return (
                <PanelCard
                  key={dep.id}
                  className={`space-y-3 transition-colors ${
                    isSelected
                      ? 'ring-2 ring-[#EA4C18]/50 border-[#EA4C18]/50'
                      : 'hover:border-stone-300 dark:hover:border-white/[0.16]'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 flex items-start gap-2.5">
                      <div className="w-9 h-9 rounded-xl bg-stone-100 dark:bg-[#1E1E22] border border-stone-200/80 dark:border-white/[0.08] flex items-center justify-center shrink-0 text-[#EA4C18]">
                        <FaIcon icon={frameworkIcon(dep.framework)} className="w-4 h-4" />
                      </div>
                      <div className="min-w-0">
                        <button
                          type="button"
                          onClick={() => setSelectedId(dep.id)}
                          className="text-sm font-semibold text-stone-900 dark:text-[#F3F1EE] hover:text-[#EA4C18] dark:hover:text-[#FF6D3B] cursor-pointer text-left truncate block max-w-full"
                        >
                          {dep.appName}
                        </button>
                        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs font-mono text-stone-500 dark:text-[#8E8D8A] mt-0.5">
                          <span className="inline-flex items-center gap-1">
                            <FaIcon icon="code-branch" className="w-3 h-3" />
                            {dep.branch}
                          </span>
                          <span>@ {dep.commitHash || 'pending'}</span>
                          <span className="inline-flex items-center gap-1">
                            <FaIcon icon="clock" className="w-3 h-3" />
                            {dep.durationSec}s
                          </span>
                        </div>
                      </div>
                    </div>
                    <StatusBadge
                      tone={badge.tone}
                      icon={badge.icon}
                      label={badge.label}
                      className="shrink-0"
                    />
                  </div>

                  {dep.commitMessage && (
                    <div className="text-xs text-stone-600 dark:text-[#B8B6B2] truncate">
                      {dep.commitMessage}
                    </div>
                  )}

                  <div className="space-y-1 text-xs font-mono text-stone-500 dark:text-[#8E8D8A] bg-stone-50 dark:bg-[#0E0E10] rounded-xl p-2.5 border border-stone-200/70 dark:border-white/[0.06]">
                    <div className="flex items-center gap-1.5 truncate">
                      <FaIcon icon={['fab', 'git-alt']} className="w-3 h-3 shrink-0" />
                      <span className="truncate">{dep.repository}</span>
                    </div>
                    <div className="flex items-center gap-1.5 truncate">
                      <FaIcon icon="folder-open" className="w-3 h-3 shrink-0 text-[#EA4C18]" />
                      <span className="truncate">{dep.targetPath || `/www/deployments/${slugifyClientAppName(dep.appName)}`}</span>
                    </div>
                    {linkedSite && (
                      <div className="flex items-center gap-1.5 truncate text-emerald-700 dark:text-emerald-400">
                        <FaIcon icon="globe" className="w-3 h-3 shrink-0" />
                        <span className="truncate">Site: {linkedSite.domain}</span>
                      </div>
                    )}
                  </div>

                  <div className="flex items-center justify-between gap-2 pt-1">
                    <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                      <ActionButton
                        variant="primary"
                        size="xs"
                        icon="rotate"
                        iconSpin={isRunning}
                        disabled={isRunning}
                        onClick={() => {
                          setSelectedId(dep.id);
                          setInspectorTab('console');
                          void onTriggerDeploy(dep.id);
                        }}
                      >
                        Pull &amp; Deploy
                      </ActionButton>
                      <ActionButton
                        variant="secondary"
                        size="xs"
                        icon="arrow-rotate-left"
                        disabled={isRunning}
                        onClick={() => {
                          setSelectedId(dep.id);
                          setInspectorTab('console');
                          void onRollback(dep.id);
                        }}
                      >
                        Rollback
                      </ActionButton>
                      <ActionButton
                        variant="secondary"
                        size="xs"
                        icon="terminal"
                        onClick={() => {
                          setSelectedId(dep.id);
                          setInspectorTab('console');
                        }}
                      >
                        Console
                      </ActionButton>
                    </div>
                    <IconActionButton
                      icon="trash"
                      tone="danger"
                      disabled={isRunning}
                      label={`Delete pipeline ${dep.appName}`}
                      onClick={() => {
                        setPurgeOnDelete(false);
                        setDeleteTarget(dep);
                      }}
                    />
                  </div>
                </PanelCard>
              );
            })}
          </div>

          {/* Right-hand interactive inspector */}
          {activeDep && (
            <div className="xl:col-span-7">
              <PanelCard className="space-y-4">
                <div className="flex flex-col gap-3 pb-3 border-b border-stone-200 dark:border-white/[0.08]">
                  <div className="flex flex-wrap items-center justify-between gap-2 min-w-0">
                    <div className="flex items-center gap-2 min-w-0">
                      <FaIcon
                        icon={frameworkIcon(activeDep.framework)}
                        className="w-4 h-4 text-[#EA4C18] shrink-0"
                      />
                      <h3 className="text-sm font-semibold text-stone-900 dark:text-[#F3F1EE] truncate">
                        {activeDep.appName}
                      </h3>
                      <StatusBadge
                        tone={statusBadgeInfo(activeDep.status).tone}
                        icon={statusBadgeInfo(activeDep.status).icon}
                        label={statusBadgeInfo(activeDep.status).label}
                      />
                    </div>
                    <p className="text-xs font-mono text-stone-500 dark:text-[#8E8D8A] truncate">
                      {activeDep.targetPath} · commit {activeDep.commitHash || 'pending'}
                    </p>
                  </div>

                  <SegmentedTabs<InspectorTab>
                    size="xs"
                    ariaLabel="Deployment inspector sections"
                    value={inspectorTab}
                    onChange={setInspectorTab}
                    options={[
                      {
                        value: 'console',
                        label: (
                          <span className="inline-flex items-center gap-1.5">
                            <FaIcon icon="terminal" className="w-3 h-3" />
                            <span>Console</span>
                          </span>
                        ),
                      },
                      {
                        value: 'env',
                        label: (
                          <span className="inline-flex items-center gap-1.5">
                            <FaIcon icon="key" className="w-3 h-3" />
                            <span>.env ({activeDep.envVars.length})</span>
                          </span>
                        ),
                      },
                      {
                        value: 'commits',
                        label: (
                          <span className="inline-flex items-center gap-1.5">
                            <FaIcon icon="code-branch" className="w-3 h-3" />
                            <span>Commits</span>
                          </span>
                        ),
                      },
                      {
                        value: 'config',
                        label: (
                          <span className="inline-flex items-center gap-1.5">
                            <FaIcon icon="sliders" className="w-3 h-3" />
                            <span>Config</span>
                          </span>
                        ),
                      },
                    ]}
                  />
                </div>

                {inspectorTab === 'console' && (
                  <div className="space-y-3">
                    {streamError && (
                      <BannerAlert tone="warning" title="Log Stream Interrupted">
                        {streamError}
                      </BannerAlert>
                    )}

                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <div className="flex flex-wrap items-center gap-2 font-mono text-stone-500 dark:text-[#8E8D8A]">
                        <span>Build: {activeDep.buildCommand || '(none)'}</span>
                        <span>·</span>
                        <span>Deploy: {activeDep.deployCommand || '(none)'}</span>
                      </div>
                      <ActionButton
                        variant="secondary"
                        size="xs"
                        icon={copiedLogs ? 'check' : 'copy'}
                        onClick={handleCopyLogs}
                      >
                        {copiedLogs ? 'Copied' : 'Copy Logs'}
                      </ActionButton>
                    </div>

                    <div className="relative rounded-xl bg-[#0B0B0C] border border-white/[0.08] p-3.5 max-h-[420px] overflow-y-auto">
                      {activeDep.status === 'running' && (
                        <div className="mb-2 inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[#EA4C18]/20 text-[#FF8C66] text-[11px] font-mono">
                          <FaIcon icon="rotate" spin className="w-3 h-3" />
                          <span>Streaming live Linux output via SSE...</span>
                        </div>
                      )}
                      <pre className="text-xs font-mono text-[#F3F1EE] whitespace-pre-wrap break-words leading-relaxed">
                        {activeDep.logLines.length > 0
                          ? activeDep.logLines.join('\n')
                          : 'No deployment logs recorded yet.'}
                      </pre>
                      <div ref={consoleEndRef} />
                    </div>
                  </div>
                )}

                {inspectorTab === 'env' && (
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="text-xs text-stone-500 dark:text-[#8E8D8A]">
                        Synced directly to{' '}
                        <span className="font-mono text-stone-800 dark:text-[#E2DFDA]">
                          {activeDep.targetPath}/.env
                        </span>{' '}
                        (mode 0600) and injected into build &amp; deploy commands.
                      </p>
                      <ActionButton
                        variant="secondary"
                        size="xs"
                        icon="plus"
                        onClick={() =>
                          setEnvDraft((prev) => [
                            ...prev,
                            { key: '', value: '', masked: false },
                          ])
                        }
                      >
                        Add Variable
                      </ActionButton>
                    </div>

                    {envError && <BannerAlert tone="error">{envError}</BannerAlert>}

                    <div className="space-y-2">
                      {envDraft.length === 0 ? (
                        <div className="text-xs text-stone-500 dark:text-[#8E8D8A] p-4 text-center rounded-xl border border-dashed border-stone-200 dark:border-white/[0.1]">
                          No environment variables configured for this pipeline.
                        </div>
                      ) : (
                        envDraft.map((ev, idx) => {
                          const revealed = !ev.masked || Boolean(revealedKeys[`${idx}:${ev.key}`]);
                          return (
                            <div key={idx} className="grid grid-cols-12 gap-2 items-center">
                              <input
                                type="text"
                                aria-label={`Env key ${idx + 1}`}
                                placeholder="KEY_NAME"
                                value={ev.key}
                                onChange={(e) =>
                                  setEnvDraft((prev) =>
                                    prev.map((item, i) =>
                                      i === idx
                                        ? { ...item, key: e.target.value.toUpperCase() }
                                        : item,
                                    ),
                                  )
                                }
                                className="col-span-4 px-2.5 py-1.5 text-xs font-mono rounded-lg border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#0E0E10] text-stone-900 dark:text-[#F3F1EE]"
                              />
                              <input
                                type={revealed ? 'text' : 'password'}
                                aria-label={`Env value ${idx + 1}`}
                                placeholder="value"
                                value={ev.value}
                                onChange={(e) =>
                                  setEnvDraft((prev) =>
                                    prev.map((item, i) =>
                                      i === idx ? { ...item, value: e.target.value } : item,
                                    ),
                                  )
                                }
                                className="col-span-5 px-2.5 py-1.5 text-xs font-mono rounded-lg border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#0E0E10] text-stone-900 dark:text-[#F3F1EE]"
                              />
                              <div className="col-span-3 flex items-center justify-end gap-1">
                                <IconActionButton
                                  icon={revealed ? 'eye-slash' : 'eye'}
                                  label={revealed ? 'Hide value' : 'Reveal value'}
                                  onClick={() => {
                                    const rk = `${idx}:${ev.key}`;
                                    setRevealedKeys((prev) => ({ ...prev, [rk]: !prev[rk] }));
                                  }}
                                />
                                <IconActionButton
                                  icon="lock"
                                  tone={ev.masked ? 'warning' : 'neutral'}
                                  label={ev.masked ? 'Disable secret masking' : 'Mask as secret'}
                                  onClick={() =>
                                    setEnvDraft((prev) =>
                                      prev.map((item, i) =>
                                        i === idx ? { ...item, masked: !item.masked } : item,
                                      ),
                                    )
                                  }
                                />
                                <IconActionButton
                                  icon="trash"
                                  tone="danger"
                                  label="Remove variable"
                                  onClick={() =>
                                    setEnvDraft((prev) => prev.filter((_, i) => i !== idx))
                                  }
                                />
                              </div>
                            </div>
                          );
                        })
                      )}
                    </div>

                    <div className="flex justify-end pt-2 border-t border-stone-200 dark:border-white/[0.08]">
                      <ActionButton
                        variant="primary"
                        size="sm"
                        icon="check"
                        disabled={savingEnv}
                        onClick={handleSaveEnv}
                      >
                        {savingEnv ? 'Syncing .env...' : 'Save & Sync .env'}
                      </ActionButton>
                    </div>
                  </div>
                )}

                {inspectorTab === 'commits' && (
                  <div className="space-y-3">
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-xs text-stone-500 dark:text-[#8E8D8A]">
                        Live Git commit history read directly from{' '}
                        <span className="font-mono text-stone-800 dark:text-[#E2DFDA]">
                          {activeDep.targetPath}
                        </span>
                        .
                      </p>
                      <ActionButton
                        variant="secondary"
                        size="xs"
                        icon="rotate"
                        iconSpin={commitsLoading}
                        onClick={() => void loadCommits(activeDep.id)}
                      >
                        Refresh
                      </ActionButton>
                    </div>

                    {commitsError && <BannerAlert tone="warning">{commitsError}</BannerAlert>}

                    {commits.length === 0 && !commitsLoading ? (
                      <div className="text-xs text-stone-500 dark:text-[#8E8D8A] p-4 text-center rounded-xl border border-dashed border-stone-200 dark:border-white/[0.1]">
                        No Git commits available yet for this target directory.
                      </div>
                    ) : (
                      <div className="divide-y divide-stone-200 dark:divide-white/[0.07] rounded-xl border border-stone-200 dark:border-white/[0.08] overflow-hidden">
                        {commits.map((c) => {
                          const isCurrentHead =
                            activeDep.commitHash === c.shortHash ||
                            activeDep.commitHash === c.hash;
                          return (
                            <div
                              key={c.hash}
                              className="p-3 bg-white dark:bg-[#151517] flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                            >
                              <div className="min-w-0 space-y-0.5">
                                <div className="flex items-center gap-2">
                                  <span className="text-xs font-mono font-semibold text-[#EA4C18]">
                                    {c.shortHash}
                                  </span>
                                  {isCurrentHead && (
                                    <StatusBadge tone="success" icon="circle-check" label="HEAD" />
                                  )}
                                  <span className="text-xs font-medium text-stone-900 dark:text-[#F3F1EE] truncate">
                                    {c.message || '(no message)'}
                                  </span>
                                </div>
                                <div className="text-[11px] text-stone-500 dark:text-[#8E8D8A]">
                                  {c.author} · {c.relativeDate}
                                </div>
                              </div>
                              {!isCurrentHead && (
                                <ActionButton
                                  variant="secondary"
                                  size="xs"
                                  icon="arrow-rotate-left"
                                  disabled={activeDep.status === 'running'}
                                  onClick={() => {
                                    setInspectorTab('console');
                                    void onRollback(activeDep.id, c.hash);
                                  }}
                                >
                                  Rollback Here
                                </ActionButton>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>
                )}

                {inspectorTab === 'config' && (
                  <form onSubmit={handleSaveConfig} className="space-y-4">
                    {cfgError && <BannerAlert tone="error">{cfgError}</BannerAlert>}

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                      <TextInput
                        id="cfg-branch"
                        label="Git Branch"
                        mono
                        required
                        value={cfgBranch}
                        onChange={(e) => setCfgBranch(e.target.value)}
                      />
                      <SelectInput
                        id="cfg-website"
                        label="Target Website"
                        value={cfgWebsiteId}
                        onChange={(e) => {
                          const nextId = e.target.value;
                          setCfgWebsiteId(nextId);
                          if (nextId !== '0') {
                            const site = websiteMap.get(nextId);
                            if (site) setCfgTargetPath(site.documentRoot);
                          }
                        }}
                        options={[
                          { value: '0', label: '-- Custom Linux Directory --' },
                          ...websites.map((w) => ({
                            value: w.id,
                            label: `${w.domain} (${w.documentRoot})`,
                          })),
                        ]}
                      />
                      <TextInput
                        id="cfg-target-path"
                        label="Target Linux Directory"
                        mono
                        required
                        value={cfgTargetPath}
                        onChange={(e) => setCfgTargetPath(e.target.value)}
                        wrapperClassName="sm:col-span-2"
                      />
                      <TextInput
                        id="cfg-build"
                        label="Build Command (&& chain)"
                        mono
                        className="text-xs"
                        value={cfgBuild}
                        onChange={(e) => setCfgBuild(e.target.value)}
                        wrapperClassName="sm:col-span-2"
                      />
                      <TextInput
                        id="cfg-deploy"
                        label="Deploy / Reload Command (&& chain)"
                        mono
                        className="text-xs"
                        value={cfgDeploy}
                        onChange={(e) => setCfgDeploy(e.target.value)}
                        wrapperClassName="sm:col-span-2"
                      />
                    </div>

                    <div className="flex justify-end pt-2 border-t border-stone-200 dark:border-white/[0.08]">
                      <ActionButton
                        type="submit"
                        variant="primary"
                        size="sm"
                        icon="check"
                        disabled={savingCfg || activeDep.status === 'running'}
                      >
                        {savingCfg ? 'Saving...' : 'Save Pipeline Config'}
                      </ActionButton>
                    </div>
                  </form>
                )}
              </PanelCard>
            </div>
          )}
        </div>
      )}

      {/* Delete Pipeline Confirmation Modal */}
      {deleteTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-xs"
          role="dialog"
          aria-modal="true"
          aria-labelledby="delete-deploy-title"
        >
          <div className="w-full max-w-md rounded-2xl border border-stone-200 dark:border-white/[0.1] bg-white dark:bg-[#151517] p-6 shadow-xl space-y-4">
            <div className="flex items-start gap-3">
              <div className="w-10 h-10 rounded-xl bg-red-50 dark:bg-red-950/60 text-red-600 dark:text-red-400 flex items-center justify-center shrink-0">
                <FaIcon icon="triangle-exclamation" className="w-5 h-5" />
              </div>
              <div className="min-w-0 flex-1">
                <h3
                  id="delete-deploy-title"
                  className="text-base font-semibold text-stone-900 dark:text-[#F3F1EE]"
                >
                  Delete Git Pipeline
                </h3>
                <p className="text-xs text-stone-500 dark:text-[#8E8D8A] mt-1">
                  Pipeline:{' '}
                  <span className="font-mono font-medium text-stone-800 dark:text-[#F3F1EE]">
                    {deleteTarget.appName}
                  </span>
                </p>
              </div>
            </div>

            <div className="text-xs text-stone-600 dark:text-[#B8B6B2] bg-stone-50 dark:bg-[#1D1D20] rounded-xl p-3.5 border border-stone-200 dark:border-white/[0.08] space-y-1.5">
              <p>
                This will permanently delete the deployment pipeline configuration and history from
                NEXUS.
              </p>
              <p className="font-mono text-[11px] text-stone-500 dark:text-[#8E8D8A]">
                Directory: {deleteTarget.targetPath}
              </p>
            </div>

            {canPurgeTarget(deleteTarget) && (
              <CheckboxField
                id="purge-deploy-dir"
                checked={purgeOnDelete}
                onChange={(e) => setPurgeOnDelete(e.target.checked)}
                label="Also delete cloned files in /www/deployments/ from Linux disk"
              />
            )}

            <div className="flex items-center justify-end gap-2.5 pt-2">
              <ActionButton
                variant="secondary"
                size="sm"
                icon="xmark"
                disabled={deleting}
                onClick={() => setDeleteTarget(null)}
              >
                Cancel
              </ActionButton>
              <ActionButton
                variant="danger"
                size="sm"
                icon="trash"
                disabled={deleting}
                onClick={handleConfirmDelete}
              >
                {deleting ? 'Deleting...' : 'Delete Pipeline'}
              </ActionButton>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
