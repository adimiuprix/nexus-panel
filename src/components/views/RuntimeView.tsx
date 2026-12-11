import { useEffect, useMemo, useState, type FormEvent } from 'react';
import type {
  PhpExtensionCategory,
  PhpVersionEntry,
  RuntimeProcess,
} from '../../types/nexus';
import {
  PHP_EXTENSION_CATEGORIES,
  filterPhpExtensions,
  formatPhpSlug,
  resolvePhpBySlug,
  summarizePhpExtensions,
} from '../../utils/nexusRules';
import { FaIcon } from '../FaIcon';
import {
  ActionButton,
  CodeEditorPanel,
  DataTable,
  PageHeader,
  PanelCard,
  SearchInput,
  SegmentedTabs,
  SelectInput,
  StatusBadge,
  TextInput,
  type DataTableColumn,
} from '../ui';

interface RuntimeViewProps {
  phpVersions: PhpVersionEntry[];
  runtimeProcesses: RuntimeProcess[];
  selectedSlug: string | null;
  onSelectSlug: (slug: string | null) => void;
  onPhpAction: (payload: {
    version: string;
    action?: 'install' | 'remove' | 'toggle-fpm' | 'reload-fpm';
    extensionName?: string;
    phpIniSnippet?: string;
    setDefault?: boolean;
    fpmSettings?: {
      memoryLimit?: string;
      maxExecutionTime?: number;
      uploadMaxFilesize?: string;
      pmMode?: 'dynamic' | 'ondemand' | 'static';
      pmMaxChildren?: number;
    };
  }) => Promise<{ error?: string }>;
  onProcessAction: (id: string, action: 'start' | 'stop' | 'restart') => Promise<void>;
}

type DetailTab = 'extensions' | 'config';
type ExtensionStatusFilter = 'all' | 'enabled' | 'disabled';

export function RuntimeView({
  phpVersions,
  runtimeProcesses,
  selectedSlug,
  onSelectSlug,
  onPhpAction,
  onProcessAction,
}: RuntimeViewProps) {
  const activePhp = useMemo(
    () => resolvePhpBySlug(phpVersions, selectedSlug),
    [phpVersions, selectedSlug],
  );

  const [detailTab, setDetailTab] = useState<DetailTab>('extensions');
  const [extSearch, setExtSearch] = useState('');
  const [extCategory, setExtCategory] = useState<'All' | PhpExtensionCategory>('All');
  const [extStatus, setExtStatus] = useState<ExtensionStatusFilter>('all');
  const [togglingExt, setTogglingExt] = useState<string | null>(null);

  const [iniDraft, setIniDraft] = useState(activePhp?.phpIniSnippet ?? '');
  const [iniStatusMsg, setIniStatusMsg] = useState<string | null>(null);

  const [memoryLimit, setMemoryLimit] = useState(activePhp?.memoryLimit ?? '512M');
  const [maxExecutionTime, setMaxExecutionTime] = useState(
    String(activePhp?.maxExecutionTime ?? 90),
  );
  const [uploadMaxFilesize, setUploadMaxFilesize] = useState(
    activePhp?.uploadMaxFilesize ?? '128M',
  );
  const [pmMode, setPmMode] = useState<'dynamic' | 'ondemand' | 'static'>(
    activePhp?.pmMode ?? 'dynamic',
  );
  const [pmMaxChildren, setPmMaxChildren] = useState(
    String(activePhp?.pmMaxChildren ?? 32),
  );
  const [fpmSavedMsg, setFpmSavedMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!activePhp) return;
    setIniDraft(activePhp.phpIniSnippet);
    setMemoryLimit(activePhp.memoryLimit);
    setMaxExecutionTime(String(activePhp.maxExecutionTime));
    setUploadMaxFilesize(activePhp.uploadMaxFilesize);
    setPmMode(activePhp.pmMode);
    setPmMaxChildren(String(activePhp.pmMaxChildren));
    setIniStatusMsg(null);
    setFpmSavedMsg(null);
  }, [activePhp]);

  const extensions = activePhp?.extensions ?? [];
  const summary = useMemo(() => summarizePhpExtensions(extensions), [extensions]);
  const filteredExtensions = useMemo(
    () => filterPhpExtensions(extensions, extSearch, extCategory, extStatus),
    [extensions, extSearch, extCategory, extStatus],
  );

  const handleToggleExtension = async (extensionName: string) => {
    if (!activePhp || togglingExt) return;
    setTogglingExt(extensionName);
    try {
      await onPhpAction({ version: activePhp.version, extensionName });
    } finally {
      setTogglingExt(null);
    }
  };

  const handleSaveFpmPool = async (e: FormEvent) => {
    e.preventDefault();
    if (!activePhp) return;
    setFpmSavedMsg(null);
    const res = await onPhpAction({
      version: activePhp.version,
      fpmSettings: {
        memoryLimit,
        maxExecutionTime: Number(maxExecutionTime) || 90,
        uploadMaxFilesize,
        pmMode,
        pmMaxChildren: Number(pmMaxChildren) || 32,
      },
    });
    if (!res.error) {
      setFpmSavedMsg(`PHP ${activePhp.version}-FPM pool limits updated and reloaded.`);
    }
  };

  const phpColumns: DataTableColumn<PhpVersionEntry>[] = [
    {
      key: 'version',
      header: 'PHP Version',
      render: (php) => {
        const slug = formatPhpSlug(php.version);
        return (
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-[#EA4C18]/12 border border-[#EA4C18]/25 flex items-center justify-center shrink-0">
              <FaIcon icon={['fab', 'php']} className="w-5 h-5 text-[#EA4C18]" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => onSelectSlug(slug)}
                  className="font-semibold text-stone-900 dark:text-[#F3F1EE] hover:text-[#EA4C18] dark:hover:text-[#EA4C18] transition-colors cursor-pointer"
                >
                  PHP {php.version}
                </button>
                {php.isDefault && <StatusBadge tone="teal" label="Default" />}
              </div>
              <div className="text-xs text-stone-500 dark:text-[#8E8D8A] font-mono">
                /runtime/{slug} · /usr/bin/php{php.version}
              </div>
            </div>
          </div>
        );
      },
    },
    {
      key: 'pool',
      header: 'FPM Pool & Limits',
      render: (php) => (
        <div className="text-xs">
          <div className="font-mono text-stone-800 dark:text-[#E5E3DE]">
            {php.pmMode} · {php.pmMaxChildren} children
          </div>
          <div className="text-stone-500 dark:text-[#8E8D8A] font-mono">
            {php.memoryLimit} · Upload {php.uploadMaxFilesize} · {php.maxExecutionTime}s
          </div>
        </div>
      ),
    },
    {
      key: 'extensions',
      header: 'Extensions',
      render: (php) => {
        const counts = summarizePhpExtensions(php.extensions);
        return (
          <div className="text-xs font-mono tabular-nums text-stone-700 dark:text-[#D5D3CE]">
            {counts.enabled} / {counts.total} Enabled
          </div>
        );
      },
    },
    {
      key: 'status',
      header: 'Status',
      render: (php) => (
        <StatusBadge
          tone={php.fpmStatus === 'running' ? 'success' : 'neutral'}
          label={php.fpmStatus === 'running' ? 'FPM Running' : 'FPM Stopped'}
        />
      ),
    },
    {
      key: 'actions',
      header: 'Actions',
      align: 'right',
      render: (php) => {
        const slug = formatPhpSlug(php.version);
        return (
          <div className="inline-flex items-center gap-2">
            <ActionButton
              variant="secondary"
              size="xs"
              onClick={() => onPhpAction({ version: php.version, action: 'toggle-fpm' })}
            >
              {php.fpmStatus === 'running' ? 'Stop FPM' : 'Start FPM'}
            </ActionButton>
            <ActionButton
              variant="primary"
              size="xs"
              onClick={() => onSelectSlug(slug)}
            >
              Manage
              <FaIcon icon="chevron-right" className="w-2.5 h-2.5" />
            </ActionButton>
          </div>
        );
      },
    },
  ];

  const processColumns: DataTableColumn<RuntimeProcess>[] = [
    {
      key: 'process',
      header: 'Process',
      render: (proc) => (
        <>
          <div className="font-semibold text-stone-900 dark:text-[#F3F1EE]">
            {proc.name}
          </div>
          <div className="font-mono text-xs text-stone-500 dark:text-[#8E8D8A]">
            {proc.entryCommand}
          </div>
        </>
      ),
    },
    {
      key: 'runtime',
      header: 'Runtime',
      cellClassName: 'text-xs text-stone-700 dark:text-[#D5D3CE]',
      render: (proc) => `${proc.runtime} v${proc.version}`,
    },
    {
      key: 'port',
      header: 'Port / PID',
      align: 'right',
      cellClassName:
        'font-mono tabular-nums text-xs text-stone-700 dark:text-[#D5D3CE]',
      render: (proc) => `:${proc.port} · #${proc.pid}`,
    },
    {
      key: 'resources',
      header: 'Memory / CPU',
      align: 'right',
      cellClassName:
        'font-mono tabular-nums text-xs text-stone-700 dark:text-[#D5D3CE]',
      render: (proc) => `${proc.memoryMb} MB · ${proc.cpuPercent}%`,
    },
    {
      key: 'status',
      header: 'Status',
      render: (proc) => (
        <StatusBadge
          tone={proc.status === 'running' ? 'success' : 'neutral'}
          label={proc.status}
        />
      ),
    },
    {
      key: 'control',
      header: 'Control',
      align: 'right',
      render: (proc) => (
        <div className="inline-flex items-center gap-1.5">
          <ActionButton
            variant="secondary"
            size="xs"
            onClick={() => onProcessAction(proc.id, 'restart')}
          >
            Restart
          </ActionButton>
          <ActionButton
            variant="secondary"
            size="xs"
            onClick={() =>
              onProcessAction(
                proc.id,
                proc.status === 'running' ? 'stop' : 'start',
              )
            }
          >
            {proc.status === 'running' ? 'Stop' : 'Start'}
          </ActionButton>
        </div>
      ),
    },
  ];

  // Level 1: Front Index — Installed PHP List & Application Processes
  if (!activePhp) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="PHP Manager"
          description="Installed PHP versions on this VPS and managed application worker processes."
        />

        <DataTable
          title="Installed PHP"
          subtitle="Select a PHP runtime to configure all extensions, FPM pools, and php.ini directives."
          columns={phpColumns}
          data={phpVersions}
          keyExtractor={(php) => php.version}
          emptyMessage="No PHP versions installed."
          mobileRender={(php) => {
            const slug = formatPhpSlug(php.version);
            const counts = summarizePhpExtensions(php.extensions);
            return (
              <PanelCard className="space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="font-semibold text-stone-900 dark:text-[#F3F1EE]">
                      PHP {php.version}
                    </div>
                    <div className="text-xs font-mono text-stone-500 dark:text-[#8E8D8A]">
                      /runtime/{slug}
                    </div>
                  </div>
                  <StatusBadge
                    tone={php.fpmStatus === 'running' ? 'success' : 'neutral'}
                    label={php.fpmStatus === 'running' ? 'FPM Running' : 'FPM Stopped'}
                  />
                </div>
                <div className="text-xs font-mono text-stone-600 dark:text-[#B8B6B2]">
                  {counts.enabled}/{counts.total} Extensions · {php.memoryLimit} · {php.pmMode} ({php.pmMaxChildren})
                </div>
                <div className="flex items-center justify-end gap-2">
                  <ActionButton
                    variant="secondary"
                    size="xs"
                    onClick={() => onPhpAction({ version: php.version, action: 'toggle-fpm' })}
                  >
                    {php.fpmStatus === 'running' ? 'Stop FPM' : 'Start FPM'}
                  </ActionButton>
                  <ActionButton
                    variant="primary"
                    size="xs"
                    onClick={() => onSelectSlug(slug)}
                  >
                    Manage
                  </ActionButton>
                </div>
              </PanelCard>
            );
          }}
        />

        <DataTable
          title="Managed Application Processes (Node.js · Python · PHP-FPM 8.4)"
          columns={processColumns}
          data={runtimeProcesses}
          keyExtractor={(proc) => proc.id}
          emptyMessage="No managed runtime processes."
        />
      </div>
    );
  }

  // Level 2: Slug Detail Page — e.g. /runtime/php-8.4
  const currentSlug = formatPhpSlug(activePhp.version);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <ActionButton
          variant="secondary"
          size="xs"
          onClick={() => onSelectSlug(null)}
        >
          <FaIcon icon="arrow-left" className="w-3 h-3" />
          Back to Installed PHP
        </ActionButton>

        <span className="font-mono text-xs text-stone-500 dark:text-[#8E8D8A]">
          /runtime/{currentSlug}
        </span>
      </div>

      <PageHeader
        title={`PHP ${activePhp.version} Manager`}
        description="Single-runtime PHP 8.4.4 control center — toggle all PHP 8.4 extensions, tune FPM pool limits, and manage php.ini."
      />

      {/* Focused PHP 8.4 Overview Hero Card */}
      <PanelCard>
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-stone-200/80 dark:border-white/[0.08]">
          <div className="flex items-start sm:items-center gap-3.5">
            <div className="w-11 h-11 rounded-2xl bg-[#EA4C18]/12 border border-[#EA4C18]/25 flex items-center justify-center shrink-0">
              <FaIcon
                icon={['fab', 'php']}
                className="w-6 h-6 text-[#EA4C18]"
              />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <h3 className="text-base font-semibold text-stone-900 dark:text-[#F3F1EE]">
                  PHP {activePhp.version}.4 (NTS · Zend Engine v4.4.0)
                </h3>
                <StatusBadge
                  tone={activePhp.fpmStatus === 'running' ? 'success' : 'neutral'}
                  label={
                    activePhp.fpmStatus === 'running'
                      ? 'FPM Running'
                      : 'FPM Stopped'
                  }
                />
              </div>
              <p className="text-xs text-stone-500 dark:text-[#8E8D8A] mt-0.5 font-mono">
                /etc/php/{activePhp.version}/fpm/php.ini · unix:/run/php/php{activePhp.version}-fpm.sock
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <ActionButton
              variant="secondary"
              size="sm"
              onClick={() =>
                onPhpAction({ version: activePhp.version, action: 'reload-fpm' })
              }
            >
              <FaIcon icon="rotate-right" className="w-3.5 h-3.5" />
              Reload FPM
            </ActionButton>
            <ActionButton
              variant={activePhp.fpmStatus === 'running' ? 'secondary' : 'primary'}
              size="sm"
              onClick={() =>
                onPhpAction({ version: activePhp.version, action: 'toggle-fpm' })
              }
            >
              <FaIcon
                icon={activePhp.fpmStatus === 'running' ? 'stop' : 'play'}
                className="w-3 h-3"
              />
              {activePhp.fpmStatus === 'running' ? 'Stop FPM' : 'Start FPM'}
            </ActionButton>
          </div>
        </div>

        {/* Summary Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 pt-4">
          <div>
            <div className="text-[11px] uppercase tracking-wider text-stone-500 dark:text-[#8E8D8A]">
              Extensions Active
            </div>
            <div className="mt-1 text-lg font-semibold tabular-nums text-stone-900 dark:text-[#F3F1EE]">
              {summary.enabled}{' '}
              <span className="text-xs font-normal text-stone-500 dark:text-[#8E8D8A]">
                / {summary.total} installed
              </span>
            </div>
          </div>

          <div>
            <div className="text-[11px] uppercase tracking-wider text-stone-500 dark:text-[#8E8D8A]">
              FPM Process Pool
            </div>
            <div className="mt-1 text-lg font-semibold font-mono text-stone-900 dark:text-[#F3F1EE]">
              {activePhp.pmMode}{' '}
              <span className="text-xs font-normal text-stone-500 dark:text-[#8E8D8A]">
                ({activePhp.pmMaxChildren} children)
              </span>
            </div>
          </div>

          <div>
            <div className="text-[11px] uppercase tracking-wider text-stone-500 dark:text-[#8E8D8A]">
              Memory Limit
            </div>
            <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-stone-900 dark:text-[#F3F1EE]">
              {activePhp.memoryLimit}
            </div>
          </div>

          <div>
            <div className="text-[11px] uppercase tracking-wider text-stone-500 dark:text-[#8E8D8A]">
              Upload / Max Exec
            </div>
            <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-stone-900 dark:text-[#F3F1EE]">
              {activePhp.uploadMaxFilesize}{' '}
              <span className="text-xs font-normal text-stone-500 dark:text-[#8E8D8A]">
                · {activePhp.maxExecutionTime}s
              </span>
            </div>
          </div>
        </div>
      </PanelCard>

      {/* Slug Detail Section Tabs */}
      <SegmentedTabs<DetailTab>
        ariaLabel={`PHP ${activePhp.version} configuration sections`}
        value={detailTab}
        onChange={setDetailTab}
        options={[
          {
            value: 'extensions',
            label: `Extensions (${summary.enabled}/${summary.total})`,
          },
          { value: 'config', label: 'php.ini & FPM Pool' },
        ]}
      />

      {/* Tab 1: Complete PHP 8.4 Extensions Manager */}
      {detailTab === 'extensions' && (
        <div className="space-y-4">
          <PanelCard className="!p-4">
            <div className="flex flex-col lg:flex-row lg:items-center gap-3">
              <SearchInput
                value={extSearch}
                onChange={setExtSearch}
                placeholder="Search all PHP 8.4 extensions (e.g. opcache, redis, imagick, pdo_pgsql, xdebug)..."
                ariaLabel="Search PHP 8.4 extensions"
              />

              <div className="flex flex-wrap items-center gap-3">
                <select
                  aria-label="Filter extensions by category"
                  value={extCategory}
                  onChange={(e) =>
                    setExtCategory(
                      e.target.value as 'All' | PhpExtensionCategory,
                    )
                  }
                  className="px-3 py-2 text-xs rounded-xl border border-stone-200 dark:border-white/[0.1] bg-white dark:bg-[#1D1D20] text-stone-800 dark:text-[#F3F1EE] focus:outline-none focus:ring-2 focus:ring-[#EA4C18]/35 focus:border-[#EA4C18]"
                >
                  <option value="All">All Categories ({summary.total})</option>
                  {PHP_EXTENSION_CATEGORIES.map((cat) => (
                    <option key={cat} value={cat}>
                      {cat}
                    </option>
                  ))}
                </select>

                <SegmentedTabs<ExtensionStatusFilter>
                  ariaLabel="Filter extensions by state"
                  size="xs"
                  value={extStatus}
                  onChange={setExtStatus}
                  options={[
                    { value: 'all', label: `All (${summary.total})` },
                    { value: 'enabled', label: `Enabled (${summary.enabled})` },
                    {
                      value: 'disabled',
                      label: `Disabled (${summary.disabled})`,
                    },
                  ]}
                />
              </div>
            </div>
          </PanelCard>

          {filteredExtensions.length === 0 ? (
            <PanelCard>
              <div className="py-6 text-center text-sm text-stone-500 dark:text-[#8E8D8A]">
                No PHP {activePhp.version} extensions match "{extSearch || extCategory}".
              </div>
            </PanelCard>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
              {filteredExtensions.map((ext) => {
                const isBusy = togglingExt === ext.name;
                return (
                  <div
                    key={ext.name}
                    className={`rounded-2xl border p-4 transition-colors flex flex-col justify-between gap-3 ${
                      ext.enabled
                        ? 'bg-white dark:bg-[#151517] border-stone-200 dark:border-white/[0.12]'
                        : 'bg-stone-50/70 dark:bg-[#111113] border-stone-200/80 dark:border-white/[0.06]'
                    }`}
                  >
                    <div>
                      <div className="flex items-start justify-between gap-3">
                        <div className="min-w-0">
                          <div className="font-mono text-sm font-semibold text-stone-900 dark:text-[#F3F1EE] truncate">
                            php{activePhp.version}-{ext.name}
                          </div>
                          {ext.category && (
                            <div className="text-[11px] text-stone-500 dark:text-[#8E8D8A] mt-0.5">
                              {ext.category}
                            </div>
                          )}
                        </div>

                        <button
                          type="button"
                          role="switch"
                          aria-checked={ext.enabled}
                          aria-label={`${ext.enabled ? 'Disable' : 'Enable'} php${activePhp.version}-${ext.name}`}
                          disabled={isBusy}
                          onClick={() => handleToggleExtension(ext.name)}
                          className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border transition-colors cursor-pointer disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-[#EA4C18]/40 ${
                            ext.enabled
                              ? 'bg-[#EA4C18] border-[#EA4C18]'
                              : 'bg-stone-300 dark:bg-[#2A2A2E] border-stone-300 dark:border-white/[0.1]'
                          }`}
                        >
                          <span
                            className={`inline-block h-4 w-4 transform rounded-full bg-white shadow-xs transition-transform ${
                              ext.enabled ? 'translate-x-6' : 'translate-x-1'
                            }`}
                          />
                        </button>
                      </div>

                      <p className="mt-2.5 text-xs leading-relaxed text-stone-600 dark:text-[#B8B6B2]">
                        {ext.description}
                      </p>
                    </div>

                    <div className="pt-2 border-t border-stone-100 dark:border-white/[0.06] flex items-center justify-between gap-2 text-[11px]">
                      <span
                        className={`font-medium shrink-0 ${
                          ext.enabled
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : 'text-stone-400 dark:text-[#6B6A68]'
                        }`}
                      >
                        {ext.enabled ? 'Enabled' : 'Disabled'}
                      </span>
                      <span className="font-mono text-stone-400 dark:text-[#6B6A68] truncate">
                        /etc/php/{activePhp.version}/mods-available/{ext.name}.ini
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Tab 2: php.ini & FPM Pool Tuning */}
      {detailTab === 'config' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <PanelCard title={`PHP ${activePhp.version}-FPM Pool & Resource Limits`}>
            <form onSubmit={handleSaveFpmPool} className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                <TextInput
                  id="php84-memory-limit"
                  label="memory_limit"
                  mono
                  value={memoryLimit}
                  onChange={(e) => setMemoryLimit(e.target.value)}
                  placeholder="512M"
                />
                <TextInput
                  id="php84-upload-max"
                  label="upload_max_filesize"
                  mono
                  value={uploadMaxFilesize}
                  onChange={(e) => setUploadMaxFilesize(e.target.value)}
                  placeholder="128M"
                />
                <TextInput
                  id="php84-max-exec"
                  label="max_execution_time (sec)"
                  type="number"
                  min={1}
                  mono
                  value={maxExecutionTime}
                  onChange={(e) => setMaxExecutionTime(e.target.value)}
                />
                <SelectInput
                  id="php84-pm-mode"
                  label="FPM Process Manager (pm)"
                  value={pmMode}
                  onChange={(e) =>
                    setPmMode(
                      e.target.value as 'dynamic' | 'ondemand' | 'static',
                    )
                  }
                  options={[
                    { value: 'dynamic', label: 'dynamic (recommended)' },
                    { value: 'ondemand', label: 'ondemand (low RAM)' },
                    { value: 'static', label: 'static (high traffic)' },
                  ]}
                />
                <TextInput
                  id="php84-max-children"
                  label="pm.max_children"
                  wrapperClassName="sm:col-span-2"
                  type="number"
                  min={1}
                  max={512}
                  mono
                  value={pmMaxChildren}
                  onChange={(e) => setPmMaxChildren(e.target.value)}
                />
              </div>

              <div className="flex items-center justify-between gap-3 pt-2">
                <span className="text-xs text-emerald-600 dark:text-emerald-400">
                  {fpmSavedMsg ?? ''}
                </span>
                <ActionButton type="submit" variant="primary" size="sm">
                  Apply FPM Settings
                </ActionButton>
              </div>
            </form>
          </PanelCard>

          <CodeEditorPanel
            title={`php.ini Directives · PHP ${activePhp.version}`}
            value={iniDraft}
            onChange={setIniDraft}
            ariaLabel="php.ini configuration"
            rows={10}
            saveLabel="Save php.ini"
            onSave={async () => {
              const res = await onPhpAction({
                version: activePhp.version,
                phpIniSnippet: iniDraft,
              });
              setIniStatusMsg(
                res.error ??
                  `Saved /etc/php/${activePhp.version}/fpm/php.ini and reloaded PHP ${activePhp.version}-FPM.`,
              );
            }}
            successMessage={iniStatusMsg}
          />
        </div>
      )}
    </div>
  );
}
