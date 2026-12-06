import { useState, type FormEvent } from 'react';
import type { IconProp } from '@fortawesome/fontawesome-svg-core';
import type {
  ServerNode,
  SitePreset,
  WebServerEngine,
  Website,
  WebsiteLanguage,
} from '../../types/nexus';
import {
  parseWebsiteDomainLines,
  sanitizeIdentifierFromDomain,
} from '../../utils/nexusRules';
import { ConfirmDangerModal } from '../ConfirmDangerModal';
import { FaIcon } from '../FaIcon';
import {
  ActionButton,
  CheckboxField,
  CodeEditorPanel,
  DataTable,
  IconActionButton,
  LogViewerPanel,
  PageHeader,
  PanelCard,
  SearchInput,
  StatusBadge,
  type DataTableColumn,
} from '../ui';

const PHP_VERSIONS = [
  { value: '8.4', label: 'PHP 8.4 (FPM)' },
  { value: '8.3', label: 'PHP 8.3 (FPM)' },
  { value: '8.2', label: 'PHP 8.2 (FPM)' },
  { value: 'Static (HTML)', label: 'Pure Static (HTML)' },
];

const NODE_VERSIONS = [
  { value: '22 LTS', label: 'Node.js 22 LTS' },
  { value: '20 LTS', label: 'Node.js 20 LTS' },
  { value: '18 LTS', label: 'Node.js 18 LTS' },
];

const GO_VERSIONS = [
  { value: '1.24', label: 'Go 1.24' },
  { value: '1.23', label: 'Go 1.23' },
  { value: '1.22', label: 'Go 1.22' },
];

const PRESETS_BY_LANGUAGE: Record<WebsiteLanguage, SitePreset[]> = {
  php: ['Standard Web', 'Laravel / Symfony', 'WordPress', 'SPA (React / Vue)', 'Reverse Proxy'],
  nodejs: ['Express / Fastify', 'Next.js SSR', 'Reverse Proxy'],
  go: ['Go Gin / Fiber', 'Go Standard HTTP', 'Reverse Proxy'],
};

const LANGUAGE_META: Record<
  WebsiteLanguage,
  {
    label: string;
    subtitle: string;
    icon: IconProp;
    accentClass: string;
    defaultVersion: string;
    defaultPreset: SitePreset;
    defaultPort: number;
    defaultCommand: string;
  }
> = {
  php: {
    label: 'PHP',
    subtitle: 'PHP-FPM / Static HTML',
    icon: ['fab', 'php'],
    accentClass: 'text-indigo-500 dark:text-indigo-400',
    defaultVersion: '8.4',
    defaultPreset: 'Standard Web',
    defaultPort: 9000,
    defaultCommand: 'php-fpm8.4',
  },
  nodejs: {
    label: 'Node.js',
    subtitle: 'Express, Fastify, Next.js',
    icon: ['fab', 'node-js'],
    accentClass: 'text-emerald-500 dark:text-emerald-400',
    defaultVersion: '22 LTS',
    defaultPreset: 'Express / Fastify',
    defaultPort: 3001,
    defaultCommand: 'npm start',
  },
  go: {
    label: 'Go',
    subtitle: 'Go HTTP, Gin, Fiber',
    icon: ['fab', 'golang'],
    accentClass: 'text-cyan-500 dark:text-cyan-400',
    defaultVersion: '1.24',
    defaultPreset: 'Go Gin / Fiber',
    defaultPort: 8080,
    defaultCommand: './main',
  },
};

type LanguageFilter = 'all' | WebsiteLanguage;

const CONTROL_CLASS =
  'w-full px-3 py-2 text-sm rounded-xl border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#0E0E10] text-stone-900 dark:text-[#F3F1EE] placeholder:text-stone-400 dark:placeholder:text-[#6B6A68] focus:outline-none focus:ring-2 focus:ring-[#EA4C18]/35 focus:border-[#EA4C18]';

const SELECT_CLASS = `${CONTROL_CLASS} sm:max-w-[260px]`;

function generateRandomSecret(length = 14): string {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#';
  let out = '';
  for (let i = 0; i < length; i++) {
    out += chars[Math.floor(Math.random() * chars.length)];
  }
  return out;
}

function resolveSiteLanguage(site: Website): WebsiteLanguage {
  if (site.language === 'php' || site.language === 'nodejs' || site.language === 'go') {
    return site.language;
  }
  if (site.phpVersion.toLowerCase().includes('go')) return 'go';
  if (site.phpVersion.startsWith('None')) return 'nodejs';
  return 'php';
}

interface WebsitesViewProps {
  websites: Website[];
  servers: ServerNode[];
  selectedServerId: string;
  onCreateWebsite: (payload: {
    serverId: string;
    domainInput: string;
    documentRoot: string;
    description: string;
    webServer: WebServerEngine;
    language?: WebsiteLanguage;
    runtimeVersion?: string;
    appPort?: number | null;
    startCommand?: string | null;
    phpVersion: string;
    sitePreset: SitePreset;
    proxyTarget?: string;
    sslEnabled: boolean;
    forceHttps: boolean;
    enableLogs: boolean;
    ftp: { create: boolean; username?: string; password?: string };
    database: {
      engine: 'Not create' | 'MySQL' | 'MariaDB' | 'PostgreSQL';
      name?: string;
      username?: string;
      password?: string;
      charset?: string;
    };
  }) => Promise<{ error?: string }>;
  onUpdateWebsite: (
    id: string,
    patch: {
      vhostConfig?: string;
      language?: WebsiteLanguage;
      runtimeVersion?: string;
      appPort?: number | null;
      startCommand?: string | null;
      phpVersion?: string;
      status?: 'active' | 'suspended';
      redirect?: { sourcePath: string; targetUrl: string; statusCode: 301 | 302 };
    },
  ) => Promise<{ error?: string }>;
  onDeleteWebsite: (id: string) => Promise<void>;
}

export function WebsitesView({
  websites,
  servers,
  selectedServerId,
  onCreateWebsite,
  onUpdateWebsite,
  onDeleteWebsite,
}: WebsitesViewProps) {
  const [languageFilter, setLanguageFilter] = useState<LanguageFilter>('all');
  const [search, setSearch] = useState('');
  const [showCreate, setShowCreate] = useState(false);

  // Runtime language tab + unified website creation schema
  const [language, setLanguage] = useState<WebsiteLanguage>('php');
  const [runtimeVersion, setRuntimeVersion] = useState('8.4');
  const [appPort, setAppPort] = useState('3001');
  const [startCommand, setStartCommand] = useState('npm start');
  const [proxyManuallyEdited, setProxyManuallyEdited] = useState(false);

  const [domainInput, setDomainInput] = useState('');
  const [domainError, setDomainError] = useState<string | null>(null);
  const [sslEnabled, setSslEnabled] = useState(true);
  const [description, setDescription] = useState('');
  const [documentRoot, setDocumentRoot] = useState('/www/wwwroot');
  const [pathManuallyEdited, setPathManuallyEdited] = useState(false);

  const [ftpMode, setFtpMode] = useState<'Not create' | 'Create FTP account'>('Not create');
  const [ftpUsername, setFtpUsername] = useState('');
  const [ftpUserManuallyEdited, setFtpUserManuallyEdited] = useState(false);
  const [ftpPassword, setFtpPassword] = useState(() => generateRandomSecret(12));

  const [dbEngine, setDbEngine] = useState<'Not create' | 'MySQL' | 'MariaDB' | 'PostgreSQL'>(
    'Not create',
  );
  const [dbName, setDbName] = useState('');
  const [dbUsername, setDbUsername] = useState('');
  const [dbManuallyEdited, setDbManuallyEdited] = useState(false);
  const [dbPassword, setDbPassword] = useState(() => generateRandomSecret(14));
  const [dbCharset, setDbCharset] = useState('utf8mb4');

  const [sitePreset, setSitePreset] = useState<SitePreset>('Standard Web');
  const [proxyTarget, setProxyTarget] = useState('http://127.0.0.1:3001');
  const [forceHttps, setForceHttps] = useState(true);
  const [enableLogs, setEnableLogs] = useState(true);
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const [editingSite, setEditingSite] = useState<Website | null>(null);
  const [vhostDraft, setVhostDraft] = useState('');
  const [vhostError, setVhostError] = useState<string | null>(null);
  const [vhostSaved, setVhostSaved] = useState(false);
  const [logsSite, setLogsSite] = useState<Website | null>(null);
  const [dangerSite, setDangerSite] = useState<Website | null>(null);

  const [redirectFrom, setRedirectFrom] = useState('');
  const [redirectTo, setRedirectTo] = useState('');

  const languageCounts = {
    all: websites.length,
    php: websites.filter((w) => resolveSiteLanguage(w) === 'php').length,
    nodejs: websites.filter((w) => resolveSiteLanguage(w) === 'nodejs').length,
    go: websites.filter((w) => resolveSiteLanguage(w) === 'go').length,
  };

  const filtered = websites.filter((w) => {
    if (languageFilter !== 'all' && resolveSiteLanguage(w) !== languageFilter) {
      return false;
    }
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      w.domain.toLowerCase().includes(q) ||
      w.documentRoot.toLowerCase().includes(q) ||
      (w.description ?? '').toLowerCase().includes(q) ||
      (w.runtimeVersion ?? '').toLowerCase().includes(q) ||
      (w.startCommand ?? '').toLowerCase().includes(q) ||
      w.aliases.some((a) => a.toLowerCase().includes(q))
    );
  });

  const applyLanguageDefaults = (nextLang: WebsiteLanguage) => {
    const meta = LANGUAGE_META[nextLang];
    setLanguage(nextLang);
    setRuntimeVersion(meta.defaultVersion);
    setSitePreset(meta.defaultPreset);
    setAppPort(String(meta.defaultPort));
    setStartCommand(meta.defaultCommand);
    if (!proxyManuallyEdited) {
      setProxyTarget(`http://127.0.0.1:${meta.defaultPort}`);
    }
    if (nextLang !== 'php') {
      setFtpMode('Not create');
    }
    if (formError) setFormError(null);
  };

  const handlePortChange = (nextPortStr: string) => {
    setAppPort(nextPortStr);
    const parsed = Number(nextPortStr);
    if (!proxyManuallyEdited && Number.isInteger(parsed) && parsed >= 1 && parsed <= 65535) {
      setProxyTarget(`http://127.0.0.1:${parsed}`);
    }
  };

  const handleDomainInputChange = (next: string) => {
    setDomainInput(next);
    if (domainError) setDomainError(null);
    if (formError) setFormError(null);

    const firstToken = next.trim().split(/[\s,]+/).find(Boolean) ?? '';
    const hostPart = firstToken.split(':')[0].replace(/^\*\./, '').toLowerCase();

    if (!pathManuallyEdited) {
      setDocumentRoot(hostPart ? `/www/wwwroot/${hostPart}` : '/www/wwwroot');
    }

    if (hostPart) {
      const slug = sanitizeIdentifierFromDomain(hostPart);
      if (ftpMode === 'Create FTP account' && !ftpUserManuallyEdited) {
        setFtpUsername(slug);
      }
      if (dbEngine !== 'Not create' && !dbManuallyEdited) {
        setDbName(slug);
        setDbUsername(slug);
      }
    }
  };

  const deriveHostSlug = () => {
    const firstToken = domainInput.trim().split(/[\s,]+/).find(Boolean) ?? '';
    return firstToken.split(':')[0].replace(/^\*\./, '').toLowerCase() || 'example.com';
  };

  const resetCreateForm = (targetLang: WebsiteLanguage = 'php') => {
    setDomainInput('');
    setDomainError(null);
    setSslEnabled(true);
    setDescription('');
    setDocumentRoot('/www/wwwroot');
    setPathManuallyEdited(false);
    setFtpMode('Not create');
    setFtpUsername('');
    setFtpUserManuallyEdited(false);
    setFtpPassword(generateRandomSecret(12));
    setDbEngine('Not create');
    setDbName('');
    setDbUsername('');
    setDbManuallyEdited(false);
    setDbPassword(generateRandomSecret(14));
    setDbCharset('utf8mb4');
    setProxyManuallyEdited(false);
    setForceHttps(true);
    setEnableLogs(true);
    setFormError(null);
    applyLanguageDefaults(targetLang);
  };

  const handleToggleCreate = () => {
    if (!showCreate) {
      const initialLang: WebsiteLanguage =
        languageFilter === 'all' ? 'php' : languageFilter;
      resetCreateForm(initialLang);
      setShowCreate(true);
    } else {
      setShowCreate(false);
      setDomainError(null);
      setFormError(null);
    }
  };

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setDomainError(null);

    const parsed = parseWebsiteDomainLines(domainInput);
    if (!parsed.valid) {
      setDomainError(parsed.error ?? 'Please enter the domain name');
      return;
    }

    const isAppRuntime = language === 'nodejs' || language === 'go';
    let numericPort: number | null = null;
    if (isAppRuntime) {
      const candidatePort = Number(appPort);
      if (!Number.isInteger(candidatePort) || candidatePort < 1 || candidatePort > 65535) {
        setFormError('Application listen port must be an integer between 1 and 65535.');
        return;
      }
      numericPort = candidatePort;
    }

    const slugId = sanitizeIdentifierFromDomain(parsed.pathSlug);
    const resolvedRoot =
      !documentRoot.trim() || documentRoot.trim() === '/www/wwwroot'
        ? `/www/wwwroot/${parsed.pathSlug}`
        : documentRoot.trim();

    const effectivePhpVersion =
      language === 'nodejs'
        ? 'None (Node.js Proxy)'
        : language === 'go'
          ? 'None (Go Proxy)'
          : runtimeVersion;

    const needsProxy = isAppRuntime || sitePreset === 'Reverse Proxy';

    setSubmitting(true);
    const res = await onCreateWebsite({
      serverId: selectedServerId,
      domainInput,
      documentRoot: resolvedRoot,
      description: description.trim(),
      webServer: 'Nginx',
      language,
      runtimeVersion,
      appPort: numericPort,
      startCommand: isAppRuntime ? startCommand.trim() || LANGUAGE_META[language].defaultCommand : null,
      phpVersion: effectivePhpVersion,
      sitePreset,
      proxyTarget: needsProxy ? proxyTarget.trim() : undefined,
      sslEnabled,
      forceHttps: sslEnabled && forceHttps,
      enableLogs,
      ftp:
        ftpMode === 'Create FTP account'
          ? {
              create: true,
              username: (ftpUsername || slugId).trim(),
              password: ftpPassword,
            }
          : { create: false },
      database:
        dbEngine !== 'Not create'
          ? {
              engine: dbEngine,
              name: (dbName || slugId).trim(),
              username: (dbUsername || dbName || slugId).trim(),
              password: dbPassword,
              charset: dbCharset,
            }
          : { engine: 'Not create' },
    });
    setSubmitting(false);

    if (res.error) {
      setFormError(res.error);
      return;
    }
    resetCreateForm(languageFilter === 'all' ? language : languageFilter);
    setShowCreate(false);
  };

  const openVhostEditor = (site: Website) => {
    setEditingSite(site);
    setVhostDraft(site.vhostConfig);
    setVhostError(null);
    setVhostSaved(false);
  };

  const saveVhost = async () => {
    if (!editingSite) return;
    setVhostError(null);
    setVhostSaved(false);
    const res = await onUpdateWebsite(editingSite.id, { vhostConfig: vhostDraft });
    if (res.error) {
      setVhostError(res.error);
    } else {
      setVhostSaved(true);
    }
  };

  const getServerName = (id: string) => servers.find((s) => s.id === id)?.name ?? id;

  const formatRuntimeSummary = (site: Website) => {
    const lang = resolveSiteLanguage(site);
    if (lang === 'nodejs') {
      return `Node.js ${site.runtimeVersion || '22 LTS'}`;
    }
    if (lang === 'go') {
      return `Go ${site.runtimeVersion || '1.24'}`;
    }
    if (site.phpVersion.startsWith('Static')) {
      return 'Static HTML';
    }
    return `PHP ${site.runtimeVersion || site.phpVersion}`;
  };

  const columns: DataTableColumn<Website>[] = [
    {
      key: 'domain',
      header: 'Domain',
      render: (site) => {
        const extraPorts = (site.ports ?? []).filter((p) => p !== 80);
        return (
          <div className="space-y-0.5">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-semibold text-slate-900 dark:text-slate-100 font-mono text-xs sm:text-sm">
                {site.domain}
              </span>
              {extraPorts.map((port) => (
                <span
                  key={port}
                  className="px-1.5 py-0.5 text-[10px] font-mono rounded bg-stone-200/70 dark:bg-white/[0.08] text-stone-700 dark:text-[#B8B6B2]"
                >
                  :{port}
                </span>
              ))}
            </div>
            {site.aliases.length > 0 && (
              <div className="text-[11px] text-stone-500 dark:text-[#8E8D8A] font-mono">
                Aliases: {site.aliases.join(', ')}
              </div>
            )}
            <div className="text-xs text-slate-500 dark:text-slate-400 font-mono">
              {site.documentRoot}
            </div>
            {(site.description || site.databaseName || site.ftpAccount) && (
              <div className="flex flex-wrap items-center gap-2 pt-0.5 text-[11px] text-stone-500 dark:text-[#8E8D8A]">
                {site.description && <span>{site.description}</span>}
                {site.databaseName && (
                  <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-stone-100 dark:bg-white/[0.05] font-mono">
                    <FaIcon icon="database" className="w-2.5 h-2.5 text-[#EA4C18]" />
                    {site.databaseName}
                  </span>
                )}
                {site.ftpAccount && (
                  <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-stone-100 dark:bg-white/[0.05] font-mono">
                    <FaIcon icon="folder-open" className="w-2.5 h-2.5 text-emerald-500" />
                    FTP: {site.ftpAccount.username}
                  </span>
                )}
              </div>
            )}
          </div>
        );
      },
    },
    {
      key: 'stack',
      header: 'Stack / Runtime',
      cellClassName: 'text-xs text-stone-700 dark:text-[#B8B6B2]',
      render: (site) => {
        const lang = resolveSiteLanguage(site);
        const meta = LANGUAGE_META[lang];
        return (
          <div className="space-y-0.5">
            <div className="inline-flex items-center gap-1.5 font-medium text-stone-800 dark:text-[#E5E3DE]">
              <FaIcon icon={meta.icon} className={`w-4 h-4 shrink-0 ${meta.accentClass}`} />
              <span>
                {site.webServer} · {formatRuntimeSummary(site)}
              </span>
            </div>
            {(site.appPort || site.startCommand) && (
              <div className="text-[11px] font-mono text-stone-500 dark:text-[#8E8D8A]">
                {site.appPort ? `:${site.appPort}` : ''}
                {site.appPort && site.startCommand ? ' · ' : ''}
                {site.startCommand ?? ''}
              </div>
            )}
          </div>
        );
      },
    },
    {
      key: 'ssl',
      header: 'SSL Status',
      cellClassName: 'text-xs',
      render: (site) =>
        site.sslEnabled ? (
          <StatusBadge
            tone={site.sslExpiryDays !== null && site.sslExpiryDays <= 14 ? 'warning' : 'success'}
            label={`TLS Active (${site.sslExpiryDays}d left)`}
          />
        ) : (
          <StatusBadge tone="neutral" label="HTTP Only" />
        ),
    },
    {
      key: 'status',
      header: 'Status',
      render: (site) => (
        <StatusBadge
          tone={site.status === 'active' ? 'success' : 'warning'}
          icon={site.status === 'active' ? 'circle-check' : 'pause'}
          label={site.status === 'active' ? 'Active' : 'Suspended'}
        />
      ),
    },
    {
      key: 'actions',
      header: 'Actions',
      align: 'right',
      render: (site) => (
        <div className="inline-flex items-center gap-1.5">
          <ActionButton
            variant="secondary"
            size="xs"
            onClick={() => openVhostEditor(site)}
            aria-label={`Configure ${site.domain}`}
          >
            Config
          </ActionButton>
          <ActionButton
            variant="secondary"
            size="xs"
            onClick={() => setLogsSite(site)}
            aria-label={`Logs for ${site.domain}`}
          >
            Logs
          </ActionButton>
          <IconActionButton
            icon={site.status === 'active' ? 'pause' : 'play'}
            tone="warning"
            label={site.status === 'active' ? `Suspend ${site.domain}` : `Activate ${site.domain}`}
            onClick={() =>
              onUpdateWebsite(site.id, {
                status: site.status === 'active' ? 'suspended' : 'active',
              })
            }
          />
          <IconActionButton
            icon="trash"
            tone="danger"
            label={`Delete ${site.domain}`}
            onClick={() => setDangerSite(site)}
          />
        </div>
      ),
    },
  ];

  const versionOptions =
    language === 'nodejs' ? NODE_VERSIONS : language === 'go' ? GO_VERSIONS : PHP_VERSIONS;
  const presetOptions = PRESETS_BY_LANGUAGE[language];
  const isAppRuntime = language === 'nodejs' || language === 'go';
  const needsProxyTarget = isAppRuntime || sitePreset === 'Reverse Proxy';

  const filterTabItems: {
    id: LanguageFilter;
    label: string;
    icon: IconProp;
    count: number;
  }[] = [
    { id: 'all', label: 'All', icon: 'globe', count: languageCounts.all },
    { id: 'php', label: 'PHP', icon: ['fab', 'php'], count: languageCounts.php },
    { id: 'nodejs', label: 'Node.js', icon: ['fab', 'node-js'], count: languageCounts.nodejs },
    { id: 'go', label: 'Go', icon: ['fab', 'golang'], count: languageCounts.go },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Website & Domain Management"
        description="Provision Nginx virtual hosts for PHP, Node.js, and Go applications with SSL bindings, databases, and live logs."
        actions={
          <ActionButton
            variant="primary"
            size="md"
            icon="plus"
            onClick={handleToggleCreate}
          >
            Add Website
          </ActionButton>
        }
      />

      {showCreate && (
        <PanelCard
          title="Add Website"
          headerAction={
            <ActionButton
              variant="ghost"
              size="xs"
              onClick={() => {
                setShowCreate(false);
                setDomainError(null);
                setFormError(null);
              }}
            >
              Cancel
            </ActionButton>
          }
        >
          <form onSubmit={handleCreate} noValidate className="space-y-4 max-w-4xl">
            {/* Runtime Language Selector Tabs */}
            <div className="grid grid-cols-1 md:grid-cols-[150px_1fr] gap-2 md:gap-5 items-start">
              <span className="text-sm font-medium text-stone-700 dark:text-[#D5D3CE] md:pt-2.5">
                Runtime Language
              </span>
              <div
                role="tablist"
                aria-label="Website runtime language"
                className="grid grid-cols-1 sm:grid-cols-3 gap-2.5"
              >
                {(['php', 'nodejs', 'go'] as WebsiteLanguage[]).map((langKey) => {
                  const meta = LANGUAGE_META[langKey];
                  const active = language === langKey;
                  return (
                    <button
                      key={langKey}
                      type="button"
                      role="tab"
                      aria-selected={active}
                      onClick={() => applyLanguageDefaults(langKey)}
                      className={`flex items-center gap-3 px-3.5 py-2.5 rounded-xl border text-left transition-all cursor-pointer ${
                        active
                          ? 'border-[#EA4C18] bg-[#EA4C18]/10 text-stone-900 dark:text-[#F3F1EE] ring-2 ring-[#EA4C18]/25'
                          : 'border-stone-200 dark:border-white/[0.08] bg-stone-50/70 dark:bg-[#0E0E10] text-stone-700 dark:text-[#B8B6B2] hover:border-stone-300 dark:hover:border-white/[0.16]'
                      }`}
                    >
                      <div
                        className={`w-9 h-9 rounded-lg flex items-center justify-center shrink-0 ${
                          active
                            ? 'bg-[#EA4C18] text-white'
                            : 'bg-white dark:bg-[#1D1D20] border border-stone-200/80 dark:border-white/[0.08]'
                        }`}
                      >
                        <FaIcon
                          icon={meta.icon}
                          className={`w-4 h-4 ${active ? 'text-white' : meta.accentClass}`}
                        />
                      </div>
                      <div className="min-w-0">
                        <div className="text-sm font-semibold leading-tight">{meta.label}</div>
                        <div className="text-[11px] text-stone-500 dark:text-[#8E8D8A] truncate">
                          {meta.subtitle}
                        </div>
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Domain name (multi-line unified input) */}
            <div className="grid grid-cols-1 md:grid-cols-[150px_1fr] gap-2 md:gap-5 items-start">
              <label
                htmlFor="site-domains"
                className="text-sm font-medium text-stone-700 dark:text-[#D5D3CE] md:pt-2"
              >
                Domain name
              </label>
              <div className="space-y-1.5">
                <input
                  id="site-domains"
                  type="text"
                  value={domainInput}
                  onChange={(e) => handleDomainInputChange(e.target.value)}
                  placeholder="example.com (optional: *.domain.com, www.domain.com:88)"
                  className={`w-full px-3.5 py-2 text-sm font-mono rounded-xl border bg-stone-50 dark:bg-[#0E0E10] text-stone-900 dark:text-[#F3F1EE] placeholder:text-stone-400 dark:placeholder:text-[#6B6A68] focus:outline-none focus:ring-2 transition-colors ${
                    domainError
                      ? 'border-red-500 focus:ring-red-500/30 focus:border-red-500'
                      : 'border-stone-200 dark:border-white/[0.1] focus:ring-[#EA4C18]/35 focus:border-[#EA4C18]'
                  }`}
                />
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="text-stone-500 dark:text-[#8E8D8A]">
                    * Please first resolve the A record of this domain to the server IP address
                  </span>
                  <CheckboxField
                    id="site-ssl"
                    checked={sslEnabled}
                    onChange={(e) => setSslEnabled(e.target.checked)}
                    label="Apply for SSL"
                  />
                </div>
                {domainError && (
                  <p className="text-xs font-medium text-red-500 dark:text-red-400" role="alert">
                    {domainError}
                  </p>
                )}
              </div>
            </div>

            {/* Description */}
            <div className="grid grid-cols-1 md:grid-cols-[150px_1fr] gap-2 md:gap-5 items-center">
              <label
                htmlFor="site-description"
                className="text-sm font-medium text-stone-700 dark:text-[#D5D3CE]"
              >
                Description
              </label>
              <input
                id="site-description"
                type="text"
                placeholder="Optional site note"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                className={CONTROL_CLASS}
              />
            </div>

            {/* Website Path */}
            <div className="grid grid-cols-1 md:grid-cols-[150px_1fr] gap-2 md:gap-5 items-center">
              <label
                htmlFor="site-root"
                className="text-sm font-medium text-stone-700 dark:text-[#D5D3CE]"
              >
                {isAppRuntime ? 'App Directory' : 'Website Path'}
              </label>
              <input
                id="site-root"
                type="text"
                value={documentRoot}
                onChange={(e) => {
                  setDocumentRoot(e.target.value);
                  setPathManuallyEdited(true);
                }}
                placeholder="/www/wwwroot"
                className={`${CONTROL_CLASS} font-mono`}
              />
            </div>

            {/* Runtime Version */}
            <div className="grid grid-cols-1 md:grid-cols-[150px_1fr] gap-2 md:gap-5 items-center">
              <label
                htmlFor="site-runtime-version"
                className="text-sm font-medium text-stone-700 dark:text-[#D5D3CE]"
              >
                {language === 'nodejs'
                  ? 'Node.js Version'
                  : language === 'go'
                    ? 'Go Version'
                    : 'PHP Version'}
              </label>
              <select
                id="site-runtime-version"
                value={runtimeVersion}
                onChange={(e) => setRuntimeVersion(e.target.value)}
                className={SELECT_CLASS}
              >
                {versionOptions.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            {/* App Preset + Proxy Upstream */}
            <div className="grid grid-cols-1 md:grid-cols-[150px_1fr] gap-2 md:gap-5 items-start">
              <label
                htmlFor="site-preset"
                className="text-sm font-medium text-stone-700 dark:text-[#D5D3CE] md:pt-2"
              >
                App Preset
              </label>
              <div className="flex flex-wrap items-center gap-3">
                <select
                  id="site-preset"
                  value={sitePreset}
                  onChange={(e) => setSitePreset(e.target.value as SitePreset)}
                  className={SELECT_CLASS}
                >
                  {presetOptions.map((preset) => (
                    <option key={preset} value={preset}>
                      {preset}
                    </option>
                  ))}
                </select>
                {needsProxyTarget && (
                  <input
                    id="site-proxy-target"
                    type="text"
                    aria-label="Proxy Upstream URL"
                    value={proxyTarget}
                    onChange={(e) => {
                      setProxyTarget(e.target.value);
                      setProxyManuallyEdited(true);
                    }}
                    placeholder={
                      language === 'go' ? 'http://127.0.0.1:8080' : 'http://127.0.0.1:3001'
                    }
                    className={`${CONTROL_CLASS} font-mono sm:max-w-[260px]`}
                  />
                )}
              </div>
            </div>

            {/* App Listen Port & Start Command for Node.js & Go */}
            {isAppRuntime && (
              <div className="grid grid-cols-1 md:grid-cols-[150px_1fr] gap-2 md:gap-5 items-start">
                <label
                  htmlFor="site-app-port"
                  className="text-sm font-medium text-stone-700 dark:text-[#D5D3CE] md:pt-2"
                >
                  Process Config
                </label>
                <div className="grid grid-cols-1 sm:grid-cols-[160px_1fr] gap-3">
                  <div>
                    <label
                      htmlFor="site-app-port"
                      className="block text-xs text-stone-500 dark:text-[#8E8D8A] mb-1"
                    >
                      Listen Port
                    </label>
                    <input
                      id="site-app-port"
                      type="number"
                      min={1}
                      max={65535}
                      value={appPort}
                      onChange={(e) => handlePortChange(e.target.value)}
                      className={`${CONTROL_CLASS} font-mono`}
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="site-start-cmd"
                      className="block text-xs text-stone-500 dark:text-[#8E8D8A] mb-1"
                    >
                      {language === 'go' ? 'Binary / Run Command' : 'Start Command'}
                    </label>
                    <input
                      id="site-start-cmd"
                      type="text"
                      value={startCommand}
                      onChange={(e) => setStartCommand(e.target.value)}
                      placeholder={language === 'go' ? './main' : 'npm start'}
                      className={`${CONTROL_CLASS} font-mono`}
                    />
                  </div>
                </div>
              </div>
            )}

            {/* FTP (optional; shown primarily for PHP/Static) */}
            {language === 'php' && (
              <div className="grid grid-cols-1 md:grid-cols-[150px_1fr] gap-2 md:gap-5 items-start">
                <label
                  htmlFor="site-ftp"
                  className="text-sm font-medium text-stone-700 dark:text-[#D5D3CE] md:pt-2"
                >
                  FTP
                </label>
                <div className="space-y-3">
                  <select
                    id="site-ftp"
                    value={ftpMode}
                    onChange={(e) => {
                      const next = e.target.value as 'Not create' | 'Create FTP account';
                      setFtpMode(next);
                      if (next === 'Create FTP account' && !ftpUsername) {
                        setFtpUsername(sanitizeIdentifierFromDomain(deriveHostSlug()));
                      }
                    }}
                    className={SELECT_CLASS}
                  >
                    <option value="Not create">Not create</option>
                    <option value="Create FTP account">Create FTP account</option>
                  </select>
                  {ftpMode === 'Create FTP account' && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 p-3 rounded-xl border border-stone-200/80 dark:border-white/[0.08] bg-stone-50/70 dark:bg-white/[0.02]">
                      <div>
                        <label
                          htmlFor="site-ftp-user"
                          className="block text-xs text-stone-500 dark:text-[#8E8D8A] mb-1"
                        >
                          FTP Username
                        </label>
                        <input
                          id="site-ftp-user"
                          type="text"
                          value={ftpUsername}
                          onChange={(e) => {
                            setFtpUsername(e.target.value);
                            setFtpUserManuallyEdited(true);
                          }}
                          placeholder="site_ftp"
                          className={`${CONTROL_CLASS} font-mono text-xs`}
                        />
                      </div>
                      <div>
                        <label
                          htmlFor="site-ftp-pass"
                          className="block text-xs text-stone-500 dark:text-[#8E8D8A] mb-1"
                        >
                          FTP Password
                        </label>
                        <div className="flex gap-1.5">
                          <input
                            id="site-ftp-pass"
                            type="text"
                            value={ftpPassword}
                            onChange={(e) => setFtpPassword(e.target.value)}
                            className={`${CONTROL_CLASS} font-mono text-xs`}
                          />
                          <button
                            type="button"
                            aria-label="Generate random FTP password"
                            onClick={() => setFtpPassword(generateRandomSecret(12))}
                            className="px-2.5 rounded-xl border border-stone-200 dark:border-white/[0.1] bg-white dark:bg-[#1D1D20] text-stone-600 dark:text-[#B8B6B2] hover:text-[#EA4C18] cursor-pointer"
                          >
                            <FaIcon icon="rotate" className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* Database */}
            <div className="grid grid-cols-1 md:grid-cols-[150px_1fr] gap-2 md:gap-5 items-start">
              <label
                htmlFor="site-database"
                className="text-sm font-medium text-stone-700 dark:text-[#D5D3CE] md:pt-2"
              >
                Database
              </label>
              <div className="space-y-3">
                <select
                  id="site-database"
                  value={dbEngine}
                  onChange={(e) => {
                    const next = e.target.value as
                      | 'Not create'
                      | 'MySQL'
                      | 'MariaDB'
                      | 'PostgreSQL';
                    setDbEngine(next);
                    setDbCharset(next === 'PostgreSQL' ? 'UTF8' : 'utf8mb4');
                    if (next !== 'Not create' && !dbName) {
                      const slug = sanitizeIdentifierFromDomain(deriveHostSlug());
                      setDbName(slug);
                      setDbUsername(slug);
                    }
                  }}
                  className={SELECT_CLASS}
                >
                  <option value="Not create">Not create</option>
                  <option value="MySQL">MySQL</option>
                  <option value="MariaDB">MariaDB</option>
                  <option value="PostgreSQL">PostgreSQL</option>
                </select>
                {dbEngine !== 'Not create' && (
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 p-3 rounded-xl border border-stone-200/80 dark:border-white/[0.08] bg-stone-50/70 dark:bg-white/[0.02]">
                    <div>
                      <label
                        htmlFor="site-db-name"
                        className="block text-xs text-stone-500 dark:text-[#8E8D8A] mb-1"
                      >
                        DB Name
                      </label>
                      <input
                        id="site-db-name"
                        type="text"
                        value={dbName}
                        onChange={(e) => {
                          setDbName(e.target.value);
                          setDbManuallyEdited(true);
                        }}
                        placeholder="site_db"
                        className={`${CONTROL_CLASS} font-mono text-xs`}
                      />
                    </div>
                    <div>
                      <label
                        htmlFor="site-db-user"
                        className="block text-xs text-stone-500 dark:text-[#8E8D8A] mb-1"
                      >
                        DB User
                      </label>
                      <input
                        id="site-db-user"
                        type="text"
                        value={dbUsername}
                        onChange={(e) => {
                          setDbUsername(e.target.value);
                          setDbManuallyEdited(true);
                        }}
                        placeholder="site_user"
                        className={`${CONTROL_CLASS} font-mono text-xs`}
                      />
                    </div>
                    <div>
                      <label
                        htmlFor="site-db-pass"
                        className="block text-xs text-stone-500 dark:text-[#8E8D8A] mb-1"
                      >
                        DB Password
                      </label>
                      <div className="flex gap-1.5">
                        <input
                          id="site-db-pass"
                          type="text"
                          value={dbPassword}
                          onChange={(e) => setDbPassword(e.target.value)}
                          className={`${CONTROL_CLASS} font-mono text-xs`}
                        />
                        <button
                          type="button"
                          aria-label="Generate random DB password"
                          onClick={() => setDbPassword(generateRandomSecret(14))}
                          className="px-2.5 rounded-xl border border-stone-200 dark:border-white/[0.1] bg-white dark:bg-[#1D1D20] text-stone-600 dark:text-[#B8B6B2] hover:text-[#EA4C18] cursor-pointer"
                        >
                          <FaIcon icon="rotate" className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                    <div>
                      <label
                        htmlFor="site-db-charset"
                        className="block text-xs text-stone-500 dark:text-[#8E8D8A] mb-1"
                      >
                        Charset
                      </label>
                      <select
                        id="site-db-charset"
                        value={dbCharset}
                        onChange={(e) => setDbCharset(e.target.value)}
                        className={`${CONTROL_CLASS} font-mono text-xs`}
                      >
                        {dbEngine === 'PostgreSQL' ? (
                          <>
                            <option value="UTF8">UTF8</option>
                            <option value="SQL_ASCII">SQL_ASCII</option>
                          </>
                        ) : (
                          <>
                            <option value="utf8mb4">utf8mb4</option>
                            <option value="utf8">utf8</option>
                            <option value="latin1">latin1</option>
                          </>
                        )}
                      </select>
                    </div>
                  </div>
                )}
              </div>
            </div>

            {/* Traffic & Security options */}
            <div className="grid grid-cols-1 md:grid-cols-[150px_1fr] gap-2 md:gap-5 items-center">
              <span className="text-sm font-medium text-stone-700 dark:text-[#D5D3CE]">
                Nginx Options
              </span>
              <div className="flex flex-wrap items-center gap-5">
                <CheckboxField
                  id="site-force-https"
                  checked={forceHttps}
                  disabled={!sslEnabled}
                  onChange={(e) => setForceHttps(e.target.checked)}
                  label="Force HTTPS (301 redirect)"
                />
                <CheckboxField
                  id="site-enable-logs"
                  checked={enableLogs}
                  onChange={(e) => setEnableLogs(e.target.checked)}
                  label="Enable access & error logs"
                />
              </div>
            </div>

            {formError && (
              <p className="text-xs font-medium text-red-500 dark:text-red-400" role="alert">
                {formError}
              </p>
            )}

            <div className="flex items-center justify-end gap-2 pt-2 border-t border-stone-200/80 dark:border-white/[0.06]">
              <ActionButton
                type="button"
                variant="secondary"
                size="md"
                onClick={() => {
                  resetCreateForm(languageFilter === 'all' ? 'php' : languageFilter);
                  setShowCreate(false);
                }}
              >
                Cancel
              </ActionButton>
              <ActionButton type="submit" variant="primary" size="md" disabled={submitting}>
                {submitting
                  ? 'Creating...'
                  : `Create ${LANGUAGE_META[language].label} Website`}
              </ActionButton>
            </div>
          </form>
        </PanelCard>
      )}

      {/* Language Filter Tabs + Search */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div
          role="tablist"
          aria-label="Filter websites by runtime language"
          className="flex flex-wrap items-center gap-1 p-1 rounded-2xl sm:rounded-full bg-stone-100 dark:bg-[#1E1E22] border border-stone-200/80 dark:border-white/[0.07] w-fit"
        >
          {filterTabItems.map((tab) => {
            const selected = languageFilter === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={selected}
                onClick={() => setLanguageFilter(tab.id)}
                className={`inline-flex items-center gap-2 px-3.5 py-1.5 text-xs font-medium rounded-full transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  selected
                    ? 'bg-[#EA4C18] text-white shadow-xs'
                    : 'text-stone-600 dark:text-[#8E8D8A] hover:text-stone-900 dark:hover:text-[#F3F1EE]'
                }`}
              >
                <FaIcon icon={tab.icon} className="w-3.5 h-3.5" />
                <span>{tab.label}</span>
                <span
                  className={`px-1.5 py-0.25 text-[10px] font-mono rounded-full ${
                    selected
                      ? 'bg-white/20 text-white'
                      : 'bg-stone-200/80 dark:bg-white/[0.08] text-stone-700 dark:text-[#B8B6B2]'
                  }`}
                >
                  {tab.count}
                </span>
              </button>
            );
          })}
        </div>

        <SearchInput
          value={search}
          onChange={setSearch}
          placeholder="Filter domains, runtimes, or paths..."
          ariaLabel="Filter websites"
          className="sm:max-w-xs w-full"
        />
      </div>

      <DataTable
        columns={columns}
        data={filtered}
        keyExtractor={(site) => site.id}
        emptyMessage="No websites match your filter."
        mobileRender={(site) => {
          const lang = resolveSiteLanguage(site);
          const meta = LANGUAGE_META[lang];
          return (
            <PanelCard className="!p-4 space-y-3">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="font-mono font-semibold text-sm text-slate-900 dark:text-slate-100">
                    {site.domain}
                  </div>
                  {site.aliases.length > 0 && (
                    <div className="font-mono text-[11px] text-stone-500 dark:text-[#8E8D8A]">
                      Aliases: {site.aliases.join(', ')}
                    </div>
                  )}
                  <div className="inline-flex items-center gap-1.5 text-xs text-stone-600 dark:text-[#B8B6B2] mt-1">
                    <FaIcon icon={meta.icon} className={`w-3.5 h-3.5 ${meta.accentClass}`} />
                    <span>
                      {site.webServer} · {formatRuntimeSummary(site)}
                    </span>
                    {site.appPort ? (
                      <span className="font-mono text-[11px] text-stone-500 dark:text-[#8E8D8A]">
                        :{site.appPort}
                      </span>
                    ) : null}
                  </div>
                </div>
                <StatusBadge
                  tone={site.status === 'active' ? 'success' : 'warning'}
                  label={site.status}
                />
              </div>
              <div className="flex flex-wrap gap-2">
                <ActionButton
                  variant="secondary"
                  size="xs"
                  onClick={() => openVhostEditor(site)}
                >
                  Config
                </ActionButton>
                <ActionButton
                  variant="secondary"
                  size="xs"
                  onClick={() => setLogsSite(site)}
                >
                  Logs
                </ActionButton>
                <ActionButton
                  variant="danger-outline"
                  size="xs"
                  onClick={() => setDangerSite(site)}
                >
                  Delete
                </ActionButton>
              </div>
            </PanelCard>
          );
        }}
      />

      {editingSite && (
        <CodeEditorPanel
          title={`Virtual Host Configuration · ${editingSite.domain}`}
          subtitle="Syntax validation runs automatically before applying changes."
          value={vhostDraft}
          onChange={setVhostDraft}
          ariaLabel="Virtual Host Nginx Configuration"
          saveLabel="Validate & Apply Vhost"
          onSave={saveVhost}
          onClose={() => setEditingSite(null)}
          error={vhostError}
          successMessage={vhostSaved ? 'Virtual host configuration validated and saved.' : null}
          footerLeft={
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                placeholder="/legacy-path"
                aria-label="Redirect source path"
                value={redirectFrom}
                onChange={(e) => setRedirectFrom(e.target.value)}
                className="px-2.5 py-1.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
              <input
                type="text"
                placeholder="https://target.url"
                aria-label="Redirect target URL"
                value={redirectTo}
                onChange={(e) => setRedirectTo(e.target.value)}
                className="px-2.5 py-1.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
              <ActionButton
                variant="secondary"
                size="xs"
                onClick={async () => {
                  if (!redirectFrom.trim() || !redirectTo.trim()) return;
                  await onUpdateWebsite(editingSite.id, {
                    redirect: {
                      sourcePath: redirectFrom,
                      targetUrl: redirectTo,
                      statusCode: 301,
                    },
                  });
                  setRedirectFrom('');
                  setRedirectTo('');
                }}
              >
                Add 301 Redirect
              </ActionButton>
            </div>
          }
        />
      )}

      {logsSite && (
        <LogViewerPanel
          title={`Access & Error Logs · ${logsSite.domain}`}
          content={
            [...logsSite.accessLogs, ...logsSite.errorLogs].join('\n') ||
            'No recent log entries recorded.'
          }
          onClose={() => setLogsSite(null)}
        />
      )}

      <ConfirmDangerModal
        open={Boolean(dangerSite)}
        title="Delete Website Virtual Host"
        targetName={dangerSite?.domain ?? ''}
        serverName={dangerSite ? getServerName(dangerSite.serverId) : undefined}
        impactDescription="Deleting this website removes its Nginx virtual host configuration and detaches SSL bindings. Active traffic to this domain will immediately return 404/connection refused."
        confirmWord={dangerSite?.domain}
        confirmLabel="Delete Website"
        onCancel={() => setDangerSite(null)}
        onConfirm={async () => {
          if (!dangerSite) return;
          await onDeleteWebsite(dangerSite.id);
          setDangerSite(null);
        }}
      />
    </div>
  );
}
