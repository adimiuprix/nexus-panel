import { useState, type FormEvent } from 'react';
import type { ServerNode, SitePreset, WebServerEngine, Website } from '../../types/nexus';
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

const SITE_PRESETS: SitePreset[] = [
  'Standard Web',
  'Laravel / Symfony',
  'WordPress',
  'SPA (React / Vue)',
  'Reverse Proxy',
];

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
  const [search, setSearch] = useState('');
  const [showCreate, setShowCreate] = useState(false);

  // Unified aaPanel-style website creation schema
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

  const [phpVersion, setPhpVersion] = useState('8.4');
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

  const filtered = websites.filter((w) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      w.domain.toLowerCase().includes(q) ||
      w.documentRoot.toLowerCase().includes(q) ||
      (w.description ?? '').toLowerCase().includes(q) ||
      w.aliases.some((a) => a.toLowerCase().includes(q))
    );
  });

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

  const resetCreateForm = () => {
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
    setPhpVersion('8.4');
    setSitePreset('Standard Web');
    setProxyTarget('http://127.0.0.1:3001');
    setForceHttps(true);
    setEnableLogs(true);
    setFormError(null);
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

    const slugId = sanitizeIdentifierFromDomain(parsed.pathSlug);
    const resolvedRoot =
      !documentRoot.trim() || documentRoot.trim() === '/www/wwwroot'
        ? `/www/wwwroot/${parsed.pathSlug}`
        : documentRoot.trim();

    setSubmitting(true);
    const res = await onCreateWebsite({
      serverId: selectedServerId,
      domainInput,
      documentRoot: resolvedRoot,
      description: description.trim(),
      webServer: 'Nginx',
      phpVersion,
      sitePreset,
      proxyTarget:
        phpVersion.startsWith('None') || sitePreset === 'Reverse Proxy' ? proxyTarget : undefined,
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
    resetCreateForm();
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

  const formatPhpLabel = (ver: string) => {
    if (ver.startsWith('None')) return 'Node.js Proxy';
    if (ver.startsWith('Static')) return 'Static HTML';
    return `PHP-${ver.replace('.', '')}`;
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
      render: (site) => (
        <div>
          {site.webServer} · {formatPhpLabel(site.phpVersion)}
        </div>
      ),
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

  const needsProxyTarget =
    phpVersion.startsWith('None') || sitePreset === 'Reverse Proxy';

  return (
    <div className="space-y-6">
      <PageHeader
        title="Website & Domain Management"
        description="Provision Nginx virtual hosts, PHP runtimes, databases, FTP access, SSL bindings, and live logs."
        actions={
          <ActionButton
            variant="primary"
            size="md"
            icon="plus"
            onClick={() => setShowCreate((prev) => !prev)}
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
          <form onSubmit={handleCreate} noValidate className="space-y-3.5 max-w-4xl">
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
                placeholder="Please Input"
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
                Website Path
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

            {/* FTP */}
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

            {/* PHP version */}
            <div className="grid grid-cols-1 md:grid-cols-[150px_1fr] gap-2 md:gap-5 items-center">
              <label
                htmlFor="site-php"
                className="text-sm font-medium text-stone-700 dark:text-[#D5D3CE]"
              >
                PHP version
              </label>
              <select
                id="site-php"
                value={phpVersion}
                onChange={(e) => setPhpVersion(e.target.value)}
                className={SELECT_CLASS}
              >
                <option value="8.4">PHP-84</option>
                <option value="8.3">PHP-83</option>
                <option value="8.2">PHP-82</option>
                <option value="Static (HTML)">Pure Static (HTML)</option>
                <option value="None (Node.js Proxy)">None (Node.js Proxy)</option>
              </select>
            </div>

            {/* Additional schema: App / Vhost Preset + Proxy Upstream */}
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
                  {SITE_PRESETS.map((preset) => (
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
                    onChange={(e) => setProxyTarget(e.target.value)}
                    placeholder="http://127.0.0.1:3001"
                    className={`${CONTROL_CLASS} font-mono sm:max-w-[260px]`}
                  />
                )}
              </div>
            </div>

            {/* Additional schema: Traffic & Security options */}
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
                  resetCreateForm();
                  setShowCreate(false);
                }}
              >
                Cancel
              </ActionButton>
              <ActionButton type="submit" variant="primary" size="md" disabled={submitting}>
                {submitting ? 'Creating...' : 'Create Website'}
              </ActionButton>
            </div>
          </form>
        </PanelCard>
      )}

      <div className="flex items-center gap-3">
        <SearchInput
          value={search}
          onChange={setSearch}
          placeholder="Filter domains, descriptions, or paths..."
          ariaLabel="Filter websites"
          className="max-w-sm"
        />
      </div>

      <DataTable
        columns={columns}
        data={filtered}
        keyExtractor={(site) => site.id}
        emptyMessage="No websites match your filter."
        mobileRender={(site) => (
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
                <div className="text-xs text-stone-500 dark:text-[#8E8D8A] mt-0.5">
                  {site.webServer} · {formatPhpLabel(site.phpVersion)}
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
        )}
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
