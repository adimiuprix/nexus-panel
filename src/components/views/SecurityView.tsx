import { useState, type FormEvent } from 'react';
import type { Fail2banJail, FirewallRule, SslCertificate } from '../../types/nexus';
import { validateDomainOrWildcard } from '../../utils/nexusRules';
import { AiDiagnosticsPanel } from '../AiDiagnosticsPanel';
import { ConfirmDangerModal } from '../ConfirmDangerModal';
import { FaIcon } from '../FaIcon';
import {
  ActionButton,
  BannerAlert,
  DataTable,
  IconActionButton,
  PageHeader,
  PanelCard,
  SelectInput,
  StatCard,
  StatusBadge,
  TextInput,
  type DataTableColumn,
} from '../ui';

interface SecurityViewProps {
  mode: 'firewall' | 'ssl' | 'security-audit';
  hostname: string;
  firewallEnabled: boolean;
  firewallInstalled?: boolean;
  firewallDefaultPolicy?: string;
  firewallRules: FirewallRule[];
  fail2banJails: Fail2banJail[];
  fail2banInstalled?: boolean;
  fail2banRunning?: boolean;
  sslCertificates: SslCertificate[];
  isRefreshing?: boolean;
  onRefreshLive?: () => Promise<void>;
  onToggleFirewall: () => Promise<void>;
  onAddFirewallRule: (payload: {
    port: string;
    protocol: 'TCP' | 'UDP' | 'ANY';
    action: 'ALLOW' | 'DENY';
    sourceIp: string;
    comment: string;
    allowLockoutRisk?: boolean;
  }) => Promise<{ error?: string; requiresConfirmation?: boolean; warning?: string }>;
  onRemoveFirewallRule: (id: string) => Promise<void>;
  onUnbanIp: (jailId: string, ip: string) => Promise<void>;
  onIssueSsl: (domain: string, keyType: string) => Promise<{ error?: string }>;
  onRenewSsl: (id: string) => Promise<void>;
  onDeleteSsl: (id: string) => Promise<void>;
}

export function SecurityView({
  mode,
  hostname,
  firewallEnabled,
  firewallInstalled = false,
  firewallDefaultPolicy = '',
  firewallRules,
  fail2banJails,
  fail2banInstalled = false,
  fail2banRunning = false,
  sslCertificates,
  isRefreshing = false,
  onRefreshLive,
  onToggleFirewall,
  onAddFirewallRule,
  onRemoveFirewallRule,
  onUnbanIp,
  onIssueSsl,
  onRenewSsl,
  onDeleteSsl,
}: SecurityViewProps) {
  const [port, setPort] = useState('8080');
  const [protocol, setProtocol] = useState<'TCP' | 'UDP' | 'ANY'>('TCP');
  const [action, setAction] = useState<'ALLOW' | 'DENY'>('ALLOW');
  const [sourceIp, setSourceIp] = useState('0.0.0.0/0');
  const [comment, setComment] = useState('');
  const [fwError, setFwError] = useState<string | null>(null);
  const [isAddingRule, setIsAddingRule] = useState(false);
  const [isTogglingFw, setIsTogglingFw] = useState(false);
  const [busyRuleId, setBusyRuleId] = useState<string | null>(null);
  const [busyUnbanKey, setBusyUnbanKey] = useState<string | null>(null);
  const [lockoutConfirm, setLockoutConfirm] = useState<{ warning: string } | null>(null);
  const [toggleFwConfirm, setToggleFwConfirm] = useState(false);

  const [sslDomain, setSslDomain] = useState('');
  const [sslKeyType, setSslKeyType] = useState('ECDSA P-256');
  const [sslError, setSslError] = useState<string | null>(null);
  const [isIssuingSsl, setIsIssuingSsl] = useState(false);
  const [busySslId, setBusySslId] = useState<string | null>(null);
  const [deleteSslTarget, setDeleteSslTarget] = useState<SslCertificate | null>(null);

  const handleAddRule = async (e: FormEvent) => {
    e.preventDefault();
    setFwError(null);
    setIsAddingRule(true);
    try {
      const res = await onAddFirewallRule({
        port,
        protocol,
        action,
        sourceIp,
        comment,
        allowLockoutRisk: false,
      });
      if (res.requiresConfirmation && res.warning) {
        setLockoutConfirm({ warning: res.warning });
        return;
      }
      if (res.error) {
        setFwError(res.error);
        return;
      }
      setComment('');
    } finally {
      setIsAddingRule(false);
    }
  };

  const handleIssueSsl = async (e: FormEvent) => {
    e.preventDefault();
    const trimmed = sslDomain.trim().toLowerCase();
    const check = validateDomainOrWildcard(trimmed);
    if (!check.valid) {
      setSslError(check.error || 'Enter a valid domain name.');
      return;
    }
    if (sslCertificates.some((c) => c.domain.toLowerCase() === trimmed)) {
      setSslError(`SSL certificate for "${trimmed}" already exists. Use Renew Now instead.`);
      return;
    }

    setSslError(null);
    setIsIssuingSsl(true);
    try {
      const res = await onIssueSsl(trimmed, sslKeyType);
      if (res.error) {
        setSslError(res.error);
        return;
      }
      setSslDomain('');
    } finally {
      setIsIssuingSsl(false);
    }
  };

  if (mode === 'ssl') {
    const trimmedSslInput = sslDomain.trim().toLowerCase();
    const liveSlug = trimmedSslInput.replace(/^\*\./, '');

    const sslColumns: DataTableColumn<SslCertificate>[] = [
      {
        key: 'domain',
        header: 'Domain',
        cellClassName: 'font-mono text-xs font-semibold text-slate-900 dark:text-slate-100',
        render: (cert) => cert.domain,
      },
      {
        key: 'path',
        header: 'Nginx SSL Path',
        cellClassName: 'font-mono text-[11px] text-slate-500 dark:text-slate-400',
        render: (cert) => `/etc/nginx/ssl/${cert.domain.replace(/^\*\./, '')}/`,
      },
      {
        key: 'issuer',
        header: 'Issuer & Key',
        cellClassName: 'text-xs text-slate-600 dark:text-slate-300',
        render: (cert) => `${cert.issuer} · ${cert.keyType}`,
      },
      {
        key: 'valid',
        header: 'Valid Until',
        cellClassName: 'font-mono tabular-nums text-xs text-slate-600 dark:text-slate-300',
        render: (cert) => cert.validUntil,
      },
      {
        key: 'remaining',
        header: 'Remaining',
        align: 'right',
        render: (cert) => (
          <StatusBadge
            mono
            tone={cert.daysRemaining <= 14 ? 'warning' : 'success'}
            label={`${cert.daysRemaining}d`}
          />
        ),
      },
      {
        key: 'actions',
        header: 'Actions',
        align: 'right',
        render: (cert) => (
          <div className="inline-flex items-center gap-1.5">
            <ActionButton
              variant="secondary"
              size="xs"
              disabled={busySslId === cert.id}
              onClick={async () => {
                setBusySslId(cert.id);
                try {
                  await onRenewSsl(cert.id);
                } finally {
                  setBusySslId(null);
                }
              }}
            >
              {busySslId === cert.id ? 'Renewing…' : 'Renew Now'}
            </ActionButton>
            <IconActionButton
              icon="trash"
              tone="danger"
              disabled={busySslId === cert.id}
              label={`Delete SSL for ${cert.domain}`}
              onClick={() => setDeleteSslTarget(cert)}
            />
          </div>
        ),
      },
    ];

    return (
      <div className="space-y-6">
        <PageHeader
          title="SSL / TLS Certificates"
          description="Issue Certbot / TLS certificates into /etc/nginx/ssl/<domain>/, sync matching Nginx virtual hosts, and trigger renewals."
        />

        <PanelCard>
          <form
            onSubmit={handleIssueSsl}
            className="flex flex-col sm:flex-row items-stretch sm:items-end gap-3"
          >
            <TextInput
              id="ssl-domain-input"
              label="Domain Name"
              required
              mono
              placeholder="secure.example.com"
              value={sslDomain}
              onChange={(e) => {
                setSslDomain(e.target.value);
                if (sslError) setSslError(null);
              }}
              wrapperClassName="flex-1"
            />
            <SelectInput
              id="ssl-keytype"
              label="Key Algorithm"
              value={sslKeyType}
              onChange={(e) => setSslKeyType(e.target.value)}
              options={[
                { value: 'ECDSA P-256', label: 'ECDSA P-256' },
                { value: 'RSA 2048', label: 'RSA 2048' },
                { value: 'RSA 4096', label: 'RSA 4096' },
              ]}
            />
            <ActionButton type="submit" variant="primary" size="md" disabled={isIssuingSsl}>
              {isIssuingSsl ? 'Provisioning SSL…' : "Generate Let's Encrypt SSL"}
            </ActionButton>
          </form>
          {liveSlug && (
            <p className="mt-2 text-[11px] font-mono text-slate-500 dark:text-slate-400">
              Target files: /etc/nginx/ssl/{liveSlug}/fullchain.pem &amp; /etc/nginx/ssl/{liveSlug}/privkey.key
            </p>
          )}
        </PanelCard>
        {sslError && <p className="text-xs text-red-600 dark:text-red-400">{sslError}</p>}

        <DataTable
          columns={sslColumns}
          data={sslCertificates}
          keyExtractor={(cert) => cert.id}
          emptyMessage="No SSL certificates issued yet."
        />

        <ConfirmDangerModal
          open={Boolean(deleteSslTarget)}
          title="Delete SSL Certificate"
          targetName={deleteSslTarget?.domain ?? ''}
          impactDescription={`Removes /etc/nginx/ssl/${deleteSslTarget?.domain.replace(/^\*\./, '') ?? ''}/ certificate files and disables HTTPS on any matching Nginx virtual host.`}
          confirmLabel="Delete Certificate"
          onCancel={() => setDeleteSslTarget(null)}
          onConfirm={async () => {
            if (!deleteSslTarget) return;
            const targetId = deleteSslTarget.id;
            setDeleteSslTarget(null);
            setBusySslId(targetId);
            try {
              await onDeleteSsl(targetId);
            } finally {
              setBusySslId(null);
            }
          }}
        />
      </div>
    );
  }

  if (mode === 'security-audit') {
    const totalBannedIps = fail2banJails.reduce((acc, j) => acc + j.bannedIps.length, 0);
    const fwValue = !firewallInstalled
      ? 'Not Installed'
      : firewallEnabled
        ? 'Active'
        : 'Inactive';
    const fwSubtext = !firewallInstalled
      ? 'ufw binary not detected on host'
      : `${firewallRules.length} live rule(s)${firewallDefaultPolicy ? ` · ${firewallDefaultPolicy}` : ''}`;

    const f2bValue = !fail2banInstalled
      ? 'Not Installed'
      : !fail2banRunning
        ? 'Service Stopped'
        : `${totalBannedIps} Banned IP(s)`;
    const f2bSubtext = !fail2banInstalled
      ? 'fail2ban-client not detected on host'
      : !fail2banRunning
        ? 'fail2ban daemon is inactive'
        : `${fail2banJails.length} active jail(s)`;

    return (
      <div className="space-y-6">
        <PageHeader
          title="Security Posture & Deep Audit"
          description="Inspect live host UFW firewall rules, Fail2ban intrusion defense, and run AI-assisted security audits."
        />

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <StatCard
            label="SSH Hardening"
            icon="key"
            iconClassName="text-emerald-600 dark:text-emerald-400"
            monoValue={false}
            value="Key-Only Auth"
            valueClassName="!text-sm !font-semibold text-emerald-700 dark:text-emerald-400"
            subtext={<span className="font-mono">Port 22 · Protected by SSH guardrails</span>}
          />
          <StatCard
            label="UFW Firewall Policy"
            icon="shield-halved"
            monoValue={false}
            value={fwValue}
            valueClassName="!text-sm !font-semibold text-slate-900 dark:text-slate-100"
            subtext={<span className="font-mono">{fwSubtext}</span>}
          />
          <StatCard
            label="Fail2ban Intrusion Blocks"
            icon="lock"
            monoValue={false}
            value={f2bValue}
            valueClassName="!text-sm !font-semibold text-slate-900 dark:text-slate-100"
            subtext={<span className="font-mono">{f2bSubtext}</span>}
          />
        </div>

        <AiDiagnosticsPanel
          hostname={hostname}
          focus="security_hardening"
          presetPrompts={[
            'Perform a CIS-aligned Linux security audit on firewall, SSH, and web services',
            'Analyze exposed ports and recommend least-privilege UFW rules',
            'Review SSL certificate posture and Fail2ban brute-force defenses',
          ]}
        />
      </div>
    );
  }

  const ruleColumns: DataTableColumn<FirewallRule>[] = [
    {
      key: 'port',
      header: 'Port',
      cellClassName: 'py-2.5 font-mono text-xs font-semibold text-slate-900 dark:text-slate-100',
      render: (rule) => (
        <span className="inline-flex items-center gap-1.5">
          <span>{`${rule.port}/${rule.protocol}`}</span>
          {rule.protected && (
            <FaIcon
              icon="lock"
              className="w-3 h-3 text-amber-600 dark:text-amber-400"
            />
          )}
        </span>
      ),
    },
    {
      key: 'action',
      header: 'Action',
      cellClassName: 'py-2.5',
      render: (rule) => (
        <StatusBadge
          tone={rule.action === 'ALLOW' ? 'success' : 'danger'}
          label={rule.action}
        />
      ),
    },
    {
      key: 'source',
      header: 'Source',
      cellClassName: 'py-2.5 font-mono text-xs text-slate-700 dark:text-slate-300',
      render: (rule) => rule.sourceIp,
    },
    {
      key: 'comment',
      header: 'Comment',
      cellClassName: 'py-2.5 text-xs text-slate-500 dark:text-slate-400',
      render: (rule) => rule.comment,
    },
    {
      key: 'remove',
      header: 'Remove',
      align: 'right',
      cellClassName: 'py-2.5',
      render: (rule) => (
        <IconActionButton
          icon="trash"
          tone="danger"
          disabled={!firewallInstalled || busyRuleId === rule.id}
          label={`Remove rule ${rule.port}`}
          onClick={async () => {
            setFwError(null);
            setBusyRuleId(rule.id);
            try {
              await onRemoveFirewallRule(rule.id);
            } finally {
              setBusyRuleId(null);
            }
          }}
        />
      ),
    },
  ];

  const totalBanned = fail2banJails.reduce((acc, j) => acc + j.bannedIps.length, 0);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Firewall (UFW) & Fail2ban"
        description="Live Linux host state read directly from ufw and fail2ban-client without static panel cache."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {onRefreshLive && (
              <ActionButton
                variant="secondary"
                size="md"
                icon="rotate"
                iconSpin={isRefreshing}
                disabled={isRefreshing}
                onClick={() => void onRefreshLive()}
              >
                {isRefreshing ? 'Refreshing…' : 'Refresh Live Status'}
              </ActionButton>
            )}
            <ActionButton
              variant={!firewallInstalled ? 'secondary' : firewallEnabled ? 'success' : 'warning'}
              size="md"
              icon="shield-halved"
              disabled={!firewallInstalled || isTogglingFw}
              onClick={() => setToggleFwConfirm(true)}
            >
              {!firewallInstalled
                ? 'UFW: Not Installed'
                : firewallEnabled
                  ? 'UFW Status: Active'
                  : 'UFW Status: Inactive'}
            </ActionButton>
          </div>
        }
      />

      {!firewallInstalled ? (
        <BannerAlert tone="warning" title="UFW Not Installed on Host">
          Binary <code className="font-mono">ufw</code> tidak ditemukan di server Linux ini. Pasang{' '}
          <code className="font-mono">ufw</code> di host VPS untuk membaca dan mengelola aturan firewall secara langsung.
        </BannerAlert>
      ) : (
        <BannerAlert
          tone={firewallEnabled ? 'success' : 'warning'}
          title={firewallEnabled ? 'UFW Firewall Active on Linux Host' : 'UFW Firewall Inactive on Linux Host'}
        >
          <span>
            {firewallRules.length} live rule(s) detected
            {firewallDefaultPolicy ? ` · Default policy: ${firewallDefaultPolicy}` : ''}.
          </span>
        </BannerAlert>
      )}

      <PanelCard title="Add Live UFW Firewall Rule">
        <form onSubmit={handleAddRule} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
            <SelectInput
              id="fw-action"
              label="Action"
              value={action}
              disabled={!firewallInstalled || isAddingRule}
              onChange={(e) => setAction(e.target.value as 'ALLOW' | 'DENY')}
              options={[
                { value: 'ALLOW', label: 'ALLOW' },
                { value: 'DENY', label: 'DENY' },
              ]}
            />
            <TextInput
              id="fw-port"
              label="Port / Range"
              required
              mono
              disabled={!firewallInstalled || isAddingRule}
              placeholder="443 or 8000:8080"
              value={port}
              onChange={(e) => setPort(e.target.value)}
            />
            <SelectInput
              id="fw-proto"
              label="Protocol"
              value={protocol}
              disabled={!firewallInstalled || isAddingRule}
              onChange={(e) => setProtocol(e.target.value as 'TCP' | 'UDP' | 'ANY')}
              options={[
                { value: 'TCP', label: 'TCP' },
                { value: 'UDP', label: 'UDP' },
                { value: 'ANY', label: 'ANY' },
              ]}
            />
            <TextInput
              id="fw-source"
              label="Source IP / CIDR"
              mono
              disabled={!firewallInstalled || isAddingRule}
              value={sourceIp}
              onChange={(e) => setSourceIp(e.target.value)}
            />
            <TextInput
              id="fw-comment"
              label="Comment"
              placeholder="App ingress"
              disabled={!firewallInstalled || isAddingRule}
              value={comment}
              onChange={(e) => setComment(e.target.value)}
            />
          </div>
          {fwError && <p className="text-xs text-red-600 dark:text-red-400">{fwError}</p>}
          <div className="flex justify-end">
            <ActionButton
              type="submit"
              variant="primary"
              size="sm"
              icon="plus"
              disabled={!firewallInstalled || isAddingRule}
            >
              {isAddingRule ? 'Applying to UFW…' : 'Apply Firewall Rule'}
            </ActionButton>
          </div>
        </form>
      </PanelCard>

      <DataTable
        columns={ruleColumns}
        data={firewallRules}
        keyExtractor={(rule) => rule.id}
        emptyMessage={
          firewallInstalled
            ? 'No UFW firewall rules currently configured on this Linux host.'
            : 'UFW is not installed on this Linux host.'
        }
      />

      <PanelCard
        title={`Fail2ban Live Jails & Banned IPs (${fail2banInstalled && fail2banRunning ? `${fail2banJails.length} jail · ${totalBanned} banned` : !fail2banInstalled ? 'Not Installed' : 'Inactive'})`}
        className="space-y-4"
      >
        {!fail2banInstalled ? (
          <BannerAlert tone="warning" title="Fail2ban Not Installed on Host">
            Binary <code className="font-mono">fail2ban-client</code> tidak ditemukan di server Linux ini. Pasang dan jalankan service{' '}
            <code className="font-mono">fail2ban</code> untuk memantau jail dan IP yang diblokir secara live.
          </BannerAlert>
        ) : !fail2banRunning ? (
          <BannerAlert tone="warning" title="Fail2ban Service Stopped">
            Daemon <code className="font-mono">fail2ban</code> sedang tidak aktif pada host Linux ini. Jalankan layanan{' '}
            <code className="font-mono">fail2ban</code> untuk melihat daftar jail dan blokir IP secara live.
          </BannerAlert>
        ) : fail2banJails.length === 0 ? (
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Fail2ban daemon is active, with 0 configured jails reported by fail2ban-client status.
          </p>
        ) : (
          <div className="space-y-3">
            {fail2banJails.map((jail) => (
              <div
                key={jail.id}
                className="border-b border-slate-100 dark:border-slate-800 pb-3 last:border-0 last:pb-0"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                    [{jail.jail}] · MaxRetry {jail.maxRetry} ·{' '}
                    {jail.banTimeMinutes < 0 ? 'Permanent Ban' : `Ban ${jail.banTimeMinutes}m`}
                  </span>
                  <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    {jail.failedAttempts24h} total failed
                  </span>
                </div>
                <div className="mt-2 flex flex-wrap gap-2">
                  {jail.bannedIps.length === 0 ? (
                    <span className="text-xs text-slate-400">No IPs currently banned.</span>
                  ) : (
                    jail.bannedIps.map((ip) => {
                      const unbanKey = `${jail.id}:${ip}`;
                      return (
                        <button
                          key={ip}
                          type="button"
                          disabled={busyUnbanKey === unbanKey}
                          onClick={async () => {
                            setBusyUnbanKey(unbanKey);
                            try {
                              await onUnbanIp(jail.id, ip);
                            } finally {
                              setBusyUnbanKey(null);
                            }
                          }}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer disabled:opacity-50"
                        >
                          {ip}
                          <span className="text-[#EA4C18] dark:text-[#FF6D3B] font-sans font-medium">
                            {busyUnbanKey === unbanKey ? 'Unbanning…' : 'Unban'}
                          </span>
                        </button>
                      );
                    })
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </PanelCard>

      <ConfirmDangerModal
        open={Boolean(lockoutConfirm)}
        title="High-Risk Firewall Rule Warning"
        targetName={`${action} ${port}/${protocol}`}
        impactDescription={lockoutConfirm?.warning ?? ''}
        confirmLabel="Apply Anyway"
        onCancel={() => setLockoutConfirm(null)}
        onConfirm={async () => {
          setIsAddingRule(true);
          try {
            const res = await onAddFirewallRule({
              port,
              protocol,
              action,
              sourceIp,
              comment,
              allowLockoutRisk: true,
            });
            if (res.error) setFwError(res.error);
            else setComment('');
          } finally {
            setIsAddingRule(false);
            setLockoutConfirm(null);
          }
        }}
      />

      <ConfirmDangerModal
        open={toggleFwConfirm}
        title={firewallEnabled ? 'Disable UFW Firewall' : 'Enable UFW Firewall'}
        targetName="ufw.service"
        impactDescription={
          firewallEnabled
            ? 'Disabling the host firewall exposes all listening network sockets directly to public ingress.'
            : 'Enabling UFW enforces default-deny incoming rules while preserving configured SSH rules.'
        }
        confirmLabel={firewallEnabled ? 'Disable Firewall' : 'Enable Firewall'}
        onCancel={() => setToggleFwConfirm(false)}
        onConfirm={async () => {
          setIsTogglingFw(true);
          try {
            await onToggleFirewall();
          } finally {
            setIsTogglingFw(false);
            setToggleFwConfirm(false);
          }
        }}
      />
    </div>
  );
}
