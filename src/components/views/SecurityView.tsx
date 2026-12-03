import { useState, type FormEvent } from 'react';
import type { Fail2banJail, FirewallRule, SslCertificate } from '../../types/nexus';
import { AiDiagnosticsPanel } from '../AiDiagnosticsPanel';
import { ConfirmDangerModal } from '../ConfirmDangerModal';
import {
  ActionButton,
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
  serverId: string;
  serverName: string;
  firewallEnabled: boolean;
  firewallRules: FirewallRule[];
  fail2banJails: Fail2banJail[];
  sslCertificates: SslCertificate[];
  onToggleFirewall: () => Promise<void>;
  onAddFirewallRule: (payload: {
    serverId: string;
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
  serverId,
  serverName,
  firewallEnabled,
  firewallRules,
  fail2banJails,
  sslCertificates,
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
  const [lockoutConfirm, setLockoutConfirm] = useState<{ warning: string } | null>(null);
  const [toggleFwConfirm, setToggleFwConfirm] = useState(false);

  const [sslDomain, setSslDomain] = useState('');
  const [sslKeyType, setSslKeyType] = useState('ECDSA P-256');
  const [sslError, setSslError] = useState<string | null>(null);

  const serverRules = firewallRules.filter((r) => r.serverId === serverId);
  const serverJails = fail2banJails.filter((j) => j.serverId === serverId);
  const serverCerts = sslCertificates.filter((c) => c.serverId === serverId);

  const handleAddRule = async (e: FormEvent) => {
    e.preventDefault();
    setFwError(null);
    const res = await onAddFirewallRule({
      serverId,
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
  };

  const handleIssueSsl = async (e: FormEvent) => {
    e.preventDefault();
    setSslError(null);
    const res = await onIssueSsl(sslDomain, sslKeyType);
    if (res.error) {
      setSslError(res.error);
      return;
    }
    setSslDomain('');
  };

  if (mode === 'ssl') {
    const sslColumns: DataTableColumn<SslCertificate>[] = [
      {
        key: 'domain',
        header: 'Domain',
        cellClassName: 'font-mono text-xs font-semibold text-slate-900 dark:text-slate-100',
        render: (cert) => cert.domain,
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
            <ActionButton variant="secondary" size="xs" onClick={() => onRenewSsl(cert.id)}>
              Renew Now
            </ActionButton>
            <IconActionButton
              icon="trash"
              tone="danger"
              label={`Delete SSL for ${cert.domain}`}
              onClick={() => onDeleteSsl(cert.id)}
            />
          </div>
        ),
      },
    ];

    return (
      <div className="space-y-6">
        <PageHeader
          title={`SSL / TLS Certificates · ${serverName}`}
          description="Issue Let's Encrypt certificates, monitor expiration windows, and trigger instant ACME renewals."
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
              onChange={(e) => setSslDomain(e.target.value)}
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
            <ActionButton type="submit" variant="primary" size="md">
              Generate Let&apos;s Encrypt SSL
            </ActionButton>
          </form>
        </PanelCard>
        {sslError && <p className="text-xs text-red-600 dark:text-red-400">{sslError}</p>}

        <DataTable
          columns={sslColumns}
          data={serverCerts.length > 0 ? serverCerts : sslCertificates}
          keyExtractor={(cert) => cert.id}
          emptyMessage="No SSL certificates issued yet."
        />
      </div>
    );
  }

  if (mode === 'security-audit') {
    return (
      <div className="space-y-6">
        <PageHeader
          title={`Security Posture & Deep Audit · ${serverName}`}
          description="Inspect SSH hardening, Fail2ban intrusion defense, UFW rules, and run AI-assisted security audits."
        />

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <StatCard
            label="SSH Hardening"
            icon="key"
            iconClassName="text-emerald-600 dark:text-emerald-400"
            monoValue={false}
            value="Key-Only Auth"
            valueClassName="!text-sm !font-semibold text-emerald-700 dark:text-emerald-400"
            subtext={<span className="font-mono">PasswordLogin Disabled · Port 22 · MaxAuthTries 3</span>}
          />
          <StatCard
            label="UFW Firewall Policy"
            icon="shield-halved"
            monoValue={false}
            value={firewallEnabled ? 'Active (Default Deny Incoming)' : 'Disabled'}
            valueClassName="!text-sm !font-semibold text-slate-900 dark:text-slate-100"
            subtext={<span className="font-mono">{serverRules.length} active rule(s)</span>}
          />
          <StatCard
            label="Fail2ban Intrusion Blocks"
            icon="lock"
            monoValue={false}
            value={`${serverJails.reduce((acc, j) => acc + j.bannedIps.length, 0)} Banned IP(s)`}
            valueClassName="!text-sm !font-semibold text-slate-900 dark:text-slate-100"
            subtext={<span className="font-mono">{serverJails.length} active jails</span>}
          />
        </div>

        <AiDiagnosticsPanel
          serverId={serverId}
          serverName={serverName}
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
      render: (rule) => `${rule.port}/${rule.protocol}`,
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
          label={`Remove rule ${rule.port}`}
          onClick={() => onRemoveFirewallRule(rule.id)}
        />
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        title={`Firewall (UFW), SSH & Fail2ban · ${serverName}`}
        description="Manage ingress/egress rules with built-in SSH lockout prevention and intrusion IP bans."
        actions={
          <ActionButton
            variant={firewallEnabled ? 'success' : 'warning'}
            size="md"
            onClick={() => setToggleFwConfirm(true)}
          >
            UFW Status: {firewallEnabled ? 'Enabled' : 'Disabled'}
          </ActionButton>
        }
      />

      <PanelCard title="Add Firewall Rule">
        <form onSubmit={handleAddRule} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
            <SelectInput
              id="fw-action"
              label="Action"
              value={action}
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
              placeholder="443 or 8000:8080"
              value={port}
              onChange={(e) => setPort(e.target.value)}
            />
            <SelectInput
              id="fw-proto"
              label="Protocol"
              value={protocol}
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
              value={sourceIp}
              onChange={(e) => setSourceIp(e.target.value)}
            />
            <TextInput
              id="fw-comment"
              label="Comment"
              placeholder="App ingress"
              value={comment}
              onChange={(e) => setComment(e.target.value)}
            />
          </div>
          {fwError && <p className="text-xs text-red-600 dark:text-red-400">{fwError}</p>}
          <div className="flex justify-end">
            <ActionButton type="submit" variant="primary" size="sm">
              Apply Firewall Rule
            </ActionButton>
          </div>
        </form>
      </PanelCard>

      <DataTable
        columns={ruleColumns}
        data={serverRules}
        keyExtractor={(rule) => rule.id}
        emptyMessage="No UFW firewall rules configured."
      />

      <PanelCard title="Fail2ban Active Jails & Banned IPs" className="space-y-4">
        <div className="space-y-3">
          {serverJails.map((jail) => (
            <div
              key={jail.id}
              className="border-b border-slate-100 dark:border-slate-800 pb-3 last:border-0 last:pb-0"
            >
              <div className="flex items-center justify-between text-xs">
                <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                  [{jail.jail}] · MaxRetry {jail.maxRetry} · Ban {jail.banTimeMinutes}m
                </span>
                <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  {jail.failedAttempts24h} failed attempts (24h)
                </span>
              </div>
              <div className="mt-2 flex flex-wrap gap-2">
                {jail.bannedIps.length === 0 ? (
                  <span className="text-xs text-slate-400">No IPs currently banned.</span>
                ) : (
                  jail.bannedIps.map((ip) => (
                    <button
                      key={ip}
                      type="button"
                      onClick={() => onUnbanIp(jail.id, ip)}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                    >
                      {ip}
                      <span className="text-[#EA4C18] dark:text-[#FF6D3B] font-sans font-medium">
                        Unban
                      </span>
                    </button>
                  ))
                )}
              </div>
            </div>
          ))}
        </div>
      </PanelCard>

      <ConfirmDangerModal
        open={Boolean(lockoutConfirm)}
        title="High-Risk Firewall Rule Warning"
        targetName={`${action} ${port}/${protocol}`}
        serverName={serverName}
        impactDescription={lockoutConfirm?.warning ?? ''}
        confirmLabel="Apply Anyway"
        onCancel={() => setLockoutConfirm(null)}
        onConfirm={async () => {
          await onAddFirewallRule({
            serverId,
            port,
            protocol,
            action,
            sourceIp,
            comment,
            allowLockoutRisk: true,
          });
          setLockoutConfirm(null);
          setComment('');
        }}
      />

      <ConfirmDangerModal
        open={toggleFwConfirm}
        title={firewallEnabled ? 'Disable UFW Firewall' : 'Enable UFW Firewall'}
        targetName="ufw.service"
        serverName={serverName}
        impactDescription={
          firewallEnabled
            ? 'Disabling the host firewall exposes all listening network sockets directly to public ingress.'
            : 'Enabling UFW enforces default-deny incoming rules while preserving protected SSH port 22 rules.'
        }
        confirmLabel={firewallEnabled ? 'Disable Firewall' : 'Enable Firewall'}
        onCancel={() => setToggleFwConfirm(false)}
        onConfirm={async () => {
          await onToggleFirewall();
          setToggleFwConfirm(false);
        }}
      />
    </div>
  );
}
