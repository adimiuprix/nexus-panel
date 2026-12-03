import { useState, type FormEvent } from 'react';
import type {
  AlertRuleThresholds,
  ApiToken,
  AuditLogEntry,
  ServerNode,
  UserAccount,
  UserRole,
} from '../../types/nexus';
import { filterAuditLogs } from '../../utils/nexusRules';
import {
  ActionButton,
  BannerAlert,
  DataTable,
  PageHeader,
  PanelCard,
  SearchInput,
  SelectInput,
  TextInput,
  type DataTableColumn,
} from '../ui';

interface SettingsViewProps {
  mode: 'settings' | 'audit-logs';
  currentUser: UserAccount;
  users: UserAccount[];
  apiTokens: ApiToken[];
  auditLogs: AuditLogEntry[];
  servers: ServerNode[];
  thresholds: AlertRuleThresholds;
  onToggle2FA: (enabled: boolean) => Promise<void>;
  onSaveThresholds: (next: AlertRuleThresholds) => Promise<void>;
  onCreateToken: (name: string, role: UserRole) => Promise<{ plaintextOnce?: string }>;
  onRevokeToken: (id: string) => Promise<void>;
}

export function SettingsView({
  mode,
  currentUser,
  users,
  apiTokens,
  auditLogs,
  servers,
  thresholds,
  onToggle2FA,
  onSaveThresholds,
  onCreateToken,
  onRevokeToken,
}: SettingsViewProps) {
  const [search, setSearch] = useState('');
  const [serverFilter, setServerFilter] = useState('all');
  const [sevFilter, setSevFilter] = useState<'all' | 'info' | 'warning' | 'high-risk'>('all');

  const [tokenName, setTokenName] = useState('');
  const [tokenRole, setTokenRole] = useState<UserRole>('Operator');
  const [issuedSecret, setIssuedSecret] = useState<string | null>(null);
  const [localThresholds, setLocalThresholds] = useState<AlertRuleThresholds>(thresholds);
  const [savedNotice, setSavedNotice] = useState(false);

  if (mode === 'audit-logs') {
    const filtered = filterAuditLogs(auditLogs, search, serverFilter, sevFilter);

    const auditColumns: DataTableColumn<AuditLogEntry>[] = [
      {
        key: 'time',
        header: 'Timestamp',
        cellClassName: 'py-2.5 font-mono tabular-nums text-xs text-slate-500 whitespace-nowrap',
        render: (entry) => new Date(entry.createdAt).toLocaleString(),
      },
      {
        key: 'actor',
        header: 'Actor',
        cellClassName: 'py-2.5 font-mono text-xs text-slate-700 dark:text-slate-300',
        render: (entry) => entry.userEmail,
      },
      {
        key: 'server',
        header: 'Server',
        cellClassName: 'py-2.5 font-mono text-xs text-slate-700 dark:text-slate-300',
        render: (entry) => entry.serverName,
      },
      {
        key: 'action',
        header: 'Action & Resource',
        cellClassName: 'py-2.5 text-xs',
        render: (entry) => (
          <>
            <span
              className={`font-mono font-semibold ${
                entry.severity === 'high-risk'
                  ? 'text-red-600 dark:text-red-400'
                  : entry.severity === 'warning'
                    ? 'text-amber-700 dark:text-amber-400'
                    : 'text-slate-900 dark:text-slate-100'
              }`}
            >
              {entry.action}
            </span>
            <div className="font-mono text-slate-500">{entry.resource}</div>
          </>
        ),
      },
      {
        key: 'details',
        header: 'Details',
        cellClassName: 'py-2.5 text-xs text-slate-600 dark:text-slate-300',
        render: (entry) => entry.details,
      },
    ];

    return (
      <div className="space-y-6">
        <PageHeader
          title="Administrative Audit Logs"
          description="Immutable chronological record of all authentication, configuration, firewall, and deployment actions."
        />

        <div className="flex flex-wrap items-center gap-3">
          <SearchInput
            value={search}
            onChange={setSearch}
            placeholder="Search action, resource, or user..."
            ariaLabel="Search audit logs"
          />
          <SelectInput
            id="audit-server-filter"
            aria-label="Filter by server"
            value={serverFilter}
            onChange={(e) => setServerFilter(e.target.value)}
            className="!w-auto"
            options={[
              { value: 'all', label: 'All Servers' },
              ...servers.map((s) => ({ value: s.id, label: s.name })),
            ]}
          />
          <SelectInput
            id="audit-severity-filter"
            aria-label="Filter by severity"
            value={sevFilter}
            onChange={(e) =>
              setSevFilter(e.target.value as 'all' | 'info' | 'warning' | 'high-risk')
            }
            className="!w-auto"
            options={[
              { value: 'all', label: 'All Severities' },
              { value: 'info', label: 'Info' },
              { value: 'warning', label: 'Warning' },
              { value: 'high-risk', label: 'High Risk' },
            ]}
          />
        </div>

        <DataTable
          columns={auditColumns}
          data={filtered}
          keyExtractor={(entry) => entry.id}
          emptyMessage="No audit log entries match your filter."
        />
      </div>
    );
  }

  const handleIssueToken = async (e: FormEvent) => {
    e.preventDefault();
    if (!tokenName.trim()) return;
    const res = await onCreateToken(tokenName, tokenRole);
    if (res.plaintextOnce) {
      setIssuedSecret(res.plaintextOnce);
      setTokenName('');
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Control Plane Settings & Access Control"
        description="Manage RBAC roles, Two-Factor Authentication, API tokens, and alert notification thresholds."
      />

      {/* Account 2FA & RBAC */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <PanelCard
          title="Session & Two-Factor Authentication"
          subtitle={`Signed in as ${currentUser.email} (${currentUser.role})`}
          headerAction={
            <ActionButton
              variant={currentUser.twoFactorEnabled ? 'success' : 'secondary'}
              size="xs"
              onClick={() => onToggle2FA(!currentUser.twoFactorEnabled)}
            >
              2FA: {currentUser.twoFactorEnabled ? 'Enabled' : 'Disabled'}
            </ActionButton>
          }
          className="space-y-4"
        >
          <div className="divide-y divide-slate-100 dark:divide-slate-800 pt-2">
            {users.map((u) => (
              <div key={u.id} className="py-2.5 flex items-center justify-between text-xs">
                <div>
                  <div className="font-semibold text-slate-900 dark:text-slate-100">{u.name}</div>
                  <div className="font-mono text-slate-500">{u.email}</div>
                </div>
                <div className="text-right">
                  <div className="font-medium text-slate-700 dark:text-slate-300">{u.role}</div>
                  <div className="text-slate-400">
                    {u.twoFactorEnabled ? '2FA Active' : 'Password Only'}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </PanelCard>

        <PanelCard title="Monitoring Alert Thresholds" className="space-y-4">
          <div className="grid grid-cols-2 gap-3 text-xs">
            <TextInput
              id="th-cpu"
              label="CPU Alert (%)"
              type="number"
              mono
              value={localThresholds.cpuPercent}
              onChange={(e) =>
                setLocalThresholds({ ...localThresholds, cpuPercent: Number(e.target.value) })
              }
            />
            <TextInput
              id="th-ram"
              label="RAM Alert (%)"
              type="number"
              mono
              value={localThresholds.ramPercent}
              onChange={(e) =>
                setLocalThresholds({ ...localThresholds, ramPercent: Number(e.target.value) })
              }
            />
            <TextInput
              id="th-disk"
              label="Disk Alert (%)"
              type="number"
              mono
              value={localThresholds.diskPercent}
              onChange={(e) =>
                setLocalThresholds({ ...localThresholds, diskPercent: Number(e.target.value) })
              }
            />
            <TextInput
              id="th-ssl"
              label="SSL Warning (Days)"
              type="number"
              mono
              value={localThresholds.sslExpiryDays}
              onChange={(e) =>
                setLocalThresholds({
                  ...localThresholds,
                  sslExpiryDays: Number(e.target.value),
                })
              }
            />
          </div>

          <div className="flex items-center justify-between pt-2">
            {savedNotice ? (
              <span className="text-xs text-emerald-700 dark:text-emerald-400">
                Thresholds saved.
              </span>
            ) : (
              <span className="text-xs text-slate-500">Channels: In-App · Email · Telegram</span>
            )}
            <ActionButton
              variant="primary"
              size="sm"
              onClick={async () => {
                await onSaveThresholds(localThresholds);
                setSavedNotice(true);
                setTimeout(() => setSavedNotice(false), 3000);
              }}
            >
              Save Thresholds
            </ActionButton>
          </div>
        </PanelCard>
      </div>

      {/* API Tokens */}
      <PanelCard title="API Tokens" className="space-y-4">
        <form onSubmit={handleIssueToken} className="flex flex-col sm:flex-row gap-3">
          <TextInput
            id="api-token-name"
            aria-label="Token label"
            required
            placeholder="Token label (e.g. Terraform Provisioner)"
            value={tokenName}
            onChange={(e) => setTokenName(e.target.value)}
            className="flex-1"
          />
          <SelectInput
            id="api-token-role"
            aria-label="Token role"
            value={tokenRole}
            onChange={(e) => setTokenRole(e.target.value as UserRole)}
            className="!w-auto"
            options={[
              { value: 'Operator', label: 'Operator' },
              { value: 'Administrator', label: 'Administrator' },
              { value: 'Read Only', label: 'Read Only' },
            ]}
          />
          <ActionButton type="submit" variant="primary" size="sm">
            Issue Token
          </ActionButton>
        </form>

        {issuedSecret && (
          <BannerAlert tone="info">
            Copy your new API token now (shown once):{' '}
            <code className="font-mono font-semibold text-[#C6370B] dark:text-[#FF956B]">
              {issuedSecret}
            </code>
          </BannerAlert>
        )}

        <div className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
          {apiTokens.map((tok) => (
            <div key={tok.id} className="py-2.5 flex items-center justify-between gap-2">
              <div>
                <div className="font-semibold text-slate-900 dark:text-slate-100">{tok.name}</div>
                <div className="font-mono text-slate-500">
                  {tok.prefix}... · {tok.role} · Expires {tok.expiresAt}
                </div>
              </div>
              <ActionButton
                variant="danger-outline"
                size="xs"
                onClick={() => onRevokeToken(tok.id)}
              >
                Revoke
              </ActionButton>
            </div>
          ))}
        </div>
      </PanelCard>
    </div>
  );
}
