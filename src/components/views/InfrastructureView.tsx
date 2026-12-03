import { useState, type FormEvent } from 'react';
import type {
  AlertEvent,
  MetricSample,
  ServerNode,
  SystemService,
  TimeRange,
} from '../../types/nexus';
import { formatUptime } from '../../utils/nexusRules';
import { AiDiagnosticsPanel } from '../AiDiagnosticsPanel';
import { ConfirmDangerModal } from '../ConfirmDangerModal';
import { FaIcon } from '../FaIcon';
import { TelemetryChart } from '../TelemetryChart';
import {
  ActionButton,
  CopyableSnippet,
  DataTable,
  IconActionButton,
  PageHeader,
  PanelCard,
  SegmentedTabs,
  SelectInput,
  StatusBadge,
  TextInput,
  type DataTableColumn,
} from '../ui';

interface InfrastructureViewProps {
  mode: 'servers' | 'server-groups' | 'monitoring' | 'notifications';
  servers: ServerNode[];
  selectedServer: ServerNode;
  telemetrySeries: MetricSample[];
  range: TimeRange;
  onRangeChange: (r: TimeRange) => void;
  services: SystemService[];
  alerts: AlertEvent[];
  onSelectServer: (id: string) => void;
  onAddServer: (payload: {
    name: string;
    hostname: string;
    ipAddress: string;
    os: string;
    region: string;
    group: string;
    tags: string;
  }) => Promise<ServerNode | null>;
  onEnrollServer: (id: string) => Promise<void>;
  onHealthCheck: (id: string) => Promise<void>;
  onToggleConnection: (id: string) => Promise<void>;
  onRemoveServer: (id: string) => Promise<void>;
  onAckAlert: (id: string) => Promise<void>;
}

export function InfrastructureView({
  mode,
  servers,
  selectedServer,
  telemetrySeries,
  range,
  onRangeChange,
  services,
  alerts,
  onSelectServer,
  onAddServer,
  onEnrollServer,
  onHealthCheck,
  onToggleConnection,
  onRemoveServer,
  onAckAlert,
}: InfrastructureViewProps) {
  const [showAddForm, setShowAddForm] = useState(false);
  const [name, setName] = useState('');
  const [hostname, setHostname] = useState('');
  const [ipAddress, setIpAddress] = useState('');
  const [osName, setOsName] = useState('Ubuntu 24.04.1 LTS');
  const [region, setRegion] = useState('Frankfurt (eu-central-1)');
  const [group, setGroup] = useState('Production Edge');
  const [tags] = useState('nginx, docker');
  const [formError, setFormError] = useState<string | null>(null);
  const [newlyAdded, setNewlyAdded] = useState<ServerNode | null>(null);
  const [dangerTarget, setDangerTarget] = useState<ServerNode | null>(null);
  const [groupFilter, setGroupFilter] = useState<string>('all');

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);
    if (!name.trim() || !hostname.trim() || !ipAddress.trim()) {
      setFormError('Server name, hostname, and IP address are required.');
      return;
    }
    const created = await onAddServer({
      name,
      hostname,
      ipAddress,
      os: osName,
      region,
      group,
      tags,
    });
    if (!created) {
      setFormError('Invalid IP address or server configuration.');
      return;
    }
    setNewlyAdded(created);
    setName('');
    setHostname('');
    setIpAddress('');
    setShowAddForm(false);
  };

  if (mode === 'notifications') {
    return (
      <div className="space-y-5">
        <PageHeader
          title="Notifications & Alert Queue"
          description="Threshold alerts across CPU, memory, disk, service uptime, and SSL expiration."
        />

        <PanelCard noPadding className="divide-y divide-slate-200 dark:divide-slate-800">
          {alerts.map((al) => (
            <div
              key={al.id}
              className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
            >
              <div>
                <div className="flex items-center gap-2 text-sm font-semibold">
                  <FaIcon
                    icon="triangle-exclamation"
                    className={`w-4 h-4 ${
                      al.severity === 'critical'
                        ? 'text-red-600 dark:text-red-400'
                        : 'text-amber-600 dark:text-amber-400'
                    }`}
                  />
                  <span className="text-slate-900 dark:text-slate-100">{al.title}</span>
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">{al.detail}</p>
                <div className="text-xs text-slate-500 mt-1 font-mono">
                  {al.serverName} · {al.category} · {new Date(al.createdAt).toLocaleString()}
                </div>
              </div>
              <div className="shrink-0">
                {al.acknowledged ? (
                  <StatusBadge tone="success" icon="circle-check" label="Acknowledged" />
                ) : (
                  <ActionButton
                    variant="secondary"
                    size="xs"
                    onClick={() => onAckAlert(al.id)}
                  >
                    Acknowledge
                  </ActionButton>
                )}
              </div>
            </div>
          ))}
        </PanelCard>
      </div>
    );
  }

  if (mode === 'monitoring') {
    return (
      <div className="space-y-6">
        <PageHeader
          title="VPS Hardware & Resource Monitor"
          description={`${selectedServer.publicIp} · ${selectedServer.cpuModel} · ${selectedServer.cpuCores} Cores · Load ${selectedServer.loadAverage.join(' / ')}`}
        />

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <TelemetryChart
            title="CPU & Load Average"
            subtitle="Processor utilization and 1m system load"
            samples={telemetrySeries}
            series={[
              { key: 'cpu', label: 'CPU', color: '#EA4C18', unit: '%' },
              { key: 'load', label: 'Load (1m)', color: '#F59E0B', unit: '' },
            ]}
            range={range}
            onRangeChange={onRangeChange}
          />
          <TelemetryChart
            title="Memory & Disk I/O"
            subtitle={`Total RAM ${selectedServer.ramTotalGb} GB · Swap ${selectedServer.swapTotalGb} GB`}
            samples={telemetrySeries}
            series={[
              { key: 'ram', label: 'RAM', color: '#0284c7', unit: '%' },
              { key: 'diskIo', label: 'Disk I/O', color: '#7c3aed', unit: ' MB/s' },
            ]}
            range={range}
            onRangeChange={onRangeChange}
          />
        </div>

        <TelemetryChart
          title="Network Interface Throughput"
          subtitle={selectedServer.interfaces.map((i) => `${i.name} (${i.ipv4})`).join(' · ')}
          samples={telemetrySeries}
          series={[
            { key: 'netIn', label: 'Ingress', color: '#16a34a', unit: ' Mbps' },
            { key: 'netOut', label: 'Egress', color: '#2563eb', unit: ' Mbps' },
          ]}
          range={range}
          onRangeChange={onRangeChange}
          height={200}
        />

        <AiDiagnosticsPanel
          serverId={selectedServer.id}
          serverName={selectedServer.name}
          focus="infrastructure_root_cause"
          presetPrompts={[
            'Diagnose current CPU, memory, and load pressure on this server',
            'Analyze disk I/O and recommend PHP-FPM / Nginx tuning',
            'Review running services and alert risks for scaling readiness',
          ]}
        />
      </div>
    );
  }

  const groups = Array.from(new Set(servers.map((s) => s.group)));
  const displayedServers =
    groupFilter === 'all' ? servers : servers.filter((s) => s.group === groupFilter);

  const serverColumns: DataTableColumn<ServerNode>[] = [
    {
      key: 'server',
      header: 'Server',
      render: (srv) => (
        <button
          type="button"
          onClick={() => onSelectServer(srv.id)}
          className="text-left cursor-pointer group"
        >
          <div className="font-semibold text-stone-900 dark:text-[#F3F1EE] group-hover:text-[#EA4C18] dark:group-hover:text-[#FF6D3B]">
            {srv.name}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {srv.group} · {srv.tags.join(' · ')}
          </div>
        </button>
      ),
    },
    {
      key: 'ip',
      header: 'IP & Region',
      render: (srv) => (
        <>
          <div className="font-mono tabular-nums text-xs text-slate-800 dark:text-slate-200">
            {srv.publicIp}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">{srv.region}</div>
        </>
      ),
    },
    {
      key: 'os',
      header: 'OS / Arch',
      cellClassName: 'text-xs text-slate-600 dark:text-slate-300',
      render: (srv) => (
        <>
          <div>{srv.os}</div>
          <div className="font-mono text-slate-400">
            {srv.architecture} · {srv.kernelVersion}
          </div>
        </>
      ),
    },
    {
      key: 'cpu',
      header: 'CPU',
      align: 'right',
      cellClassName: 'font-mono tabular-nums text-xs font-medium text-slate-800 dark:text-slate-200',
      render: (srv) => `${srv.cpuUsage.toFixed(1)}%`,
    },
    {
      key: 'ram',
      header: 'RAM',
      align: 'right',
      cellClassName: 'font-mono tabular-nums text-xs font-medium text-slate-800 dark:text-slate-200',
      render: (srv) =>
        `${srv.ramTotalGb > 0 ? Math.round((srv.ramUsedGb / srv.ramTotalGb) * 100) : 0}%`,
    },
    {
      key: 'disk',
      header: 'Disk',
      align: 'right',
      cellClassName: 'font-mono tabular-nums text-xs font-medium text-slate-800 dark:text-slate-200',
      render: (srv) =>
        `${srv.diskTotalGb > 0 ? Math.round((srv.diskUsedGb / srv.diskTotalGb) * 100) : 0}%`,
    },
    {
      key: 'status',
      header: 'Status',
      render: (srv) => (
        <StatusBadge
          tone={
            srv.status === 'online'
              ? 'success'
              : srv.status === 'warning' || srv.status === 'enrolling'
                ? 'warning'
                : 'danger'
          }
          icon={
            srv.status === 'online'
              ? 'circle-check'
              : srv.status === 'offline'
                ? 'circle-xmark'
                : 'triangle-exclamation'
          }
          label={srv.status === 'enrolling' ? 'Pending Enrollment' : srv.status}
        />
      ),
    },
    {
      key: 'actions',
      header: 'Actions',
      align: 'right',
      render: (srv) => (
        <div className="inline-flex items-center gap-1.5">
          {srv.agentStatus === 'pending' && (
            <ActionButton
              variant="primary"
              size="xs"
              onClick={() => onEnrollServer(srv.id)}
            >
              Enroll
            </ActionButton>
          )}
          <IconActionButton
            icon="heart-pulse"
            label={`Health check ${srv.name}`}
            title="Run health probe"
            onClick={() => onHealthCheck(srv.id)}
          />
          <IconActionButton
            icon="power-off"
            label={
              srv.agentStatus === 'connected'
                ? `Disconnect ${srv.name}`
                : `Connect ${srv.name}`
            }
            title={
              srv.agentStatus === 'connected' ? 'Disconnect agent' : 'Reconnect agent'
            }
            onClick={() => onToggleConnection(srv.id)}
          />
          {servers.length > 1 && (
            <IconActionButton
              icon="trash"
              tone="danger"
              label={`Remove ${srv.name}`}
              title="Remove server"
              onClick={() => setDangerTarget(srv)}
            />
          )}
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        title={mode === 'server-groups' ? 'Server Groups & Topology' : 'Managed VPS Nodes'}
        description="Register Linux nodes, verify mTLS agent enrollment, and inspect hardware health."
        actions={
          <ActionButton
            variant="primary"
            size="md"
            icon="plus"
            onClick={() => setShowAddForm((prev) => !prev)}
          >
            Add Server
          </ActionButton>
        }
      />

      {mode === 'server-groups' && (
        <SegmentedTabs
          ariaLabel="Filter by server group"
          value={groupFilter}
          onChange={setGroupFilter}
          options={[
            { value: 'all', label: `All Groups (${servers.length})` },
            ...groups.map((g) => ({ value: g, label: g })),
          ]}
        />
      )}

      {showAddForm && (
        <PanelCard
          title="Register New Linux Server"
          headerAction={
            <ActionButton variant="ghost" size="xs" onClick={() => setShowAddForm(false)}>
              Close
            </ActionButton>
          }
        >
          <form onSubmit={handleCreate} className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
              <TextInput
                id="srv-name"
                label="Server Label"
                required
                placeholder="edge-tokyo-05"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
              <TextInput
                id="srv-hostname"
                label="FQDN Hostname"
                required
                mono
                placeholder="edge-05.nexus.internal"
                value={hostname}
                onChange={(e) => setHostname(e.target.value)}
              />
              <TextInput
                id="srv-ip"
                label="Public IPv4 Address"
                required
                mono
                placeholder="203.0.113.45"
                value={ipAddress}
                onChange={(e) => setIpAddress(e.target.value)}
              />
              <SelectInput
                id="srv-os"
                label="Operating System"
                value={osName}
                onChange={(e) => setOsName(e.target.value)}
                options={[
                  { value: 'Ubuntu 24.04.1 LTS', label: 'Ubuntu 24.04.1 LTS' },
                  { value: 'Debian 12.7 Bookworm', label: 'Debian 12.7 Bookworm' },
                  { value: 'Rocky Linux 9.4', label: 'Rocky Linux 9.4' },
                  { value: 'AlmaLinux 9.4', label: 'AlmaLinux 9.4' },
                ]}
              />
              <TextInput
                id="srv-region"
                label="Region"
                value={region}
                onChange={(e) => setRegion(e.target.value)}
              />
              <TextInput
                id="srv-group"
                label="Server Group"
                value={group}
                onChange={(e) => setGroup(e.target.value)}
              />
            </div>
            {formError && <p className="text-xs text-red-600 dark:text-red-400">{formError}</p>}
            <div className="flex justify-end gap-2">
              <ActionButton type="submit" variant="primary" size="md">
                Generate Enrollment Token
              </ActionButton>
            </div>
          </form>
        </PanelCard>
      )}

      {newlyAdded && newlyAdded.enrollmentToken && (
        <div className="rounded-2xl border border-[#EA4C18]/30 bg-[#EA4C18]/[0.08] p-5 space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-[#C6370B] dark:text-[#FF956B]">
                Agent Enrollment Ready for {newlyAdded.name}
              </h3>
              <p className="text-xs text-stone-700 dark:text-[#E2DFDA] mt-1">
                Run this signed one-time enrollment command on your VPS, then verify handshake:
              </p>
            </div>
            <ActionButton
              variant="primary"
              size="sm"
              onClick={async () => {
                await onEnrollServer(newlyAdded.id);
                setNewlyAdded(null);
              }}
            >
              Verify Agent Handshake
            </ActionButton>
          </div>
          <CopyableSnippet
            code={`curl -fsSL https://get.nexuspanel.io/agent.sh | sudo bash -s -- --token ${newlyAdded.enrollmentToken} --mtls`}
          />
        </div>
      )}

      <DataTable
        columns={serverColumns}
        data={displayedServers}
        keyExtractor={(srv) => srv.id}
        rowClassName={(srv) =>
          srv.id === selectedServer.id ? 'bg-[#EA4C18]/[0.06] dark:bg-[#EA4C18]/[0.09]' : ''
        }
        emptyMessage="No servers match this group filter."
      />

      {/* Selected Server Detail Section */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <PanelCard title={`System Specification · ${selectedServer.name}`}>
          <dl className="grid grid-cols-2 gap-y-2.5 gap-x-4 text-xs">
            <dt className="text-slate-500 dark:text-slate-400">Hostname</dt>
            <dd className="font-mono text-slate-900 dark:text-slate-100 truncate">
              {selectedServer.hostname}
            </dd>
            <dt className="text-slate-500 dark:text-slate-400">CPU Model</dt>
            <dd className="text-slate-900 dark:text-slate-100">{selectedServer.cpuModel}</dd>
            <dt className="text-slate-500 dark:text-slate-400">Agent Version</dt>
            <dd className="font-mono text-slate-900 dark:text-slate-100">
              v{selectedServer.agentVersion} ({selectedServer.agentStatus})
            </dd>
            <dt className="text-slate-500 dark:text-slate-400">Processes</dt>
            <dd className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {selectedServer.processCount}
            </dd>
            <dt className="text-slate-500 dark:text-slate-400">Uptime</dt>
            <dd className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {formatUptime(selectedServer.uptimeSeconds)}
            </dd>
            <dt className="text-slate-500 dark:text-slate-400">Active Services</dt>
            <dd className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {
                services.filter(
                  (s) => s.serverId === selectedServer.id && s.status === 'active',
                ).length
              }{' '}
              running
            </dd>
          </dl>
        </PanelCard>

        <PanelCard title="Disk Partitions & Network Interfaces">
          <div className="space-y-2.5 text-xs">
            {selectedServer.partitions.map((p) => (
              <div
                key={p.mountPoint}
                className="flex items-center justify-between border-b border-slate-100 dark:border-slate-800 pb-2"
              >
                <div>
                  <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                    {p.mountPoint}
                  </span>
                  <span className="text-slate-400 ml-2">{p.filesystem}</span>
                </div>
                <span className="font-mono tabular-nums text-slate-600 dark:text-slate-300">
                  {p.usedGb} / {p.totalGb} GB · R {p.ioReadMbps} / W {p.ioWriteMbps} MB/s
                </span>
              </div>
            ))}
            {selectedServer.interfaces.map((iface) => (
              <div key={iface.name} className="flex items-center justify-between pt-1">
                <div>
                  <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                    {iface.name}
                  </span>
                  <span className="font-mono text-slate-400 ml-2">{iface.ipv4}</span>
                </div>
                <span className="font-mono tabular-nums text-slate-600 dark:text-slate-300">
                  Rx {iface.rxMbps} / Tx {iface.txMbps} Mbps
                </span>
              </div>
            ))}
          </div>
        </PanelCard>
      </div>

      <ConfirmDangerModal
        open={Boolean(dangerTarget)}
        title="Remove Server from Control Plane"
        targetName={dangerTarget?.name ?? ''}
        serverName={dangerTarget?.ipAddress}
        impactDescription="Removing this server revokes its mTLS agent certificate and deletes associated telemetry routing. Running workloads on the VPS itself will remain untouched."
        confirmWord={dangerTarget?.name}
        confirmLabel="Remove Server"
        onCancel={() => setDangerTarget(null)}
        onConfirm={async () => {
          if (!dangerTarget) return;
          await onRemoveServer(dangerTarget.id);
          setDangerTarget(null);
        }}
      />
    </div>
  );
}
