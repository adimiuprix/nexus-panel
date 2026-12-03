import { useMemo, useState } from 'react';
import type {
  AlertEvent,
  AuditLogEntry,
  BackupArchive,
  DatabaseInstance,
  DeploymentRecord,
  MetricSample,
  NavSectionId,
  ServerNode,
  SystemService,
  TimeRange,
  Website,
} from '../../types/nexus';
import { formatUptime } from '../../utils/nexusRules';
import { FaIcon } from '../FaIcon';
import { TelemetryChart } from '../TelemetryChart';
import {
  ActionButton,
  DataTable,
  IconActionButton,
  PageHeader,
  PanelCard,
  SearchInput,
  SelectInput,
  StatCard,
  StatusBadge,
  type DataTableColumn,
} from '../ui';

interface DashboardViewProps {
  server: ServerNode;
  websites: Website[];
  databases: DatabaseInstance[];
  telemetrySeries: MetricSample[];
  range: TimeRange;
  onRangeChange: (r: TimeRange) => void;
  services: SystemService[];
  deployments: DeploymentRecord[];
  alerts: AlertEvent[];
  backups: BackupArchive[];
  auditLogs: AuditLogEntry[];
  onNavigate: (id: NavSectionId) => void;
  onServiceAction: (name: string, action: 'start' | 'stop' | 'restart' | 'reload') => void;
}

export function DashboardView({
  server,
  websites,
  databases,
  telemetrySeries,
  range,
  onRangeChange,
  services,
  deployments,
  alerts,
  backups,
  auditLogs,
  onNavigate,
  onServiceAction,
}: DashboardViewProps) {
  const [activitySearch, setActivitySearch] = useState('');
  const [activitySeverity, setActivitySeverity] = useState<'all' | 'info' | 'warning' | 'high-risk'>('all');

  const activeSitesCount = websites.filter((w) => w.status === 'active').length;
  const sslSitesCount = websites.filter((w) => w.sslEnabled).length;

  const ramPct =
    server.ramTotalGb > 0
      ? ((server.ramUsedGb / server.ramTotalGb) * 100).toFixed(1)
      : '0.0';
  const diskPct =
    server.diskTotalGb > 0
      ? ((server.diskUsedGb / server.diskTotalGb) * 100).toFixed(1)
      : '0.0';

  const nodeServices = services.filter((s) => s.serverId === server.id);
  const displayServices = nodeServices.length > 0 ? nodeServices : services.slice(0, 6);

  const ramSparkline = useMemo(
    () => telemetrySeries.slice(-14).map((pt) => pt.ram),
    [telemetrySeries],
  );

  const filteredLogs = useMemo(() => {
    const q = activitySearch.trim().toLowerCase();
    return auditLogs
      .filter((entry) => {
        if (activitySeverity !== 'all' && entry.severity !== activitySeverity) return false;
        if (!q) return true;
        return (
          entry.action.toLowerCase().includes(q) ||
          entry.resource.toLowerCase().includes(q) ||
          entry.userEmail.toLowerCase().includes(q) ||
          entry.details.toLowerCase().includes(q)
        );
      })
      .slice(0, 8);
  }, [auditLogs, activitySearch, activitySeverity]);

  const activityColumns: DataTableColumn<AuditLogEntry>[] = [
    {
      key: 'action',
      header: 'Activity',
      render: (entry) => (
        <div className="min-w-0">
          <div className="font-mono text-xs font-semibold text-stone-900 dark:text-[#F3F1EE] truncate">
            {entry.action}
          </div>
          <div className="font-mono text-[11px] text-stone-500 dark:text-[#8E8D8A] truncate">
            {entry.resource}
          </div>
        </div>
      ),
    },
    {
      key: 'actor',
      header: 'Operator',
      cellClassName: 'font-mono text-xs text-stone-500 dark:text-[#8E8D8A] whitespace-nowrap',
      render: (entry) => entry.userEmail,
    },
    {
      key: 'details',
      header: 'Details',
      cellClassName: 'text-xs text-stone-600 dark:text-[#B8B6B2] max-w-md truncate',
      render: (entry) => entry.details,
    },
    {
      key: 'severity',
      header: 'Severity',
      render: (entry) => (
        <StatusBadge
          tone={
            entry.severity === 'high-risk'
              ? 'danger'
              : entry.severity === 'warning'
                ? 'warning'
                : 'teal'
          }
          label={entry.severity}
        />
      ),
    },
    {
      key: 'time',
      header: 'Time',
      align: 'right',
      cellClassName: 'font-mono tabular-nums text-xs text-stone-500 dark:text-[#8E8D8A] whitespace-nowrap',
      render: (entry) =>
        new Date(entry.createdAt).toLocaleTimeString([], {
          hour: '2-digit',
          minute: '2-digit',
        }),
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        size="lg"
        title="VPS Web Hosting Overview"
        description={
          <>
            Host:{' '}
            <span className="font-mono font-medium text-stone-800 dark:text-[#F3F1EE]">
              {server.publicIp}
            </span>
            {' · '}
            {server.os}
            {' · '}
            Load {server.loadAverage.join(' / ')}
            {' · '}
            Uptime {formatUptime(server.uptimeSeconds)}
          </>
        }
        actions={
          <>
            <ActionButton
              variant="secondary"
              size="sm"
              pill
              icon="folder-open"
              onClick={() => onNavigate('files')}
            >
              File Manager
            </ActionButton>
            <ActionButton
              variant="primary"
              size="sm"
              pill
              icon="plus"
              onClick={() => onNavigate('websites')}
            >
              Add Website
            </ActionButton>
          </>
        }
      />

      {/* Row 1: 3 Single-VPS Hero Stat Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <StatCard
          variant="accent"
          label="Hosted Websites"
          subtitle="Active domains & virtual hosts"
          icon="globe"
          value={`${activeSitesCount} / ${websites.length}`}
          trend={{ label: `${sslSitesCount} SSL Active`, positive: true }}
          subtext={`${databases.length} databases · ${backups.length} backups on this VPS`}
          footerLabel="Manage websites & domains"
          onFooterClick={() => onNavigate('websites')}
        />

        <StatCard
          label="CPU & Load Average"
          subtitle={`${server.cpuCores} vCPU · ${server.cpuModel}`}
          icon="microchip"
          iconClassName="text-[#EA4C18]"
          value={`${server.cpuUsage.toFixed(1)}%`}
          trend={{
            label: `Load ${server.loadAverage[0]}`,
            positive: server.cpuUsage < 80,
          }}
          subtext={`Avg ${server.loadAverage.join(' / ')} · ${server.processCount} running procs`}
          footerLabel="Open VPS Monitor"
          onFooterClick={() => onNavigate('monitoring')}
        />

        <StatCard
          label="Memory & Storage"
          subtitle={`Swap ${server.swapUsedGb} / ${server.swapTotalGb} GB`}
          icon="memory"
          iconClassName="text-[#EA4C18]"
          value={`${ramPct}%`}
          sparkline={ramSparkline}
          subtext={`${server.ramUsedGb.toFixed(1)} / ${server.ramTotalGb} GB RAM · Disk ${diskPct}% (${server.diskUsedGb}/${server.diskTotalGb} GB)`}
          footerLabel="Manage services & daemons"
          onFooterClick={() => onNavigate('services')}
        />
      </div>

      {/* Row 2: Hosted Websites (2x2 Grid) + Telemetry Chart */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <PanelCard
          title="Hosted Websites"
          subtitle="Quick overview of domains, web stacks, and SSL status on this VPS"
          headerAction={
            <ActionButton
              variant="primary"
              size="xs"
              pill
              icon="plus"
              onClick={() => onNavigate('websites')}
            >
              Add Site
            </ActionButton>
          }
          className="xl:col-span-5 flex flex-col justify-between"
        >
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {websites.slice(0, 4).map((site) => (
              <button
                key={site.id}
                type="button"
                onClick={() => onNavigate('websites')}
                className="text-left p-3.5 rounded-xl border border-stone-200 dark:border-white/[0.08] bg-stone-50/70 dark:bg-[#1A1A1D] hover:border-[#EA4C18]/60 transition-colors cursor-pointer"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-stone-900 dark:text-[#F3F1EE] truncate">
                    {site.domain}
                  </span>
                  <StatusBadge
                    tone={site.status === 'active' ? 'success' : 'warning'}
                    label={site.status}
                  />
                </div>
                <div className="mt-1 text-[11px] text-stone-500 dark:text-[#8E8D8A] truncate">
                  {site.webServer} ·{' '}
                  {site.phpVersion.startsWith('None') ? 'Node.js Proxy' : `PHP ${site.phpVersion}`}
                </div>
                <div className="mt-3 flex items-center justify-between text-[11px] font-mono tabular-nums text-stone-700 dark:text-[#B8B6B2]">
                  <span className={site.sslEnabled ? 'text-emerald-600 dark:text-emerald-400' : ''}>
                    {site.sslEnabled ? `TLS ${site.sslExpiryDays}d` : 'HTTP Only'}
                  </span>
                  <span>{site.requestsPerMin} req/m</span>
                </div>
              </button>
            ))}
          </div>

          <div className="mt-4 pt-3.5 border-t border-stone-200 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-stone-500 dark:text-[#8E8D8A]">
              VPS Network Throughput
            </span>
            <span className="font-mono tabular-nums font-medium text-stone-900 dark:text-[#F3F1EE]">
              In {server.networkInMbps.toFixed(1)} Mbps · Out{' '}
              {server.networkOutMbps.toFixed(1)} Mbps
            </span>
          </div>
        </PanelCard>

        <div className="xl:col-span-7">
          <TelemetryChart
            title="CPU & Memory Telemetry"
            subtitle={`Real-time VPS resource utilization (${server.region})`}
            samples={telemetrySeries}
            series={[
              { key: 'cpu', label: 'CPU', color: '#EA4C18', unit: '%' },
              { key: 'ram', label: 'RAM', color: '#F59E0B', unit: '%' },
              { key: 'diskIo', label: 'Disk I/O', color: '#10B981', unit: ' MB/s' },
            ]}
            range={range}
            onRangeChange={onRangeChange}
            height={250}
            maxY={100}
          />
        </div>
      </div>

      {/* Row 3: Core Services & Deployments/Backups */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <PanelCard
          title="Service Status"
          subtitle="Core web & database daemons on this VPS"
          headerAction={
            <button
              type="button"
              onClick={() => onNavigate('services')}
              className="text-xs font-semibold text-[#EA4C18] dark:text-[#FF6D3B] hover:underline cursor-pointer"
            >
              All Services
            </button>
          }
        >
          <div className="divide-y divide-stone-100 dark:divide-white/[0.06]">
            {displayServices.slice(0, 5).map((svc) => (
              <div
                key={`${svc.serverId}-${svc.name}`}
                className="py-2.5 flex items-center justify-between gap-2"
              >
                <div className="min-w-0">
                  <div className="text-sm font-medium text-stone-800 dark:text-[#F3F1EE] truncate">
                    {svc.displayName}
                  </div>
                  <div className="text-xs font-mono text-stone-500 dark:text-[#8E8D8A] tabular-nums">
                    {svc.status === 'active' ? `Active · ${svc.memoryMb} MB` : 'Stopped'}
                  </div>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <StatusBadge
                    tone={svc.status === 'active' ? 'success' : 'neutral'}
                    icon={svc.status === 'active' ? 'circle-check' : 'circle-xmark'}
                    label={svc.status === 'active' ? 'Running' : 'Stopped'}
                  />
                  <IconActionButton
                    icon={svc.status === 'active' ? 'rotate-right' : 'play'}
                    label={svc.status === 'active' ? `Restart ${svc.name}` : `Start ${svc.name}`}
                    title={svc.status === 'active' ? 'Restart service' : 'Start service'}
                    onClick={() =>
                      onServiceAction(svc.name, svc.status === 'active' ? 'restart' : 'start')
                    }
                  />
                </div>
              </div>
            ))}
          </div>
        </PanelCard>

        <PanelCard
          title="Deployments & Backups"
          subtitle="Recent Git releases, system alerts, and verified VPS snapshots"
          headerAction={
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => onNavigate('deployments')}
                className="text-xs font-semibold text-[#EA4C18] dark:text-[#FF6D3B] hover:underline cursor-pointer"
              >
                Pipelines
              </button>
              <button
                type="button"
                onClick={() => onNavigate('backups')}
                className="text-xs font-semibold text-[#EA4C18] dark:text-[#FF6D3B] hover:underline cursor-pointer"
              >
                Backups ({backups.length})
              </button>
            </div>
          }
        >
          <div className="divide-y divide-stone-100 dark:divide-white/[0.06]">
            {deployments.slice(0, 3).map((dep) => (
              <div key={dep.id} className="py-2.5 flex items-center justify-between gap-2 text-xs">
                <div className="min-w-0">
                  <div className="font-semibold text-stone-900 dark:text-[#F3F1EE] truncate">
                    {dep.appName}
                  </div>
                  <div className="font-mono text-stone-500 dark:text-[#8E8D8A] truncate">
                    {dep.framework} · {dep.branch} ({dep.commitHash})
                  </div>
                </div>
                <StatusBadge
                  tone={dep.status === 'succeeded' ? 'success' : 'warning'}
                  label={`${dep.status} · ${dep.durationSec}s`}
                />
              </div>
            ))}

            {alerts.slice(0, 2).map((al) => (
              <div key={al.id} className="py-2.5 flex items-center justify-between gap-2 text-xs">
                <div className="min-w-0">
                  <div
                    className={`font-semibold inline-flex items-center gap-1.5 ${
                      al.severity === 'critical'
                        ? 'text-red-600 dark:text-red-400'
                        : 'text-amber-700 dark:text-amber-400'
                    }`}
                  >
                    <FaIcon icon="triangle-exclamation" className="w-3 h-3 shrink-0" />
                    <span className="truncate">{al.title}</span>
                  </div>
                  <div className="text-stone-500 dark:text-[#8E8D8A] truncate">
                    {al.category} · {al.detail}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => onNavigate('notifications')}
                  className="text-xs font-medium text-stone-600 dark:text-[#B8B6B2] hover:underline shrink-0 cursor-pointer"
                >
                  Inspect
                </button>
              </div>
            ))}

            {backups[0] && (
              <div className="pt-3 flex items-center justify-between text-xs">
                <span className="text-stone-500 dark:text-[#8E8D8A]">Latest Verified Backup</span>
                <span className="font-mono font-medium text-emerald-700 dark:text-emerald-400">
                  {backups[0].sizeGb} GB · Encrypted
                </span>
              </div>
            )}
          </div>
        </PanelCard>
      </div>

      {/* Row 4: Full-Width Recent Activities DataTable */}
      <DataTable
        title="Recent Activities"
        subtitle="Chronological web hosting and system operations on this VPS"
        headerAction={
          <div className="flex flex-wrap items-center gap-2">
            <SearchInput
              value={activitySearch}
              onChange={setActivitySearch}
              placeholder="Search activities..."
              ariaLabel="Search recent activities"
              className="!w-48 sm:!w-56"
            />
            <SelectInput
              id="dashboard-activity-severity"
              aria-label="Filter recent activities by severity"
              value={activitySeverity}
              onChange={(e) =>
                setActivitySeverity(e.target.value as 'all' | 'info' | 'warning' | 'high-risk')
              }
              className="!w-auto !py-2 !text-xs"
              options={[
                { value: 'all', label: 'All Severities' },
                { value: 'info', label: 'Info' },
                { value: 'warning', label: 'Warning' },
                { value: 'high-risk', label: 'High Risk' },
              ]}
            />
            <ActionButton
              variant="secondary"
              size="xs"
              onClick={() => onNavigate('audit-logs')}
            >
              Audit Trail
            </ActionButton>
          </div>
        }
        columns={activityColumns}
        data={filteredLogs}
        keyExtractor={(entry) => entry.id}
        emptyMessage="No recent activities match your search."
      />
    </div>
  );
}
