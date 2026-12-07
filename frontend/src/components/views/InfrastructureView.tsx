import type {
  AlertEvent,
  MetricSample,
  SystemService,
  TimeRange,
  VpsHost,
} from '../../types/nexus';
import { formatUptime } from '../../utils/nexusRules';
import { AiDiagnosticsPanel } from '../AiDiagnosticsPanel';
import { FaIcon } from '../FaIcon';
import { TelemetryChart } from '../TelemetryChart';
import {
  ActionButton,
  PageHeader,
  PanelCard,
  StatusBadge,
} from '../ui';

interface InfrastructureViewProps {
  mode: 'monitoring' | 'notifications';
  host: VpsHost;
  telemetrySeries: MetricSample[];
  range: TimeRange;
  onRangeChange: (r: TimeRange) => void;
  services?: SystemService[];
  alerts: AlertEvent[];
  onAckAlert: (id: string) => Promise<void>;
}

export function InfrastructureView({
  mode,
  host,
  telemetrySeries,
  range,
  onRangeChange,
  alerts,
  onAckAlert,
}: InfrastructureViewProps) {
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
                  {al.category} · {new Date(al.createdAt).toLocaleString()}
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

  return (
    <div className="space-y-6">
      <PageHeader
        title="VPS Hardware & Resource Monitor"
        description={`${host.hostname || 'localhost'} (${host.publicIp}) · ${host.os} · ${host.cpuCores} Cores · Uptime ${formatUptime(host.uptimeSeconds)}`}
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
          subtitle={`Total RAM ${host.ramTotalGb} GB · Swap ${host.swapTotalGb} GB`}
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
        subtitle={host.interfaces.map((i) => `${i.name} (${i.ipv4})`).join(' · ') || host.publicIp}
        samples={telemetrySeries}
        series={[
          { key: 'netIn', label: 'Ingress', color: '#16a34a', unit: ' Mbps' },
          { key: 'netOut', label: 'Egress', color: '#2563eb', unit: ' Mbps' },
        ]}
        range={range}
        onRangeChange={onRangeChange}
        height={200}
      />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <PanelCard
          title="System Specifications & Storage Mounts"
          subtitle={`${host.architecture || 'x64'} · Kernel ${host.kernelVersion || 'Linux'} · ${host.processCount} processes`}
        >
          <div className="divide-y divide-stone-100 dark:divide-white/[0.06] text-xs">
            {host.partitions.length === 0 ? (
              <div className="py-3 text-stone-500 dark:text-[#8E8D8A]">No mounted filesystems reported.</div>
            ) : (
              host.partitions.map((p) => {
                const pct = p.totalGb > 0 ? Math.round((p.usedGb / p.totalGb) * 100) : 0;
                return (
                  <div key={p.mountPoint} className="py-2.5 flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="font-mono font-semibold text-stone-900 dark:text-[#F3F1EE] truncate">
                        {p.mountPoint}
                      </div>
                      <div className="font-mono text-stone-500 dark:text-[#8E8D8A]">
                        {p.filesystem}
                      </div>
                    </div>
                    <div className="text-right font-mono tabular-nums shrink-0">
                      <div className="text-stone-900 dark:text-[#F3F1EE]">
                        {p.usedGb} / {p.totalGb} GB
                      </div>
                      <div className="text-stone-500 dark:text-[#8E8D8A]">{pct}% used</div>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </PanelCard>

        <PanelCard
          title="Network Interfaces"
          subtitle={`Primary IP ${host.publicIp} · Swap ${host.swapUsedGb} / ${host.swapTotalGb} GB`}
        >
          <div className="divide-y divide-stone-100 dark:divide-white/[0.06] text-xs">
            {host.interfaces.length === 0 ? (
              <div className="py-3 font-mono text-stone-500 dark:text-[#8E8D8A]">
                lo / {host.publicIp}
              </div>
            ) : (
              host.interfaces.map((iface) => (
                <div key={iface.name} className="py-2.5 flex items-center justify-between gap-3">
                  <div className="font-mono font-semibold text-stone-900 dark:text-[#F3F1EE]">
                    {iface.name}
                  </div>
                  <div className="font-mono tabular-nums text-stone-600 dark:text-[#B8B6B2]">
                    {iface.ipv4}
                  </div>
                </div>
              ))
            )}
          </div>
        </PanelCard>
      </div>

      <AiDiagnosticsPanel
        hostname={host.hostname}
        focus="infrastructure_root_cause"
        presetPrompts={[
          'Diagnose current CPU, memory, and load pressure on this VPS',
          'Analyze disk I/O and recommend PHP-FPM / Nginx tuning',
          'Review running services and alert risks for scaling readiness',
        ]}
      />
    </div>
  );
}
