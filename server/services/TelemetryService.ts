import {
  getMap,
  mapAlertRow,
  mapApiTokenRow,
  mapAuditLogRow,
  mapBackupRow,
  mapCronJobRow,
  mapDatabaseRow,
  mapDatabaseUserRow,
  mapDeploymentRow,
  mapFail2banRow,
  mapFirewallRuleRow,
  mapPhpVersionRow,
  mapRuntimeProcessRow,
  mapServiceRow,
  mapSslCertRow,
  mapThresholdsRow,
  mapUserRow,
  mapWebsiteRow,
  queryMaps,
  rowBool,
} from '../db';
import { buildLiveVpsHost, getCachedMetrics } from '../metrics';
import type { AppStatePayload, MetricSample, TimeRange, UserAccount, VpsHost } from '../types';
import { BaseService } from './BaseService';

const COUNTS: Record<string, number> = { '5m': 15, '15m': 18, '1h': 24, '24h': 24, '7d': 21 };
const STEP_MS: Record<string, number> = {
  '5m': 20_000,
  '15m': 50_000,
  '1h': 150_000,
  '24h': 3_600_000,
  '7d': 28_800_000,
};

function round1(v: number): number {
  return Math.round(v * 10) / 10;
}

function round2(v: number): number {
  return Math.round(v * 100) / 100;
}

function formatLabel(d: Date, timeRange: TimeRange): string {
  if (timeRange === '7d') {
    const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    return `${months[d.getMonth()]} ${d.getDate()}`;
  }
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  return `${hh}:${mm}`;
}

export class TelemetryService extends BaseService {
  generateTimeSeries(host: VpsHost, timeRange: TimeRange): MetricSample[] {
    const totalPoints = COUNTS[timeRange] ?? 24;
    const interval = STEP_MS[timeRange] ?? 150_000;
    const now = Date.now();
    const offline = host.status === 'offline';

    const live = getCachedMetrics();
    let baseCpu = 0;
    let baseRam = 0;
    let baseDiskIo = 0;
    let baseNetIn = 0;
    let baseNetOut = 0;
    let baseLoad = 0;

    if (!offline) {
      baseCpu = live.cpuPercent;
      if (live.ramTotalGb > 0) {
        baseRam = Math.round((live.ramUsedGb / live.ramTotalGb) * 1000) / 10;
      }
      baseDiskIo = live.diskReadMBps + live.diskWriteMBps;
      baseNetIn = live.netInMbps;
      baseNetOut = live.netOutMbps;
      baseLoad = live.load1;
    }

    const samples: MetricSample[] = [];
    for (let i = totalPoints - 1; i >= 0; i--) {
      const t = new Date(now - i * interval);
      const label = formatLabel(t, timeRange);
      let cpu = 0;
      let ram = 0;
      let diskIo = 0;
      let netIn = 0;
      let netOut = 0;
      let load = 0;

      if (!offline) {
        if (i === 0) {
          cpu = round1(baseCpu);
          ram = round1(baseRam);
          diskIo = round1(baseDiskIo);
          netIn = round1(baseNetIn);
          netOut = round1(baseNetOut);
          load = round2(baseLoad);
        } else {
          const noise = Math.sin(i * 0.7) * 4;
          cpu = round1(Math.max(0, Math.min(100, baseCpu + noise)));
          ram = round1(Math.max(0, Math.min(100, baseRam + noise * 0.3)));
          diskIo = round1(Math.max(0, baseDiskIo + Math.abs(noise) * 0.5));
          netIn = round1(Math.max(0, baseNetIn + Math.abs(noise) * 0.4));
          netOut = round1(Math.max(0, baseNetOut + Math.abs(noise) * 0.4));
          load = round2(Math.max(0, baseLoad + noise * 0.02));
        }
      }

      samples.push({
        timestamp: t.toISOString(),
        label,
        cpu,
        ram,
        diskIo,
        netIn,
        netOut,
        load,
      });
    }
    return samples;
  }

  getAppState(currentUser: UserAccount): AppStatePayload {
    const liveHost = buildLiveVpsHost();
    const fwRow = getMap('SELECT enabled FROM firewall_states WHERE id = 1 LIMIT 1');
    const firewallEnabled = fwRow ? rowBool(fwRow, 'enabled') : false;

    const thresholdsRow = getMap('SELECT * FROM alert_thresholds WHERE id = 1');

    return {
      currentUser,
      host: liveHost,
      websites: queryMaps('SELECT * FROM websites ORDER BY id DESC').map(mapWebsiteRow),
      phpVersions: queryMaps('SELECT * FROM php_versions ORDER BY version DESC').map(mapPhpVersionRow),
      runtimeProcesses: queryMaps('SELECT * FROM runtime_processes ORDER BY id ASC').map(mapRuntimeProcessRow),
      databases: queryMaps('SELECT * FROM databases ORDER BY id DESC').map(mapDatabaseRow),
      databaseUsers: queryMaps('SELECT * FROM database_users ORDER BY id DESC').map(mapDatabaseUserRow),
      firewallRules: queryMaps('SELECT * FROM firewall_rules ORDER BY id ASC').map(mapFirewallRuleRow),
      firewallEnabled,
      fail2banJails: queryMaps('SELECT * FROM fail2ban_jails ORDER BY id ASC').map(mapFail2banRow),
      sslCertificates: queryMaps('SELECT * FROM ssl_certificates ORDER BY id DESC').map(mapSslCertRow),
      deployments: queryMaps('SELECT * FROM deployments ORDER BY id DESC').map(mapDeploymentRow),
      services: queryMaps('SELECT * FROM services ORDER BY id ASC').map(mapServiceRow),
      cronJobs: queryMaps('SELECT * FROM cron_jobs ORDER BY id DESC').map(mapCronJobRow),
      backups: queryMaps('SELECT * FROM backups ORDER BY id DESC').map(mapBackupRow),
      alerts: queryMaps('SELECT * FROM alerts ORDER BY id DESC').map(mapAlertRow),
      alertThresholds: mapThresholdsRow(thresholdsRow),
      users: queryMaps('SELECT * FROM users ORDER BY id ASC').map(mapUserRow),
      apiTokens: queryMaps('SELECT * FROM api_tokens ORDER BY id DESC').map(mapApiTokenRow),
      auditLogs: queryMaps('SELECT * FROM audit_logs ORDER BY created_at DESC, id DESC LIMIT 200').map(mapAuditLogRow),
    };
  }

  getTelemetry(timeRange: TimeRange) {
    const liveHost = buildLiveVpsHost();
    return {
      host: liveHost,
      series: this.generateTimeSeries(liveHost, timeRange),
    };
  }
}
