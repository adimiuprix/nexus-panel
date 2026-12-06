import type {
  AppStatePayload,
  MetricSample,
  ServerNode,
  TimeRange,
  UserAccount,
} from '../../src/types/nexus.ts';
import {
  db,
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
  mapServerRow,
  mapServiceRow,
  mapSslCertRow,
  mapThresholdsRow,
  mapUserRow,
  mapWebsiteRow,
} from '../db.ts';
import { BaseService, type DbRow } from './BaseService.ts';

export class TelemetryService extends BaseService {
  private generateTimeSeries(server: ServerNode, range: TimeRange): MetricSample[] {
    const counts: Record<TimeRange, number> = {
      '5m': 15,
      '15m': 18,
      '1h': 24,
      '24h': 24,
      '7d': 21,
    };
    const stepMs: Record<TimeRange, number> = {
      '5m': 20_000,
      '15m': 50_000,
      '1h': 150_000,
      '24h': 3_600_000,
      '7d': 28_800_000,
    };

    const totalPoints = counts[range] ?? 24;
    const interval = stepMs[range] ?? 150_000;
    const now = Date.now();
    const baseCpu = server.status === 'offline' ? 0 : server.cpuUsage;
    const baseRam =
      server.status === 'offline' ? 0 : (server.ramUsedGb / Math.max(1, server.ramTotalGb)) * 100;
    const baseNetIn = server.status === 'offline' ? 0 : server.networkInMbps;
    const baseNetOut = server.status === 'offline' ? 0 : server.networkOutMbps;

    const samples: MetricSample[] = [];
    for (let i = totalPoints - 1; i >= 0; i--) {
      const t = new Date(now - i * interval);
      const wave = Math.sin(i * 0.65 + server.name.length) * 6 + Math.cos(i * 0.3) * 3;
      const label =
        range === '7d'
          ? t.toLocaleDateString('en-US', { month: 'short', day: 'numeric' })
          : t.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', hour12: false });

      samples.push({
        timestamp: t.toISOString(),
        label,
        cpu:
          server.status === 'offline'
            ? 0
            : Number(Math.max(2, Math.min(99, baseCpu + wave)).toFixed(1)),
        ram:
          server.status === 'offline'
            ? 0
            : Number(Math.max(8, Math.min(98, baseRam + wave * 0.35)).toFixed(1)),
        diskIo:
          server.status === 'offline' ? 0 : Number(Math.max(2, 24 + wave * 1.4).toFixed(1)),
        netIn:
          server.status === 'offline' ? 0 : Number(Math.max(2, baseNetIn + wave * 8).toFixed(1)),
        netOut:
          server.status === 'offline' ? 0 : Number(Math.max(4, baseNetOut + wave * 11).toFixed(1)),
        load:
          server.status === 'offline'
            ? 0
            : Number(Math.max(0.1, server.loadAverage[0] + wave * 0.06).toFixed(2)),
      });
    }
    return samples;
  }

  getAppState(currentUser: UserAccount): AppStatePayload {
    const servers = (db.prepare('SELECT * FROM servers ORDER BY sort_order ASC, id ASC').all() as DbRow[])
      .map(mapServerRow)
      .map((s) => this.getLiveServerOverlay(s));

    const websites = (db.prepare('SELECT * FROM websites ORDER BY id DESC').all() as DbRow[]).map(
      mapWebsiteRow,
    );
    const phpVersions = (db.prepare('SELECT * FROM php_versions ORDER BY version DESC').all() as DbRow[]).map(
      mapPhpVersionRow,
    );
    const runtimeProcesses = (
      db.prepare('SELECT * FROM runtime_processes ORDER BY id ASC').all() as DbRow[]
    ).map(mapRuntimeProcessRow);
    const databases = (db.prepare('SELECT * FROM databases ORDER BY id DESC').all() as DbRow[]).map(
      mapDatabaseRow,
    );
    const databaseUsers = (
      db.prepare('SELECT * FROM database_users ORDER BY id DESC').all() as DbRow[]
    ).map(mapDatabaseUserRow);
    const firewallRules = (
      db.prepare('SELECT * FROM firewall_rules ORDER BY id ASC').all() as DbRow[]
    ).map(mapFirewallRuleRow);

    const firewallEnabled: Record<string, boolean> = {};
    const fwRows = db.prepare('SELECT server_id, enabled FROM firewall_states').all() as {
      server_id: number;
      enabled: number;
    }[];
    for (const fw of fwRows) {
      firewallEnabled[String(fw.server_id)] = Boolean(fw.enabled);
    }

    const fail2banJails = (
      db.prepare('SELECT * FROM fail2ban_jails ORDER BY id ASC').all() as DbRow[]
    ).map(mapFail2banRow);
    const sslCertificates = (
      db.prepare('SELECT * FROM ssl_certificates ORDER BY id DESC').all() as DbRow[]
    ).map(mapSslCertRow);
    const deployments = (
      db.prepare('SELECT * FROM deployments ORDER BY id DESC').all() as DbRow[]
    ).map(mapDeploymentRow);
    const services = (db.prepare('SELECT * FROM services ORDER BY id ASC').all() as DbRow[]).map(
      mapServiceRow,
    );
    const cronJobs = (db.prepare('SELECT * FROM cron_jobs ORDER BY id DESC').all() as DbRow[]).map(
      mapCronJobRow,
    );
    const backups = (db.prepare('SELECT * FROM backups ORDER BY id DESC').all() as DbRow[]).map(
      mapBackupRow,
    );
    const alerts = (db.prepare('SELECT * FROM alerts ORDER BY id DESC').all() as DbRow[]).map(
      mapAlertRow,
    );
    const alertThresholds = mapThresholdsRow(
      db.prepare('SELECT * FROM alert_thresholds WHERE id = 1').get() as DbRow | undefined,
    );
    const users = (db.prepare('SELECT * FROM users ORDER BY id ASC').all() as DbRow[]).map(
      mapUserRow,
    );
    const apiTokens = (db.prepare('SELECT * FROM api_tokens ORDER BY id DESC').all() as DbRow[]).map(
      mapApiTokenRow,
    );
    const auditLogs = (
      db.prepare('SELECT * FROM audit_logs ORDER BY created_at DESC, id DESC LIMIT 200').all() as DbRow[]
    ).map(mapAuditLogRow);

    return {
      currentUser,
      servers,
      websites,
      phpVersions,
      runtimeProcesses,
      databases,
      databaseUsers,
      firewallRules,
      firewallEnabled,
      fail2banJails,
      sslCertificates,
      deployments,
      services,
      cronJobs,
      backups,
      alerts,
      alertThresholds,
      users,
      apiTokens,
      auditLogs,
    };
  }

  getTelemetry(
    serverId: string,
    range: TimeRange,
  ): { server: ServerNode; series: MetricSample[] } {
    const numericServerId = this.resolveServerId(serverId);
    const row =
      (db.prepare('SELECT * FROM servers WHERE id = ?').get(numericServerId) as DbRow | undefined) ??
      (db.prepare('SELECT * FROM servers ORDER BY sort_order ASC, id ASC LIMIT 1').get() as DbRow);
    const liveServer = this.getLiveServerOverlay(mapServerRow(row));
    return {
      server: liveServer,
      series: this.generateTimeSeries(liveServer, range),
    };
  }
}
