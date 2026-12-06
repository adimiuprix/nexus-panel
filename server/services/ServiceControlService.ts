import type { SystemService, UserAccount } from '../../src/types/nexus.ts';
import { db, mapAlertRow, mapServiceRow } from '../db.ts';
import { BaseService, type DbRow } from './BaseService.ts';

export class ServiceControlService extends BaseService {
  ackAlert(actor: UserAccount, id: string, ipAddress: string): boolean {
    const numericId = this.parseNumericId(id);
    if (!numericId) return false;
    const row = db.prepare('SELECT * FROM alerts WHERE id = ?').get(numericId) as DbRow | undefined;
    if (!row) return false;
    const alert = mapAlertRow(row);
    db.prepare('UPDATE alerts SET acknowledged = 1 WHERE id = ?').run(numericId);
    this.appendAudit(
      actor,
      'ALERT_ACK',
      alert.title,
      `Acknowledged alert on ${alert.serverName}`,
      alert.serverId,
      'info',
      ipAddress,
    );
    return true;
  }

  serviceAction(
    actor: UserAccount,
    name: string,
    serverId: string,
    action: 'start' | 'stop' | 'restart' | 'reload' | 'toggle-boot',
    ipAddress: string,
  ): SystemService | null {
    const numericServerId = this.resolveServerId(serverId);
    const row =
      (db
        .prepare('SELECT * FROM services WHERE name = ? AND server_id = ? LIMIT 1')
        .get(name, numericServerId) as DbRow | undefined) ??
      (db.prepare('SELECT * FROM services WHERE name = ? LIMIT 1').get(name) as DbRow | undefined);
    if (!row) return null;

    const svc = mapServiceRow(row);
    if (action === 'toggle-boot') {
      svc.enabledOnBoot = !svc.enabledOnBoot;
      db.prepare('UPDATE services SET enabled_on_boot = ? WHERE server_id = ? AND name = ?').run(
        svc.enabledOnBoot ? 1 : 0,
        Number(svc.serverId),
        svc.name,
      );
      this.appendAudit(
        actor,
        'SERVICE_BOOT_POLICY',
        `${svc.name}.service`,
        `${svc.enabledOnBoot ? 'Enabled' : 'Disabled'} on boot`,
        svc.serverId,
        'info',
        ipAddress,
      );
      return svc;
    }

    if (action === 'stop') {
      svc.status = 'inactive';
      svc.cpuPercent = 0;
      svc.uptime = 'Stopped';
    } else {
      svc.status = 'active';
      svc.uptime = action === 'reload' ? svc.uptime : '0d 0h';
      svc.cpuPercent = svc.cpuPercent || 1.4;
    }

    svc.recentLogs = [
      `${new Date().toISOString()} ${svc.name}: systemd unit ${action} completed.`,
      ...svc.recentLogs,
    ].slice(0, 50);

    db.prepare(
      'UPDATE services SET status = ?, cpu_percent = ?, uptime = ?, recent_logs_json = ? WHERE server_id = ? AND name = ?',
    ).run(
      svc.status,
      svc.cpuPercent,
      svc.uptime,
      JSON.stringify(svc.recentLogs),
      Number(svc.serverId),
      svc.name,
    );

    this.appendAudit(
      actor,
      'SERVICE_CONTROL',
      `${svc.name}.service`,
      `Executed systemctl ${action}`,
      svc.serverId,
      svc.name === 'ssh' && action === 'stop' ? 'high-risk' : 'info',
      ipAddress,
    );
    return svc;
  }
}
