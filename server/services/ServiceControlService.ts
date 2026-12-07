import { execSql, getMap, mapAlertRow, mapServiceRow } from '../db';
import { isSystemdAvailable, runSafeCommand } from '../linuxShell';
import type { SystemService, UserAccount } from '../types';
import { BaseService } from './BaseService';

export class ServiceControlService extends BaseService {
  ackAlert(actor: UserAccount, id: string, ipAddress: string): boolean {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return false;
    const row = getMap('SELECT * FROM alerts WHERE id = ?', [numericId]);
    if (!row) return false;
    const alert = mapAlertRow(row);
    execSql('UPDATE alerts SET acknowledged = 1 WHERE id = ?', [numericId]);
    this.appendAudit(
      actor,
      'ALERT_ACK',
      alert.title,
      `Acknowledged ${alert.category.toLowerCase()} alert`,
      'info',
      ipAddress,
    );
    return true;
  }

  async serviceAction(
    actor: UserAccount,
    name: string,
    action: string,
    ipAddress: string,
  ): Promise<SystemService | null> {
    if (!/^[a-zA-Z0-9_.@-]+$/.test(name)) return null;
    const row = getMap('SELECT * FROM services WHERE name = ? LIMIT 1', [name]);
    if (!row) return null;

    const svc = mapServiceRow(row);
    const hasSystemd = isSystemdAvailable();

    if (action === 'toggle-boot') {
      svc.enabledOnBoot = !svc.enabledOnBoot;
      let osNote = 'panel state';
      if (hasSystemd) {
        const res = await runSafeCommand('systemctl', [
          svc.enabledOnBoot ? 'enable' : 'disable',
          svc.name,
        ]);
        if (res.success) osNote = `systemctl ${svc.enabledOnBoot ? 'enable' : 'disable'} ${svc.name}`;
      }
      execSql('UPDATE services SET enabled_on_boot = ? WHERE name = ?', [
        svc.enabledOnBoot ? 1 : 0,
        svc.name,
      ]);
      this.appendAudit(
        actor,
        'SERVICE_BOOT_POLICY',
        `${svc.name}.service`,
        `${svc.enabledOnBoot ? 'Enabled' : 'Disabled'} on boot (${osNote})`,
        'info',
        ipAddress,
      );
      return svc;
    }

    let osNote = 'panel state';
    let realLogs: string[] = [];

    if (hasSystemd) {
      const res = await runSafeCommand('systemctl', [action, svc.name]);
      if (res.success) {
        osNote = `systemctl ${action} ${svc.name}`;
        const activeRes = await runSafeCommand('systemctl', ['is-active', svc.name]);
        svc.status = activeRes.stdout === 'active' ? 'active' : 'inactive';

        const journalRes = await runSafeCommand('journalctl', ['-u', svc.name, '-n', '8', '--no-pager']);
        if (journalRes.success && journalRes.stdout) {
          realLogs = journalRes.stdout.split(/\r?\n/).filter(Boolean).reverse();
        }
      } else {
        osNote = `systemctl exit ${res.code}: ${res.stderr || 'panel fallback'}`;
      }
    } else if (svc.name === 'nginx' && (action === 'reload' || action === 'restart')) {
      const testRes = await runSafeCommand('nginx', ['-t']);
      if (testRes.available && testRes.success) {
        await runSafeCommand('nginx', ['-s', 'reload']);
        osNote = 'nginx -t && nginx -s reload';
      }
    }

    if (realLogs.length === 0) {
      if (action === 'stop') {
        svc.status = 'inactive';
        svc.cpuPercent = 0;
        svc.uptime = 'Stopped';
      } else {
        svc.status = 'active';
        if (action !== 'reload') svc.uptime = '0d 0h';
        if (svc.cpuPercent === 0) svc.cpuPercent = 1.4;
      }
    }

    const logs = [
      ...realLogs,
      `${new Date().toISOString()} ${svc.name}: ${action} (${osNote}).`,
      ...svc.recentLogs,
    ].slice(0, 50);
    svc.recentLogs = logs;

    execSql(
      'UPDATE services SET status = ?, cpu_percent = ?, uptime = ?, recent_logs_json = ? WHERE name = ?',
      [svc.status, svc.cpuPercent, svc.uptime, JSON.stringify(svc.recentLogs), svc.name],
    );

    const severity = svc.name === 'ssh' && action === 'stop' ? 'high-risk' : 'info';
    this.appendAudit(
      actor,
      'SERVICE_CONTROL',
      `${svc.name}.service`,
      `Executed ${action} (${osNote})`,
      severity,
      ipAddress,
    );
    return svc;
  }
}
