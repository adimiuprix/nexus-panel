import { execSql, getMap, mapAlertRow } from '../db';
import {
  controlLinuxServiceOnOs,
  createLinuxServiceOnOs,
  deleteCustomLinuxServiceOnOs,
} from '../linuxShell';
import type { CreateServicePayload, SystemService, UserAccount } from '../types';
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
    action: 'start' | 'stop' | 'restart' | 'reload' | 'toggle-boot',
    ipAddress: string,
  ): Promise<{ service?: SystemService; error?: string; status?: number }> {
    const res = await controlLinuxServiceOnOs(name, action);
    if (!res.ok || !res.service) {
      const notFound = res.error?.includes('was not found');
      return {
        error: res.error || `Failed to execute ${action} on ${name}.`,
        status: notFound ? 404 : 400,
      };
    }

    if (action === 'toggle-boot') {
      this.appendAudit(
        actor,
        'SERVICE_BOOT_POLICY',
        `${res.service.name}.service`,
        `${res.service.enabledOnBoot ? 'Enabled' : 'Disabled'} on boot (${res.note})`,
        'info',
        ipAddress,
      );
    } else {
      const severity = res.service.name === 'ssh' && action === 'stop' ? 'high-risk' : 'info';
      this.appendAudit(
        actor,
        'SERVICE_CONTROL',
        `${res.service.name}.service`,
        `Executed ${action} (${res.note})`,
        severity,
        ipAddress,
      );
    }

    return { service: res.service };
  }

  async createService(
    actor: UserAccount,
    payload: CreateServicePayload,
    ipAddress: string,
  ): Promise<{ service?: SystemService; error?: string }> {
    const res = await createLinuxServiceOnOs(payload);
    if (!res.ok || !res.service) {
      return { error: res.error || 'Failed to create Linux service.' };
    }

    this.appendAudit(
      actor,
      'SERVICE_CREATE',
      `${res.service.name}.service`,
      `Created Linux service unit (${res.note})`,
      'info',
      ipAddress,
    );
    return { service: res.service };
  }

  async deleteService(
    actor: UserAccount,
    name: string,
    ipAddress: string,
  ): Promise<{ ok: boolean; error?: string; status?: number }> {
    const res = await deleteCustomLinuxServiceOnOs(name);
    if (!res.ok) {
      return {
        ok: false,
        error: res.error || `Failed to delete service "${name}".`,
        status: 400,
      };
    }

    this.appendAudit(
      actor,
      'SERVICE_DELETE',
      `${name.trim().replace(/\.service$/i, '')}.service`,
      res.note,
      'warning',
      ipAddress,
    );
    return { ok: true };
  }
}
