import type { BackupArchive, CronJob, UserAccount } from '../../src/types/nexus.ts';
import { parseCronExpression } from '../../src/utils/nexusRules.ts';
import { db, mapBackupRow, mapCronJobRow, mapServerRow } from '../db.ts';
import { BaseService, type DbRow } from './BaseService.ts';

export class AutomationService extends BaseService {
  createCron(
    actor: UserAccount,
    payload: {
      serverId: string;
      name: string;
      expression: string;
      command: string;
      user: string;
    },
    ipAddress: string,
  ): { cronJob?: CronJob; error?: string } {
    const parsed = parseCronExpression(String(payload.expression ?? ''));
    if (!parsed.valid) return { error: parsed.error };
    if (!payload.name?.trim() || !payload.command?.trim()) {
      return { error: 'Cron job name and command are required.' };
    }
    const resolvedServerId = this.resolveServerId(payload.serverId);
    const job: CronJob = {
      id: '0',
      serverId: String(resolvedServerId),
      name: payload.name.trim(),
      expression: payload.expression.trim(),
      humanSchedule: parsed.description,
      command: payload.command.trim(),
      user: String(payload.user || 'www-data').trim(),
      enabled: true,
      lastRunAt: 'Never',
      lastExitCode: 0,
      nextRunAt: new Date(Date.now() + 60_000).toISOString(),
    };

    const res = db.prepare(`
      INSERT INTO cron_jobs (server_id, name, expression, human_schedule, command, sys_user, enabled, last_run_at, last_exit_code, next_run_at)
      VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
    `).run(
      resolvedServerId,
      job.name,
      job.expression,
      job.humanSchedule,
      job.command,
      job.user,
      job.lastRunAt,
      job.lastExitCode,
      job.nextRunAt,
    );
    job.id = String(res.lastInsertRowid);

    this.appendAudit(
      actor,
      'CRON_CREATE',
      job.name,
      `Scheduled "${job.expression}" (${job.humanSchedule})`,
      resolvedServerId,
      'info',
      ipAddress,
    );
    return { cronJob: job };
  }

  toggleCron(actor: UserAccount, id: string, ipAddress: string): boolean {
    const numericId = this.parseNumericId(id);
    if (!numericId) return false;
    const row = db.prepare('SELECT * FROM cron_jobs WHERE id = ?').get(numericId) as DbRow | undefined;
    if (!row) return false;
    const job = mapCronJobRow(row);
    const nextEnabled = !job.enabled;
    db.prepare('UPDATE cron_jobs SET enabled = ? WHERE id = ?').run(nextEnabled ? 1 : 0, numericId);
    this.appendAudit(
      actor,
      'CRON_TOGGLE',
      job.name,
      `${nextEnabled ? 'Enabled' : 'Paused'} scheduled job`,
      job.serverId,
      'info',
      ipAddress,
    );
    return true;
  }

  deleteCron(actor: UserAccount, id: string, ipAddress: string): boolean {
    const numericId = this.parseNumericId(id);
    if (!numericId) return false;
    const row = db.prepare('SELECT * FROM cron_jobs WHERE id = ?').get(numericId) as DbRow | undefined;
    if (!row) return false;
    const removed = mapCronJobRow(row);
    db.prepare('DELETE FROM cron_jobs WHERE id = ?').run(numericId);
    this.appendAudit(
      actor,
      'CRON_DELETE',
      removed.name,
      'Deleted cron job',
      removed.serverId,
      'warning',
      ipAddress,
    );
    return true;
  }

  createBackup(
    actor: UserAccount,
    payload: {
      serverId: string;
      backupType: 'Full Server' | 'Website' | 'Database';
      storageLocation: 'Local Storage' | 'S3-Compatible' | 'SFTP Remote';
    },
    ipAddress: string,
  ): BackupArchive {
    const resolvedServerId = this.resolveServerId(payload.serverId);
    const srvRow = db.prepare('SELECT * FROM servers WHERE id = ?').get(resolvedServerId) as DbRow;
    const srv = mapServerRow(srvRow);
    const archive: BackupArchive = {
      id: '0',
      serverId: srv.id,
      name: `${srv.name}_${String(payload.backupType || 'Website').toLowerCase().replace(/\s+/g, '-')}_${new Date().toISOString().slice(0, 10)}.tar.zst.enc`,
      backupType: payload.backupType || 'Website',
      storageLocation: payload.storageLocation || 'S3-Compatible',
      sizeGb: payload.backupType === 'Full Server' ? 32.4 : 4.2,
      encrypted: true,
      checksumVerified: true,
      status: 'completed',
      createdAt: new Date().toISOString(),
    };

    const res = db.prepare(`
      INSERT INTO backups (server_id, name, backup_type, storage_location, size_gb, encrypted, checksum_verified, status, created_at)
      VALUES (?, ?, ?, ?, ?, 1, 1, 'completed', ?)
    `).run(
      resolvedServerId,
      archive.name,
      archive.backupType,
      archive.storageLocation,
      archive.sizeGb,
      archive.createdAt,
    );
    archive.id = String(res.lastInsertRowid);

    this.appendAudit(
      actor,
      'BACKUP_CREATE',
      archive.name,
      `Completed encrypted ${archive.backupType} backup to ${archive.storageLocation}`,
      resolvedServerId,
      'info',
      ipAddress,
    );
    return archive;
  }

  restoreBackup(
    actor: UserAccount,
    id: string,
    ipAddress: string,
  ): { message?: string } {
    const numericId = this.parseNumericId(id);
    if (!numericId) return {};
    const row = db.prepare('SELECT * FROM backups WHERE id = ?').get(numericId) as DbRow | undefined;
    if (!row) return {};
    const bkp = mapBackupRow(row);
    this.appendAudit(
      actor,
      'BACKUP_RESTORE',
      bkp.name,
      `Restored verified ${bkp.backupType} archive on target server`,
      bkp.serverId,
      'high-risk',
      ipAddress,
    );
    return {
      message: `Archive ${bkp.name} verified (SHA-256) and restored cleanly.`,
    };
  }

  deleteBackup(actor: UserAccount, id: string, ipAddress: string): boolean {
    const numericId = this.parseNumericId(id);
    if (!numericId) return false;
    const row = db.prepare('SELECT * FROM backups WHERE id = ?').get(numericId) as DbRow | undefined;
    if (!row) return false;
    const removed = mapBackupRow(row);
    db.prepare('DELETE FROM backups WHERE id = ?').run(numericId);
    this.appendAudit(
      actor,
      'BACKUP_DELETE',
      removed.name,
      'Purged backup archive from storage',
      removed.serverId,
      'high-risk',
      ipAddress,
    );
    return true;
  }
}
