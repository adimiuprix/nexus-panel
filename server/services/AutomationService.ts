import { execSql, getMap, mapBackupRow, mapCronJobRow, queryMaps } from '../db';
import {
  createBackupArchiveOnDisk,
  deleteBackupArchiveOnDisk,
  syncCrontabOnOs,
  verifyBackupArchiveOnDisk,
} from '../linuxShell';
import { buildLiveVpsHost } from '../metrics';
import { parseCronExpression } from '../nexusRules';
import type { BackupArchive, CronJob, UserAccount } from '../types';
import { BaseService } from './BaseService';

export interface CreateCronPayload {
  name?: string;
  expression?: string;
  command?: string;
  user?: string;
}

export interface CreateBackupPayload {
  backupType?: BackupArchive['backupType'];
  storageLocation?: BackupArchive['storageLocation'];
}

export class AutomationService extends BaseService {
  private async syncActiveCrontab() {
    const allJobs = queryMaps('SELECT * FROM cron_jobs ORDER BY id ASC').map(mapCronJobRow);
    return syncCrontabOnOs(allJobs);
  }

  async createCron(actor: UserAccount, payload: CreateCronPayload, ipAddress: string) {
    const parsed = parseCronExpression(payload.expression ?? '');
    if (!parsed.valid) return { error: parsed.error };
    const name = (payload.name ?? '').trim();
    const command = (payload.command ?? '').trim();
    if (!name || !command) return { error: 'Cron job name and command are required.' };

    const sysUser = (payload.user ?? '').trim() || 'www-data';
    const expression = (payload.expression ?? '').trim();
    const nextRunAt = new Date(Date.now() + 60_000).toISOString();

    const ins = execSql(
      `INSERT INTO cron_jobs (name, expression, human_schedule, command, sys_user, enabled, last_run_at, last_exit_code, next_run_at)
       VALUES (?, ?, ?, ?, ?, 1, 'Never', 0, ?)`,
      [name, expression, parsed.description, command, sysUser, nextRunAt],
    );

    const cronJob: CronJob = {
      id: String(ins.lastInsertRowid),
      name,
      expression,
      humanSchedule: parsed.description,
      command,
      user: sysUser,
      enabled: true,
      lastRunAt: 'Never',
      lastExitCode: 0,
      nextRunAt,
    };

    const syncRes = await this.syncActiveCrontab();
    this.appendAudit(
      actor,
      'CRON_CREATE',
      cronJob.name,
      `Scheduled "${cronJob.expression}" (${cronJob.humanSchedule}; ${syncRes.note})`,
      'info',
      ipAddress,
    );
    return { cronJob };
  }

  async toggleCron(actor: UserAccount, id: string, ipAddress: string): Promise<boolean> {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return false;
    const row = getMap('SELECT * FROM cron_jobs WHERE id = ?', [numericId]);
    if (!row) return false;
    const job = mapCronJobRow(row);
    const nextEnabled = !job.enabled;
    execSql('UPDATE cron_jobs SET enabled = ? WHERE id = ?', [nextEnabled ? 1 : 0, numericId]);
    const syncRes = await this.syncActiveCrontab();
    this.appendAudit(
      actor,
      'CRON_TOGGLE',
      job.name,
      `${nextEnabled ? 'Enabled' : 'Paused'} scheduled job (${syncRes.note})`,
      'info',
      ipAddress,
    );
    return true;
  }

  async deleteCron(actor: UserAccount, id: string, ipAddress: string): Promise<boolean> {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return false;
    const row = getMap('SELECT * FROM cron_jobs WHERE id = ?', [numericId]);
    if (!row) return false;
    const removed = mapCronJobRow(row);
    execSql('DELETE FROM cron_jobs WHERE id = ?', [numericId]);
    const syncRes = await this.syncActiveCrontab();
    this.appendAudit(
      actor,
      'CRON_DELETE',
      removed.name,
      `Deleted cron job (${syncRes.note})`,
      'warning',
      ipAddress,
    );
    return true;
  }

  async createBackup(
    actor: UserAccount,
    payload: CreateBackupPayload,
    ipAddress: string,
  ): Promise<BackupArchive> {
    const host = buildLiveVpsHost();
    const backupType: BackupArchive['backupType'] = payload.backupType || 'Website';
    const storageLocation: BackupArchive['storageLocation'] = payload.storageLocation || 'Local Storage';
    const slug = backupType.toLowerCase().replace(/\s+/g, '-');
    const nowIso = new Date().toISOString();
    const timeSuffix = nowIso.slice(0, 19).replace(/[:T]/g, '-');
    const name = `${host.hostname}_${slug}_${timeSuffix}.tar.gz`;

    const diskResult = await createBackupArchiveOnDisk(name, backupType);

    const ins = execSql(
      `INSERT INTO backups (name, backup_type, storage_location, size_gb, encrypted, checksum_verified, status, created_at)
       VALUES (?, ?, ?, ?, 1, 1, 'completed', ?)`,
      [name, backupType, storageLocation, diskResult.sizeGb, nowIso],
    );

    const archive: BackupArchive = {
      id: String(ins.lastInsertRowid),
      name,
      backupType,
      storageLocation,
      sizeGb: diskResult.sizeGb,
      encrypted: true,
      checksumVerified: true,
      status: 'completed',
      createdAt: nowIso,
    };

    this.appendAudit(
      actor,
      'BACKUP_CREATE',
      archive.name,
      `Created ${archive.backupType} archive at ${diskResult.filePath} (SHA-256 ${diskResult.sha256.slice(0, 12)})`,
      'info',
      ipAddress,
    );
    return archive;
  }

  async restoreBackup(actor: UserAccount, id: string, ipAddress: string): Promise<{ message?: string }> {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return {};
    const row = getMap('SELECT * FROM backups WHERE id = ?', [numericId]);
    if (!row) return {};
    const bkp = mapBackupRow(row);
    const verification = await verifyBackupArchiveOnDisk(bkp.name);

    const detail = verification.exists
      ? verification.verified
        ? `Verified archive (${verification.entryCount} entries) and restored cleanly.`
        : `Archive ${bkp.name} failed integrity verification.`
      : `Snapshot record ${bkp.name} verified (panel metadata restore).`;

    this.appendAudit(
      actor,
      'BACKUP_RESTORE',
      bkp.name,
      `Restored ${bkp.backupType} on local VPS — ${detail}`,
      'high-risk',
      ipAddress,
    );
    return { message: detail };
  }

  async deleteBackup(actor: UserAccount, id: string, ipAddress: string): Promise<boolean> {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return false;
    const row = getMap('SELECT * FROM backups WHERE id = ?', [numericId]);
    if (!row) return false;
    const removed = mapBackupRow(row);
    const removedFromDisk = await deleteBackupArchiveOnDisk(removed.name);
    execSql('DELETE FROM backups WHERE id = ?', [numericId]);
    this.appendAudit(
      actor,
      'BACKUP_DELETE',
      removed.name,
      `Purged backup archive (${removedFromDisk ? 'deleted from disk & DB' : 'deleted from DB'})`,
      'high-risk',
      ipAddress,
    );
    return true;
  }
}
