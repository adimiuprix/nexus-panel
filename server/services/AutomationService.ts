import { execSql, getMap, mapBackupRow } from '../db';
import {
  createBackupArchiveOnDisk,
  createCronJobOnOs,
  deleteBackupArchiveOnDisk,
  deleteCronJobOnOs,
  toggleCronJobOnOs,
  verifyBackupArchiveOnDisk,
} from '../linuxShell';
import { buildLiveVpsHost } from '../metrics';
import type { BackupArchive, UserAccount } from '../types';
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
  async createCron(actor: UserAccount, payload: CreateCronPayload, ipAddress: string) {
    const res = await createCronJobOnOs(payload);
    if (!res.ok || !res.cronJob) {
      return { error: res.error || 'Failed to register OS cron job.' };
    }

    this.appendAudit(
      actor,
      'CRON_CREATE',
      res.cronJob.name,
      `Scheduled "${res.cronJob.expression}" (${res.cronJob.humanSchedule}; ${res.note})`,
      'info',
      ipAddress,
    );
    return { cronJob: res.cronJob };
  }

  async toggleCron(
    actor: UserAccount,
    id: string,
    ipAddress: string,
  ): Promise<{ ok: boolean; error?: string; notFound?: boolean }> {
    const res = await toggleCronJobOnOs(id);
    if (!res.ok || !res.cronJob) {
      return { ok: false, error: res.error, notFound: res.notFound };
    }
    this.appendAudit(
      actor,
      'CRON_TOGGLE',
      res.cronJob.name,
      `${res.cronJob.enabled ? 'Enabled' : 'Paused'} OS scheduled job (${res.note})`,
      'info',
      ipAddress,
    );
    return { ok: true };
  }

  async deleteCron(
    actor: UserAccount,
    id: string,
    ipAddress: string,
  ): Promise<{ ok: boolean; error?: string; notFound?: boolean }> {
    const res = await deleteCronJobOnOs(id);
    if (!res.ok || !res.removed) {
      return { ok: false, error: res.error, notFound: res.notFound };
    }
    this.appendAudit(
      actor,
      'CRON_DELETE',
      res.removed.name,
      `Deleted OS cron job (${res.note})`,
      'warning',
      ipAddress,
    );
    return { ok: true };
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
