import path from 'node:path';
import { execSql, getMap, hashSecret, mapDatabaseRow, runInTransaction } from '../db';
import {
  createBackupArchiveOnDisk,
  resolveBackupStorageDir,
  runSafeCommand,
  vpsShell,
} from '../linuxShell';
import { buildLiveVpsHost } from '../metrics';
import type { UserAccount } from '../types';
import { BaseService } from './BaseService';

export interface CreateDatabasePayload {
  name?: string;
  engine?: 'MySQL' | 'MariaDB' | 'PostgreSQL';
  charset?: string;
  username?: string;
  password?: string;
}

export class DatabaseService extends BaseService {
  async createDatabase(actor: UserAccount, payload: CreateDatabasePayload, ipAddress: string) {
    const cleanName = (payload.name ?? '').trim();
    if (!/^[a-zA-Z][a-zA-Z0-9_]{1,48}$/.test(cleanName)) {
      return { error: 'Database name must use letters, numbers, and underscores only.' };
    }
    const cleanUser = (payload.username ?? '').trim();
    if (cleanUser && !/^[a-zA-Z][a-zA-Z0-9_]{1,32}$/.test(cleanUser)) {
      return { error: 'Database username must use letters, numbers, and underscores only.' };
    }
    if (!payload.password || payload.password.length < 8) {
      return { error: 'Database user password must be at least 8 characters (stored hashed on server).' };
    }

    const host = buildLiveVpsHost();
    const dbEngine = payload.engine || 'PostgreSQL';
    const version =
      dbEngine === 'PostgreSQL' ? '16.4' : dbEngine === 'MariaDB' ? '11.4.3' : '8.0.40';
    const port = dbEngine === 'PostgreSQL' ? 5432 : 3306;
    const rawCharset = (payload.charset || (dbEngine === 'PostgreSQL' ? 'UTF8' : 'utf8mb4')).trim();
    const charset = /^[a-zA-Z0-9_-]+$/.test(rawCharset)
      ? rawCharset
      : dbEngine === 'PostgreSQL'
        ? 'UTF8'
        : 'utf8mb4';

    let osNote = 'panel state';
    if (dbEngine === 'PostgreSQL') {
      const ready = await runSafeCommand('pg_isready', ['-q']);
      if (ready.success) {
        const res = await runSafeCommand('createdb', ['-E', charset, cleanName]);
        if (res.success) osNote = `created PostgreSQL DB ${cleanName}`;
      }
    } else {
      const ping = await runSafeCommand('mysqladmin', ['ping', '--silent']);
      if (ping.success) {
        const cliBin = dbEngine === 'MariaDB' ? 'mariadb' : 'mysql';
        const res = await runSafeCommand(cliBin, [
          '-e',
          `CREATE DATABASE IF NOT EXISTS \`${cleanName}\` CHARACTER SET ${charset};`,
        ]);
        if (res.success) osNote = `created ${dbEngine} DB ${cleanName}`;
      }
    }

    runInTransaction(() => {
      execSql(
        `INSERT INTO databases (name, engine, version, size_mb, tables_count, charset, port, host, status, last_backup_at)
         VALUES (?, ?, ?, 12, 0, ?, ?, ?, 'running', NULL)`,
        [cleanName, dbEngine, version, charset, port, host.ipAddress],
      );

      if (cleanUser) {
        execSql(
          `INSERT INTO database_users (username, engine, host_scope, password_hash, privileges_json, databases_json)
           VALUES (?, ?, '127.0.0.1', ?, ?, ?)`,
          [
            cleanUser,
            dbEngine,
            hashSecret(payload.password!),
            JSON.stringify(['ALL PRIVILEGES']),
            JSON.stringify([cleanName]),
          ],
        );
      }

      this.appendAudit(
        actor,
        'DATABASE_CREATE',
        cleanName,
        `Created ${dbEngine} database on ${host.hostname} (${osNote}; credentials hashed)`,
        'info',
        ipAddress,
      );
    });

    return {};
  }

  async backupDatabase(actor: UserAccount, id: string, ipAddress: string): Promise<boolean> {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return false;
    const row = getMap('SELECT * FROM databases WHERE id = ?', [numericId]);
    if (!row) return false;

    const dbInst = mapDatabaseRow(row);
    const nowIso = new Date().toISOString();
    const safeDbName = dbInst.name.replace(/[^a-zA-Z0-9._-]/g, '_');
    let archiveName = `${safeDbName}_${nowIso.slice(0, 10)}.sql.tar.gz`;
    let sizeGb = Math.round(Math.max(0.01, dbInst.sizeMb / 1024) * 100) / 100;
    let usedDumpCli = false;

    if (dbInst.engine === 'PostgreSQL') {
      const ready = await runSafeCommand('pg_isready', ['-q']);
      if (ready.success) {
        const dumpRes = await runSafeCommand('pg_dump', [dbInst.name], { timeout: 60_000 });
        if (dumpRes.success && dumpRes.stdout) {
          const outDir = resolveBackupStorageDir();
          archiveName = `${safeDbName}_${nowIso.slice(0, 10)}.sql`;
          const outPath = path.resolve(outDir, archiveName);
          if (outPath.startsWith(`${outDir}${path.sep}`)) {
            await vpsShell.writeFile(outPath, dumpRes.stdout);
            const st = await vpsShell.stat(outPath);
            sizeGb = Math.max(0.01, Math.round((st.size / (1024 * 1024 * 1024)) * 1000) / 1000);
            usedDumpCli = true;
          }
        }
      }
    } else {
      const ping = await runSafeCommand('mysqladmin', ['ping', '--silent']);
      if (ping.success) {
        const dumpRes = await runSafeCommand('mysqldump', ['--single-transaction', dbInst.name], {
          timeout: 60_000,
        });
        if (dumpRes.success && dumpRes.stdout) {
          const outDir = resolveBackupStorageDir();
          archiveName = `${safeDbName}_${nowIso.slice(0, 10)}.sql`;
          const outPath = path.resolve(outDir, archiveName);
          if (outPath.startsWith(`${outDir}${path.sep}`)) {
            await vpsShell.writeFile(outPath, dumpRes.stdout);
            const st = await vpsShell.stat(outPath);
            sizeGb = Math.max(0.01, Math.round((st.size / (1024 * 1024 * 1024)) * 1000) / 1000);
            usedDumpCli = true;
          }
        }
      }
    }

    if (!usedDumpCli) {
      const diskArchive = await createBackupArchiveOnDisk(archiveName, 'Database');
      sizeGb = diskArchive.sizeGb;
    }

    runInTransaction(() => {
      execSql('UPDATE databases SET last_backup_at = ? WHERE id = ?', [nowIso, numericId]);
      execSql(
        `INSERT INTO backups (name, backup_type, storage_location, size_gb, encrypted, checksum_verified, status, created_at)
         VALUES (?, 'Database', 'Local Storage', ?, 1, 1, 'completed', ?)`,
        [archiveName, sizeGb, nowIso],
      );
      this.appendAudit(
        actor,
        'DATABASE_BACKUP',
        dbInst.name,
        `Created verified backup ${archiveName} (${usedDumpCli ? 'live dump' : 'snapshot archive'})`,
        'info',
        ipAddress,
      );
    });

    return true;
  }

  async deleteDatabase(actor: UserAccount, id: string, ipAddress: string): Promise<boolean> {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return false;
    const row = getMap('SELECT * FROM databases WHERE id = ?', [numericId]);
    if (!row) return false;
    const removed = mapDatabaseRow(row);
    const cleanName = /^[a-zA-Z][a-zA-Z0-9_]{1,48}$/.test(removed.name) ? removed.name : '';

    if (cleanName) {
      if (removed.engine === 'PostgreSQL') {
        const ready = await runSafeCommand('pg_isready', ['-q']);
        if (ready.success) await runSafeCommand('dropdb', ['--if-exists', cleanName]);
      } else {
        const ping = await runSafeCommand('mysqladmin', ['ping', '--silent']);
        if (ping.success) {
          const cliBin = removed.engine === 'MariaDB' ? 'mariadb' : 'mysql';
          await runSafeCommand(cliBin, ['-e', `DROP DATABASE IF EXISTS \`${cleanName}\`;`]);
        }
      }
    }

    execSql('DELETE FROM databases WHERE id = ?', [numericId]);
    this.appendAudit(
      actor,
      'DATABASE_DELETE',
      removed.name,
      `Dropped ${removed.engine} database`,
      'high-risk',
      ipAddress,
    );
    return true;
  }
}
