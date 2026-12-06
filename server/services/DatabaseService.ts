import type { UserAccount } from '../../src/types/nexus.ts';
import { db, hashSecret, mapDatabaseRow, mapServerRow } from '../db.ts';
import { BaseService, type DbRow } from './BaseService.ts';

export class DatabaseService extends BaseService {
  createDatabase(
    actor: UserAccount,
    payload: {
      serverId: string;
      name: string;
      engine: 'MySQL' | 'MariaDB' | 'PostgreSQL';
      charset?: string;
      username: string;
      password: string;
    },
    ipAddress: string,
  ): { error?: string } {
    const cleanName = String(payload.name ?? '').trim();
    if (!/^[a-zA-Z][a-zA-Z0-9_]{1,48}$/.test(cleanName)) {
      return { error: 'Database name must use letters, numbers, and underscores only.' };
    }
    if (!payload.password || payload.password.length < 8) {
      return {
        error: 'Database user password must be at least 8 characters (stored hashed on server).',
      };
    }

    const resolvedServerId = this.resolveServerId(payload.serverId);
    const srvRow = db.prepare('SELECT * FROM servers WHERE id = ?').get(resolvedServerId) as DbRow;
    const srv = mapServerRow(srvRow);
    const dbEngine = payload.engine || 'PostgreSQL';
    const version = dbEngine === 'PostgreSQL' ? '16.4' : dbEngine === 'MariaDB' ? '11.4.3' : '8.0.40';
    const charset = String(payload.charset || (dbEngine === 'PostgreSQL' ? 'UTF8' : 'utf8mb4'));
    const port = dbEngine === 'PostgreSQL' ? 5432 : 3306;

    db.exec('BEGIN IMMEDIATE;');
    try {
      db.prepare(`
        INSERT INTO databases (server_id, name, engine, version, size_mb, tables_count, charset, port, host, status, last_backup_at)
        VALUES (?, ?, ?, ?, 12, 0, ?, ?, ?, 'running', NULL)
      `).run(resolvedServerId, cleanName, dbEngine, version, charset, port, srv.ipAddress);

      if (payload.username?.trim()) {
        db.prepare(`
          INSERT INTO database_users (server_id, username, engine, host_scope, password_hash, privileges_json, databases_json)
          VALUES (?, ?, ?, '10.12.0.0/16', ?, ?, ?)
        `).run(
          resolvedServerId,
          payload.username.trim(),
          dbEngine,
          hashSecret(payload.password),
          JSON.stringify(['ALL PRIVILEGES']),
          JSON.stringify([cleanName]),
        );
      }

      this.appendAudit(
        actor,
        'DATABASE_CREATE',
        cleanName,
        `Created ${dbEngine} database on ${srv.name} (credentials hashed)`,
        resolvedServerId,
        'info',
        ipAddress,
      );
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }

    return {};
  }

  backupDatabase(actor: UserAccount, id: string, ipAddress: string): boolean {
    const numericId = this.parseNumericId(id);
    if (!numericId) return false;
    const row = db.prepare('SELECT * FROM databases WHERE id = ?').get(numericId) as DbRow | undefined;
    if (!row) return false;
    const dbInst = mapDatabaseRow(row);
    const nowIso = new Date().toISOString();
    const archiveName = `${dbInst.name}_${nowIso.slice(0, 10)}.sql.zst.enc`;
    const sizeGb = Number(Math.max(0.05, dbInst.sizeMb / 1024).toFixed(2));

    db.exec('BEGIN IMMEDIATE;');
    try {
      db.prepare('UPDATE databases SET last_backup_at = ? WHERE id = ?').run(nowIso, numericId);
      db.prepare(`
        INSERT INTO backups (server_id, name, backup_type, storage_location, size_gb, encrypted, checksum_verified, status, created_at)
        VALUES (?, ?, 'Database', 'S3-Compatible', ?, 1, 1, 'completed', ?)
      `).run(Number(dbInst.serverId), archiveName, sizeGb, nowIso);
      this.appendAudit(
        actor,
        'DATABASE_BACKUP',
        dbInst.name,
        `Created encrypted backup ${archiveName}`,
        dbInst.serverId,
        'info',
        ipAddress,
      );
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }
    return true;
  }

  deleteDatabase(actor: UserAccount, id: string, ipAddress: string): boolean {
    const numericId = this.parseNumericId(id);
    if (!numericId) return false;
    const row = db.prepare('SELECT * FROM databases WHERE id = ?').get(numericId) as DbRow | undefined;
    if (!row) return false;
    const removed = mapDatabaseRow(row);
    db.prepare('DELETE FROM databases WHERE id = ?').run(numericId);
    this.appendAudit(
      actor,
      'DATABASE_DELETE',
      removed.name,
      `Dropped ${removed.engine} database`,
      removed.serverId,
      'high-risk',
      ipAddress,
    );
    return true;
  }
}
