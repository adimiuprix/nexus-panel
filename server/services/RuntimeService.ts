import type { PhpVersionEntry, RuntimeProcess, UserAccount } from '../../src/types/nexus.ts';
import { db, mapPhpVersionRow, mapRuntimeProcessRow } from '../db.ts';
import { BaseService, type DbRow } from './BaseService.ts';

export interface PhpActionPayload {
  version: string;
  action?: 'install' | 'remove' | 'toggle-fpm' | 'reload-fpm';
  extensionName?: string;
  phpIniSnippet?: string;
  setDefault?: boolean;
  fpmSettings?: {
    memoryLimit?: string;
    maxExecutionTime?: number;
    uploadMaxFilesize?: string;
    pmMode?: 'dynamic' | 'ondemand' | 'static';
    pmMaxChildren?: number;
  };
}

export class RuntimeService extends BaseService {
  phpAction(
    actor: UserAccount,
    payload: PhpActionPayload,
    ipAddress: string,
  ): { phpVersions?: PhpVersionEntry[]; error?: string } {
    const row =
      (db
        .prepare('SELECT * FROM php_versions WHERE version = ?')
        .get(payload.version || '8.4') as DbRow | undefined) ??
      (db.prepare('SELECT * FROM php_versions LIMIT 1').get() as DbRow | undefined);
    if (!row) return { error: 'PHP runtime not found.' };

    const php = mapPhpVersionRow(row);

    if (payload.action === 'install') {
      php.installed = true;
      php.fpmStatus = 'running';
      db.prepare("UPDATE php_versions SET installed = 1, fpm_status = 'running' WHERE version = ?").run(
        php.version,
      );
      this.appendAudit(
        actor,
        'PHP_INSTALL',
        `PHP ${php.version}`,
        `Installed PHP ${php.version} and PHP-FPM service`,
        null,
        'info',
        ipAddress,
      );
    } else if (payload.action === 'remove') {
      if (php.isDefault) {
        return { error: 'Cannot remove the active default PHP version.' };
      }
      db.prepare("UPDATE php_versions SET installed = 0, fpm_status = 'stopped' WHERE version = ?").run(
        php.version,
      );
      this.appendAudit(
        actor,
        'PHP_REMOVE',
        `PHP ${php.version}`,
        `Removed PHP ${php.version} packages`,
        null,
        'warning',
        ipAddress,
      );
    } else if (payload.action === 'toggle-fpm') {
      php.fpmStatus = php.fpmStatus === 'running' ? 'stopped' : 'running';
      db.prepare('UPDATE php_versions SET fpm_status = ? WHERE version = ?').run(
        php.fpmStatus,
        php.version,
      );
      this.appendAudit(
        actor,
        'PHP_FPM_TOGGLE',
        `php${php.version}-fpm`,
        `Changed PHP-FPM status to ${php.fpmStatus}`,
        null,
        'info',
        ipAddress,
      );
    } else if (payload.action === 'reload-fpm') {
      db.prepare("UPDATE php_versions SET fpm_status = 'running' WHERE version = ?").run(php.version);
      this.appendAudit(
        actor,
        'PHP_FPM_RELOAD',
        `php${php.version}-fpm`,
        `Gracefully reloaded PHP ${php.version}-FPM master pool`,
        null,
        'info',
        ipAddress,
      );
    } else if (payload.extensionName) {
      const ext = php.extensions.find((e) => e.name === payload.extensionName);
      if (!ext) return { error: `Extension "${payload.extensionName}" not found.` };
      ext.enabled = !ext.enabled;
      db.prepare('UPDATE php_versions SET extensions_json = ? WHERE version = ?').run(
        JSON.stringify(php.extensions),
        php.version,
      );
      this.appendAudit(
        actor,
        'PHP_EXT_TOGGLE',
        `php${php.version}-${ext.name}`,
        `${ext.enabled ? 'Enabled' : 'Disabled'} PHP ${php.version} extension`,
        null,
        'info',
        ipAddress,
      );
    } else if (payload.fpmSettings && typeof payload.fpmSettings === 'object') {
      const { memoryLimit, maxExecutionTime, uploadMaxFilesize, pmMode, pmMaxChildren } =
        payload.fpmSettings;
      if (memoryLimit) php.memoryLimit = String(memoryLimit).trim();
      if (typeof maxExecutionTime === 'number' && maxExecutionTime > 0) {
        php.maxExecutionTime = Math.round(maxExecutionTime);
      }
      if (uploadMaxFilesize) php.uploadMaxFilesize = String(uploadMaxFilesize).trim();
      if (pmMode === 'dynamic' || pmMode === 'ondemand' || pmMode === 'static') {
        php.pmMode = pmMode;
      }
      if (typeof pmMaxChildren === 'number' && pmMaxChildren > 0) {
        php.pmMaxChildren = Math.round(pmMaxChildren);
      }
      db.prepare(`
        UPDATE php_versions
        SET memory_limit = ?, max_execution_time = ?, upload_max_filesize = ?, pm_mode = ?, pm_max_children = ?
        WHERE version = ?
      `).run(
        php.memoryLimit,
        php.maxExecutionTime,
        php.uploadMaxFilesize,
        php.pmMode,
        php.pmMaxChildren,
        php.version,
      );
      this.appendAudit(
        actor,
        'PHP_FPM_POOL_UPDATE',
        `php${php.version}-fpm`,
        `Updated pool limits (${php.memoryLimit}, ${php.maxExecutionTime}s, ${php.pmMode} x${php.pmMaxChildren})`,
        null,
        'info',
        ipAddress,
      );
    } else if (typeof payload.phpIniSnippet === 'string') {
      db.prepare('UPDATE php_versions SET php_ini_snippet = ? WHERE version = ?').run(
        payload.phpIniSnippet,
        php.version,
      );
      this.appendAudit(
        actor,
        'PHP_INI_UPDATE',
        `php${php.version}.ini`,
        'Updated php.ini directives and reloaded FPM',
        null,
        'info',
        ipAddress,
      );
    } else if (payload.setDefault) {
      db.exec('BEGIN IMMEDIATE;');
      try {
        db.prepare('UPDATE php_versions SET is_default = 0').run();
        db.prepare('UPDATE php_versions SET is_default = 1 WHERE version = ?').run(php.version);
        this.appendAudit(
          actor,
          'PHP_SET_DEFAULT',
          `PHP ${php.version}`,
          `Switched CLI & default FPM version to PHP ${php.version}`,
          null,
          'info',
          ipAddress,
        );
        db.exec('COMMIT;');
      } catch (err) {
        db.exec('ROLLBACK;');
        throw err;
      }
    }

    const all = (db.prepare('SELECT * FROM php_versions ORDER BY version DESC').all() as DbRow[]).map(
      mapPhpVersionRow,
    );
    return { phpVersions: all };
  }

  runtimeProcessAction(
    actor: UserAccount,
    id: string,
    action: 'start' | 'stop' | 'restart',
    ipAddress: string,
  ): RuntimeProcess | null {
    const numericId = this.parseNumericId(id);
    if (!numericId) return null;
    const row = db.prepare('SELECT * FROM runtime_processes WHERE id = ?').get(numericId) as
      | DbRow
      | undefined;
    if (!row) return null;
    const proc = mapRuntimeProcessRow(row);
    proc.status = action === 'stop' ? 'stopped' : 'running';
    proc.cpuPercent = proc.status === 'stopped' ? 0 : Number((8 + Math.random() * 14).toFixed(1));
    db.prepare('UPDATE runtime_processes SET status = ?, cpu_percent = ? WHERE id = ?').run(
      proc.status,
      proc.cpuPercent,
      numericId,
    );
    this.appendAudit(
      actor,
      'RUNTIME_PROCESS_CONTROL',
      proc.name,
      `${action} executed on ${proc.runtime} process`,
      proc.serverId,
      'info',
      ipAddress,
    );
    return proc;
  }
}
