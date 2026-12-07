import fs from 'node:fs';
import path from 'node:path';
import { execSql, getMap, mapPhpVersionRow, mapRuntimeProcessRow, queryMaps, runInTransaction } from '../db';
import { findBinary, isSystemdAvailable, runSafeCommand, vpsShell } from '../linuxShell';
import type { RuntimeProcess, UserAccount } from '../types';
import { BaseService } from './BaseService';

export interface PhpActionPayload {
  version?: string;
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
  async phpAction(actor: UserAccount, payload: PhpActionPayload, ipAddress: string) {
    const version = payload.version || '8.4';
    let row = getMap('SELECT * FROM php_versions WHERE version = ?', [version]);
    if (!row) row = getMap('SELECT * FROM php_versions LIMIT 1');
    if (!row) return { error: 'PHP runtime not found.' };

    const php = mapPhpVersionRow(row);
    const cleanVer = /^\d+\.\d+$/.test(php.version) ? php.version : '8.4';
    const fpmUnit = `php${cleanVer}-fpm`;
    const action = payload.action;

    if (action === 'install') {
      let osNote = 'panel state';
      if (isSystemdAvailable()) {
        const aptRes = await runSafeCommand('apt-get', ['install', '-y', fpmUnit], { timeout: 60_000 });
        if (aptRes.available && aptRes.success) {
          await runSafeCommand('systemctl', ['enable', '--now', fpmUnit]);
          osNote = `apt + systemctl active (${fpmUnit})`;
        } else if (aptRes.available) {
          osNote = `apt exit ${aptRes.code}; panel state updated`;
        }
      }
      execSql("UPDATE php_versions SET installed = 1, fpm_status = 'running' WHERE version = ?", [php.version]);
      this.appendAudit(
        actor,
        'PHP_INSTALL',
        `PHP ${php.version}`,
        `Installed PHP ${php.version} and PHP-FPM service (${osNote})`,
        'info',
        ipAddress,
      );
    } else if (action === 'remove') {
      if (php.isDefault) return { error: 'Cannot remove the active default PHP version.' };
      let osNote = 'panel state';
      if (isSystemdAvailable()) {
        await runSafeCommand('systemctl', ['stop', fpmUnit]);
        const aptRes = await runSafeCommand('apt-get', ['remove', '-y', fpmUnit], { timeout: 60_000 });
        if (aptRes.available && aptRes.success) osNote = `apt removed ${fpmUnit}`;
      }
      execSql("UPDATE php_versions SET installed = 0, fpm_status = 'stopped' WHERE version = ?", [php.version]);
      this.appendAudit(
        actor,
        'PHP_REMOVE',
        `PHP ${php.version}`,
        `Removed PHP ${php.version} packages (${osNote})`,
        'warning',
        ipAddress,
      );
    } else if (action === 'toggle-fpm') {
      const nextStatus = php.fpmStatus === 'running' ? 'stopped' : 'running';
      let osNote = 'panel state';
      if (isSystemdAvailable()) {
        const subcmd = nextStatus === 'running' ? 'start' : 'stop';
        const res = await runSafeCommand('systemctl', [subcmd, fpmUnit]);
        if (res.success) osNote = `systemctl ${subcmd} ${fpmUnit}`;
      }
      execSql('UPDATE php_versions SET fpm_status = ? WHERE version = ?', [nextStatus, php.version]);
      this.appendAudit(
        actor,
        'PHP_FPM_TOGGLE',
        fpmUnit,
        `Changed PHP-FPM status to ${nextStatus} (${osNote})`,
        'info',
        ipAddress,
      );
    } else if (action === 'reload-fpm') {
      let osNote = 'panel state';
      if (isSystemdAvailable()) {
        const res = await runSafeCommand('systemctl', ['reload', fpmUnit]);
        if (res.success) osNote = `systemctl reload ${fpmUnit}`;
      }
      execSql("UPDATE php_versions SET fpm_status = 'running' WHERE version = ?", [php.version]);
      this.appendAudit(
        actor,
        'PHP_FPM_RELOAD',
        fpmUnit,
        `Gracefully reloaded PHP ${php.version}-FPM master pool (${osNote})`,
        'info',
        ipAddress,
      );
    } else if (payload.extensionName) {
      const extIdx = php.extensions.findIndex((e) => e.name === payload.extensionName);
      if (extIdx < 0) return { error: `Extension "${payload.extensionName}" not found.` };
      php.extensions[extIdx].enabled = !php.extensions[extIdx].enabled;
      const safeExt = /^[a-zA-Z0-9_-]+$/.test(payload.extensionName) ? payload.extensionName : '';
      let osNote = 'panel state';
      if (safeExt && isSystemdAvailable()) {
        const modCmd = php.extensions[extIdx].enabled ? 'phpenmod' : 'phpdismod';
        const modRes = await runSafeCommand(modCmd, ['-v', cleanVer, safeExt]);
        if (modRes.success) {
          await runSafeCommand('systemctl', ['reload', fpmUnit]);
          osNote = `${modCmd} ${safeExt}`;
        }
      }
      execSql('UPDATE php_versions SET extensions_json = ? WHERE version = ?', [
        JSON.stringify(php.extensions),
        php.version,
      ]);
      this.appendAudit(
        actor,
        'PHP_EXT_TOGGLE',
        `php${php.version}-${payload.extensionName}`,
        `${php.extensions[extIdx].enabled ? 'Enabled' : 'Disabled'} PHP ${php.version} extension (${osNote})`,
        'info',
        ipAddress,
      );
    } else if (payload.fpmSettings) {
      const fpmCfg = payload.fpmSettings;
      if (fpmCfg.memoryLimit) php.memoryLimit = fpmCfg.memoryLimit;
      if (fpmCfg.maxExecutionTime && fpmCfg.maxExecutionTime > 0) php.maxExecutionTime = fpmCfg.maxExecutionTime;
      if (fpmCfg.uploadMaxFilesize) php.uploadMaxFilesize = fpmCfg.uploadMaxFilesize;
      if (fpmCfg.pmMode === 'dynamic' || fpmCfg.pmMode === 'ondemand' || fpmCfg.pmMode === 'static') {
        php.pmMode = fpmCfg.pmMode;
      }
      if (fpmCfg.pmMaxChildren && fpmCfg.pmMaxChildren > 0) php.pmMaxChildren = fpmCfg.pmMaxChildren;

      let osNote = 'panel state';
      const poolDir = `/etc/php/${cleanVer}/fpm/pool.d`;
      const customPoolFile = path.resolve(poolDir, 'zz-nexus-pool.conf');
      if (fs.existsSync(poolDir) && customPoolFile.startsWith(`${poolDir}${path.sep}`)) {
        try {
          const poolContent = [
            '[www]',
            `pm = ${php.pmMode}`,
            `pm.max_children = ${php.pmMaxChildren}`,
            `php_admin_value[memory_limit] = ${php.memoryLimit}`,
            `php_admin_value[max_execution_time] = ${php.maxExecutionTime}`,
            `php_admin_value[upload_max_filesize] = ${php.uploadMaxFilesize}`,
          ].join('\n') + '\n';
          await vpsShell.writeFile(customPoolFile, poolContent);
          if (isSystemdAvailable()) {
            await runSafeCommand('systemctl', ['reload', fpmUnit]);
          }
          osNote = `wrote ${customPoolFile}`;
        } catch {
          // keep panel state fallback
        }
      }

      execSql(
        `UPDATE php_versions
         SET memory_limit = ?, max_execution_time = ?, upload_max_filesize = ?, pm_mode = ?, pm_max_children = ?
         WHERE version = ?`,
        [
          php.memoryLimit,
          php.maxExecutionTime,
          php.uploadMaxFilesize,
          php.pmMode,
          php.pmMaxChildren,
          php.version,
        ],
      );
      this.appendAudit(
        actor,
        'PHP_FPM_POOL_UPDATE',
        fpmUnit,
        `Updated pool limits (${php.memoryLimit}, ${php.maxExecutionTime}s, ${php.pmMode} x${php.pmMaxChildren}) — ${osNote}`,
        'info',
        ipAddress,
      );
    } else if (payload.phpIniSnippet !== undefined) {
      let osNote = 'panel state';
      const iniDir = `/etc/php/${cleanVer}/fpm/conf.d`;
      const iniPath = path.resolve(iniDir, '99-nexus.ini');
      if (fs.existsSync(iniDir) && iniPath.startsWith(`${iniDir}${path.sep}`)) {
        try {
          await vpsShell.writeFile(iniPath, `${payload.phpIniSnippet.trim()}\n`);
          if (isSystemdAvailable()) {
            await runSafeCommand('systemctl', ['reload', fpmUnit]);
          }
          osNote = `wrote ${iniPath}`;
        } catch {
          // keep panel state fallback
        }
      }
      execSql('UPDATE php_versions SET php_ini_snippet = ? WHERE version = ?', [
        payload.phpIniSnippet,
        php.version,
      ]);
      this.appendAudit(
        actor,
        'PHP_INI_UPDATE',
        `php${php.version}.ini`,
        `Updated php.ini directives (${osNote})`,
        'info',
        ipAddress,
      );
    } else if (payload.setDefault) {
      const cliBin = `/usr/bin/php${cleanVer}`;
      if (fs.existsSync(cliBin)) {
        await runSafeCommand('update-alternatives', ['--set', 'php', cliBin]);
      }
      runInTransaction(() => {
        execSql('UPDATE php_versions SET is_default = 0');
        execSql('UPDATE php_versions SET is_default = 1 WHERE version = ?', [php.version]);
        this.appendAudit(
          actor,
          'PHP_SET_DEFAULT',
          `PHP ${php.version}`,
          `Switched CLI & default FPM version to PHP ${php.version}`,
          'info',
          ipAddress,
        );
      });
    }

    const phpVersions = queryMaps('SELECT * FROM php_versions ORDER BY version DESC').map(mapPhpVersionRow);
    return { phpVersions };
  }

  async runtimeProcessAction(
    actor: UserAccount,
    id: string,
    action: string,
    ipAddress: string,
  ): Promise<RuntimeProcess | null> {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return null;
    const row = getMap('SELECT * FROM runtime_processes WHERE id = ?', [numericId]);
    if (!row) return null;

    const proc = mapRuntimeProcessRow(row);
    const safeName = /^[a-zA-Z0-9._-]+$/.test(proc.name) ? proc.name : '';
    let osNote = 'panel state';

    const pm2Bin = await findBinary('pm2');
    if (pm2Bin && safeName) {
      const pm2Verb = action === 'stop' ? 'stop' : action === 'restart' ? 'restart' : 'start';
      const res = await runSafeCommand('pm2', [pm2Verb, safeName]);
      if (res.success) {
        osNote = `pm2 ${pm2Verb} ${safeName}`;
      }
    } else if (action === 'stop' && proc.pid > 100 && proc.pid !== process.pid) {
      try {
        process.kill(proc.pid, 0);
        process.kill(proc.pid, 'SIGTERM');
        osNote = `sent SIGTERM to PID ${proc.pid}`;
      } catch {
        // PID not active in this container
      }
    }

    if (action === 'stop') {
      proc.status = 'stopped';
      proc.cpuPercent = 0;
    } else {
      proc.status = 'running';
      proc.cpuPercent = Math.round((8 + Math.random() * 14) * 10) / 10;
    }
    execSql('UPDATE runtime_processes SET status = ?, cpu_percent = ? WHERE id = ?', [
      proc.status,
      proc.cpuPercent,
      numericId,
    ]);
    this.appendAudit(
      actor,
      'RUNTIME_PROCESS_CONTROL',
      proc.name,
      `${action} executed on ${proc.runtime} process (${osNote})`,
      'info',
      ipAddress,
    );
    return proc;
  }
}
