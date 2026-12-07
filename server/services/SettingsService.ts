import crypto from 'node:crypto';
import { digestToken, execSql, getMap, mapApiTokenRow, mapThresholdsRow } from '../db';
import { initialThresholds, type AlertRuleThresholds, type UserAccount } from '../types';
import { BaseService } from './BaseService';

export class SettingsService extends BaseService {
  saveThresholds(
    actor: UserAccount,
    next: Partial<AlertRuleThresholds>,
    ipAddress: string,
  ): AlertRuleThresholds {
    const row = getMap('SELECT * FROM alert_thresholds WHERE id = 1');
    const current = row ? mapThresholdsRow(row) : initialThresholds();

    const merged: AlertRuleThresholds = {
      cpuPercent: next.cpuPercent || current.cpuPercent,
      ramPercent: next.ramPercent || current.ramPercent,
      diskPercent: next.diskPercent || current.diskPercent,
      sslExpiryDays: next.sslExpiryDays || current.sslExpiryDays,
      emailEnabled: next.emailEnabled ?? current.emailEnabled,
      telegramEnabled: next.telegramEnabled ?? current.telegramEnabled,
      inAppEnabled: next.inAppEnabled ?? current.inAppEnabled,
    };

    execSql(
      `INSERT OR REPLACE INTO alert_thresholds (id, cpu_percent, ram_percent, disk_percent, ssl_expiry_days, email_enabled, telegram_enabled, in_app_enabled)
       VALUES (1, ?, ?, ?, ?, ?, ?, ?)`,
      [
        merged.cpuPercent,
        merged.ramPercent,
        merged.diskPercent,
        merged.sslExpiryDays,
        merged.emailEnabled ? 1 : 0,
        merged.telegramEnabled ? 1 : 0,
        merged.inAppEnabled ? 1 : 0,
      ],
    );

    this.appendAudit(
      actor,
      'SETTINGS_THRESHOLDS',
      'monitoring.alerts',
      'Updated alert thresholds and notification channels',
      'info',
      ipAddress,
    );
    return merged;
  }

  createToken(actor: UserAccount, name: string, role: string, ipAddress: string) {
    const cleanName = (name ?? '').trim();
    if (!cleanName) return { error: 'Token name is required.' };
    const rawSecret = `nxp_live_${crypto.randomBytes(12).toString('hex')}`;
    const prefix = rawSecret.slice(0, 13);
    const cleanRole = role || 'Operator';

    execSql(
      `INSERT INTO api_tokens (name, prefix, token_hash, role, last_used_at, expires_at)
       VALUES (?, ?, ?, ?, 'Never', '2027-12-01')`,
      [cleanName, prefix, digestToken(rawSecret), cleanRole],
    );
    this.appendAudit(
      actor,
      'API_TOKEN_CREATE',
      cleanName,
      `Issued scoped API token (${cleanRole})`,
      'info',
      ipAddress,
    );
    return { plaintextOnce: rawSecret };
  }

  revokeToken(actor: UserAccount, id: string, ipAddress: string): boolean {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return false;
    const row = getMap('SELECT * FROM api_tokens WHERE id = ?', [numericId]);
    if (!row) return false;
    const removed = mapApiTokenRow(row);
    execSql('DELETE FROM api_tokens WHERE id = ?', [numericId]);
    this.appendAudit(actor, 'API_TOKEN_REVOKE', removed.name, 'Revoked API token', 'warning', ipAddress);
    return true;
  }
}
