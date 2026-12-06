import crypto from 'node:crypto';
import type { AlertRuleThresholds, UserAccount, UserRole } from '../../src/types/nexus.ts';
import { db, digestToken, mapApiTokenRow, mapThresholdsRow } from '../db.ts';
import { BaseService, type DbRow } from './BaseService.ts';

export class SettingsService extends BaseService {
  saveThresholds(
    actor: UserAccount,
    next: AlertRuleThresholds,
    ipAddress: string,
  ): AlertRuleThresholds {
    const current = mapThresholdsRow(
      db.prepare('SELECT * FROM alert_thresholds WHERE id = 1').get() as DbRow | undefined,
    );
    const merged: AlertRuleThresholds = {
      cpuPercent: Number(next.cpuPercent ?? current.cpuPercent),
      ramPercent: Number(next.ramPercent ?? current.ramPercent),
      diskPercent: Number(next.diskPercent ?? current.diskPercent),
      sslExpiryDays: Number(next.sslExpiryDays ?? current.sslExpiryDays),
      emailEnabled: next.emailEnabled ?? current.emailEnabled,
      telegramEnabled: next.telegramEnabled ?? current.telegramEnabled,
      inAppEnabled: next.inAppEnabled ?? current.inAppEnabled,
    };
    db.prepare(`
      INSERT OR REPLACE INTO alert_thresholds (id, cpu_percent, ram_percent, disk_percent, ssl_expiry_days, email_enabled, telegram_enabled, in_app_enabled)
      VALUES (1, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      merged.cpuPercent,
      merged.ramPercent,
      merged.diskPercent,
      merged.sslExpiryDays,
      merged.emailEnabled ? 1 : 0,
      merged.telegramEnabled ? 1 : 0,
      merged.inAppEnabled ? 1 : 0,
    );
    this.appendAudit(
      actor,
      'SETTINGS_THRESHOLDS',
      'monitoring.alerts',
      'Updated alert thresholds and notification channels',
      null,
      'info',
      ipAddress,
    );
    return merged;
  }

  createToken(
    actor: UserAccount,
    name: string,
    role: UserRole,
    ipAddress: string,
  ): { plaintextOnce?: string; error?: string } {
    if (!name?.trim()) return { error: 'Token name is required.' };
    const cleanName = name.trim();
    const rawSecret = `nxp_live_${crypto.randomBytes(12).toString('hex')}`;
    const prefix = rawSecret.slice(0, 13);
    db.prepare(`
      INSERT INTO api_tokens (name, prefix, token_hash, role, last_used_at, expires_at)
      VALUES (?, ?, ?, ?, 'Never', '2027-12-01')
    `).run(cleanName, prefix, digestToken(rawSecret), role || 'Operator');
    this.appendAudit(
      actor,
      'API_TOKEN_CREATE',
      cleanName,
      `Issued scoped API token (${role})`,
      null,
      'info',
      ipAddress,
    );
    return { plaintextOnce: rawSecret };
  }

  revokeToken(actor: UserAccount, id: string, ipAddress: string): boolean {
    const numericId = this.parseNumericId(id);
    if (!numericId) return false;
    const row = db.prepare('SELECT * FROM api_tokens WHERE id = ?').get(numericId) as DbRow | undefined;
    if (!row) return false;
    const removed = mapApiTokenRow(row);
    db.prepare('DELETE FROM api_tokens WHERE id = ?').run(numericId);
    this.appendAudit(
      actor,
      'API_TOKEN_REVOKE',
      removed.name,
      'Revoked API token',
      null,
      'warning',
      ipAddress,
    );
    return true;
  }
}
