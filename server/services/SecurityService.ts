import type {
  Fail2banJail,
  FirewallRule,
  SslCertificate,
  UserAccount,
} from '../../src/types/nexus.ts';
import { validateDomainName, validatePortRule } from '../../src/utils/nexusRules.ts';
import {
  db,
  mapFail2banRow,
  mapFirewallRuleRow,
  mapSslCertRow,
} from '../db.ts';
import { BaseService, type DbRow } from './BaseService.ts';

export class SecurityService extends BaseService {
  toggleFirewall(actor: UserAccount, serverId: string, ipAddress: string): boolean {
    const resolvedServerId = this.resolveServerId(serverId);
    const row = db
      .prepare('SELECT enabled FROM firewall_states WHERE server_id = ?')
      .get(resolvedServerId) as { enabled: number } | undefined;
    const nextEnabled = !(row ? Boolean(row.enabled) : false);
    db.prepare('INSERT OR REPLACE INTO firewall_states (server_id, enabled) VALUES (?, ?)').run(
      resolvedServerId,
      nextEnabled ? 1 : 0,
    );
    this.appendAudit(
      actor,
      'FIREWALL_TOGGLE',
      'ufw',
      `${nextEnabled ? 'Enabled' : 'Disabled'} UFW firewall`,
      resolvedServerId,
      'high-risk',
      ipAddress,
    );
    return nextEnabled;
  }

  addFirewallRule(
    actor: UserAccount,
    payload: {
      serverId: string;
      port: string;
      protocol: 'TCP' | 'UDP' | 'ANY';
      action: 'ALLOW' | 'DENY';
      sourceIp: string;
      comment: string;
      allowLockoutRisk?: boolean;
    },
    ipAddress: string,
  ): {
    rule?: FirewallRule;
    error?: string;
    requiresConfirmation?: boolean;
    warning?: string;
  } {
    const check = validatePortRule(
      String(payload.port ?? ''),
      payload.action === 'DENY' ? 'DENY' : 'ALLOW',
      String(payload.sourceIp ?? '0.0.0.0/0'),
      Boolean(payload.allowLockoutRisk),
    );
    if (!check.valid) {
      return {
        error: check.error,
        requiresConfirmation: check.requiresConfirmation,
        warning: check.warning,
      };
    }

    const resolvedServerId = this.resolveServerId(payload.serverId);
    const rule: FirewallRule = {
      id: '0',
      serverId: String(resolvedServerId),
      port: String(payload.port).trim(),
      protocol: payload.protocol || 'TCP',
      action: payload.action === 'DENY' ? 'DENY' : 'ALLOW',
      sourceIp: String(payload.sourceIp || '0.0.0.0/0').trim(),
      comment: String(payload.comment || 'Custom UFW policy').trim(),
    };

    const res = db.prepare(`
      INSERT INTO firewall_rules (server_id, port, protocol, action, source_ip, comment, protected)
      VALUES (?, ?, ?, ?, ?, ?, 0)
    `).run(resolvedServerId, rule.port, rule.protocol, rule.action, rule.sourceIp, rule.comment);
    rule.id = String(res.lastInsertRowid);

    this.appendAudit(
      actor,
      'FIREWALL_ADD_RULE',
      `ufw:${rule.port}/${rule.protocol}`,
      `${rule.action} from ${rule.sourceIp}`,
      resolvedServerId,
      rule.action === 'DENY' ? 'warning' : 'info',
      ipAddress,
    );
    return { rule };
  }

  removeFirewallRule(actor: UserAccount, id: string, ipAddress: string): boolean {
    const numericId = this.parseNumericId(id);
    if (!numericId) return false;
    const row = db.prepare('SELECT * FROM firewall_rules WHERE id = ?').get(numericId) as DbRow | undefined;
    if (!row) return false;
    const removed = mapFirewallRuleRow(row);
    db.prepare('DELETE FROM firewall_rules WHERE id = ?').run(numericId);
    this.appendAudit(
      actor,
      'FIREWALL_REMOVE_RULE',
      `ufw:${removed.port}/${removed.protocol}`,
      `Removed ${removed.action} rule`,
      removed.serverId,
      'warning',
      ipAddress,
    );
    return true;
  }

  unbanIp(
    actor: UserAccount,
    jailId: string,
    ipToUnban: string,
    ipAddress: string,
  ): Fail2banJail | null {
    const numericJailId = this.parseNumericId(jailId);
    if (!numericJailId) return null;
    const row = db.prepare('SELECT * FROM fail2ban_jails WHERE id = ?').get(numericJailId) as
      | DbRow
      | undefined;
    if (!row) return null;
    const jail = mapFail2banRow(row);
    jail.bannedIps = jail.bannedIps.filter((b) => b !== ipToUnban);
    db.prepare('UPDATE fail2ban_jails SET banned_ips_json = ? WHERE id = ?').run(
      JSON.stringify(jail.bannedIps),
      numericJailId,
    );
    this.appendAudit(
      actor,
      'FAIL2BAN_UNBAN',
      jail.jail,
      `Unbanned IP ${ipToUnban}`,
      jail.serverId,
      'info',
      ipAddress,
    );
    return jail;
  }

  issueSsl(
    actor: UserAccount,
    serverId: string,
    domain: string,
    keyType: string,
    ipAddress: string,
  ): { certificate?: SslCertificate; error?: string } {
    const check = validateDomainName(String(domain ?? ''));
    if (!check.valid) return { error: check.error };
    const resolvedServerId = this.resolveServerId(serverId);
    const cert: SslCertificate = {
      id: '0',
      serverId: String(resolvedServerId),
      domain: domain.trim().toLowerCase(),
      issuer: "Let's Encrypt E6",
      validFrom: new Date().toISOString().slice(0, 10),
      validUntil: new Date(Date.now() + 90 * 86400_000).toISOString().slice(0, 10),
      daysRemaining: 90,
      autoRenew: true,
      status: 'valid',
      keyType: keyType || 'ECDSA P-256',
    };
    const res = db.prepare(`
      INSERT INTO ssl_certificates (server_id, domain, issuer, valid_from, valid_until, days_remaining, auto_renew, status, key_type)
      VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
    `).run(
      resolvedServerId,
      cert.domain,
      cert.issuer,
      cert.validFrom,
      cert.validUntil,
      cert.daysRemaining,
      cert.status,
      cert.keyType,
    );
    cert.id = String(res.lastInsertRowid);
    this.appendAudit(
      actor,
      'SSL_ISSUE',
      cert.domain,
      `Issued ACME certificate (${cert.keyType})`,
      resolvedServerId,
      'info',
      ipAddress,
    );
    return { certificate: cert };
  }

  renewSsl(actor: UserAccount, id: string, ipAddress: string): boolean {
    const numericId = this.parseNumericId(id);
    if (!numericId) return false;
    const row = db.prepare('SELECT * FROM ssl_certificates WHERE id = ?').get(numericId) as DbRow | undefined;
    if (!row) return false;
    const cert = mapSslCertRow(row);
    const validFrom = new Date().toISOString().slice(0, 10);
    const validUntil = new Date(Date.now() + 90 * 86400_000).toISOString().slice(0, 10);
    db.prepare(
      "UPDATE ssl_certificates SET valid_from = ?, valid_until = ?, days_remaining = 90, status = 'valid' WHERE id = ?",
    ).run(validFrom, validUntil, numericId);
    this.appendAudit(
      actor,
      'SSL_RENEW',
      cert.domain,
      "Renewed Let's Encrypt certificate (+90 days)",
      cert.serverId,
      'info',
      ipAddress,
    );
    return true;
  }

  deleteSsl(actor: UserAccount, id: string, ipAddress: string): boolean {
    const numericId = this.parseNumericId(id);
    if (!numericId) return false;
    const row = db.prepare('SELECT * FROM ssl_certificates WHERE id = ?').get(numericId) as DbRow | undefined;
    if (!row) return false;
    const removed = mapSslCertRow(row);
    db.prepare('DELETE FROM ssl_certificates WHERE id = ?').run(numericId);
    this.appendAudit(
      actor,
      'SSL_DELETE',
      removed.domain,
      'Revoked and deleted SSL certificate',
      removed.serverId,
      'high-risk',
      ipAddress,
    );
    return true;
  }
}
