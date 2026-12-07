import net from 'node:net';
import {
  execSql,
  getMap,
  mapFail2banRow,
  mapFirewallRuleRow,
  mapSslCertRow,
  mapWebsiteRow,
  rowBool,
} from '../db';
import {
  findBinary,
  isSystemdAvailable,
  provisionSslCertificateOnOs,
  readCertificateMetadataOnOs,
  removeSslCertificateOnOs,
  resolvePhpFpmSocketPath,
  runSafeCommand,
  syncCertbotLiveFilesToNginxSsl,
  syncNginxVhostOnOs,
} from '../linuxShell';
import {
  generateNginxVhostConfig,
  validateDomainOrWildcard,
  validatePortRule,
} from '../nexusRules';
import type { Fail2banJail, FirewallRule, SslCertificate, UserAccount, WebsiteLanguage } from '../types';
import { BaseService } from './BaseService';

export interface AddFirewallRulePayload {
  port?: string;
  protocol?: 'TCP' | 'UDP' | 'ANY';
  action?: 'ALLOW' | 'DENY';
  sourceIp?: string;
  comment?: string;
  allowLockoutRisk?: boolean;
}

export class SecurityService extends BaseService {
  async toggleFirewall(actor: UserAccount, ipAddress: string): Promise<boolean> {
    const row = getMap('SELECT enabled FROM firewall_states WHERE id = 1');
    const enabled = row ? rowBool(row, 'enabled') : false;
    const nextEnabled = !enabled;

    let osNote = 'panel state';
    const ufwBin = await findBinary('ufw');
    if (ufwBin) {
      const res = await runSafeCommand('ufw', ['--force', nextEnabled ? 'enable' : 'disable']);
      if (res.success) osNote = `ufw ${nextEnabled ? 'enabled' : 'disabled'}`;
    }

    execSql('INSERT OR REPLACE INTO firewall_states (id, enabled) VALUES (1, ?)', [
      nextEnabled ? 1 : 0,
    ]);
    this.appendAudit(
      actor,
      'FIREWALL_TOGGLE',
      'ufw',
      `${nextEnabled ? 'Enabled' : 'Disabled'} UFW firewall (${osNote})`,
      'high-risk',
      ipAddress,
    );
    return nextEnabled;
  }

  async addFirewallRule(actor: UserAccount, payload: AddFirewallRulePayload, ipAddress: string) {
    const action: 'ALLOW' | 'DENY' = payload.action === 'DENY' ? 'DENY' : 'ALLOW';
    const check = validatePortRule(
      payload.port ?? '',
      action,
      payload.sourceIp ?? '',
      Boolean(payload.allowLockoutRisk),
    );
    if (!check.valid) {
      return {
        error: check.error,
        requiresConfirmation: check.requiresConfirmation,
        warning: check.warning,
      };
    }

    const protocol: FirewallRule['protocol'] = payload.protocol || 'TCP';
    const sourceIp = (payload.sourceIp ?? '').trim() || '0.0.0.0/0';
    const comment = (payload.comment ?? '').trim() || 'Custom UFW policy';
    const port = (payload.port ?? '').trim();

    let osNote = 'panel state';
    const ufwBin = await findBinary('ufw');
    if (ufwBin && /^[0-9:-]+$/.test(port)) {
      const verb = action === 'DENY' ? 'deny' : 'allow';
      const args: string[] = [verb];
      if (sourceIp && sourceIp !== '0.0.0.0/0') {
        args.push('from', sourceIp, 'to', 'any', 'port', port);
      } else {
        args.push(protocol === 'ANY' ? port : `${port}/${protocol.toLowerCase()}`);
      }
      if (sourceIp && sourceIp !== '0.0.0.0/0' && protocol !== 'ANY') {
        args.push('proto', protocol.toLowerCase());
      }
      const res = await runSafeCommand('ufw', args);
      if (res.success) osNote = `ufw ${args.join(' ')}`;
    }

    const ins = execSql(
      `INSERT INTO firewall_rules (port, protocol, action, source_ip, comment, protected)
       VALUES (?, ?, ?, ?, ?, 0)`,
      [port, protocol, action, sourceIp, comment],
    );

    const rule: FirewallRule = {
      id: String(ins.lastInsertRowid),
      port,
      protocol,
      action,
      sourceIp,
      comment,
      protected: false,
    };

    const severity = rule.action === 'DENY' ? 'warning' : 'info';
    this.appendAudit(
      actor,
      'FIREWALL_ADD_RULE',
      `ufw:${rule.port}/${rule.protocol}`,
      `${rule.action} from ${rule.sourceIp} (${osNote})`,
      severity,
      ipAddress,
    );
    return { rule };
  }

  async removeFirewallRule(actor: UserAccount, id: string, ipAddress: string): Promise<boolean> {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return false;
    const row = getMap('SELECT * FROM firewall_rules WHERE id = ?', [numericId]);
    if (!row) return false;
    const removed = mapFirewallRuleRow(row);

    let osNote = 'panel state';
    const ufwBin = await findBinary('ufw');
    if (ufwBin && /^[0-9:-]+$/.test(removed.port)) {
      const verb = removed.action === 'DENY' ? 'deny' : 'allow';
      const target =
        removed.protocol === 'ANY'
          ? removed.port
          : `${removed.port}/${removed.protocol.toLowerCase()}`;
      const res = await runSafeCommand('ufw', ['--force', 'delete', verb, target]);
      if (res.success) osNote = `ufw delete ${verb} ${target}`;
    }

    execSql('DELETE FROM firewall_rules WHERE id = ?', [numericId]);
    this.appendAudit(
      actor,
      'FIREWALL_REMOVE_RULE',
      `ufw:${removed.port}/${removed.protocol}`,
      `Removed ${removed.action} rule (${osNote})`,
      'warning',
      ipAddress,
    );
    return true;
  }

  async unbanIp(
    actor: UserAccount,
    jailId: string,
    ipToUnban: string,
    ipAddress: string,
  ): Promise<Fail2banJail | null> {
    const cleanIp = ipToUnban.trim();
    if (net.isIP(cleanIp) === 0) return null;

    const numericJailId = this.parseNumericId(jailId);
    if (numericJailId <= 0) return null;
    const row = getMap('SELECT * FROM fail2ban_jails WHERE id = ?', [numericJailId]);
    if (!row) return null;
    const jail = mapFail2banRow(row);

    let osNote = 'panel state';
    if (/^[a-zA-Z0-9._-]+$/.test(jail.jail)) {
      const f2bBin = await findBinary('fail2ban-client');
      if (f2bBin) {
        const res = await runSafeCommand('fail2ban-client', ['set', jail.jail, 'unbanip', cleanIp]);
        if (res.success) osNote = `fail2ban-client unbanned ${cleanIp}`;
      }
    }

    jail.bannedIps = jail.bannedIps.filter((b) => b !== cleanIp);
    execSql('UPDATE fail2ban_jails SET banned_ips_json = ? WHERE id = ?', [
      JSON.stringify(jail.bannedIps),
      numericJailId,
    ]);
    this.appendAudit(
      actor,
      'FAIL2BAN_UNBAN',
      jail.jail,
      `Unbanned IP ${cleanIp} (${osNote})`,
      'info',
      ipAddress,
    );
    return jail;
  }

  async issueSsl(actor: UserAccount, domain: string, keyType: string, ipAddress: string) {
    const cleanDomain = domain.trim().toLowerCase();
    const check = validateDomainOrWildcard(cleanDomain);
    if (!check.valid) return { error: check.error };

    const existingCert = getMap(
      'SELECT id FROM ssl_certificates WHERE LOWER(domain) = LOWER(?) LIMIT 1',
      [cleanDomain],
    );
    if (existingCert) {
      return {
        error: `SSL certificate for "${cleanDomain}" already exists. Use Renew Now to renew it.`,
      };
    }

    const allowedKeyTypes = new Set(['ECDSA P-256', 'RSA 2048', 'RSA 4096']);
    const cleanKeyType = allowedKeyTypes.has(keyType) ? keyType : 'ECDSA P-256';

    const siteRow = getMap('SELECT * FROM websites WHERE LOWER(domain) = LOWER(?) LIMIT 1', [cleanDomain]);
    const matchedSite = siteRow ? mapWebsiteRow(siteRow) : null;

    const sslRes = await provisionSslCertificateOnOs(
      cleanDomain,
      cleanKeyType,
      matchedSite?.aliases ?? [],
      { webroot: matchedSite?.documentRoot },
    );

    const ins = execSql(
      `INSERT INTO ssl_certificates (domain, issuer, valid_from, valid_until, days_remaining, auto_renew, status, key_type)
       VALUES (?, ?, ?, ?, ?, 1, 'valid', ?)`,
      [
        cleanDomain,
        sslRes.issuer,
        sslRes.validFrom,
        sslRes.validUntil,
        sslRes.daysRemaining,
        sslRes.keyType,
      ],
    );

    if (matchedSite) {
      const lang: WebsiteLanguage = matchedSite.language || 'php';
      const nextVhost = generateNginxVhostConfig({
        domain: matchedSite.domain,
        aliases: matchedSite.aliases,
        ports: matchedSite.ports,
        documentRoot: matchedSite.documentRoot,
        language: lang,
        phpVersion: matchedSite.phpVersion,
        sslEnabled: true,
        sslCertPath: sslRes.certPath,
        sslKeyPath: sslRes.keyPath,
        phpSocketPath:
          lang === 'php' && !matchedSite.phpVersion.startsWith('Static')
            ? resolvePhpFpmSocketPath(matchedSite.runtimeVersion || matchedSite.phpVersion)
            : undefined,
        forceHttps: true,
        sitePreset: matchedSite.sitePreset,
        proxyTarget: matchedSite.proxyTarget,
      });
      execSql(
        'UPDATE websites SET ssl_enabled = 1, ssl_expiry_days = ?, vhost_config = ? WHERE id = ?',
        [sslRes.daysRemaining, nextVhost, Number(matchedSite.id)],
      );
      if (matchedSite.webServer === 'Nginx') {
        await syncNginxVhostOnOs(matchedSite.domain, nextVhost, matchedSite.status === 'active');
      }
    }

    const certificate: SslCertificate = {
      id: String(ins.lastInsertRowid),
      domain: cleanDomain,
      issuer: sslRes.issuer,
      validFrom: sslRes.validFrom,
      validUntil: sslRes.validUntil,
      daysRemaining: sslRes.daysRemaining,
      autoRenew: true,
      status: 'valid',
      keyType: sslRes.keyType,
    };

    this.appendAudit(
      actor,
      'SSL_ISSUE',
      certificate.domain,
      `Issued TLS certificate (${certificate.keyType}; ${sslRes.note})`,
      'info',
      ipAddress,
    );
    return {
      certificate,
      certPath: sslRes.certPath,
      keyPath: sslRes.keyPath,
      note: sslRes.note,
    };
  }

  async renewSsl(actor: UserAccount, id: string, ipAddress: string): Promise<boolean> {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return false;
    const row = getMap('SELECT * FROM ssl_certificates WHERE id = ?', [numericId]);
    if (!row) return false;
    const cert = mapSslCertRow(row);

    const certSlug = cert.domain
      .trim()
      .toLowerCase()
      .replace(/^\*\./, '')
      .replace(/[^a-zA-Z0-9._-]/g, '');

    const siteRow = getMap('SELECT * FROM websites WHERE LOWER(domain) = LOWER(?) LIMIT 1', [cert.domain]);
    const matchedSite = siteRow ? mapWebsiteRow(siteRow) : null;

    let osNote = 'panel state';
    let issuer = cert.issuer;
    let validFrom = new Date().toISOString().slice(0, 10);
    let validUntil = new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString().slice(0, 10);
    let daysRemaining = 90;
    let certPath = `/etc/nginx/ssl/${certSlug}/fullchain.pem`;
    let keyPath = `/etc/nginx/ssl/${certSlug}/privkey.key`;

    const certbotBin = await findBinary('certbot');
    let renewedWithCertbot = false;
    if (certbotBin && certSlug && !cert.domain.startsWith('*.') && !certSlug.endsWith('.local')) {
      const res = await runSafeCommand(
        'certbot',
        ['renew', '--cert-name', certSlug, '--non-interactive'],
        { timeout: 60_000 },
      );
      if (res.success) {
        const synced = syncCertbotLiveFilesToNginxSsl(certSlug);
        certPath = synced.certPath;
        keyPath = synced.keyPath;
        const meta = synced.synced ? await readCertificateMetadataOnOs(certPath) : null;
        if (meta) {
          if (meta.issuer) issuer = meta.issuer;
          validFrom = meta.validFrom;
          validUntil = meta.validUntil;
          daysRemaining = meta.daysRemaining;
        }
        osNote = `certbot renewed ${certSlug} (${certPath})`;
        renewedWithCertbot = true;
      }
    }

    if (!renewedWithCertbot) {
      const sslRes = await provisionSslCertificateOnOs(
        cert.domain,
        cert.keyType,
        matchedSite?.aliases ?? [],
        { webroot: matchedSite?.documentRoot },
      );
      issuer = sslRes.issuer;
      validFrom = sslRes.validFrom;
      validUntil = sslRes.validUntil;
      daysRemaining = sslRes.daysRemaining;
      certPath = sslRes.certPath;
      keyPath = sslRes.keyPath;
      osNote = sslRes.note;
    }

    execSql(
      "UPDATE ssl_certificates SET issuer = ?, valid_from = ?, valid_until = ?, days_remaining = ?, status = 'valid' WHERE id = ?",
      [issuer, validFrom, validUntil, daysRemaining, numericId],
    );

    if (matchedSite) {
      const lang: WebsiteLanguage = matchedSite.language || 'php';
      const nextVhost = generateNginxVhostConfig({
        domain: matchedSite.domain,
        aliases: matchedSite.aliases,
        ports: matchedSite.ports,
        documentRoot: matchedSite.documentRoot,
        language: lang,
        phpVersion: matchedSite.phpVersion,
        sslEnabled: true,
        sslCertPath: certPath,
        sslKeyPath: keyPath,
        phpSocketPath:
          lang === 'php' && !matchedSite.phpVersion.startsWith('Static')
            ? resolvePhpFpmSocketPath(matchedSite.runtimeVersion || matchedSite.phpVersion)
            : undefined,
        forceHttps: true,
        sitePreset: matchedSite.sitePreset,
        proxyTarget: matchedSite.proxyTarget,
      });
      execSql(
        'UPDATE websites SET ssl_enabled = 1, ssl_expiry_days = ?, vhost_config = ? WHERE id = ?',
        [daysRemaining, nextVhost, Number(matchedSite.id)],
      );
      if (matchedSite.webServer === 'Nginx') {
        await syncNginxVhostOnOs(matchedSite.domain, nextVhost, matchedSite.status === 'active');
      }
    } else if (isSystemdAvailable()) {
      await runSafeCommand('systemctl', ['reload', 'nginx']);
    } else {
      await runSafeCommand('nginx', ['-s', 'reload']);
    }

    this.appendAudit(
      actor,
      'SSL_RENEW',
      cert.domain,
      `Renewed TLS certificate (+${daysRemaining} days; ${osNote})`,
      'info',
      ipAddress,
    );
    return true;
  }

  async deleteSsl(actor: UserAccount, id: string, ipAddress: string): Promise<boolean> {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return false;
    const row = getMap('SELECT * FROM ssl_certificates WHERE id = ?', [numericId]);
    if (!row) return false;
    const removed = mapSslCertRow(row);

    const siteRow = getMap('SELECT * FROM websites WHERE LOWER(domain) = LOWER(?) LIMIT 1', [
      removed.domain,
    ]);
    const matchedSite = siteRow ? mapWebsiteRow(siteRow) : null;
    if (matchedSite && matchedSite.sslEnabled) {
      const lang: WebsiteLanguage = matchedSite.language || 'php';
      const nextVhost = generateNginxVhostConfig({
        domain: matchedSite.domain,
        aliases: matchedSite.aliases,
        ports: matchedSite.ports,
        documentRoot: matchedSite.documentRoot,
        language: lang,
        phpVersion: matchedSite.phpVersion,
        sslEnabled: false,
        phpSocketPath:
          lang === 'php' && !matchedSite.phpVersion.startsWith('Static')
            ? resolvePhpFpmSocketPath(matchedSite.runtimeVersion || matchedSite.phpVersion)
            : undefined,
        sitePreset: matchedSite.sitePreset,
        proxyTarget: matchedSite.proxyTarget,
      });
      execSql(
        'UPDATE websites SET ssl_enabled = 0, ssl_expiry_days = NULL, vhost_config = ? WHERE id = ?',
        [nextVhost, Number(matchedSite.id)],
      );
      if (matchedSite.webServer === 'Nginx') {
        await syncNginxVhostOnOs(matchedSite.domain, nextVhost, matchedSite.status === 'active');
      }
    }

    const removedFromOs = await removeSslCertificateOnOs(removed.domain);
    execSql('DELETE FROM ssl_certificates WHERE id = ?', [numericId]);
    this.appendAudit(
      actor,
      'SSL_DELETE',
      removed.domain,
      `Revoked and deleted SSL certificate (${removedFromOs ? 'removed files & DB' : 'removed from DB'})`,
      'high-risk',
      ipAddress,
    );
    return true;
  }
}
