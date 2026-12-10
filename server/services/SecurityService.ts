import net from 'node:net';
import {
  execSql,
  getMap,
  mapSslCertRow,
  mapWebsiteRow,
} from '../db';
import {
  extractAddedUfwDeleteTokens,
  findBinary,
  isSystemdAvailable,
  provisionSslCertificateOnOs,
  readCertificateMetadataOnOs,
  readLiveFail2banJailOnOs,
  readLiveFail2banStateOnOs,
  readLiveFirewallStateOnOs,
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
  async toggleFirewall(
    actor: UserAccount,
    ipAddress: string,
  ): Promise<{ enabled: boolean; error?: string; status?: number }> {
    const current = await readLiveFirewallStateOnOs();
    if (!current.installed) {
      return {
        enabled: false,
        status: 503,
        error: 'UFW is not installed on this Linux host.',
      };
    }

    const nextEnabled = !current.enabled;
    const res = await runSafeCommand('ufw', ['--force', nextEnabled ? 'enable' : 'disable']);
    if (!res.success) {
      return {
        enabled: current.enabled,
        status: 400,
        error: res.stderr || res.stdout || 'Failed to update UFW firewall status.',
      };
    }

    const after = await readLiveFirewallStateOnOs();
    this.appendAudit(
      actor,
      'FIREWALL_TOGGLE',
      'ufw',
      `${after.enabled ? 'Enabled' : 'Disabled'} UFW firewall on Linux host`,
      'high-risk',
      ipAddress,
    );
    return { enabled: after.enabled };
  }

  async addFirewallRule(
    actor: UserAccount,
    payload: AddFirewallRulePayload,
    ipAddress: string,
  ): Promise<{
    rule?: FirewallRule;
    error?: string;
    status?: number;
    requiresConfirmation?: boolean;
    warning?: string;
  }> {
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
        status: 400,
        requiresConfirmation: check.requiresConfirmation,
        warning: check.warning,
      };
    }

    const ufwBin = await findBinary('ufw');
    if (!ufwBin) {
      return {
        error: 'UFW is not installed on this Linux host.',
        status: 503,
      };
    }

    const protocol: FirewallRule['protocol'] =
      payload.protocol === 'UDP' || payload.protocol === 'ANY' ? payload.protocol : 'TCP';
    const rawSource = (payload.sourceIp ?? '').trim();
    const sourceIp = !rawSource || rawSource === '0.0.0.0/0' || rawSource === 'Anywhere' ? 'Anywhere' : rawSource;
    const cleanComment = (payload.comment ?? '').replace(/[\r\n\0'"]/g, '').trim().slice(0, 120);
    const port = (payload.port ?? '').trim();

    const verb = action === 'DENY' ? 'deny' : 'allow';
    const args: string[] = [verb];
    if (sourceIp !== 'Anywhere') {
      args.push('from', sourceIp, 'to', 'any', 'port', port);
      if (protocol !== 'ANY') {
        args.push('proto', protocol.toLowerCase());
      }
    } else {
      args.push(protocol === 'ANY' ? port : `${port}/${protocol.toLowerCase()}`);
    }
    if (cleanComment) {
      args.push('comment', cleanComment);
    }

    const res = await runSafeCommand('ufw', args);
    if (!res.success) {
      return {
        error: res.stderr || res.stdout || 'Failed to apply UFW rule on Linux host.',
        status: 400,
      };
    }

    const liveFw = await readLiveFirewallStateOnOs();
    const matched = [...liveFw.rules]
      .reverse()
      .find(
        (r) =>
          r.port === port &&
          r.action === action &&
          (protocol === 'ANY' || r.protocol === protocol || r.protocol === 'ANY'),
      );

    const rule: FirewallRule = matched ?? {
      id: String(liveFw.rules.length || 1),
      port,
      protocol,
      action,
      sourceIp,
      comment: cleanComment || 'UFW live rule',
      protected: action === 'ALLOW' && (port === '22' || port === '3000'),
    };

    const severity = rule.action === 'DENY' ? 'warning' : 'info';
    this.appendAudit(
      actor,
      'FIREWALL_ADD_RULE',
      `ufw:${rule.port}/${rule.protocol}`,
      `${rule.action} from ${rule.sourceIp} (live ufw)`,
      severity,
      ipAddress,
    );
    return { rule };
  }

  async removeFirewallRule(
    actor: UserAccount,
    id: string,
    ipAddress: string,
  ): Promise<{ ok: boolean; status?: number; error?: string }> {
    const ufwBin = await findBinary('ufw');
    if (!ufwBin) {
      return { ok: false, status: 503, error: 'UFW is not installed on this Linux host.' };
    }

    const cleanId = id.trim();
    if (/^\d+$/.test(cleanId)) {
      const liveFw = await readLiveFirewallStateOnOs();
      const existing = liveFw.rules.find((r) => r.id === cleanId);
      if (!existing) {
        return { ok: false, status: 404, error: 'Firewall rule not found.' };
      }

      const res = await runSafeCommand('ufw', ['--force', 'delete', cleanId]);
      if (!res.success) {
        return {
          ok: false,
          status: 400,
          error: res.stderr || res.stdout || 'Failed to delete UFW rule on host.',
        };
      }

      this.appendAudit(
        actor,
        'FIREWALL_REMOVE_RULE',
        `ufw:${existing.port}/${existing.protocol}`,
        `Removed ${existing.action} rule #${cleanId} (live ufw)`,
        'warning',
        ipAddress,
      );
      return { ok: true };
    }

    if (/^added-\d+$/.test(cleanId)) {
      const addedRes = await runSafeCommand('ufw', ['show', 'added']);
      const tokens = addedRes.success ? extractAddedUfwDeleteTokens(addedRes.stdout, cleanId) : null;
      if (!tokens) {
        return { ok: false, status: 404, error: 'Firewall rule not found.' };
      }
      const res = await runSafeCommand('ufw', ['--force', 'delete', ...tokens]);
      if (!res.success) {
        return {
          ok: false,
          status: 400,
          error: res.stderr || res.stdout || 'Failed to delete queued UFW rule on host.',
        };
      }
      this.appendAudit(
        actor,
        'FIREWALL_REMOVE_RULE',
        `ufw:${cleanId}`,
        `Removed queued rule ${tokens.join(' ')} (live ufw)`,
        'warning',
        ipAddress,
      );
      return { ok: true };
    }

    return { ok: false, status: 404, error: 'Firewall rule not found.' };
  }

  async unbanIp(
    actor: UserAccount,
    jailId: string,
    ipToUnban: string,
    ipAddress: string,
  ): Promise<{ jail?: Fail2banJail; status?: number; error?: string }> {
    const cleanIp = ipToUnban.trim();
    if (net.isIP(cleanIp) === 0) {
      return { status: 400, error: 'Invalid IP address.' };
    }

    const cleanJail = jailId.trim();
    if (!/^[a-zA-Z0-9._-]+$/.test(cleanJail)) {
      return { status: 404, error: 'Invalid Fail2ban jail identifier.' };
    }

    const liveF2b = await readLiveFail2banStateOnOs();
    if (!liveF2b.installed) {
      return { status: 503, error: 'Fail2ban is not installed on this Linux host.' };
    }
    if (!liveF2b.running) {
      return { status: 503, error: 'Fail2ban service is not running on this Linux host.' };
    }

    const matched = liveF2b.jails.find((j) => j.jail === cleanJail);
    if (!matched) {
      return { status: 404, error: `Fail2ban jail "${cleanJail}" not found.` };
    }

    const res = await runSafeCommand('fail2ban-client', ['set', cleanJail, 'unbanip', cleanIp]);
    if (!res.success) {
      return {
        status: 400,
        error: res.stderr || res.stdout || `Failed to unban ${cleanIp} from ${cleanJail}.`,
      };
    }

    const updated =
      (await readLiveFail2banJailOnOs(cleanJail)) ?? {
        ...matched,
        bannedIps: matched.bannedIps.filter((b) => b !== cleanIp),
      };

    this.appendAudit(
      actor,
      'FAIL2BAN_UNBAN',
      cleanJail,
      `Unbanned IP ${cleanIp} via fail2ban-client`,
      'info',
      ipAddress,
    );
    return { jail: updated };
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
