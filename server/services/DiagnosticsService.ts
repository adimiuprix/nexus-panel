import { GoogleGenAI } from '@google/genai';
import {
  db,
  mapAlertRow,
  mapFail2banRow,
  mapFirewallRuleRow,
  mapPhpVersionRow,
  mapServerRow,
  mapServiceRow,
  mapSslCertRow,
} from '../db.ts';
import { BaseService, type DbRow } from './BaseService.ts';

export class DiagnosticsService extends BaseService {
  async runDiagnostics(payload: {
    serverId: string;
    question: string;
    focus: 'infrastructure_root_cause' | 'security_hardening' | 'webserver_tuning';
  }): Promise<{ analysis: string }> {
    const resolvedServerId = this.resolveServerId(payload.serverId);
    const srvRow = db.prepare('SELECT * FROM servers WHERE id = ?').get(resolvedServerId) as DbRow;
    const srv = this.getLiveServerOverlay(mapServerRow(srvRow));

    const ramPct = Math.round((srv.ramUsedGb / Math.max(1, srv.ramTotalGb)) * 100);
    const diskPct = Math.round((srv.diskUsedGb / Math.max(1, srv.diskTotalGb)) * 100);

    const serverServices = (
      db.prepare('SELECT * FROM services WHERE server_id = ?').all(resolvedServerId) as DbRow[]
    ).map(mapServiceRow);
    const inactiveServices = serverServices.filter((s) => s.status !== 'active');

    const serverAlerts = (
      db
        .prepare('SELECT * FROM alerts WHERE server_id = ? AND acknowledged = 0')
        .all(resolvedServerId) as DbRow[]
    ).map(mapAlertRow);

    const serverRules = (
      db.prepare('SELECT * FROM firewall_rules WHERE server_id = ?').all(resolvedServerId) as DbRow[]
    ).map(mapFirewallRuleRow);

    const fwRow = db
      .prepare('SELECT enabled FROM firewall_states WHERE server_id = ?')
      .get(resolvedServerId) as { enabled: number } | undefined;
    const fwEnabled = Boolean(fwRow?.enabled);

    const f2bJails = (
      db.prepare('SELECT * FROM fail2ban_jails WHERE server_id = ?').all(resolvedServerId) as DbRow[]
    ).map(mapFail2banRow);
    const bannedCount = f2bJails.reduce((sum, j) => sum + j.bannedIps.length, 0);

    const expiringSsl = (
      db
        .prepare('SELECT * FROM ssl_certificates WHERE server_id = ? AND days_remaining <= 30')
        .all(resolvedServerId) as DbRow[]
    ).map(mapSslCertRow);

    const defaultPhpRow =
      (db.prepare('SELECT * FROM php_versions WHERE is_default = 1 LIMIT 1').get() as
        | DbRow
        | undefined) ??
      (db.prepare('SELECT * FROM php_versions LIMIT 1').get() as DbRow);
    const defaultPhp = mapPhpVersionRow(defaultPhpRow);

    const apiKey = (process.env.GEMINI_API_KEY ?? '').trim();
    if (apiKey) {
      try {
        const ai = new GoogleGenAI({ apiKey });
        const contextSummary = [
          `Target Server: ${srv.name} (${srv.os}, ${srv.cpuCores} vCPU, IP ${srv.ipAddress})`,
          `Focus: ${payload.focus}`,
          `Metrics: CPU ${srv.cpuUsage}%, Load ${srv.loadAverage.join(' ')}, RAM ${srv.ramUsedGb}/${srv.ramTotalGb} GB (${ramPct}%), Disk ${diskPct}%`,
          `Firewall: ${fwEnabled ? 'ENABLED' : 'DISABLED'} (${serverRules.length} rules), Fail2ban banned IPs: ${bannedCount}`,
          `Services: ${serverServices.map((s) => `${s.name}:${s.status}`).join(', ') || 'none'}`,
          `Unacknowledged Alerts: ${serverAlerts.map((a) => `[${a.severity}] ${a.title}`).join('; ') || 'none'}`,
          `Expiring SSL (<=30d): ${expiringSsl.map((c) => `${c.domain} (${c.daysRemaining}d)`).join(', ') || 'none'}`,
          `Default PHP: ${defaultPhp.version} (${defaultPhp.pmMode}, max_children=${defaultPhp.pmMaxChildren}, memory_limit=${defaultPhp.memoryLimit})`,
        ].join('\n');

        const response = await ai.models.generateContent({
          model: 'gemini-4-hydrogen',
          contents: `You are an SRE / Linux server engineer assisting inside the NEXUS Server Control Panel.\nProvide a concise, plain-text root-cause diagnosis with sections "Summary", "Root Cause Signals", and "Recommended Actions" (exact safe Linux/nginx/ufw/php-fpm commands).\n\nServer Snapshot:\n${contextSummary}\n\nOperator Question:\n${payload.question.trim()}`,
        });
        const text = response.text?.trim();
        if (text) {
          return { analysis: text };
        }
      } catch {
        // Fall back to deterministic diagnostics if external API call fails
      }
    }

    if (payload.focus === 'security_hardening') {
      return {
        analysis: [
          `Summary (${srv.name} · Security Posture)`,
          `Query: "${payload.question.trim()}"`,
          `UFW Firewall: ${fwEnabled ? 'ENABLED' : 'DISABLED'} (${serverRules.length} active rules) · Fail2ban active bans: ${bannedCount}`,
          '',
          'Root Cause Signals',
          `- ${fwEnabled ? 'Host firewall policy is enforced on public interfaces.' : 'WARNING: Host UFW firewall is currently disabled on this node.'}`,
          `- Expiring or critical SSL certificates within 30 days: ${expiringSsl.length}${expiringSsl.length > 0 ? ` (${expiringSsl.map((c) => `${c.domain}: ${c.daysRemaining}d`).join(', ')})` : ''}.`,
          `- Active unacknowledged alerts on ${srv.name}: ${serverAlerts.length}.`,
          '',
          'Recommended Actions',
          fwEnabled
            ? '- ufw status numbered   # Verify SSH (22/tcp) is restricted to bastion CIDR 10.12.0.0/16'
            : '- ufw --force enable && ufw allow 80,443/tcp && ufw allow from 10.12.0.0/16 to any port 22',
          expiringSsl.length > 0
            ? `- certbot renew --cert-name ${expiringSsl[0].domain} --nginx`
            : '- certbot renew --dry-run   # Confirm ACME auto-renewal timer health',
          '- fail2ban-client status sshd && systemctl reload fail2ban',
        ].join('\n'),
      };
    }

    return {
      analysis: [
        `Summary (${srv.name} · ${srv.os})`,
        `Query: "${payload.question.trim()}"`,
        `CPU: ${srv.cpuUsage}% (${srv.cpuCores} vCPU, load ${srv.loadAverage.join(' ')}) · RAM: ${srv.ramUsedGb}/${srv.ramTotalGb} GB (${ramPct}%) · Disk: ${diskPct}%`,
        '',
        'Root Cause Signals',
        `- Systemd unit state: ${serverServices.length - inactiveServices.length}/${serverServices.length} active${inactiveServices.length ? ` (inactive: ${inactiveServices.map((s) => s.name).join(', ')})` : ''}.`,
        `- Active PHP-FPM runtime: PHP ${defaultPhp.version} (${defaultPhp.pmMode}, pm.max_children=${defaultPhp.pmMaxChildren}, memory_limit=${defaultPhp.memoryLimit}).`,
        `- Unacknowledged server alerts: ${serverAlerts.length}${serverAlerts.length > 0 ? ` (${serverAlerts[0].title})` : ''}.`,
        '',
        'Recommended Actions',
        `- php-fpm${defaultPhp.version} -t && systemctl reload php${defaultPhp.version}-fpm`,
        '- nginx -t && systemctl reload nginx',
        ramPct > 80
          ? `- Reduce pm.max_children from ${defaultPhp.pmMaxChildren} to ${Math.max(12, Math.floor(defaultPhp.pmMaxChildren * 0.75))} in /etc/php/${defaultPhp.version}/fpm/pool.d/www.conf`
          : '- Current headroom is healthy; monitor p95 worker memory and opcache hit ratio via VPS Monitor.',
      ].join('\n'),
    };
  }
}
