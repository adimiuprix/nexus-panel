import { GoogleGenAI } from '@google/genai';
import {
  getMap,
  mapAlertRow,
  mapPhpVersionRow,
  mapSslCertRow,
  queryMaps,
} from '../db';
import {
  readLiveFail2banStateOnOs,
  readLiveFirewallStateOnOs,
  readLiveServicesOnOs,
} from '../linuxShell';
import { buildLiveVpsHost } from '../metrics';
import type {
  AlertEvent,
  PhpVersionEntry,
  SslCertificate,
  SystemService,
  VpsHost,
} from '../types';
import { BaseService } from './BaseService';

export interface DiagnosticsPayload {
  question: string;
  focus: 'infrastructure_root_cause' | 'security_hardening' | 'webserver_tuning';
}

export class DiagnosticsService extends BaseService {
  async runDiagnostics(payload: DiagnosticsPayload): Promise<{ analysis: string }> {
    const host = buildLiveVpsHost();

    const ramPct = Math.round((host.ramUsedGb / Math.max(1, host.ramTotalGb)) * 100);
    const diskPct = Math.round((host.diskUsedGb / Math.max(1, host.diskTotalGb)) * 100);

    const [liveFirewall, liveFail2ban, liveServices] = await Promise.all([
      readLiveFirewallStateOnOs(),
      readLiveFail2banStateOnOs(),
      readLiveServicesOnOs(),
    ]);
    const serverServices = liveServices.services;
    const inactiveServices = serverServices
      .filter((svc) => svc.status !== 'active')
      .map((svc) => svc.name);

    const serverAlerts = queryMaps(
      'SELECT * FROM alerts WHERE acknowledged = 0',
    ).map(mapAlertRow);
    const ruleCount = liveFirewall.rules.length;
    const fwEnabled = liveFirewall.enabled;
    const bannedCount = liveFail2ban.jails.reduce(
      (acc, jail) => acc + jail.bannedIps.length,
      0,
    );

    const expiringSsl = queryMaps(
      'SELECT * FROM ssl_certificates WHERE days_remaining <= 30',
    ).map(mapSslCertRow);

    const defaultPhpRow =
      getMap('SELECT * FROM php_versions WHERE is_default = 1 LIMIT 1') ??
      getMap('SELECT * FROM php_versions LIMIT 1');
    const defaultPhp: PhpVersionEntry = defaultPhpRow
      ? mapPhpVersionRow(defaultPhpRow)
      : {
          version: '8.4',
          installed: true,
          isDefault: true,
          fpmStatus: 'running',
          memoryLimit: '256M',
          maxExecutionTime: 60,
          uploadMaxFilesize: '64M',
          pmMode: 'dynamic',
          pmMaxChildren: 20,
          extensions: [],
          phpIniSnippet: '',
        };

    const apiKey = (process.env.GEMINI_API_KEY ?? '').trim();
    if (apiKey) {
      const aiText = await this.callGemini(
        apiKey,
        host,
        payload,
        ramPct,
        diskPct,
        serverServices,
        serverAlerts,
        ruleCount,
        fwEnabled,
        liveFirewall.installed,
        liveFail2ban.installed,
        liveFail2ban.running,
        bannedCount,
        expiringSsl,
        defaultPhp,
      );
      if (aiText) return { analysis: aiText };
    }

    if (payload.focus === 'security_hardening') {
      const fwSummary = !liveFirewall.installed
        ? 'Not installed on host'
        : fwEnabled
          ? `Active (${ruleCount} live rule(s))`
          : `Inactive (${ruleCount} rule(s))`;
      const f2bSummary = !liveFail2ban.installed
        ? 'Not installed on host'
        : !liveFail2ban.running
          ? 'Installed (daemon stopped)'
          : `${liveFail2ban.jails.length} active jail(s), ${bannedCount} banned IP(s)`;

      const lines: string[] = [
        `Summary (${host.hostname} · Security Posture)`,
        `Query: "${payload.question.trim()}"`,
        `UFW Firewall: ${fwSummary} · Fail2ban: ${f2bSummary}`,
        '',
        'Root Cause Signals',
        `- ${
          !liveFirewall.installed
            ? 'WARNING: UFW firewall binary is not installed on this Linux host.'
            : fwEnabled
              ? 'Host UFW firewall policy is enforced on public interfaces.'
              : 'WARNING: Host UFW firewall is installed but currently disabled.'
        }`,
        `- ${
          !liveFail2ban.installed
            ? 'WARNING: Fail2ban is not installed on this Linux host.'
            : !liveFail2ban.running
              ? 'WARNING: Fail2ban service is currently stopped.'
              : `Fail2ban is monitoring ${liveFail2ban.jails.length} jail(s) with ${bannedCount} currently banned IP(s).`
        }`,
        `- Expiring or critical SSL certificates within 30 days: ${expiringSsl.length}.${
          expiringSsl.length > 0
            ? ` (${expiringSsl.map((c) => `${c.domain}: ${c.daysRemaining}d`).join(', ')}).`
            : ''
        }`,
        `- Active unacknowledged alerts on ${host.hostname}: ${serverAlerts.length}.`,
        '',
        'Recommended Actions',
        !liveFirewall.installed
          ? '- apt-get update && apt-get install -y ufw && ufw allow 22/tcp && ufw allow 80,443/tcp && ufw --force enable'
          : fwEnabled
            ? '- ufw status numbered   # Verify SSH (22/tcp) is restricted to your trusted admin IP or key-only login'
            : '- ufw --force enable && ufw allow 80,443/tcp && ufw allow 22/tcp',
        !liveFail2ban.installed
          ? '- apt-get install -y fail2ban && systemctl enable --now fail2ban'
          : !liveFail2ban.running
            ? '- systemctl enable --now fail2ban && fail2ban-client status'
            : '- fail2ban-client status sshd && systemctl reload fail2ban',
        expiringSsl.length > 0
          ? `- certbot renew --cert-name ${expiringSsl[0].domain} --nginx`
          : '- certbot renew --dry-run   # Confirm ACME auto-renewal timer health',
      ];
      return { analysis: lines.join('\n') };
    }

    const lines: string[] = [
      `Summary (${host.hostname} · ${host.os})`,
      `Query: "${payload.question.trim()}"`,
      `CPU: ${host.cpuUsage}% (${host.cpuCores} vCPU, load ${host.loadAverage.join(', ')}) · RAM: ${host.ramUsedGb}/${host.ramTotalGb} GB (${ramPct}%) · Disk: ${diskPct}%`,
      '',
      'Root Cause Signals',
      `- Systemd unit state: ${serverServices.length - inactiveServices.length}/${serverServices.length} active (inactive: ${inactiveServices.join(', ') || 'none'}).`,
      `- Active PHP-FPM runtime: PHP ${defaultPhp.version} (${defaultPhp.pmMode}, pm.max_children=${defaultPhp.pmMaxChildren}, memory_limit=${defaultPhp.memoryLimit}).`,
      `- Unacknowledged VPS alerts: ${serverAlerts.length}.${serverAlerts.length > 0 ? ` (${serverAlerts[0].title})` : ''}`,
      '',
      'Recommended Actions',
      `- php-fpm${defaultPhp.version} -t && systemctl reload php${defaultPhp.version}-fpm`,
      '- nginx -t && systemctl reload nginx',
      ramPct > 80
        ? `- Reduce pm.max_children from ${defaultPhp.pmMaxChildren} to ${Math.max(12, Math.floor(defaultPhp.pmMaxChildren * 0.75))} in /etc/php/${defaultPhp.version}/fpm/pool.d/www.conf`
        : '- Current headroom is healthy; monitor p95 worker memory and opcache hit ratio via VPS Monitor.',
    ];
    return { analysis: lines.join('\n') };
  }

  private async callGemini(
    apiKey: string,
    host: VpsHost,
    payload: DiagnosticsPayload,
    ramPct: number,
    diskPct: number,
    serverServices: SystemService[],
    serverAlerts: AlertEvent[],
    ruleCount: number,
    fwEnabled: boolean,
    fwInstalled: boolean,
    f2bInstalled: boolean,
    f2bRunning: boolean,
    bannedCount: number,
    expiringSsl: SslCertificate[],
    defaultPhp: PhpVersionEntry,
  ): Promise<string | null> {
    try {
      const ai = new GoogleGenAI({ apiKey });
      const contextSummary = [
        `Self-Hosted VPS: ${host.hostname} (${host.os}, ${host.cpuCores} vCPU, IP ${host.ipAddress})`,
        `Focus: ${payload.focus}`,
        `Metrics: CPU ${host.cpuUsage}%, Load ${host.loadAverage.join(', ')}, RAM ${host.ramUsedGb}/${host.ramTotalGb} GB (${ramPct}%), Disk ${diskPct}%`,
        `Firewall (UFW): ${fwInstalled ? `${fwEnabled ? 'active' : 'inactive'} (${ruleCount} rules)` : 'not installed'}`,
        `Fail2ban: ${f2bInstalled ? `${f2bRunning ? 'running' : 'stopped'} (${bannedCount} banned IPs)` : 'not installed'}`,
        `Services: ${serverServices.map((s) => `${s.name}:${s.status}`).join(', ') || 'none'}`,
        `Unacknowledged Alerts: ${serverAlerts.map((a) => `[${a.severity}] ${a.title}`).join('; ') || 'none'}`,
        `Expiring SSL (<=30d): ${expiringSsl.map((c) => `${c.domain} (${c.daysRemaining}d)`).join(', ') || 'none'}`,
        `Default PHP: ${defaultPhp.version} (${defaultPhp.pmMode}, max_children=${defaultPhp.pmMaxChildren}, memory_limit=${defaultPhp.memoryLimit})`,
      ].join('\n');

      const prompt = `You are an SRE / Linux server engineer assisting inside the NEXUS Self-Hosted VPS Control Panel.\nProvide a concise, plain-text root-cause diagnosis with sections "Summary", "Root Cause Signals", and "Recommended Actions" (exact safe Linux/nginx/ufw/php-fpm commands).\n\nVPS Snapshot:\n${contextSummary}\n\nOperator Question:\n${payload.question.trim()}`;

      const resp = await ai.models.generateContent({
        model: 'gemini-2.5-flash',
        contents: prompt,
      });
      const text = resp.text?.trim();
      return text || null;
    } catch {
      return null;
    }
  }
}
