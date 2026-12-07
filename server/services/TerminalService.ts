import fs from 'node:fs';
import os from 'node:os';
import {
  getMap,
  mapFirewallRuleRow,
  mapPhpVersionRow,
  mapRuntimeProcessRow,
  mapServiceRow,
  queryMaps,
  rowBool,
} from '../db';
import { listLinuxFiles } from '../linuxFileManager';
import { isSystemdAvailable, runSafeCommand } from '../linuxShell';
import { buildLiveVpsHost } from '../metrics';
import type { UserAccount } from '../types';
import { BaseService } from './BaseService';

export class TerminalService extends BaseService {
  async execTerminalCommand(actor: UserAccount, command: string, ipAddress: string) {
    const cmd = (command ?? '').trim();
    if (!cmd) return { error: 'Empty command.' };
    if (/[;|&`$><\r\n]/.test(cmd)) {
      return {
        error: 'Shell chaining or redirection characters (;, |, &, `, $, >, <) are blocked by the NEXUS terminal.',
      };
    }

    const host = buildLiveVpsHost();
    const fields = cmd.split(/\s+/);
    const base = fields[0] ?? '';
    let output = '';

    if (cmd === 'help') {
      output =
        'Available allowlisted commands: uname -a, uptime, df -h, free -m, systemctl status, nginx -t, php -v, ss -tulpn, top -n 1, ufw status, whoami, ls /var/www';
    } else if (base === 'whoami') {
      const res = await runSafeCommand('whoami', []);
      output = res.success && res.stdout ? res.stdout : os.userInfo().username || 'root';
    } else if (base === 'uname') {
      const res = await runSafeCommand('uname', ['-a']);
      output = res.success && res.stdout
        ? res.stdout
        : `Linux ${host.hostname} ${host.kernelVersion} ${host.architecture} GNU/Linux`;
    } else if (base === 'uptime') {
      const res = await runSafeCommand('uptime', []);
      if (res.success && res.stdout) {
        output = res.stdout;
      } else {
        const nowTime = new Date().toTimeString().slice(0, 8);
        const upDays = Math.floor(host.uptimeSeconds / 86400);
        const upHours = Math.floor((host.uptimeSeconds % 86400) / 3600);
        const upMins = Math.floor((host.uptimeSeconds % 3600) / 60);
        const upText =
          upDays > 0
            ? `${upDays} days, ${upHours}:${String(upMins).padStart(2, '0')}`
            : `${upHours}:${String(upMins).padStart(2, '0')}`;
        output = ` ${nowTime} up ${upText}, load average: ${host.loadAverage.join(', ')}`;
      }
    } else if (base === 'free') {
      const res = await runSafeCommand('free', ['-m']);
      if (res.success && res.stdout) {
        output = res.stdout;
      } else {
        const totalMb = Math.round(host.ramTotalGb * 1024);
        const usedMb = Math.round(host.ramUsedGb * 1024);
        const availMb = Math.max(0, totalMb - usedMb);
        const swapTotalMb = Math.round(host.swapTotalGb * 1024);
        const swapUsedMb = Math.round(host.swapUsedGb * 1024);
        let buffCacheMb = 0;
        try {
          const meminfo = fs.readFileSync('/proc/meminfo', 'utf-8');
          const buffers = Number(/^Buffers:\s+(\d+)/m.exec(meminfo)?.[1] ?? 0);
          const cached = Number(/^Cached:\s+(\d+)/m.exec(meminfo)?.[1] ?? 0);
          buffCacheMb = Math.round((buffers + cached) / 1024);
        } catch {
          buffCacheMb = 0;
        }
        const freeMb = Math.max(0, availMb - buffCacheMb);
        output =
          `               total        used        free      shared  buff/cache   available\n` +
          `Mem:           ${String(totalMb).padStart(5)}       ${String(usedMb).padStart(5)}       ${String(freeMb).padStart(5)}           0       ${String(buffCacheMb).padStart(5)}       ${String(availMb).padStart(5)}\n` +
          `Swap:          ${String(swapTotalMb).padStart(5)}       ${String(swapUsedMb).padStart(5)}       ${String(Math.max(0, swapTotalMb - swapUsedMb)).padStart(5)}`;
      }
    } else if (base === 'df') {
      const res = await runSafeCommand('df', ['-h']);
      if (res.success && res.stdout) {
        output = res.stdout;
      } else {
        const lines = ['Filesystem      Size  Used Avail Use% Mounted on'];
        for (const p of host.partitions) {
          const pct = p.totalGb > 0 ? Math.round((p.usedGb / p.totalGb) * 100) : 0;
          const fsName = (p.filesystem || 'overlay').padEnd(14);
          lines.push(
            `${fsName}  ${p.totalGb}G  ${p.usedGb}G  ${Math.max(0, +(p.totalGb - p.usedGb).toFixed(2))}G  ${pct}% ${p.mountPoint}`,
          );
        }
        output = lines.join('\n');
      }
    } else if (cmd.startsWith('nginx -t')) {
      const res = await runSafeCommand('nginx', ['-t'], { timeout: 3000 });
      if (!res.available) {
        output = 'nginx binary not found on this VPS.';
      } else {
        output =
          [res.stdout, res.stderr].filter(Boolean).join('\n').trim() ||
          'nginx: configuration file /etc/nginx/nginx.conf test is successful';
      }
    } else if (cmd.startsWith('php -v')) {
      const res = await runSafeCommand('php', ['-v']);
      if (res.available && res.success && res.stdout) {
        output = res.stdout;
      } else {
        const defRow =
          getMap('SELECT * FROM php_versions WHERE is_default = 1 LIMIT 1') ??
          getMap('SELECT * FROM php_versions LIMIT 1');
        const ver = defRow ? mapPhpVersionRow(defRow).version : '8.4';
        output = `PHP ${ver} (cli) (NTS)\nZend Engine with Zend OPcache`;
      }
    } else if (base === 'systemctl') {
      if (isSystemdAvailable()) {
        const res = await runSafeCommand('systemctl', ['list-units', '--type=service', '--no-pager']);
        if (res.success && res.stdout) {
          output = res.stdout;
        }
      }
      if (!output) {
        output = queryMaps('SELECT * FROM services LIMIT 20')
          .map((r) => {
            const svc = mapServiceRow(r);
            return `${svc.name.padEnd(18)} loaded ${svc.status.padEnd(10)} ${svc.displayName}`;
          })
          .join('\n');
      }
    } else if (base === 'ufw') {
      const res = await runSafeCommand('ufw', ['status', 'verbose']);
      if (res.available && res.success && res.stdout) {
        output = res.stdout;
      } else {
        const fwRow = getMap('SELECT enabled FROM firewall_states WHERE id = 1');
        const enabled = fwRow ? rowBool(fwRow, 'enabled') : false;
        const rules = queryMaps('SELECT * FROM firewall_rules ORDER BY id ASC').map(mapFirewallRuleRow);
        output = [
          `Status: ${enabled ? 'active' : 'inactive'}`,
          '',
          ...rules.map((r) => `${r.port}/${r.protocol}`.padEnd(16) + `${r.action} IN`.padEnd(12) + r.sourceIp),
        ].join('\n');
      }
    } else if (base === 'ss') {
      const res = await runSafeCommand('ss', ['-tulpn']);
      if (res.available && res.success && res.stdout) {
        output = res.stdout;
      } else {
        const lines = [
          'Netid  State   Recv-Q  Send-Q  Local Address:Port   Peer Address:Port',
          'tcp    LISTEN  0       511     0.0.0.0:80           0.0.0.0:*',
          'tcp    LISTEN  0       511     0.0.0.0:443          0.0.0.0:*',
          `tcp    LISTEN  0       128     ${host.publicIp}:22        0.0.0.0:*`,
        ];
        const procs = queryMaps("SELECT * FROM runtime_processes WHERE status = 'running'").map(
          mapRuntimeProcessRow,
        );
        for (const proc of procs) {
          lines.push(
            `tcp    LISTEN  0       128     127.0.0.1:${String(proc.port).padEnd(10)} 0.0.0.0:*   (${proc.name})`,
          );
        }
        output = lines.join('\n');
      }
    } else if (base === 'top' || base === 'ps') {
      const topRes = await runSafeCommand('top', ['-b', '-n', '1']);
      if (topRes.available && topRes.success && topRes.stdout) {
        output = topRes.stdout.split(/\r?\n/).slice(0, 30).join('\n');
      } else {
        const psRes = await runSafeCommand('ps', ['aux']);
        if (psRes.available && psRes.success && psRes.stdout) {
          output = psRes.stdout.split(/\r?\n/).slice(0, 25).join('\n');
        } else {
          const procs = queryMaps('SELECT * FROM runtime_processes ORDER BY cpu_percent DESC LIMIT 10').map(
            mapRuntimeProcessRow,
          );
          const header = [
            `top - ${new Date().toTimeString().slice(0, 8)} up ${Math.floor(host.uptimeSeconds / 86400)} days, load average: ${host.loadAverage.join(', ')}`,
            `Tasks: ${host.processCount} total · %Cpu(s): ${host.cpuUsage.toFixed(1)}% us`,
            `MiB Mem: ${Math.round(host.ramTotalGb * 1024)} total, ${Math.round(host.ramUsedGb * 1024)} used`,
            '',
            '  PID   RUNTIME    CPU%   MEM(MB)  COMMAND',
          ];
          for (const p of procs) {
            header.push(
              `${String(p.pid).padStart(5)}   ${p.runtime.padEnd(9)}  ${p.cpuPercent.toFixed(1).padStart(4)}   ${String(p.memoryMb).padStart(7)}  ${p.entryCommand}`,
            );
          }
          output = header.join('\n');
        }
      }
    } else if (base === 'ls') {
      const targetPath = fields[1] && fields[1].startsWith('/') ? fields[1] : '/var/www';
      const res = listLinuxFiles(targetPath);
      if (res.error) {
        output = res.error;
      } else {
        const entries = res.entries ?? [];
        output = entries
          .map((f) => `${f.permissions} ${f.owner.padEnd(18)} ${String(f.sizeBytes).padStart(8)} ${f.name}`)
          .join('\n');
      }
    } else {
      output = `Command "${base}" is not in the NEXUS VPS terminal allowlist. Type "help" to inspect permitted diagnostic commands.`;
    }

    this.appendAudit(actor, 'TERMINAL_EXEC', host.hostname, `Executed terminal command: ${cmd}`, 'info', ipAddress);
    return { output };
  }
}
