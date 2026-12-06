import type { UserAccount } from '../../src/types/nexus.ts';
import { db, mapPhpVersionRow, mapServerRow, mapServiceRow } from '../db.ts';
import { listLinuxFiles } from '../linuxFileManager.ts';
import { BaseService, type DbRow } from './BaseService.ts';

export class TerminalService extends BaseService {
  execTerminalCommand(
    actor: UserAccount,
    serverId: string,
    command: string,
    ipAddress: string,
  ): { output?: string; error?: string } {
    const cmd = command.trim();
    if (!cmd) return { error: 'Empty command.' };

    const resolvedServerId = this.resolveServerId(serverId);
    const srvRow = db.prepare('SELECT * FROM servers WHERE id = ?').get(resolvedServerId) as DbRow;
    const srv = this.getLiveServerOverlay(mapServerRow(srvRow));

    let output = '';
    const base = cmd.split(/\s+/)[0];
    if (cmd === 'help') {
      output =
        'Available allowlisted commands: uname -a, uptime, df -h, free -m, systemctl status, nginx -t, php -v, ss -tulpn, top -n 1, whoami, ls /var/www';
    } else if (base === 'whoami') {
      output = 'nexus-admin';
    } else if (cmd.startsWith('uname')) {
      output = `Linux ${srv.hostname} ${srv.kernelVersion} #48-Ubuntu SMP PREEMPT_DYNAMIC ${srv.architecture} GNU/Linux`;
    } else if (base === 'uptime') {
      output = ` 16:50:12 up ${Math.floor(srv.uptimeSeconds / 86400)} days, 1 user, load average: ${srv.loadAverage.join(', ')}`;
    } else if (cmd.startsWith('free')) {
      const totalMb = Math.round(srv.ramTotalGb * 1024);
      const usedMb = Math.round(srv.ramUsedGb * 1024);
      output = `               total        used        free      shared  buff/cache   available\nMem:           ${totalMb}       ${usedMb}        ${totalMb - usedMb}         412        3120        ${totalMb - usedMb + 1800}\nSwap:           ${srv.swapTotalGb * 1024}         ${Math.round(srv.swapUsedGb * 1024)}        ${srv.swapTotalGb * 1024 - Math.round(srv.swapUsedGb * 1024)}`;
    } else if (cmd.startsWith('df')) {
      output = [
        'Filesystem      Size  Used Avail Use% Mounted on',
        ...srv.partitions.map(
          (p) =>
            `/dev/nvme0n1p1  ${p.totalGb}G  ${p.usedGb}G  ${p.totalGb - p.usedGb}G  ${Math.round((p.usedGb / p.totalGb) * 100)}% ${p.mountPoint}`,
        ),
      ].join('\n');
    } else if (cmd.startsWith('nginx -t')) {
      output =
        'nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\nnginx: configuration file /etc/nginx/nginx.conf test is successful';
    } else if (cmd.startsWith('php -v')) {
      const defRow =
        (db.prepare('SELECT * FROM php_versions WHERE is_default = 1 LIMIT 1').get() as
          | DbRow
          | undefined) ??
        (db.prepare('SELECT * FROM php_versions LIMIT 1').get() as DbRow);
      const def = mapPhpVersionRow(defRow);
      output = `PHP ${def.version}.4 (cli) (built: Nov 21 2026 11:04:12) (NTS)\nCopyright (c) The PHP Group\nZend Engine v4.4.0, with Zend OPcache v${def.version}.4`;
    } else if (cmd.startsWith('systemctl')) {
      const services = (
        db.prepare('SELECT * FROM services WHERE server_id = ?').all(Number(srv.id)) as DbRow[]
      ).map(mapServiceRow);
      output = services
        .map((s) => `${s.name.padEnd(18)} loaded ${s.status.padEnd(10)} ${s.displayName}`)
        .join('\n');
    } else if (cmd.startsWith('ss')) {
      output =
        'Netid  State   Recv-Q  Send-Q  Local Address:Port   Peer Address:Port\ntcp    LISTEN  0       511     0.0.0.0:80           0.0.0.0:*\ntcp    LISTEN  0       511     0.0.0.0:443          0.0.0.0:*\ntcp    LISTEN  0       128     10.12.0.14:22        0.0.0.0:*';
    } else if (cmd.startsWith('ls')) {
      const lsRes = listLinuxFiles('/var/www');
      const entries = lsRes.entries ?? [];
      output = entries
        .map(
          (f) => `${f.permissions} ${f.owner.padEnd(18)} ${String(f.sizeBytes).padStart(8)} ${f.name}`,
        )
        .join('\n');
    } else {
      output = `Command "${base}" is not in the NEXUS Agent allowlist. Type "help" to inspect permitted diagnostic commands.`;
    }

    this.appendAudit(
      actor,
      'TERMINAL_EXEC',
      srv.name,
      `Executed terminal command: ${cmd}`,
      srv.id,
      'info',
      ipAddress,
    );
    return { output };
  }
}
