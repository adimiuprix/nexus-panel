import crypto from 'node:crypto';
import type { ServerNode, UserAccount } from '../../src/types/nexus.ts';
import { validateIpAddress } from '../../src/utils/nexusRules.ts';
import { db, mapServerRow } from '../db.ts';
import { BaseService, type DbRow } from './BaseService.ts';

export class ServerNodeService extends BaseService {
  addServer(
    actor: UserAccount,
    payload: {
      name: string;
      hostname: string;
      ipAddress: string;
      os: string;
      region: string;
      group: string;
      tags: string;
    },
    ipAddress: string,
  ): { server?: ServerNode; error?: string } {
    if (!payload.name?.trim() || !payload.hostname?.trim()) {
      return { error: 'Server name and hostname are required.' };
    }
    const ipCheck = validateIpAddress(String(payload.ipAddress ?? ''));
    if (!ipCheck.valid) {
      return { error: ipCheck.error };
    }

    const enrollmentToken = `nxp_enroll_${crypto.randomBytes(8).toString('hex')}`;
    const cleanIp = payload.ipAddress.trim();
    const newServer: ServerNode = {
      id: '0',
      name: payload.name.trim(),
      hostname: payload.hostname.trim(),
      ipAddress: cleanIp,
      publicIp: cleanIp,
      os: payload.os || 'Ubuntu 24.04.1 LTS',
      kernelVersion: '6.8.0-48-generic',
      architecture: 'x86_64',
      cpuModel: 'AMD EPYC Virtual Core',
      cpuCores: 4,
      ramTotalGb: 16,
      ramUsedGb: 2.1,
      swapTotalGb: 2,
      swapUsedGb: 0,
      diskTotalGb: 160,
      diskUsedGb: 24,
      cpuUsage: 11.4,
      loadAverage: [0.32, 0.28, 0.21],
      networkInMbps: 14.2,
      networkOutMbps: 19.6,
      uptimeSeconds: 180,
      processCount: 94,
      status: 'enrolling',
      agentStatus: 'pending',
      agentVersion: '1.6.0',
      enrollmentToken,
      group: payload.group || 'General Pool',
      tags: String(payload.tags || 'vps')
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean),
      region: payload.region || 'Frankfurt (eu-central-1)',
      lastSeenAt: new Date().toISOString(),
      partitions: [
        {
          mountPoint: '/',
          filesystem: 'ext4',
          usedGb: 24,
          totalGb: 160,
          ioReadMbps: 4.1,
          ioWriteMbps: 2.3,
        },
      ],
      interfaces: [
        {
          name: 'eth0',
          ipv4: cleanIp,
          rxMbps: 14.2,
          txMbps: 19.6,
          packetsPerSec: 1200,
        },
      ],
    };

    db.exec('BEGIN IMMEDIATE;');
    try {
      const maxOrderRow = db.prepare('SELECT COALESCE(MAX(sort_order), 0) AS m FROM servers').get() as {
        m: number;
      };
      const insertRes = db.prepare(`
        INSERT INTO servers (
          name, hostname, ip_address, public_ip, os, kernel_version, architecture,
          cpu_model, cpu_cores, ram_total_gb, ram_used_gb, swap_total_gb, swap_used_gb,
          disk_total_gb, disk_used_gb, cpu_usage, load_avg_1, load_avg_5, load_avg_15,
          network_in_mbps, network_out_mbps, uptime_seconds, process_count, temperature_celsius,
          status, agent_status, agent_version, enrollment_token, server_group, tags_json,
          region, last_seen_at, is_live_host, partitions_json, interfaces_json, sort_order
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
      `).run(
        newServer.name,
        newServer.hostname,
        newServer.ipAddress,
        newServer.publicIp,
        newServer.os,
        newServer.kernelVersion,
        newServer.architecture,
        newServer.cpuModel,
        newServer.cpuCores,
        newServer.ramTotalGb,
        newServer.ramUsedGb,
        newServer.swapTotalGb,
        newServer.swapUsedGb,
        newServer.diskTotalGb,
        newServer.diskUsedGb,
        newServer.cpuUsage,
        newServer.loadAverage[0],
        newServer.loadAverage[1],
        newServer.loadAverage[2],
        newServer.networkInMbps,
        newServer.networkOutMbps,
        newServer.uptimeSeconds,
        newServer.processCount,
        newServer.status,
        newServer.agentStatus,
        newServer.agentVersion,
        newServer.enrollmentToken ?? null,
        newServer.group,
        JSON.stringify(newServer.tags),
        newServer.region,
        newServer.lastSeenAt,
        JSON.stringify(newServer.partitions),
        JSON.stringify(newServer.interfaces),
        maxOrderRow.m + 1,
      );

      const numericServerId = Number(insertRes.lastInsertRowid);
      newServer.id = String(numericServerId);

      db.prepare('INSERT INTO firewall_states (server_id, enabled) VALUES (?, 1)').run(numericServerId);
      db.prepare(`
        INSERT INTO firewall_rules (server_id, port, protocol, action, source_ip, comment, protected)
        VALUES (?, '22', 'TCP', 'ALLOW', '0.0.0.0/0', 'Default SSH access', 1)
      `).run(numericServerId);

      this.appendAudit(
        actor,
        'SERVER_REGISTER',
        newServer.name,
        `Registered VPS ${newServer.ipAddress} with pending agent enrollment`,
        numericServerId,
        'info',
        ipAddress,
      );
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }

    return { server: newServer };
  }

  enrollServer(actor: UserAccount, id: string, ipAddress: string): boolean {
    const numericId = this.parseNumericId(id);
    if (!numericId) return false;
    const row = db.prepare('SELECT * FROM servers WHERE id = ?').get(numericId) as DbRow | undefined;
    if (!row) return false;
    const srv = mapServerRow(row);
    db.prepare(
      "UPDATE servers SET agent_status = 'connected', status = 'online', last_seen_at = ? WHERE id = ?",
    ).run(new Date().toISOString(), numericId);
    this.appendAudit(
      actor,
      'AGENT_ENROLLED',
      srv.name,
      `mTLS agent handshake verified (v${srv.agentVersion})`,
      srv.id,
      'info',
      ipAddress,
    );
    return true;
  }

  healthCheckServer(actor: UserAccount, id: string, ipAddress: string): boolean {
    const numericId = this.parseNumericId(id);
    if (!numericId) return false;
    const row = db.prepare('SELECT * FROM servers WHERE id = ?').get(numericId) as DbRow | undefined;
    if (!row) return false;
    const srv = mapServerRow(row);
    const nextAgentStatus = srv.agentStatus === 'pending' ? 'connected' : srv.agentStatus;
    const nextStatus =
      nextAgentStatus === 'disconnected'
        ? 'offline'
        : srv.cpuUsage > 85
          ? 'warning'
          : 'online';
    db.prepare('UPDATE servers SET agent_status = ?, status = ?, last_seen_at = ? WHERE id = ?').run(
      nextAgentStatus,
      nextStatus,
      new Date().toISOString(),
      numericId,
    );
    this.appendAudit(
      actor,
      'SERVER_HEALTH_CHECK',
      srv.name,
      `Health probe completed: status ${nextStatus}`,
      srv.id,
      'info',
      ipAddress,
    );
    return true;
  }

  toggleServerConnection(actor: UserAccount, id: string, ipAddress: string): boolean {
    const numericId = this.parseNumericId(id);
    if (!numericId) return false;
    const row = db.prepare('SELECT * FROM servers WHERE id = ?').get(numericId) as DbRow | undefined;
    if (!row) return false;
    const srv = mapServerRow(row);
    if (srv.agentStatus === 'connected') {
      db.prepare("UPDATE servers SET agent_status = 'disconnected', status = 'offline' WHERE id = ?").run(numericId);
      this.appendAudit(
        actor,
        'SERVER_DISCONNECT',
        srv.name,
        'Agent connection suspended by administrator',
        srv.id,
        'warning',
        ipAddress,
      );
    } else {
      db.prepare(
        "UPDATE servers SET agent_status = 'connected', status = 'online', last_seen_at = ? WHERE id = ?",
      ).run(new Date().toISOString(), numericId);
      this.appendAudit(
        actor,
        'SERVER_CONNECT',
        srv.name,
        'Agent reconnected and telemetry stream resumed',
        srv.id,
        'info',
        ipAddress,
      );
    }
    return true;
  }

  removeServer(actor: UserAccount, id: string, ipAddress: string): boolean {
    const numericId = this.parseNumericId(id);
    if (!numericId) return false;
    const row = db.prepare('SELECT * FROM servers WHERE id = ?').get(numericId) as DbRow | undefined;
    if (!row) return false;
    const removed = mapServerRow(row);
    db.prepare('DELETE FROM servers WHERE id = ?').run(numericId);
    this.appendAudit(
      actor,
      'SERVER_REMOVE',
      removed.name,
      `Removed server ${removed.ipAddress} from control plane`,
      null,
      'high-risk',
      ipAddress,
    );
    return true;
  }
}
