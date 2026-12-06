import type { AuditLogEntry, ServerNode, UserAccount } from '../../src/types/nexus.ts';
import { db } from '../db.ts';

export type DbRow = Record<string, unknown>;

export abstract class BaseService {
  protected formatNowTimestamp(): string {
    return new Date().toISOString().slice(0, 16).replace('T', ' ');
  }

  protected getEnvPasscode(): string {
    return (process.env.NEXUS_ADMIN_PASSCODE ?? '').trim();
  }

  protected parseNumericId(raw: unknown): number | null {
    if (typeof raw === 'number') {
      return Number.isSafeInteger(raw) && raw > 0 ? raw : null;
    }
    const str = String(raw ?? '').trim();
    if (!/^\d+$/.test(str)) return null;
    const num = Number(str);
    return Number.isSafeInteger(num) && num > 0 ? num : null;
  }

  protected resolveServerId(preferredId?: string | number | null): number {
    const numeric = this.parseNumericId(preferredId);
    if (numeric !== null) {
      const exists = db.prepare('SELECT id FROM servers WHERE id = ? LIMIT 1').get(numeric) as
        | { id: number }
        | undefined;
      if (exists) return Number(exists.id);
    }
    const firstRow = db
      .prepare('SELECT id FROM servers ORDER BY sort_order ASC, id ASC LIMIT 1')
      .get() as { id?: number } | undefined;
    return firstRow?.id ? Number(firstRow.id) : 1;
  }

  protected getServerNameById(serverId: number): string {
    const row = db
      .prepare('SELECT name FROM servers WHERE id = ?')
      .get(serverId) as { name?: string } | undefined;
    return row?.name ?? 'control-plane';
  }

  protected appendAudit(
    actor: Pick<UserAccount, 'id' | 'email'> | null,
    action: string,
    resource: string,
    details: string,
    serverId?: string | number | null,
    severity: AuditLogEntry['severity'] = 'info',
    ipAddress = '127.0.0.1',
  ): void {
    const resolvedServerId = this.resolveServerId(serverId);
    const serverName = this.getServerNameById(resolvedServerId);
    db.prepare(`
      INSERT INTO audit_logs (
        user_id, user_email, server_id, server_name, action, resource, details, severity, ip_address, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      actor ? Number(actor.id) : null,
      actor?.email ?? 'system@nexuspanel.io',
      resolvedServerId,
      serverName,
      action,
      resource,
      details,
      severity,
      ipAddress,
      new Date().toISOString(),
    );
  }

  protected getLiveServerOverlay(server: ServerNode): ServerNode {
    if (server.status === 'offline') return server;
    const jitter = Math.sin(Date.now() / 4000 + server.name.length) * 1.8;
    const nextCpu = Number(Math.max(2, Math.min(99, server.cpuUsage + jitter)).toFixed(1));
    const nextLoad0 = Number(Math.max(0.08, server.loadAverage[0] + jitter * 0.05).toFixed(2));
    return {
      ...server,
      cpuUsage: nextCpu,
      loadAverage: [nextLoad0, server.loadAverage[1], server.loadAverage[2]],
      networkInMbps: Number(Math.max(1, server.networkInMbps + jitter * 4).toFixed(1)),
      networkOutMbps: Number(Math.max(1, server.networkOutMbps + jitter * 5).toFixed(1)),
      lastSeenAt: new Date().toISOString(),
    };
  }
}
