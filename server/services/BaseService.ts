import { execSql } from '../db';
import { getCachedMetrics } from '../metrics';
import type { UserAccount } from '../types';

export class BaseService {
  formatNowTimestamp(): string {
    const d = new Date();
    const pad = (n: number) => String(n).padStart(2, '0');
    return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
  }

  getEnvPasscode(): string {
    return (process.env.NEXUS_ADMIN_PASSCODE ?? '').trim();
  }

  parseNumericId(raw: unknown): number {
    if (typeof raw === 'number') {
      return Number.isInteger(raw) && raw > 0 ? raw : 0;
    }
    if (typeof raw === 'string') {
      const s = raw.trim();
      if (!/^\d+$/.test(s)) return 0;
      const n = Number(s);
      return Number.isSafeInteger(n) && n > 0 ? n : 0;
    }
    return 0;
  }

  getServerName(): string {
    return getCachedMetrics().hostname || 'nexus-panel';
  }

  appendAudit(
    actor: UserAccount | null,
    action: string,
    resource: string,
    details: string,
    severity: 'info' | 'warning' | 'high-risk' = 'info',
    ipAddress = '127.0.0.1',
  ): void {
    const serverName = this.getServerName();
    const userId = actor ? actor.id : null;
    const email = actor ? actor.email : 'system@nexuspanel.io';

    execSql(
      `INSERT INTO audit_logs (
         user_id, user_email, server_name, action, resource, details, severity, ip_address, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        userId,
        email,
        serverName,
        action,
        resource,
        details,
        severity || 'info',
        ipAddress || '127.0.0.1',
        new Date().toISOString(),
      ],
    );
  }
}
