import crypto from 'node:crypto';
import type { UserAccount, UserRole } from '../../src/types/nexus.ts';
import {
  db,
  digestToken,
  hashSecret,
  mapUserRow,
  timingSafeStringMatch,
  verifySecret,
} from '../db.ts';
import { BaseService, type DbRow } from './BaseService.ts';

const ACCESS_TOKEN_TTL_SECONDS = 15 * 60;
const REFRESH_TOKEN_TTL_SECONDS = 7 * 24 * 60 * 60;
const EPHEMERAL_JWT_SECRET = crypto.randomBytes(32);

interface AccessJwtPayload {
  sub: string;
  email: string;
  role: UserRole;
  typ: 'access';
  jti: string;
  iat: number;
  exp: number;
}

export class AuthService extends BaseService {
  private getJwtSigningKey(): Buffer | string {
    const envSecret = (process.env.NEXUS_JWT_SECRET ?? '').trim();
    return envSecret || EPHEMERAL_JWT_SECRET;
  }

  private signAccessJwt(user: UserAccount): string {
    const headerB64 = Buffer.from(
      JSON.stringify({ alg: 'HS256', typ: 'JWT' }),
      'utf8',
    ).toString('base64url');

    const nowSec = Math.floor(Date.now() / 1000);
    const payload: AccessJwtPayload = {
      sub: String(user.id),
      email: user.email,
      role: user.role,
      typ: 'access',
      jti: crypto.randomUUID(),
      iat: nowSec,
      exp: nowSec + ACCESS_TOKEN_TTL_SECONDS,
    };
    const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
    const signingInput = `${headerB64}.${payloadB64}`;
    const sigB64 = crypto
      .createHmac('sha256', this.getJwtSigningKey())
      .update(signingInput)
      .digest('base64url');
    return `${signingInput}.${sigB64}`;
  }

  private verifyAccessJwt(token: string): AccessJwtPayload | null {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [headerB64, payloadB64, sigB64] = parts;
    if (!headerB64 || !payloadB64 || !sigB64) return null;

    let header: { alg?: unknown; typ?: unknown } | null = null;
    try {
      header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8')) as {
        alg?: unknown;
        typ?: unknown;
      };
    } catch {
      return null;
    }
    if (!header || header.alg !== 'HS256' || header.typ !== 'JWT') {
      return null;
    }

    const expectedSig = crypto
      .createHmac('sha256', this.getJwtSigningKey())
      .update(`${headerB64}.${payloadB64}`)
      .digest('base64url');

    if (!timingSafeStringMatch(sigB64, expectedSig)) {
      return null;
    }

    let payload: Partial<AccessJwtPayload> | null = null;
    try {
      payload = JSON.parse(
        Buffer.from(payloadB64, 'base64url').toString('utf8'),
      ) as Partial<AccessJwtPayload>;
    } catch {
      return null;
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (
      !payload ||
      typeof payload.sub !== 'string' ||
      !/^\d+$/.test(payload.sub) ||
      payload.typ !== 'access' ||
      typeof payload.exp !== 'number' ||
      !Number.isFinite(payload.exp) ||
      payload.exp <= nowSec
    ) {
      return null;
    }

    return payload as AccessJwtPayload;
  }

  private issueRefreshSession(userId: number, ipAddress: string): string {
    const nowIso = new Date().toISOString();
    db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(nowIso);
    const rawToken = `nxp_rt_${crypto.randomBytes(32).toString('hex')}`;
    const expiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_SECONDS * 1000).toISOString();
    db.prepare(`
      INSERT INTO sessions (token_hash, user_id, ip_address, expires_at, created_at)
      VALUES (?, ?, ?, ?, ?)
    `).run(digestToken(rawToken), userId, ipAddress, expiresAt, nowIso);
    return rawToken;
  }

  getAuthStatus(): {
    setupRequired: boolean;
    envPasscodeConfigured: boolean;
    defaultEmail: string;
  } {
    const envPasscodeConfigured = this.getEnvPasscode().length > 0;
    const claimedRow = db
      .prepare('SELECT COUNT(*) AS count FROM users WHERE password_hash IS NOT NULL')
      .get() as { count: number };
    const adminRow = db
      .prepare("SELECT email FROM users WHERE role = 'Super Administrator' ORDER BY rowid ASC LIMIT 1")
      .get() as { email?: string } | undefined;

    return {
      setupRequired: !envPasscodeConfigured && claimedRow.count === 0,
      envPasscodeConfigured,
      defaultEmail: adminRow?.email ?? 'admin@nexuspanel.io',
    };
  }

  authenticateBearerToken(rawToken: string | undefined): UserAccount | null {
    if (!rawToken || !rawToken.trim()) return null;
    const payload = this.verifyAccessJwt(rawToken.trim());
    if (!payload) return null;
    const numericId = Number(payload.sub);
    if (!Number.isSafeInteger(numericId) || numericId <= 0) return null;
    const row = db
      .prepare("SELECT * FROM users WHERE id = ? AND status = 'Active' LIMIT 1")
      .get(numericId) as DbRow | undefined;
    return row ? mapUserRow(row) : null;
  }

  setupInitialAdmin(payload: {
    email?: string;
    password?: string;
    twoFactorCode?: string;
    ipAddress?: string;
  }): { user?: UserAccount; accessToken?: string; refreshToken?: string; error?: string } {
    const cleanEmail = String(payload.email ?? '').trim().toLowerCase();
    const password = String(payload.password ?? '');
    const ip = payload.ipAddress ?? '127.0.0.1';

    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      return { error: 'Enter a valid administrator email address.' };
    }
    if (password.length < 8) {
      return { error: 'Administrator password must be at least 8 characters.' };
    }
    if (this.getEnvPasscode().length > 0) {
      return { error: 'Initial setup is disabled when NEXUS_ADMIN_PASSCODE is configured.' };
    }

    db.exec('BEGIN IMMEDIATE;');
    try {
      const claimedRow = db
        .prepare('SELECT COUNT(*) AS count FROM users WHERE password_hash IS NOT NULL')
        .get() as { count: number };
      if (claimedRow.count > 0) {
        db.exec('ROLLBACK;');
        return { error: 'Initial administrator password is already configured. Please sign in.' };
      }

      let targetRow = db
        .prepare("SELECT * FROM users WHERE LOWER(email) = LOWER(?) AND status = 'Active' LIMIT 1")
        .get(cleanEmail) as DbRow | undefined;

      if (!targetRow) {
        targetRow = db
          .prepare("SELECT * FROM users WHERE role = 'Super Administrator' AND status = 'Active' ORDER BY rowid ASC LIMIT 1")
          .get() as DbRow | undefined;
        if (!targetRow) {
          db.exec('ROLLBACK;');
          return { error: 'No active administrator account found to configure.' };
        }
        db.prepare('UPDATE users SET email = ? WHERE id = ?').run(cleanEmail, Number(targetRow.id));
      }

      const passwordHash = hashSecret(password);
      const nowIso = new Date().toISOString();
      db.prepare('UPDATE users SET password_hash = ?, last_login_at = ? WHERE id = ?').run(
        passwordHash,
        nowIso,
        Number(targetRow.id),
      );

      const updatedRow = db
        .prepare('SELECT * FROM users WHERE id = ?')
        .get(Number(targetRow.id)) as DbRow;
      const user = mapUserRow(updatedRow);
      const accessToken = this.signAccessJwt(user);
      const refreshToken = this.issueRefreshSession(user.id, ip);
      this.appendAudit(
        user,
        'AUTH_INITIAL_SETUP',
        user.email,
        `Configured initial administrator credentials (${user.role})`,
        null,
        'info',
        ip,
      );
      db.exec('COMMIT;');
      return { user, accessToken, refreshToken };
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }
  }

  loginUser(payload: {
    email?: string;
    password?: string;
    twoFactorCode?: string;
    ipAddress?: string;
  }): { user?: UserAccount; accessToken?: string; refreshToken?: string; error?: string } {
    const email = String(payload.email ?? '').trim();
    const password = String(payload.password ?? '');
    const twoFactorCode = payload.twoFactorCode;
    const ip = payload.ipAddress ?? '127.0.0.1';

    if (!email || !password) {
      return { error: 'Email and password are required.' };
    }

    const envPasscode = this.getEnvPasscode();
    const status = this.getAuthStatus();
    if (status.setupRequired) {
      return { error: 'Initial administrator setup is required before signing in.' };
    }

    const row = db
      .prepare('SELECT * FROM users WHERE LOWER(email) = LOWER(?) LIMIT 1')
      .get(email) as DbRow | undefined;

    if (!row || String(row.status) !== 'Active') {
      return { error: 'Invalid email or password.' };
    }

    const storedHash = row.password_hash ? String(row.password_hash) : null;
    let credentialValid = false;
    if (envPasscode) {
      credentialValid = timingSafeStringMatch(password, envPasscode);
      if (!credentialValid && storedHash) {
        credentialValid = verifySecret(password, storedHash);
      }
    } else if (storedHash) {
      credentialValid = verifySecret(password, storedHash);
    }

    if (!credentialValid) {
      return { error: 'Invalid email or password.' };
    }

    const user = mapUserRow(row);
    if (
      user.twoFactorEnabled &&
      twoFactorCode !== undefined &&
      twoFactorCode.trim() !== '' &&
      twoFactorCode.trim().length < 6
    ) {
      return { error: 'Enter a valid 6-digit 2FA verification code.' };
    }

    const nowIso = new Date().toISOString();
    db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(nowIso, user.id);
    user.lastLoginAt = nowIso;

    const accessToken = this.signAccessJwt(user);
    const refreshToken = this.issueRefreshSession(user.id, ip);
    this.appendAudit(
      user,
      'AUTH_LOGIN',
      user.email,
      `Authenticated session (${user.role})`,
      null,
      'info',
      ip,
    );
    return { user, accessToken, refreshToken };
  }

  refreshAccessSession(
    rawRefreshToken: string | undefined,
    ipAddress: string,
  ): { user?: UserAccount; accessToken?: string; refreshToken?: string; error?: string } {
    if (!rawRefreshToken || !rawRefreshToken.trim()) {
      return { error: 'Refresh session missing.' };
    }

    const tokenHash = digestToken(rawRefreshToken.trim());
    const nowIso = new Date().toISOString();

    db.exec('BEGIN IMMEDIATE;');
    try {
      db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(nowIso);
      const row = db
        .prepare(`
          SELECT u.*
          FROM sessions s
          INNER JOIN users u ON u.id = s.user_id
          WHERE s.token_hash = ? AND s.expires_at > ? AND u.status = 'Active'
          LIMIT 1
        `)
        .get(tokenHash, nowIso) as DbRow | undefined;

      if (!row) {
        db.exec('ROLLBACK;');
        return { error: 'Refresh session expired or invalid.' };
      }

      db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
      const user = mapUserRow(row);
      const accessToken = this.signAccessJwt(user);
      const refreshToken = this.issueRefreshSession(user.id, ipAddress);
      db.exec('COMMIT;');
      return { user, accessToken, refreshToken };
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }
  }

  logoutSession(
    rawRefreshToken: string | undefined,
    actor: UserAccount | null,
    ipAddress: string,
  ): void {
    let resolvedActor = actor;
    if (rawRefreshToken && rawRefreshToken.trim()) {
      const tokenHash = digestToken(rawRefreshToken.trim());
      if (!resolvedActor) {
        const row = db
          .prepare(`
            SELECT u.*
            FROM sessions s
            INNER JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ?
            LIMIT 1
          `)
          .get(tokenHash) as DbRow | undefined;
        if (row) {
          resolvedActor = mapUserRow(row);
        }
      }
      db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
    }
    if (resolvedActor) {
      this.appendAudit(
        resolvedActor,
        'AUTH_LOGOUT',
        resolvedActor.email,
        'Signed out of NEXUS Panel session',
        null,
        'info',
        ipAddress,
      );
    }
  }

  toggle2fa(actor: UserAccount, enabled: boolean, ipAddress: string): UserAccount | null {
    db.prepare('UPDATE users SET two_factor_enabled = ? WHERE id = ?').run(enabled ? 1 : 0, actor.id);
    const row = db.prepare('SELECT * FROM users WHERE id = ?').get(actor.id) as DbRow | undefined;
    if (!row) return null;
    const updated = mapUserRow(row);
    this.appendAudit(
      updated,
      'SECURITY_2FA_UPDATE',
      updated.email,
      `${enabled ? 'Enabled' : 'Disabled'} Two-Factor Authentication`,
      null,
      'info',
      ipAddress,
    );
    return updated;
  }
}
