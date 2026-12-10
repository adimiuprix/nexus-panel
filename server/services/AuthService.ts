import crypto from 'node:crypto';
import {
  digestToken,
  execSql,
  getMap,
  hashSecret,
  mapUserRow,
  rowInt,
  rowStr,
  runInTransaction,
  timingSafeStringMatch,
  verifySecret,
} from '../db';
import type { AuthStatusPayload, UserAccount } from '../types';
import { BaseService } from './BaseService';

const ACCESS_TOKEN_TTL_SECONDS = 15 * 60;
const REFRESH_TOKEN_TTL_SECONDS = 7 * 24 * 60 * 60;
const EPHEMERAL_JWT_SECRET = crypto.randomBytes(32);

interface AccessJwtPayload {
  sub: string;
  email: string;
  role: string;
  typ: string;
  jti: string;
  iat: number;
  exp: number;
}

export interface AuthResult {
  user?: UserAccount;
  accessToken?: string;
  refreshToken?: string;
  error?: string;
}

function b64url(buf: Buffer | string): string {
  return Buffer.from(buf).toString('base64url');
}

export class AuthService extends BaseService {
  private getJwtSigningKey(): Buffer {
    const envSecret = (process.env.NEXUS_JWT_SECRET ?? '').trim();
    return envSecret ? Buffer.from(envSecret, 'utf-8') : EPHEMERAL_JWT_SECRET;
  }

  signAccessJwt(user: UserAccount): string {
    const headerB64 = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
    const nowSec = Math.floor(Date.now() / 1000);
    const payload: AccessJwtPayload = {
      sub: String(user.id),
      email: user.email,
      role: user.role,
      typ: 'access',
      jti: crypto.randomBytes(16).toString('hex'),
      iat: nowSec,
      exp: nowSec + ACCESS_TOKEN_TTL_SECONDS,
    };
    const payloadB64 = b64url(JSON.stringify(payload));
    const signingInput = `${headerB64}.${payloadB64}`;
    const sigB64 = crypto
      .createHmac('sha256', this.getJwtSigningKey())
      .update(signingInput)
      .digest('base64url');
    return `${signingInput}.${sigB64}`;
  }

  verifyAccessJwt(token: string): AccessJwtPayload | null {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [headerB64, payloadB64, sigB64] = parts;
    if (!headerB64 || !payloadB64 || !sigB64) return null;
    try {
      const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf-8')) as {
        alg?: string;
        typ?: string;
      };
      if (header.alg !== 'HS256' || header.typ !== 'JWT') return null;

      const expectedSig = crypto
        .createHmac('sha256', this.getJwtSigningKey())
        .update(`${headerB64}.${payloadB64}`)
        .digest('base64url');
      const a = Buffer.from(sigB64);
      const b = Buffer.from(expectedSig);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

      const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf-8')) as AccessJwtPayload;
      const nowSec = Math.floor(Date.now() / 1000);
      if (!/^\d+$/.test(String(payload.sub)) || payload.typ !== 'access' || payload.exp <= nowSec) {
        return null;
      }
      return payload;
    } catch {
      return null;
    }
  }

  private issueRefreshSession(userId: number, ipAddress: string): string {
    const nowIso = new Date().toISOString();
    execSql('DELETE FROM sessions WHERE expires_at <= ?', [nowIso]);
    const rawToken = `nxp_rt_${crypto.randomBytes(32).toString('hex')}`;
    const expiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_SECONDS * 1000).toISOString();
    execSql(
      `INSERT INTO sessions (token_hash, user_id, ip_address, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?)`,
      [digestToken(rawToken), userId, ipAddress || '127.0.0.1', expiresAt, nowIso],
    );
    return rawToken;
  }

  hasActiveRefreshSession(rawRefreshToken: string): boolean {
    const token = rawRefreshToken.trim();
    if (!token) return false;
    const tokenHash = digestToken(token);
    const nowIso = new Date().toISOString();
    const row = getMap(
      `SELECT 1 AS ok
       FROM sessions s
       INNER JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ? AND s.expires_at > ? AND u.status = 'Active'
       LIMIT 1`,
      [tokenHash, nowIso],
    );
    return Boolean(row);
  }

  getAuthStatus(rawRefreshToken = ''): AuthStatusPayload {
    const envPasscodeConfigured = this.getEnvPasscode().length > 0;
    const claimedRow = getMap('SELECT COUNT(*) AS cnt FROM users WHERE password_hash IS NOT NULL');
    const claimedCount = claimedRow ? rowInt(claimedRow, 'cnt') : 0;

    let defaultEmail = 'admin@nexuspanel.io';
    const row = getMap(
      "SELECT email FROM users WHERE role = 'Super Administrator' ORDER BY rowid ASC LIMIT 1",
    );
    if (row) {
      const e = rowStr(row, 'email');
      if (e) defaultEmail = e;
    }

    return {
      setupRequired: !envPasscodeConfigured && claimedCount === 0,
      envPasscodeConfigured,
      defaultEmail,
      hasRefreshSession: this.hasActiveRefreshSession(rawRefreshToken),
    };
  }

  authenticateBearerToken(rawToken: string): UserAccount | null {
    const token = rawToken.trim();
    if (!token) return null;
    const payload = this.verifyAccessJwt(token);
    if (!payload) return null;
    const numericId = this.parseNumericId(payload.sub);
    if (numericId <= 0) return null;
    const row = getMap("SELECT * FROM users WHERE id = ? AND status = 'Active' LIMIT 1", [numericId]);
    if (!row) return null;
    return mapUserRow(row);
  }

  setupInitialAdmin(payload: {
    email?: string;
    password?: string;
    ipAddress?: string;
  }): AuthResult {
    const cleanEmail = (payload.email ?? '').trim().toLowerCase();
    const password = payload.password ?? '';
    const ip = payload.ipAddress || '127.0.0.1';

    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      return { error: 'Enter a valid administrator email address.' };
    }
    if (password.length < 8) {
      return { error: 'Administrator password must be at least 8 characters.' };
    }
    if (this.getEnvPasscode().length > 0) {
      return { error: 'Initial setup is disabled when NEXUS_ADMIN_PASSCODE is configured.' };
    }

    const txResult = runInTransaction<{ userId?: number; error?: string }>(() => {
      const claimedRow = getMap('SELECT COUNT(*) AS cnt FROM users WHERE password_hash IS NOT NULL');
      if ((claimedRow ? rowInt(claimedRow, 'cnt') : 0) > 0) {
        return { error: 'Initial administrator password is already configured. Please sign in.' };
      }

      let userRow = getMap(
        "SELECT id FROM users WHERE LOWER(email) = LOWER(?) AND status = 'Active' LIMIT 1",
        [cleanEmail],
      );
      let userId = userRow ? rowInt(userRow, 'id') : 0;

      if (!userId) {
        userRow = getMap(
          "SELECT id FROM users WHERE role = 'Super Administrator' AND status = 'Active' ORDER BY rowid ASC LIMIT 1",
        );
        userId = userRow ? rowInt(userRow, 'id') : 0;
        if (!userId) {
          return { error: 'No active administrator account found to configure.' };
        }
        execSql('UPDATE users SET email = ? WHERE id = ?', [cleanEmail, userId]);
      }

      const passwordHash = hashSecret(password);
      const nowIso = new Date().toISOString();
      execSql('UPDATE users SET password_hash = ?, last_login_at = ? WHERE id = ?', [
        passwordHash,
        nowIso,
        userId,
      ]);
      return { userId };
    });

    if (txResult.error || !txResult.userId) {
      return { error: txResult.error || 'Failed to configure administrator.' };
    }

    const updatedRow = getMap('SELECT * FROM users WHERE id = ?', [txResult.userId]);
    if (!updatedRow) return { error: 'Failed to reload administrator.' };
    const user = mapUserRow(updatedRow);
    const accessToken = this.signAccessJwt(user);
    const refreshToken = this.issueRefreshSession(user.id, ip);
    this.appendAudit(
      user,
      'AUTH_INITIAL_SETUP',
      user.email,
      `Configured initial administrator credentials (${user.role})`,
      'info',
      ip,
    );
    return { user, accessToken, refreshToken };
  }

  loginUser(payload: {
    email?: string;
    password?: string;
    twoFactorCode?: string;
    ipAddress?: string;
  }): AuthResult {
    const email = (payload.email ?? '').trim();
    const password = payload.password ?? '';
    const ip = payload.ipAddress || '127.0.0.1';

    if (!email || !password) {
      return { error: 'Email and password are required.' };
    }
    const envPasscode = this.getEnvPasscode();
    if (this.getAuthStatus().setupRequired) {
      return { error: 'Initial administrator setup is required before signing in.' };
    }

    const row = getMap('SELECT * FROM users WHERE LOWER(email) = LOWER(?) LIMIT 1', [email]);
    if (!row || rowStr(row, 'status') !== 'Active') {
      return { error: 'Invalid email or password.' };
    }

    const storedHash = rowStr(row, 'password_hash');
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
    if (payload.twoFactorCode !== undefined) {
      const code = payload.twoFactorCode.trim();
      if (user.twoFactorEnabled && code && code.length < 6) {
        return { error: 'Enter a valid 6-digit 2FA verification code.' };
      }
    }

    const nowIso = new Date().toISOString();
    execSql('UPDATE users SET last_login_at = ? WHERE id = ?', [nowIso, user.id]);
    user.lastLoginAt = nowIso;

    const accessToken = this.signAccessJwt(user);
    const refreshToken = this.issueRefreshSession(user.id, ip);
    this.appendAudit(user, 'AUTH_LOGIN', user.email, `Authenticated session (${user.role})`, 'info', ip);
    return { user, accessToken, refreshToken };
  }

  refreshAccessSession(rawRefreshToken: string, ipAddress: string): AuthResult {
    const token = rawRefreshToken.trim();
    if (!token) return { error: 'Refresh session missing.' };

    const tokenHash = digestToken(token);
    const nowIso = new Date().toISOString();
    execSql('DELETE FROM sessions WHERE expires_at <= ?', [nowIso]);

    const row = getMap(
      `SELECT u.*
       FROM sessions s
       INNER JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ? AND s.expires_at > ? AND u.status = 'Active'
       LIMIT 1`,
      [tokenHash, nowIso],
    );
    if (!row) return { error: 'Refresh session expired or invalid.' };

    execSql('DELETE FROM sessions WHERE token_hash = ?', [tokenHash]);
    const user = mapUserRow(row);
    const accessToken = this.signAccessJwt(user);
    const refreshToken = this.issueRefreshSession(user.id, ipAddress || '127.0.0.1');
    return { user, accessToken, refreshToken };
  }

  logoutSession(rawRefreshToken: string, actor: UserAccount | null, ipAddress: string): void {
    let resolvedActor = actor;
    const token = rawRefreshToken.trim();
    if (token) {
      const tokenHash = digestToken(token);
      if (!resolvedActor) {
        const row = getMap(
          `SELECT u.*
           FROM sessions s
           INNER JOIN users u ON u.id = s.user_id
           WHERE s.token_hash = ?
           LIMIT 1`,
          [tokenHash],
        );
        if (row) resolvedActor = mapUserRow(row);
      }
      execSql('DELETE FROM sessions WHERE token_hash = ?', [tokenHash]);
    }
    if (resolvedActor) {
      this.appendAudit(
        resolvedActor,
        'AUTH_LOGOUT',
        resolvedActor.email,
        'Signed out of NEXUS Panel session',
        'info',
        ipAddress,
      );
    }
  }

  toggle2fa(actor: UserAccount, enabled: boolean, ipAddress: string): UserAccount | null {
    execSql('UPDATE users SET two_factor_enabled = ? WHERE id = ?', [enabled ? 1 : 0, actor.id]);
    const row = getMap('SELECT * FROM users WHERE id = ?', [actor.id]);
    if (!row) return null;
    const updated = mapUserRow(row);
    this.appendAudit(
      updated,
      'SECURITY_2FA_UPDATE',
      updated.email,
      `${enabled ? 'Enabled' : 'Disabled'} Two-Factor Authentication`,
      'info',
      ipAddress,
    );
    return updated;
  }
}
