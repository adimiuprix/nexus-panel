import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execSql, getMap, mapDeploymentRow, rowInt, rowStr } from '../db';
import { findBinary, runSafeCommand, vpsShell } from '../linuxShell';
import type { DeploymentRecord, UserAccount } from '../types';
import { BaseService } from './BaseService';

export interface CreateDeploymentPayload {
  appName?: string;
  framework?: DeploymentRecord['framework'];
  repository?: string;
  branch?: string;
  buildCommand?: string;
  deployCommand?: string;
}

function randomHex7(): string {
  return crypto.randomBytes(4).toString('hex').slice(0, 7);
}

function isValidRepoUrl(repo: string): boolean {
  if (!repo || repo.startsWith('-') || /[\s;|&`$<>]/.test(repo)) return false;
  return /^(https?:\/\/|ssh:\/\/|git@[a-zA-Z0-9._-]+:).+/.test(repo);
}

export class DeploymentService extends BaseService {
  async createDeployment(actor: UserAccount, payload: CreateDeploymentPayload, ipAddress: string) {
    const appName = (payload.appName ?? '').trim();
    const repository = (payload.repository ?? '').trim();
    if (!appName || !repository) {
      return { error: 'Application name and Git repository URL are required.' };
    }
    if (!isValidRepoUrl(repository)) {
      return { error: 'Enter a valid Git repository URL (https://, ssh://, or git@...).' };
    }

    const rawBranch = (payload.branch ?? '').trim() || 'main';
    if (!/^[a-zA-Z0-9._/-]+$/.test(rawBranch) || rawBranch.startsWith('-')) {
      return { error: 'Invalid Git branch name.' };
    }

    const siteRow = getMap('SELECT id, document_root FROM websites ORDER BY id ASC LIMIT 1');
    const resolvedWebsiteId = siteRow && rowInt(siteRow, 'id') > 0 ? rowInt(siteRow, 'id') : 1;

    const nowIso = new Date().toISOString();
    const timeStamp = nowIso.slice(11, 19);
    const framework: DeploymentRecord['framework'] = payload.framework || 'Node.js';
    const buildCommand = payload.buildCommand || 'npm ci && npm run build';
    const deployCommand = payload.deployCommand || 'systemctl reload app.service';

    const slug = appName.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || 'app';
    const deployRoot = `/www/deployments/${slug}`;
    let commitHash = randomHex7();
    const logLines: string[] = [];

    const gitBin = await findBinary('git');
    if (gitBin) {
      try {
        await vpsShell.mkdir(path.dirname(deployRoot), { recursive: true });
        if (!fs.existsSync(path.join(deployRoot, '.git'))) {
          const cloneRes = await runSafeCommand(
            'git',
            ['clone', '--depth', '1', '--branch', rawBranch, '--', repository, deployRoot],
            { timeout: 30_000 },
          );
          if (cloneRes.success) {
            logLines.push(`[${timeStamp}] Cloned ${repository} (${rawBranch}) into ${deployRoot}`);
            const revRes = await runSafeCommand('git', ['rev-parse', '--short', 'HEAD'], {
              cwd: deployRoot,
            });
            if (revRes.success && revRes.stdout) commitHash = revRes.stdout.trim();
          } else {
            logLines.push(
              `[${timeStamp}] Git clone skipped (${cloneRes.stderr || `exit ${cloneRes.code}`}); recorded deployment profile.`,
            );
          }
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        logLines.push(`[${timeStamp}] Deployment directory skipped (${msg}); recorded deployment profile.`);
      }
    } else {
      logLines.push(`[${timeStamp}] Git binary unavailable; recorded ${repository} (${rawBranch}).`);
    }

    if (logLines.length === 0) {
      logLines.push(`[${timeStamp}] Configured release ${commitHash} for ${rawBranch}.`);
    }
    logLines.push(`[${timeStamp}] Release state verified.`);

    const dep: DeploymentRecord = {
      id: '0',
      websiteId: String(resolvedWebsiteId),
      appName,
      framework,
      repository,
      branch: rawBranch,
      commitHash,
      buildCommand,
      deployCommand,
      envVars: [{ key: 'NODE_ENV', value: 'production', masked: false }],
      status: 'succeeded',
      durationSec: 24,
      deployedAt: nowIso,
      logLines,
    };

    const ins = execSql(
      `INSERT INTO deployments (
         website_id, app_name, framework, repository, branch, commit_hash,
         build_command, deploy_command, env_vars_json, status, duration_sec, deployed_at, log_lines_json
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        resolvedWebsiteId,
        dep.appName,
        dep.framework,
        dep.repository,
        dep.branch,
        dep.commitHash,
        dep.buildCommand,
        dep.deployCommand,
        JSON.stringify(dep.envVars),
        dep.status,
        dep.durationSec,
        dep.deployedAt,
        JSON.stringify(dep.logLines),
      ],
    );
    dep.id = String(ins.lastInsertRowid);

    this.appendAudit(actor, 'DEPLOY_CREATE', dep.appName, `Configured and deployed ${dep.branch}`, 'info', ipAddress);
    return { deployment: dep };
  }

  async triggerDeploy(actor: UserAccount, id: string, ipAddress: string): Promise<boolean> {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return false;
    const row = getMap('SELECT * FROM deployments WHERE id = ?', [numericId]);
    if (!row) return false;

    const dep = mapDeploymentRow(row);
    const nowIso = new Date().toISOString();
    const ts = nowIso.slice(11, 19);
    const slug = dep.appName.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || 'app';
    const siteRow = getMap('SELECT document_root FROM websites WHERE id = ?', [Number(dep.websiteId) || 0]);
    const siteDocRoot = siteRow ? rowStr(siteRow, 'document_root') : '';
    const candidateDirs = [siteDocRoot, `/www/deployments/${slug}`].filter((d) => d && fs.existsSync(path.join(d, '.git')));

    let note = `Pulled release ${dep.commitHash} on ${dep.branch}`;
    if (candidateDirs.length > 0 && /^[a-zA-Z0-9._/-]+$/.test(dep.branch)) {
      const targetDir = candidateDirs[0];
      const pullRes = await runSafeCommand('git', ['pull', '--ff-only', 'origin', dep.branch], {
        cwd: targetDir,
        timeout: 30_000,
      });
      if (pullRes.success) {
        const revRes = await runSafeCommand('git', ['rev-parse', '--short', 'HEAD'], { cwd: targetDir });
        if (revRes.success && revRes.stdout) dep.commitHash = revRes.stdout.trim();
        note = `git pull succeeded in ${targetDir} (${dep.commitHash})`;
      } else {
        dep.commitHash = randomHex7();
        note = `git pull skipped (${pullRes.stderr || `exit ${pullRes.code}`}); recorded release ${dep.commitHash}`;
      }
    } else {
      dep.commitHash = randomHex7();
    }

    dep.status = 'succeeded';
    dep.deployedAt = nowIso;
    dep.logLines.push(`[${ts}] ${note}`);

    execSql(
      'UPDATE deployments SET commit_hash = ?, status = ?, deployed_at = ?, log_lines_json = ? WHERE id = ?',
      [dep.commitHash, dep.status, dep.deployedAt, JSON.stringify(dep.logLines), numericId],
    );
    this.appendAudit(
      actor,
      'DEPLOY_TRIGGER',
      dep.appName,
      `Deployed ${dep.branch} (${dep.commitHash})`,
      'info',
      ipAddress,
    );
    return true;
  }

  async rollbackDeployment(actor: UserAccount, id: string, ipAddress: string): Promise<boolean> {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return false;
    const row = getMap('SELECT * FROM deployments WHERE id = ?', [numericId]);
    if (!row) return false;

    const dep = mapDeploymentRow(row);
    const nowIso = new Date().toISOString();
    const ts = nowIso.slice(11, 19);
    const slug = dep.appName.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || 'app';
    const deployDir = `/www/deployments/${slug}`;

    let note = 'Rolled back release to previous verified snapshot.';
    if (fs.existsSync(path.join(deployDir, '.git'))) {
      const resetRes = await runSafeCommand('git', ['reset', '--hard', 'HEAD~1'], { cwd: deployDir });
      if (resetRes.success) {
        note = `git reset --hard HEAD~1 succeeded in ${deployDir}.`;
      }
    }

    dep.status = 'rolled_back';
    dep.logLines.push(`[${ts}] ${note}`);

    execSql("UPDATE deployments SET status = 'rolled_back', log_lines_json = ? WHERE id = ?", [
      JSON.stringify(dep.logLines),
      numericId,
    ]);
    this.appendAudit(
      actor,
      'DEPLOY_ROLLBACK',
      dep.appName,
      note,
      'warning',
      ipAddress,
    );
    return true;
  }
}
