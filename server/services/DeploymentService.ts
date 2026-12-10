import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import { execSql, getMap, mapDeploymentRow, rowInt, rowStr } from '../db';
import {
  isSafeNonWebsitePurgePath,
  parseDeploymentCommandChain,
  readGitCommitsOnOs,
  readGitHeadInfoOnOs,
  runParsedCommandChainOnOs,
  syncDeploymentDotEnvOnOs,
  validateDeploymentEnvVars,
  validateDeploymentRepoUrl,
  validateDeploymentTargetPath,
  validateGitBranchOrRef,
} from '../gitDeployEngine';
import { findBinary, runSafeCommand, vpsShell } from '../linuxShell';
import type {
  CreateDeploymentPayload,
  DeploymentCommit,
  DeploymentEnvVar,
  DeploymentRecord,
  UpdateDeploymentPayload,
  UserAccount,
} from '../types';
import { BaseService } from './BaseService';

export interface DeploymentStreamEvent {
  type: 'snapshot' | 'log' | 'done';
  deployment?: DeploymentRecord;
  line?: string;
}

const VALID_FRAMEWORKS = new Set<DeploymentRecord['framework']>([
  'Laravel',
  'Next.js',
  'Node.js',
  'PHP',
  'Python',
  'Go',
]);

export class DeploymentService extends BaseService {
  private readonly streamBus = new EventEmitter();
  private readonly runningIds = new Set<number>();

  constructor() {
    super();
    this.streamBus.setMaxListeners(100);
  }

  private emitStreamEvent(id: number, event: DeploymentStreamEvent): void {
    this.streamBus.emit(`dep:${id}`, event);
  }

  subscribeStream(id: string, listener: (event: DeploymentStreamEvent) => void): () => void {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return () => {};
    const channel = `dep:${numericId}`;
    this.streamBus.on(channel, listener);
    return () => {
      this.streamBus.off(channel, listener);
    };
  }

  getDeploymentById(id: string): DeploymentRecord | null {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return null;
    const row = getMap('SELECT * FROM deployments WHERE id = ?', [numericId]);
    if (!row) return null;
    return mapDeploymentRow(row);
  }

  isRunning(id: string): boolean {
    const numericId = this.parseNumericId(id);
    return numericId > 0 && this.runningIds.has(numericId);
  }

  async createDeployment(
    actor: UserAccount,
    payload: Partial<CreateDeploymentPayload>,
    ipAddress: string,
  ): Promise<{ deployment?: DeploymentRecord; error?: string }> {
    const appName = (payload.appName ?? '').trim();
    if (!appName || appName.length > 80 || /[\r\n\0]/.test(appName)) {
      return { error: 'Application name is required (max 80 chars, no control characters).' };
    }

    const repoCheck = validateDeploymentRepoUrl(payload.repository ?? '');
    if (!repoCheck.valid || !repoCheck.repository) {
      return { error: repoCheck.error || 'Invalid Git repository URL.' };
    }

    const branch = (payload.branch ?? '').trim() || 'main';
    if (!validateGitBranchOrRef(branch)) {
      return { error: 'Invalid Git branch name.' };
    }

    const framework: DeploymentRecord['framework'] =
      payload.framework && VALID_FRAMEWORKS.has(payload.framework) ? payload.framework : 'Node.js';

    const buildCommand = (payload.buildCommand ?? '').trim();
    const deployCommand = (payload.deployCommand ?? '').trim();
    const buildCheck = parseDeploymentCommandChain(buildCommand);
    if (!buildCheck.valid) {
      return { error: `Invalid build command: ${buildCheck.error}` };
    }
    const deployCheck = parseDeploymentCommandChain(deployCommand);
    if (!deployCheck.valid) {
      return { error: `Invalid deploy command: ${deployCheck.error}` };
    }

    const envInput =
      payload.envVars === undefined
        ? [{ key: 'NODE_ENV', value: 'production', masked: false }]
        : payload.envVars;
    const envCheck = validateDeploymentEnvVars(envInput);
    if (!envCheck.valid) {
      return { error: envCheck.error || 'Invalid environment variables.' };
    }

    let resolvedWebsiteId = 0;
    let preferredPath = (payload.targetPath ?? '').trim();

    if (payload.websiteId !== undefined && payload.websiteId !== '' && payload.websiteId !== '0') {
      const wId = this.parseNumericId(String(payload.websiteId));
      if (wId <= 0) {
        return { error: 'Selected website does not exist.' };
      }
      const siteRow = getMap('SELECT id, document_root FROM websites WHERE id = ?', [wId]);
      if (!siteRow) {
        return { error: 'Selected website does not exist.' };
      }
      resolvedWebsiteId = rowInt(siteRow, 'id');
      if (!preferredPath) {
        preferredPath = rowStr(siteRow, 'document_root');
      }
    }

    const pathCheck = validateDeploymentTargetPath(preferredPath || undefined, appName);
    if (!pathCheck.valid || !pathCheck.path) {
      return { error: pathCheck.error || 'Invalid target deployment directory.' };
    }
    const targetPath = pathCheck.path;

    const nowIso = new Date().toISOString();
    const ts = nowIso.slice(11, 19);
    const initialLogs = [
      `[${ts}] Pipeline "${appName}" (${framework}) initialized`,
      `[${ts}] Repository: ${repoCheck.repository} (branch: ${branch})`,
      `[${ts}] Target path: ${targetPath}`,
    ];

    const ins = execSql(
      `INSERT INTO deployments (
         website_id, app_name, framework, repository, branch, target_path,
         commit_hash, previous_commit_hash, commit_message,
         build_command, deploy_command, env_vars_json, status, duration_sec, deployed_at, log_lines_json
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        resolvedWebsiteId,
        appName,
        framework,
        repoCheck.repository,
        branch,
        targetPath,
        'pending',
        '',
        '',
        buildCommand,
        deployCommand,
        JSON.stringify(envCheck.envVars),
        'running',
        0,
        nowIso,
        JSON.stringify(initialLogs),
      ],
    );

    const numericId = ins.lastInsertRowid;
    const dep = this.getDeploymentById(String(numericId))!;
    this.appendAudit(
      actor,
      'DEPLOY_CREATE',
      appName,
      `Created Git pipeline (${branch}) -> ${targetPath}`,
      'info',
      ipAddress,
    );

    void this.executePipelineInBackground(numericId, {
      mode: 'deploy',
      actor,
      ipAddress,
    });

    return { deployment: dep };
  }

  async triggerDeploy(
    actor: UserAccount,
    id: string,
    ipAddress: string,
  ): Promise<{ deployment?: DeploymentRecord; error?: string; notFound?: boolean; conflict?: boolean }> {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return { notFound: true, error: 'Deployment pipeline not found.' };
    const row = getMap('SELECT * FROM deployments WHERE id = ?', [numericId]);
    if (!row) return { notFound: true, error: 'Deployment pipeline not found.' };

    if (this.runningIds.has(numericId)) {
      return { conflict: true, error: 'Deployment pipeline is already running.' };
    }

    const dep = mapDeploymentRow(row);
    const buildCheck = parseDeploymentCommandChain(dep.buildCommand);
    if (!buildCheck.valid) {
      return { error: `Invalid build command: ${buildCheck.error}` };
    }
    const deployCheck = parseDeploymentCommandChain(dep.deployCommand);
    if (!deployCheck.valid) {
      return { error: `Invalid deploy command: ${deployCheck.error}` };
    }

    const nowIso = new Date().toISOString();
    const ts = nowIso.slice(11, 19);
    const previousHash = dep.commitHash && dep.commitHash !== 'pending' ? dep.commitHash : dep.previousCommitHash || '';
    const nextLogs = [
      ...dep.logLines.slice(-120),
      `[${ts}] ── Triggered Pull & Deploy (${dep.branch}) ──`,
    ];

    execSql(
      `UPDATE deployments
       SET status = 'running', previous_commit_hash = ?, deployed_at = ?, duration_sec = 0, log_lines_json = ?
       WHERE id = ?`,
      [previousHash, nowIso, JSON.stringify(nextLogs), numericId],
    );

    const updated = this.getDeploymentById(id)!;
    this.emitStreamEvent(numericId, { type: 'snapshot', deployment: updated });

    void this.executePipelineInBackground(numericId, {
      mode: 'deploy',
      actor,
      ipAddress,
    });

    return { deployment: updated };
  }

  async rollbackDeployment(
    actor: UserAccount,
    id: string,
    targetCommit: string | undefined,
    ipAddress: string,
  ): Promise<{ deployment?: DeploymentRecord; error?: string; notFound?: boolean; conflict?: boolean }> {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return { notFound: true, error: 'Deployment pipeline not found.' };
    const row = getMap('SELECT * FROM deployments WHERE id = ?', [numericId]);
    if (!row) return { notFound: true, error: 'Deployment pipeline not found.' };

    if (this.runningIds.has(numericId)) {
      return { conflict: true, error: 'Deployment pipeline is currently running.' };
    }

    const dep = mapDeploymentRow(row);
    let ref = 'HEAD~1';
    const cleanTarget = (targetCommit ?? '').trim();
    if (cleanTarget) {
      if (!/^[a-fA-F0-9]{4,40}$/.test(cleanTarget)) {
        return { error: 'Target commit hash must be 4–40 hexadecimal characters.' };
      }
      ref = cleanTarget;
    } else if (dep.previousCommitHash && /^[a-fA-F0-9]{4,40}$/.test(dep.previousCommitHash)) {
      ref = dep.previousCommitHash;
    }

    const buildCheck = parseDeploymentCommandChain(dep.buildCommand);
    if (!buildCheck.valid) {
      return { error: `Invalid build command: ${buildCheck.error}` };
    }
    const deployCheck = parseDeploymentCommandChain(dep.deployCommand);
    if (!deployCheck.valid) {
      return { error: `Invalid deploy command: ${deployCheck.error}` };
    }

    const nowIso = new Date().toISOString();
    const ts = nowIso.slice(11, 19);
    const previousHash = dep.commitHash && dep.commitHash !== 'pending' ? dep.commitHash : dep.previousCommitHash || '';
    const nextLogs = [
      ...dep.logLines.slice(-120),
      `[${ts}] ── Rollback Initiated -> ${ref} ──`,
    ];

    execSql(
      `UPDATE deployments
       SET status = 'running', previous_commit_hash = ?, deployed_at = ?, duration_sec = 0, log_lines_json = ?
       WHERE id = ?`,
      [previousHash, nowIso, JSON.stringify(nextLogs), numericId],
    );

    const updated = this.getDeploymentById(id)!;
    this.emitStreamEvent(numericId, { type: 'snapshot', deployment: updated });

    void this.executePipelineInBackground(numericId, {
      mode: 'rollback',
      rollbackRef: ref,
      actor,
      ipAddress,
    });

    return { deployment: updated };
  }

  private async executePipelineInBackground(
    numericId: number,
    opts: {
      mode: 'deploy' | 'rollback';
      rollbackRef?: string;
      actor: UserAccount;
      ipAddress: string;
    },
  ): Promise<void> {
    this.runningIds.add(numericId);
    const startedMs = Date.now();
    const row = getMap('SELECT * FROM deployments WHERE id = ?', [numericId]);
    if (!row) {
      this.runningIds.delete(numericId);
      return;
    }

    const dep = mapDeploymentRow(row);
    const logs = [...dep.logLines];

    const appendLine = (line: string) => {
      logs.push(line);
      if (logs.length > 500) {
        logs.splice(0, logs.length - 500);
      }
      execSql('UPDATE deployments SET log_lines_json = ? WHERE id = ?', [
        JSON.stringify(logs),
        numericId,
      ]);
      this.emitStreamEvent(numericId, { type: 'log', line });
    };

    const failRun = (reason: string, currentHash = dep.commitHash, commitMsg = dep.commitMessage || '') => {
      const elapsed = Math.max(1, Math.round((Date.now() - startedMs) / 1000));
      const ts = new Date().toISOString().slice(11, 19);
      appendLine(`[${ts}] Pipeline failed after ${elapsed}s: ${reason}`);
      const finalHash = currentHash === 'pending' ? 'none' : currentHash;
      execSql(
        `UPDATE deployments
         SET commit_hash = ?, commit_message = ?, status = 'failed', duration_sec = ?, deployed_at = ?, log_lines_json = ?
         WHERE id = ?`,
        [finalHash, commitMsg, elapsed, new Date().toISOString(), JSON.stringify(logs), numericId],
      );
      this.appendAudit(
        opts.actor,
        opts.mode === 'rollback' ? 'DEPLOY_ROLLBACK_FAILED' : 'DEPLOY_FAILED',
        dep.appName,
        reason,
        'warning',
        opts.ipAddress,
      );
      const finalDep = this.getDeploymentById(String(numericId));
      if (finalDep) {
        this.emitStreamEvent(numericId, { type: 'done', deployment: finalDep });
      }
    };

    try {
      const targetPathCheck = validateDeploymentTargetPath(dep.targetPath || undefined, dep.appName);
      if (!targetPathCheck.valid || !targetPathCheck.path) {
        failRun(targetPathCheck.error || 'Invalid target deployment path.');
        return;
      }
      const targetPath = targetPathCheck.path;

      const gitBin = await findBinary('git');
      if (!gitBin) {
        failRun('Git binary is not installed on this Linux server.');
        return;
      }

      const ts = () => new Date().toISOString().slice(11, 19);

      if (opts.mode === 'deploy') {
        await vpsShell.mkdir(path.posix.dirname(targetPath), { recursive: true });
        const hasGitRepo = fs.existsSync(path.posix.join(targetPath, '.git'));

        if (!hasGitRepo) {
          if (fs.existsSync(targetPath)) {
            const existingEntries = fs.readdirSync(targetPath);
            if (existingEntries.length > 0) {
              failRun(
                `Target directory ${targetPath} is not empty and is not a Git repository. Clean the directory or use a dedicated target path.`,
              );
              return;
            }
          }
          appendLine(`[${ts()}] Cloning ${dep.repository} (branch: ${dep.branch}) into ${targetPath}...`);
          const cloneRes = await runSafeCommand(
            'git',
            ['clone', '--depth', '50', '--branch', dep.branch, '--', dep.repository, targetPath],
            { timeout: 120_000 },
          );
          if (cloneRes.stdout) {
            for (const l of cloneRes.stdout.split('\n')) if (l.trim()) appendLine(`  ${l}`);
          }
          if (cloneRes.stderr) {
            for (const l of cloneRes.stderr.split('\n')) if (l.trim()) appendLine(`  ${l}`);
          }
          if (!cloneRes.success) {
            failRun(cloneRes.stderr || `git clone failed (exit ${cloneRes.code})`);
            return;
          }
        } else {
          appendLine(`[${ts()}] Fetching latest commits from origin (${dep.branch}) in ${targetPath}...`);
          await runSafeCommand('git', ['remote', 'set-url', 'origin', dep.repository], {
            cwd: targetPath,
            timeout: 15_000,
          });
          const fetchRes = await runSafeCommand('git', ['fetch', 'origin', dep.branch], {
            cwd: targetPath,
            timeout: 90_000,
          });
          if (fetchRes.stderr) {
            for (const l of fetchRes.stderr.split('\n')) if (l.trim()) appendLine(`  ${l}`);
          }
          if (!fetchRes.success) {
            failRun(fetchRes.stderr || `git fetch failed (exit ${fetchRes.code})`);
            return;
          }

          const checkoutRes = await runSafeCommand('git', ['checkout', dep.branch], {
            cwd: targetPath,
            timeout: 30_000,
          });
          if (!checkoutRes.success) {
            const fallbackCheckout = await runSafeCommand(
              'git',
              ['checkout', '-B', dep.branch, `origin/${dep.branch}`],
              { cwd: targetPath, timeout: 30_000 },
            );
            if (!fallbackCheckout.success) {
              failRun(
                fallbackCheckout.stderr || checkoutRes.stderr || `git checkout ${dep.branch} failed`,
              );
              return;
            }
          }

          const pullRes = await runSafeCommand('git', ['pull', '--ff-only', 'origin', dep.branch], {
            cwd: targetPath,
            timeout: 90_000,
          });
          if (pullRes.stdout) {
            for (const l of pullRes.stdout.split('\n')) if (l.trim()) appendLine(`  ${l}`);
          }
          if (pullRes.stderr) {
            for (const l of pullRes.stderr.split('\n')) if (l.trim()) appendLine(`  ${l}`);
          }
          if (!pullRes.success) {
            failRun(pullRes.stderr || `git pull --ff-only failed (exit ${pullRes.code})`);
            return;
          }
        }
      } else {
        if (!fs.existsSync(path.posix.join(targetPath, '.git'))) {
          failRun(`Cannot rollback: ${targetPath} has no cloned .git repository.`);
          return;
        }
        const ref = opts.rollbackRef || 'HEAD~1';
        appendLine(`[${ts()}] Resetting repository in ${targetPath} to ${ref}...`);
        const resetRes = await runSafeCommand('git', ['reset', '--hard', ref], {
          cwd: targetPath,
          timeout: 30_000,
        });
        if (resetRes.stdout) {
          for (const l of resetRes.stdout.split('\n')) if (l.trim()) appendLine(`  ${l}`);
        }
        if (resetRes.stderr) {
          for (const l of resetRes.stderr.split('\n')) if (l.trim()) appendLine(`  ${l}`);
        }
        if (!resetRes.success) {
          failRun(resetRes.stderr || `git reset --hard ${ref} failed (exit ${resetRes.code})`);
          return;
        }
      }

      const headInfo = await readGitHeadInfoOnOs(targetPath);
      if (!headInfo.ok || !headInfo.commitHash) {
        failRun('Could not resolve Git HEAD commit hash after checkout.');
        return;
      }
      appendLine(
        `[${ts()}] Checked out commit ${headInfo.commitHash}${headInfo.commitMessage ? ` — "${headInfo.commitMessage}"` : ''}`,
      );

      // Sync .env on Linux filesystem
      const envSync = await syncDeploymentDotEnvOnOs(targetPath, dep.envVars);
      if (!envSync.ok) {
        failRun(`Failed writing ${envSync.envPath}: ${envSync.error}`, headInfo.commitHash, headInfo.commitMessage);
        return;
      }
      appendLine(`[${ts()}] Synced ${dep.envVars.length} environment variables to ${envSync.envPath} (0600)`);

      // Run buildCommand steps
      const parsedBuild = parseDeploymentCommandChain(dep.buildCommand);
      if (!parsedBuild.valid) {
        failRun(parsedBuild.error || 'Invalid build command.', headInfo.commitHash, headInfo.commitMessage);
        return;
      }
      if (parsedBuild.steps.length > 0) {
        appendLine(`[${ts()}] Running build steps...`);
        const buildExec = await runParsedCommandChainOnOs(parsedBuild.steps, {
          cwd: targetPath,
          envVars: dep.envVars,
          onLine: appendLine,
        });
        if (!buildExec.ok) {
          failRun(buildExec.error || 'Build command failed.', headInfo.commitHash, headInfo.commitMessage);
          return;
        }
      } else {
        appendLine(`[${ts()}] No build command configured; skipping build phase.`);
      }

      // Run deployCommand steps
      const parsedDeploy = parseDeploymentCommandChain(dep.deployCommand);
      if (!parsedDeploy.valid) {
        failRun(parsedDeploy.error || 'Invalid deploy command.', headInfo.commitHash, headInfo.commitMessage);
        return;
      }
      if (parsedDeploy.steps.length > 0) {
        appendLine(`[${ts()}] Running deploy / reload steps...`);
        const deployExec = await runParsedCommandChainOnOs(parsedDeploy.steps, {
          cwd: targetPath,
          envVars: dep.envVars,
          onLine: appendLine,
        });
        if (!deployExec.ok) {
          failRun(deployExec.error || 'Deploy command failed.', headInfo.commitHash, headInfo.commitMessage);
          return;
        }
      } else {
        appendLine(`[${ts()}] No deploy command configured; release files are live.`);
      }

      const elapsed = Math.max(1, Math.round((Date.now() - startedMs) / 1000));
      const finalStatus: DeploymentRecord['status'] =
        opts.mode === 'rollback' ? 'rolled_back' : 'succeeded';
      appendLine(
        `[${ts()}] ${opts.mode === 'rollback' ? 'Rollback' : 'Deployment'} completed (${headInfo.commitHash}) in ${elapsed}s.`,
      );

      execSql(
        `UPDATE deployments
         SET target_path = ?, commit_hash = ?, commit_message = ?, status = ?, duration_sec = ?, deployed_at = ?, log_lines_json = ?
         WHERE id = ?`,
        [
          targetPath,
          headInfo.commitHash,
          headInfo.commitMessage,
          finalStatus,
          elapsed,
          new Date().toISOString(),
          JSON.stringify(logs),
          numericId,
        ],
      );

      this.appendAudit(
        opts.actor,
        opts.mode === 'rollback' ? 'DEPLOY_ROLLBACK' : 'DEPLOY_TRIGGER',
        dep.appName,
        `${opts.mode === 'rollback' ? 'Rolled back' : 'Deployed'} ${dep.branch} @ ${headInfo.commitHash} (${elapsed}s)`,
        opts.mode === 'rollback' ? 'warning' : 'info',
        opts.ipAddress,
      );

      const finalDep = this.getDeploymentById(String(numericId));
      if (finalDep) {
        this.emitStreamEvent(numericId, { type: 'done', deployment: finalDep });
      }
    } catch (err) {
      failRun(err instanceof Error ? err.message : String(err));
    } finally {
      this.runningIds.delete(numericId);
    }
  }

  async updateDeploymentEnv(
    actor: UserAccount,
    id: string,
    envInput: unknown,
    ipAddress: string,
  ): Promise<{ deployment?: DeploymentRecord; error?: string; notFound?: boolean }> {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return { notFound: true, error: 'Deployment pipeline not found.' };
    const row = getMap('SELECT * FROM deployments WHERE id = ?', [numericId]);
    if (!row) return { notFound: true, error: 'Deployment pipeline not found.' };

    const check = validateDeploymentEnvVars(envInput);
    if (!check.valid) {
      return { error: check.error || 'Invalid environment variables.' };
    }

    const dep = mapDeploymentRow(row);
    const targetPathCheck = validateDeploymentTargetPath(dep.targetPath || undefined, dep.appName);
    if (!targetPathCheck.valid || !targetPathCheck.path) {
      return { error: targetPathCheck.error || 'Invalid target directory.' };
    }

    const syncRes = await syncDeploymentDotEnvOnOs(targetPathCheck.path, check.envVars);
    if (!syncRes.ok) {
      return { error: `Failed syncing ${syncRes.envPath}: ${syncRes.error}` };
    }

    const ts = new Date().toISOString().slice(11, 19);
    const nextLogs = [
      ...dep.logLines.slice(-490),
      `[${ts}] Updated ${check.envVars.length} .env variables in ${syncRes.envPath} (0600)`,
    ];

    execSql(
      'UPDATE deployments SET env_vars_json = ?, target_path = ?, log_lines_json = ? WHERE id = ?',
      [JSON.stringify(check.envVars), targetPathCheck.path, JSON.stringify(nextLogs), numericId],
    );

    this.appendAudit(
      actor,
      'DEPLOY_ENV_UPDATE',
      dep.appName,
      `Updated ${check.envVars.length} environment variables in ${syncRes.envPath}`,
      'info',
      ipAddress,
    );

    return { deployment: this.getDeploymentById(id)! };
  }

  async updateDeploymentConfig(
    actor: UserAccount,
    id: string,
    patch: UpdateDeploymentPayload,
    ipAddress: string,
  ): Promise<{ deployment?: DeploymentRecord; error?: string; notFound?: boolean; conflict?: boolean }> {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return { notFound: true, error: 'Deployment pipeline not found.' };
    const row = getMap('SELECT * FROM deployments WHERE id = ?', [numericId]);
    if (!row) return { notFound: true, error: 'Deployment pipeline not found.' };
    if (this.runningIds.has(numericId)) {
      return { conflict: true, error: 'Cannot edit pipeline configuration while deployment is running.' };
    }

    const dep = mapDeploymentRow(row);
    const nextBranch = patch.branch !== undefined ? patch.branch.trim() : dep.branch;
    if (!validateGitBranchOrRef(nextBranch)) {
      return { error: 'Invalid Git branch name.' };
    }

    const nextBuild = patch.buildCommand !== undefined ? patch.buildCommand.trim() : dep.buildCommand;
    const nextDeploy = patch.deployCommand !== undefined ? patch.deployCommand.trim() : dep.deployCommand;
    const buildCheck = parseDeploymentCommandChain(nextBuild);
    if (!buildCheck.valid) return { error: `Invalid build command: ${buildCheck.error}` };
    const deployCheck = parseDeploymentCommandChain(nextDeploy);
    if (!deployCheck.valid) return { error: `Invalid deploy command: ${deployCheck.error}` };

    let nextWebsiteId = Number(dep.websiteId) || 0;
    let preferredPath = patch.targetPath !== undefined ? patch.targetPath.trim() : dep.targetPath;

    if (patch.websiteId !== undefined) {
      if (patch.websiteId === '' || patch.websiteId === '0') {
        nextWebsiteId = 0;
      } else {
        const wId = this.parseNumericId(String(patch.websiteId));
        const siteRow = wId > 0 ? getMap('SELECT id, document_root FROM websites WHERE id = ?', [wId]) : null;
        if (!siteRow) return { error: 'Selected website does not exist.' };
        nextWebsiteId = rowInt(siteRow, 'id');
        if (patch.targetPath === undefined) {
          preferredPath = rowStr(siteRow, 'document_root');
        }
      }
    }

    const pathCheck = validateDeploymentTargetPath(preferredPath || undefined, dep.appName);
    if (!pathCheck.valid || !pathCheck.path) {
      return { error: pathCheck.error || 'Invalid target directory.' };
    }

    execSql(
      `UPDATE deployments
       SET website_id = ?, branch = ?, target_path = ?, build_command = ?, deploy_command = ?
       WHERE id = ?`,
      [nextWebsiteId, nextBranch, pathCheck.path, nextBuild, nextDeploy, numericId],
    );

    this.appendAudit(
      actor,
      'DEPLOY_CONFIG_UPDATE',
      dep.appName,
      `Updated pipeline config (branch: ${nextBranch}, target: ${pathCheck.path})`,
      'info',
      ipAddress,
    );

    return { deployment: this.getDeploymentById(id)! };
  }

  async getDeploymentCommits(
    id: string,
  ): Promise<{ commits: DeploymentCommit[]; error?: string; notFound?: boolean }> {
    const dep = this.getDeploymentById(id);
    if (!dep) return { commits: [], notFound: true, error: 'Deployment pipeline not found.' };

    const targetPathCheck = validateDeploymentTargetPath(dep.targetPath || undefined, dep.appName);
    if (!targetPathCheck.valid || !targetPathCheck.path) {
      return { commits: [], error: targetPathCheck.error || 'Invalid target directory.' };
    }

    const res = await readGitCommitsOnOs(targetPathCheck.path, 15);
    return { commits: res.commits, error: res.error };
  }

  async deleteDeployment(
    actor: UserAccount,
    id: string,
    purgeFiles: boolean,
    ipAddress: string,
  ): Promise<{ ok: boolean; purged?: boolean; error?: string; notFound?: boolean; conflict?: boolean }> {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return { ok: false, notFound: true, error: 'Deployment pipeline not found.' };
    const row = getMap('SELECT * FROM deployments WHERE id = ?', [numericId]);
    if (!row) return { ok: false, notFound: true, error: 'Deployment pipeline not found.' };

    if (this.runningIds.has(numericId)) {
      return { ok: false, conflict: true, error: 'Cannot delete a deployment while it is running.' };
    }

    const dep = mapDeploymentRow(row);
    execSql('DELETE FROM deployments WHERE id = ?', [numericId]);

    let purged = false;
    if (purgeFiles && dep.targetPath && isSafeNonWebsitePurgePath(dep.targetPath)) {
      const refRow = getMap('SELECT COUNT(*) AS cnt FROM websites WHERE document_root = ?', [
        dep.targetPath,
      ]);
      const referencedByWebsite = refRow ? rowInt(refRow, 'cnt') > 0 : false;
      if (!referencedByWebsite && fs.existsSync(dep.targetPath)) {
        try {
          await vpsShell.remove(dep.targetPath, { recursive: true, force: true });
          purged = true;
        } catch {
          purged = false;
        }
      }
    }

    this.appendAudit(
      actor,
      'DEPLOY_DELETE',
      dep.appName,
      `Deleted Git pipeline ${dep.appName}${purged ? ` and purged ${dep.targetPath}` : ''}`,
      'warning',
      ipAddress,
    );

    return { ok: true, purged };
  }
}
