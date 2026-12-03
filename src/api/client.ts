/**
 * Client-side API adapter
 * Provides the same interface as the server API but uses Zustand store directly
 */

import { useNexusStore } from '../store/useNexusStore';
import type { AppStatePayload, TimeRange } from '../types/nexus';

export const api = {
  // Auth
  async getSession() {
    const currentUser = useNexusStore.getState().currentUser;
    return { user: currentUser };
  },

  async login(email: string, password: string, twoFactorCode?: string) {
    const result = await useNexusStore.getState().login(email, password, twoFactorCode);
    if (!result.success) {
      throw new Error(result.error);
    }
    return { user: result.user };
  },

  async logout() {
    useNexusStore.getState().logout();
    return { ok: true };
  },

  async toggle2FA(enabled: boolean) {
    useNexusStore.getState().toggle2FA(enabled);
    return { user: useNexusStore.getState().currentUser };
  },

  // State
  async getState(): Promise<AppStatePayload> {
    const state = useNexusStore.getState();
    return {
      currentUser: state.currentUser,
      servers: state.servers,
      websites: state.websites,
      phpVersions: state.phpVersions,
      runtimeProcesses: state.runtimeProcesses,
      databases: state.databases,
      databaseUsers: state.databaseUsers,
      firewallRules: state.firewallRules,
      firewallEnabled: state.firewallEnabled,
      fail2banJails: state.fail2banJails,
      sslCertificates: state.sslCertificates,
      deployments: state.deployments,
      services: state.services,
      cronJobs: state.cronJobs,
      backups: state.backups,
      alerts: state.alerts,
      alertThresholds: state.alertThresholds,
      users: state.users,
      apiTokens: state.apiTokens,
      auditLogs: state.auditLogs,
    };
  },

  async getTelemetry(serverId: string, range: TimeRange) {
    return useNexusStore.getState().getTelemetry(serverId, range);
  },

  // Servers
  async addServer(data: any) {
    const result = useNexusStore.getState().addServer(data);
    if (!result.success) {
      throw new Error(result.error);
    }
    return { server: result.server };
  },

  async enrollServer(id: string) {
    const result = useNexusStore.getState().enrollServer(id);
    if (!result.success) {
      throw new Error('Server not found');
    }
    return { server: result.server };
  },

  async healthCheckServer(id: string) {
    useNexusStore.getState().healthCheckServer(id);
    const server = useNexusStore.getState().servers.find((s) => s.id === id);
    return { server };
  },

  async toggleServerConnection(id: string) {
    useNexusStore.getState().toggleServerConnection(id);
    const server = useNexusStore.getState().servers.find((s) => s.id === id);
    return { server };
  },

  async removeServer(id: string) {
    useNexusStore.getState().removeServer(id);
    return { ok: true };
  },

  // Websites
  async addWebsite(data: any) {
    const result = useNexusStore.getState().addWebsite(data);
    if (!result.success) {
      throw new Error(result.error);
    }
    return {
      website: result.website,
      databases: useNexusStore.getState().databases,
      databaseUsers: useNexusStore.getState().databaseUsers,
    };
  },

  async updateWebsite(id: string, data: any) {
    const result = useNexusStore.getState().updateWebsite(id, data);
    if (!result.success) {
      throw new Error(result.error);
    }
    return { website: useNexusStore.getState().websites.find((w) => w.id === id) };
  },

  async deleteWebsite(id: string) {
    useNexusStore.getState().deleteWebsite(id);
    return { ok: true };
  },

  // PHP
  async updatePhp(version: string, data: any) {
    const result = useNexusStore.getState().updatePhp(version, data.action, data);
    if (!result.success) {
      throw new Error(result.error);
    }
    return { phpVersions: useNexusStore.getState().phpVersions };
  },

  // Runtime processes
  async controlProcess(id: string, action: string) {
    const result = useNexusStore.getState().controlProcess(id, action);
    if (!result.success) {
      throw new Error('Process not found');
    }
    return { process: result.process };
  },

  // Databases
  async addDatabase(data: any) {
    const result = useNexusStore.getState().addDatabase(data);
    if (!result.success) {
      throw new Error(result.error);
    }
    return {
      database: result.database,
      databaseUsers: useNexusStore.getState().databaseUsers,
    };
  },

  async backupDatabase(id: string) {
    const result = useNexusStore.getState().backupDatabase(id);
    if (!result.success) {
      throw new Error('Database not found');
    }
    return {
      database: useNexusStore.getState().databases.find((d) => d.id === id),
      backup: result.backup,
    };
  },

  async deleteDatabase(id: string) {
    useNexusStore.getState().deleteDatabase(id);
    return { ok: true };
  },

  // Firewall
  async addFirewallRule(data: any) {
    const result = useNexusStore.getState().addFirewallRule(data);
    if (!result.success) {
      throw new Error(result.error);
    }
    return { ok: true };
  },

  async toggleFirewallRule(id: string) {
    useNexusStore.getState().toggleFirewallRule(id);
    return { ok: true };
  },

  async deleteFirewallRule(id: string) {
    useNexusStore.getState().deleteFirewallRule(id);
    return { ok: true };
  },

  async toggleFirewall(serverId: string) {
    useNexusStore.getState().toggleFirewall(serverId);
    return { ok: true };
  },

  // SSL
  async renewSslCert(id: string) {
    useNexusStore.getState().renewSslCert(id);
    return { ok: true };
  },

  async deleteSslCert(id: string) {
    useNexusStore.getState().deleteSslCert(id);
    return { ok: true };
  },

  // Deployments
  async triggerDeployment(data: any) {
    const result = useNexusStore.getState().triggerDeployment(data);
    if (!result.success) {
      throw new Error('Website not found');
    }
    return { deployment: result.deployment };
  },

  async rollbackDeployment(id: string) {
    useNexusStore.getState().rollbackDeployment(id);
    return { ok: true };
  },

  // Services
  async controlService(id: string, action: string) {
    useNexusStore.getState().controlService(id, action);
    return { ok: true };
  },

  // Cron jobs
  async addCronJob(data: any) {
    const result = useNexusStore.getState().addCronJob(data);
    if (!result.success) {
      throw new Error(result.error);
    }
    return { ok: true };
  },

  async toggleCronJob(id: string) {
    useNexusStore.getState().toggleCronJob(id);
    return { ok: true };
  },

  async deleteCronJob(id: string) {
    useNexusStore.getState().deleteCronJob(id);
    return { ok: true };
  },

  // Backups
  async createBackup(data: any) {
    const result = useNexusStore.getState().createBackup(data);
    if (!result.success) {
      throw new Error('Failed to create backup');
    }
    return { backup: result.backup };
  },

  async restoreBackup(id: string) {
    useNexusStore.getState().restoreBackup(id);
    return { ok: true };
  },

  async deleteBackup(id: string) {
    useNexusStore.getState().deleteBackup(id);
    return { ok: true };
  },

  // Alerts
  async acknowledgeAlert(id: string) {
    useNexusStore.getState().acknowledgeAlert(id);
    return { ok: true };
  },

  async updateAlertThresholds(data: any) {
    useNexusStore.getState().updateAlertThresholds(data);
    return { ok: true };
  },

  // Users
  async addUser(data: any) {
    const result = useNexusStore.getState().addUser(data);
    if (!result.success) {
      throw new Error(result.error);
    }
    return { ok: true };
  },

  async updateUser(id: string, data: any) {
    useNexusStore.getState().updateUser(id, data);
    return { ok: true };
  },

  async deleteUser(id: string) {
    useNexusStore.getState().deleteUser(id);
    return { ok: true };
  },

  // API Tokens
  async generateApiToken(data: any) {
    const result = useNexusStore.getState().generateApiToken(data);
    if (!result.success) {
      throw new Error('Failed to generate token');
    }
    return { token: result.token };
  },

  async revokeApiToken(id: string) {
    useNexusStore.getState().revokeApiToken(id);
    return { ok: true };
  },

  // File manager
  listFiles(path: string) {
    return useNexusStore.getState().listFiles(path);
  },

  async createFile(path: string, name: string, type: 'file' | 'dir', content?: string) {
    const result = useNexusStore.getState().createFile(path, name, type, content);
    if (!result.success) {
      throw new Error(result.error);
    }
    return { ok: true };
  },

  async updateFile(path: string, content: string) {
    const result = useNexusStore.getState().updateFile(path, content);
    if (!result.success) {
      throw new Error(result.error);
    }
    return { ok: true };
  },

  async deleteFile(path: string) {
    const result = useNexusStore.getState().deleteFile(path);
    if (!result.success) {
      throw new Error(result.error);
    }
    return { ok: true };
  },

  // AI Diagnostics (mock for now)
  async aiDiagnose(data: any) {
    // This would call Gemini API in a real implementation
    // For now, return a mock response
    return {
      response: 'AI diagnostics feature is currently running in client-side mode. Configure GEMINI_API_KEY for full functionality.',
    };
  },
};
