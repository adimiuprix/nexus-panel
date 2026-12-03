import { useCallback } from 'react';
import { api } from '../api/client';
import { useNexusStore } from '../store/useNexusStore';

/**
 * Hook to interact with Nexus API
 * Provides typed methods that automatically sync with the store
 */
export function useNexusApi() {
  // Get store updater for force re-render after mutations
  const servers = useNexusStore((state) => state.servers);
  const websites = useNexusStore((state) => state.websites);
  const databases = useNexusStore((state) => state.databases);

  return {
    // Auth
    login: useCallback(async (email: string, password: string, twoFactorCode?: string) => {
      return api.login(email, password, twoFactorCode);
    }, []),

    logout: useCallback(async () => {
      return api.logout();
    }, []),

    toggle2FA: useCallback(async (enabled: boolean) => {
      return api.toggle2FA(enabled);
    }, []),

    // State
    getState: useCallback(async () => {
      return api.getState();
    }, []),

    getTelemetry: useCallback(async (serverId: string, range: any) => {
      return api.getTelemetry(serverId, range);
    }, []),

    // Servers
    addServer: useCallback(async (data: any) => {
      return api.addServer(data);
    }, []),

    enrollServer: useCallback(async (id: string) => {
      return api.enrollServer(id);
    }, []),

    healthCheckServer: useCallback(async (id: string) => {
      return api.healthCheckServer(id);
    }, []),

    toggleServerConnection: useCallback(async (id: string) => {
      return api.toggleServerConnection(id);
    }, []),

    removeServer: useCallback(async (id: string) => {
      return api.removeServer(id);
    }, []),

    // Websites
    addWebsite: useCallback(async (data: any) => {
      return api.addWebsite(data);
    }, []),

    updateWebsite: useCallback(async (id: string, data: any) => {
      return api.updateWebsite(id, data);
    }, []),

    deleteWebsite: useCallback(async (id: string) => {
      return api.deleteWebsite(id);
    }, []),

    // PHP
    updatePhp: useCallback(async (version: string, data: any) => {
      return api.updatePhp(version, data);
    }, []),

    // Runtime processes
    controlProcess: useCallback(async (id: string, action: string) => {
      return api.controlProcess(id, action);
    }, []),

    // Databases
    addDatabase: useCallback(async (data: any) => {
      return api.addDatabase(data);
    }, []),

    backupDatabase: useCallback(async (id: string) => {
      return api.backupDatabase(id);
    }, []),

    deleteDatabase: useCallback(async (id: string) => {
      return api.deleteDatabase(id);
    }, []),

    // Firewall
    addFirewallRule: useCallback(async (data: any) => {
      return api.addFirewallRule(data);
    }, []),

    toggleFirewallRule: useCallback(async (id: string) => {
      return api.toggleFirewallRule(id);
    }, []),

    deleteFirewallRule: useCallback(async (id: string) => {
      return api.deleteFirewallRule(id);
    }, []),

    toggleFirewall: useCallback(async (serverId: string) => {
      return api.toggleFirewall(serverId);
    }, []),

    // SSL
    renewSslCert: useCallback(async (id: string) => {
      return api.renewSslCert(id);
    }, []),

    deleteSslCert: useCallback(async (id: string) => {
      return api.deleteSslCert(id);
    }, []),

    // Deployments
    triggerDeployment: useCallback(async (data: any) => {
      return api.triggerDeployment(data);
    }, []),

    rollbackDeployment: useCallback(async (id: string) => {
      return api.rollbackDeployment(id);
    }, []),

    // Services
    controlService: useCallback(async (id: string, action: string) => {
      return api.controlService(id, action);
    }, []),

    // Cron jobs
    addCronJob: useCallback(async (data: any) => {
      return api.addCronJob(data);
    }, []),

    toggleCronJob: useCallback(async (id: string) => {
      return api.toggleCronJob(id);
    }, []),

    deleteCronJob: useCallback(async (id: string) => {
      return api.deleteCronJob(id);
    }, []),

    // Backups
    createBackup: useCallback(async (data: any) => {
      return api.createBackup(data);
    }, []),

    restoreBackup: useCallback(async (id: string) => {
      return api.restoreBackup(id);
    }, []),

    deleteBackup: useCallback(async (id: string) => {
      return api.deleteBackup(id);
    }, []),

    // Alerts
    acknowledgeAlert: useCallback(async (id: string) => {
      return api.acknowledgeAlert(id);
    }, []),

    updateAlertThresholds: useCallback(async (data: any) => {
      return api.updateAlertThresholds(data);
    }, []),

    // Users
    addUser: useCallback(async (data: any) => {
      return api.addUser(data);
    }, []),

    updateUser: useCallback(async (id: string, data: any) => {
      return api.updateUser(id, data);
    }, []),

    deleteUser: useCallback(async (id: string) => {
      return api.deleteUser(id);
    }, []),

    // API Tokens
    generateApiToken: useCallback(async (data: any) => {
      return api.generateApiToken(data);
    }, []),

    revokeApiToken: useCallback(async (id: string) => {
      return api.revokeApiToken(id);
    }, []),

    // File manager
    listFiles: useCallback((path: string) => {
      return api.listFiles(path);
    }, []),

    createFile: useCallback(async (path: string, name: string, type: 'file' | 'dir', content?: string) => {
      return api.createFile(path, name, type, content);
    }, []),

    updateFile: useCallback(async (path: string, content: string) => {
      return api.updateFile(path, content);
    }, []),

    deleteFile: useCallback(async (path: string) => {
      return api.deleteFile(path);
    }, []),

    // AI Diagnostics
    aiDiagnose: useCallback(async (data: any) => {
      return api.aiDiagnose(data);
    }, []),
  };
}
