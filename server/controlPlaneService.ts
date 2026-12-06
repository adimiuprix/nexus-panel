import {
  AuthService,
  AutomationService,
  DatabaseService,
  DeploymentService,
  DiagnosticsService,
  FileManagerService,
  RuntimeService,
  SecurityService,
  ServerNodeService,
  ServiceControlService,
  SettingsService,
  TelemetryService,
  TerminalService,
  WebsiteService,
  authService,
  automationService,
  databaseService,
  deploymentService,
  diagnosticsService,
  fileManagerService,
  runtimeService,
  securityService,
  serverNodeService,
  serviceControlService,
  settingsService,
  telemetryService,
  terminalService,
  websiteService,
} from './services/index.ts';

export class ControlPlaneService {
  readonly auth: AuthService;
  readonly telemetry: TelemetryService;
  readonly servers: ServerNodeService;
  readonly services: ServiceControlService;
  readonly websites: WebsiteService;
  readonly runtimes: RuntimeService;
  readonly databases: DatabaseService;
  readonly security: SecurityService;
  readonly deployments: DeploymentService;
  readonly automation: AutomationService;
  readonly settings: SettingsService;
  readonly files: FileManagerService;
  readonly terminal: TerminalService;
  readonly diagnostics: DiagnosticsService;

  constructor() {
    this.auth = authService;
    this.telemetry = telemetryService;
    this.servers = serverNodeService;
    this.services = serviceControlService;
    this.websites = websiteService;
    this.runtimes = runtimeService;
    this.databases = databaseService;
    this.security = securityService;
    this.deployments = deploymentService;
    this.automation = automationService;
    this.settings = settingsService;
    this.files = fileManagerService;
    this.terminal = terminalService;
    this.diagnostics = diagnosticsService;
  }
}

export const controlPlaneService = new ControlPlaneService();

export const getAuthStatus = authService.getAuthStatus.bind(authService);
export const authenticateBearerToken = authService.authenticateBearerToken.bind(authService);
export const setupInitialAdmin = authService.setupInitialAdmin.bind(authService);
export const loginUser = authService.loginUser.bind(authService);
export const refreshAccessSession = authService.refreshAccessSession.bind(authService);
export const logoutSession = authService.logoutSession.bind(authService);
export const toggle2fa = authService.toggle2fa.bind(authService);

export const getAppState = telemetryService.getAppState.bind(telemetryService);
export const getTelemetry = telemetryService.getTelemetry.bind(telemetryService);

export const addServer = serverNodeService.addServer.bind(serverNodeService);
export const enrollServer = serverNodeService.enrollServer.bind(serverNodeService);
export const healthCheckServer = serverNodeService.healthCheckServer.bind(serverNodeService);
export const toggleServerConnection = serverNodeService.toggleServerConnection.bind(serverNodeService);
export const removeServer = serverNodeService.removeServer.bind(serverNodeService);

export const ackAlert = serviceControlService.ackAlert.bind(serviceControlService);
export const serviceAction = serviceControlService.serviceAction.bind(serviceControlService);

export const createWebsite = websiteService.createWebsite.bind(websiteService);
export const updateWebsite = websiteService.updateWebsite.bind(websiteService);
export const deleteWebsite = websiteService.deleteWebsite.bind(websiteService);

export const phpAction = runtimeService.phpAction.bind(runtimeService);
export const runtimeProcessAction = runtimeService.runtimeProcessAction.bind(runtimeService);

export const createDatabase = databaseService.createDatabase.bind(databaseService);
export const backupDatabase = databaseService.backupDatabase.bind(databaseService);
export const deleteDatabase = databaseService.deleteDatabase.bind(databaseService);

export const toggleFirewall = securityService.toggleFirewall.bind(securityService);
export const addFirewallRule = securityService.addFirewallRule.bind(securityService);
export const removeFirewallRule = securityService.removeFirewallRule.bind(securityService);
export const unbanIp = securityService.unbanIp.bind(securityService);
export const issueSsl = securityService.issueSsl.bind(securityService);
export const renewSsl = securityService.renewSsl.bind(securityService);
export const deleteSsl = securityService.deleteSsl.bind(securityService);

export const createDeployment = deploymentService.createDeployment.bind(deploymentService);
export const triggerDeploy = deploymentService.triggerDeploy.bind(deploymentService);
export const rollbackDeployment = deploymentService.rollbackDeployment.bind(deploymentService);

export const createCron = automationService.createCron.bind(automationService);
export const toggleCron = automationService.toggleCron.bind(automationService);
export const deleteCron = automationService.deleteCron.bind(automationService);
export const createBackup = automationService.createBackup.bind(automationService);
export const restoreBackup = automationService.restoreBackup.bind(automationService);
export const deleteBackup = automationService.deleteBackup.bind(automationService);

export const saveThresholds = settingsService.saveThresholds.bind(settingsService);
export const createToken = settingsService.createToken.bind(settingsService);
export const revokeToken = settingsService.revokeToken.bind(settingsService);

export const listFiles = fileManagerService.listFiles.bind(fileManagerService);
export const getFileTree = fileManagerService.getFileTree.bind(fileManagerService);
export const searchFiles = fileManagerService.searchFiles.bind(fileManagerService);
export const readFileContent = fileManagerService.readFileContent.bind(fileManagerService);
export const getFileDownload = fileManagerService.getFileDownload.bind(fileManagerService);
export const mutateFiles = fileManagerService.mutateFiles.bind(fileManagerService);

export const execTerminalCommand = terminalService.execTerminalCommand.bind(terminalService);
export const runDiagnostics = diagnosticsService.runDiagnostics.bind(diagnosticsService);
