export { BaseService, type DbRow } from './BaseService.ts';
export { AuthService } from './AuthService.ts';
export { TelemetryService } from './TelemetryService.ts';
export { ServerNodeService } from './ServerNodeService.ts';
export { ServiceControlService } from './ServiceControlService.ts';
export {
  WebsiteService,
  type CreateWebsitePayload,
  type UpdateWebsitePatch,
} from './WebsiteService.ts';
export { RuntimeService, type PhpActionPayload } from './RuntimeService.ts';
export { DatabaseService } from './DatabaseService.ts';
export { SecurityService } from './SecurityService.ts';
export { DeploymentService } from './DeploymentService.ts';
export { AutomationService } from './AutomationService.ts';
export { SettingsService } from './SettingsService.ts';
export { FileManagerService, type FileMutationRequest } from './FileManagerService.ts';
export { TerminalService } from './TerminalService.ts';
export { DiagnosticsService } from './DiagnosticsService.ts';

import { AuthService } from './AuthService.ts';
import { AutomationService } from './AutomationService.ts';
import { DatabaseService } from './DatabaseService.ts';
import { DeploymentService } from './DeploymentService.ts';
import { DiagnosticsService } from './DiagnosticsService.ts';
import { FileManagerService } from './FileManagerService.ts';
import { RuntimeService } from './RuntimeService.ts';
import { SecurityService } from './SecurityService.ts';
import { ServerNodeService } from './ServerNodeService.ts';
import { ServiceControlService } from './ServiceControlService.ts';
import { SettingsService } from './SettingsService.ts';
import { TelemetryService } from './TelemetryService.ts';
import { TerminalService } from './TerminalService.ts';
import { WebsiteService } from './WebsiteService.ts';

export const authService = new AuthService();
export const telemetryService = new TelemetryService();
export const serverNodeService = new ServerNodeService();
export const serviceControlService = new ServiceControlService();
export const websiteService = new WebsiteService();
export const runtimeService = new RuntimeService();
export const databaseService = new DatabaseService();
export const securityService = new SecurityService();
export const deploymentService = new DeploymentService();
export const automationService = new AutomationService();
export const settingsService = new SettingsService();
export const fileManagerService = new FileManagerService();
export const terminalService = new TerminalService();
export const diagnosticsService = new DiagnosticsService();
