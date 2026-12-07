import { AuthService } from './AuthService';
import { AutomationService } from './AutomationService';
import { DatabaseService } from './DatabaseService';
import { DeploymentService } from './DeploymentService';
import { DiagnosticsService } from './DiagnosticsService';
import { FileManagerService } from './FileManagerService';
import { RuntimeService } from './RuntimeService';
import { SecurityService } from './SecurityService';
import { ServiceControlService } from './ServiceControlService';
import { SettingsService } from './SettingsService';
import { TelemetryService } from './TelemetryService';
import { TerminalService } from './TerminalService';
import { WebsiteService } from './WebsiteService';

export const controlPlane = {
  auth: new AuthService(),
  telemetry: new TelemetryService(),
  serviceCtl: new ServiceControlService(),
  websites: new WebsiteService(),
  runtimes: new RuntimeService(),
  databases: new DatabaseService(),
  security: new SecurityService(),
  deployments: new DeploymentService(),
  automation: new AutomationService(),
  settings: new SettingsService(),
  files: new FileManagerService(),
  terminal: new TerminalService(),
  diagnostics: new DiagnosticsService(),
};
