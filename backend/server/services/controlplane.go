package services

// Port of server/controlPlaneService.ts — exposes the singleton service
// instances under the same field names as the TypeScript original.

type ControlPlaneService struct {
	Auth        *AuthService
	Telemetry   *TelemetryService
	Servers     *ServerNodeService
	ServiceCtl  *ServiceControlService
	Websites    *WebsiteService
	Runtimes    *RuntimeService
	Databases   *DatabaseService
	Security    *SecurityService
	Deployments *DeploymentService
	Automation  *AutomationService
	Settings    *SettingsService
	Files       *FileManagerService
	Terminal    *TerminalService
	Diagnostics *DiagnosticsService
}

var ControlPlane = &ControlPlaneService{
	Auth:        authService,
	Telemetry:   telemetryService,
	Servers:     serverNodeService,
	ServiceCtl:  serviceControlService,
	Websites:    websiteService,
	Runtimes:    runtimeService,
	Databases:   databaseService,
	Security:    securityService,
	Deployments: deploymentService,
	Automation:  automationService,
	Settings:    settingsService,
	Files:       fileManagerService,
	Terminal:    terminalService,
	Diagnostics: diagnosticsService,
}
