package services

// Port of server/services/index.ts — singleton instances (same names as TS).

var (
	authService           = &AuthService{}
	telemetryService      = &TelemetryService{}
	serverNodeService     = &ServerNodeService{}
	serviceControlService = &ServiceControlService{}
	websiteService        = &WebsiteService{}
	runtimeService        = &RuntimeService{}
	databaseService       = &DatabaseService{}
	securityService       = &SecurityService{}
	deploymentService     = &DeploymentService{}
	automationService     = &AutomationService{}
	settingsService       = &SettingsService{}
	fileManagerService    = &FileManagerService{}
	terminalService       = &TerminalService{}
	diagnosticsService    = &DiagnosticsService{}
)
