package services

import "nexus-panel-go/internal/db"

type ControlPlane struct {
	Store       *db.Store
	Auth        *AuthService
	Telemetry   *TelemetryService
	Websites    *WebsiteService
	Runtimes    *RuntimeService
	Databases   *DatabaseService
	Security    *SecurityService
	Deployments *DeploymentService
	ServiceCtl  *ServiceControlService
	Automation  *AutomationService
	Settings    *SettingsService
	Files       *FileManagerService
	Terminal    *TerminalService
	Diagnostics *DiagnosticsService
}

func NewControlPlane(store *db.Store) *ControlPlane {
	return &ControlPlane{
		Store:       store,
		Auth:        NewAuthService(store),
		Telemetry:   NewTelemetryService(store),
		Websites:    NewWebsiteService(store),
		Runtimes:    NewRuntimeService(store),
		Databases:   NewDatabaseService(store),
		Security:    NewSecurityService(store),
		Deployments: NewDeploymentService(store),
		ServiceCtl:  NewServiceControlService(store),
		Automation:  NewAutomationService(store),
		Settings:    NewSettingsService(store),
		Files:       NewFileManagerService(store),
		Terminal:    NewTerminalService(store),
		Diagnostics: NewDiagnosticsService(store),
	}
}
