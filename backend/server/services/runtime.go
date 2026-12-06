package services

// Port of server/services/RuntimeService.ts

import (
	"fmt"
	"math"
	"math/rand"

	"nexus-panel/backend/server"
	"nexus-panel/backend/types"
)

type RuntimeService struct{ BaseService }

type FpmSettings struct {
	MemoryLimit       *string `json:"memoryLimit"`
	MaxExecutionTime  *int    `json:"maxExecutionTime"`
	UploadMaxFilesize *string `json:"uploadMaxFilesize"`
	PmMode            *string `json:"pmMode"`
	PmMaxChildren     *int    `json:"pmMaxChildren"`
}

type PhpActionPayload struct {
	Version       string       `json:"version"`
	Action        *string      `json:"action"`
	ExtensionName *string      `json:"extensionName"`
	PhpIniSnippet *string      `json:"phpIniSnippet"`
	SetDefault    bool         `json:"setDefault"`
	FpmSettings   *FpmSettings `json:"fpmSettings"`
}

func (s *RuntimeService) PhpAction(actor types.UserAccount, payload PhpActionPayload, ipAddress string) map[string]any {
	version := payload.Version
	if version == "" {
		version = "8.4"
	}
	row, ok := server.GetMap("SELECT * FROM php_versions WHERE version = ?", version)
	if !ok {
		row, ok = server.GetMap("SELECT * FROM php_versions LIMIT 1")
	}
	if !ok {
		return map[string]any{"error": "PHP runtime not found."}
	}
	php := server.MapPhpVersionRow(row)
	action := ""
	if payload.Action != nil {
		action = *payload.Action
	}

	switch {
	case action == "install":
		php.Installed = true
		php.FpmStatus = "running"
		_, _ = server.DB.Exec("UPDATE php_versions SET installed = 1, fpm_status = 'running' WHERE version = ?", php.Version)
		s.AppendAudit(&actor, "PHP_INSTALL", "PHP "+php.Version,
			fmt.Sprintf("Installed PHP %s and PHP-FPM service", php.Version), nil, "info", ipAddress)

	case action == "remove":
		if php.IsDefault {
			return map[string]any{"error": "Cannot remove the active default PHP version."}
		}
		_, _ = server.DB.Exec("UPDATE php_versions SET installed = 0, fpm_status = 'stopped' WHERE version = ?", php.Version)
		s.AppendAudit(&actor, "PHP_REMOVE", "PHP "+php.Version,
			fmt.Sprintf("Removed PHP %s packages", php.Version), nil, "warning", ipAddress)

	case action == "toggle-fpm":
		if php.FpmStatus == "running" {
			php.FpmStatus = "stopped"
		} else {
			php.FpmStatus = "running"
		}
		_, _ = server.DB.Exec("UPDATE php_versions SET fpm_status = ? WHERE version = ?", php.FpmStatus, php.Version)
		s.AppendAudit(&actor, "PHP_FPM_TOGGLE", "php"+php.Version+"-fpm",
			"Changed PHP-FPM status to "+php.FpmStatus, nil, "info", ipAddress)

	case action == "reload-fpm":
		_, _ = server.DB.Exec("UPDATE php_versions SET fpm_status = 'running' WHERE version = ?", php.Version)
		s.AppendAudit(&actor, "PHP_FPM_RELOAD", "php"+php.Version+"-fpm",
			fmt.Sprintf("Gracefully reloaded PHP %s-FPM master pool", php.Version), nil, "info", ipAddress)

	case payload.ExtensionName != nil && *payload.ExtensionName != "":
		extName := *payload.ExtensionName
		extIdx := -1
		for i, e := range php.Extensions {
			if e.Name == extName {
				extIdx = i
				break
			}
		}
		if extIdx < 0 {
			return map[string]any{"error": fmt.Sprintf("Extension %q not found.", extName)}
		}
		php.Extensions[extIdx].Enabled = !php.Extensions[extIdx].Enabled
		_, _ = server.DB.Exec("UPDATE php_versions SET extensions_json = ? WHERE version = ?", mustJson(php.Extensions), php.Version)
		enabled := "Disabled"
		if php.Extensions[extIdx].Enabled {
			enabled = "Enabled"
		}
		s.AppendAudit(&actor, "PHP_EXT_TOGGLE", fmt.Sprintf("php%s-%s", php.Version, extName),
			fmt.Sprintf("%s PHP %s extension", enabled, php.Version), nil, "info", ipAddress)

	case payload.FpmSettings != nil:
		fs := payload.FpmSettings
		if fs.MemoryLimit != nil && *fs.MemoryLimit != "" {
			php.MemoryLimit = *fs.MemoryLimit
		}
		if fs.MaxExecutionTime != nil && *fs.MaxExecutionTime > 0 {
			php.MaxExecutionTime = *fs.MaxExecutionTime
		}
		if fs.UploadMaxFilesize != nil && *fs.UploadMaxFilesize != "" {
			php.UploadMaxFilesize = *fs.UploadMaxFilesize
		}
		if fs.PmMode != nil && (*fs.PmMode == "dynamic" || *fs.PmMode == "ondemand" || *fs.PmMode == "static") {
			php.PmMode = *fs.PmMode
		}
		if fs.PmMaxChildren != nil && *fs.PmMaxChildren > 0 {
			php.PmMaxChildren = *fs.PmMaxChildren
		}
		_, _ = server.DB.Exec(`
			UPDATE php_versions
			SET memory_limit = ?, max_execution_time = ?, upload_max_filesize = ?, pm_mode = ?, pm_max_children = ?
			WHERE version = ?
		`, php.MemoryLimit, php.MaxExecutionTime, php.UploadMaxFilesize, php.PmMode, php.PmMaxChildren, php.Version)
		s.AppendAudit(&actor, "PHP_FPM_POOL_UPDATE", "php"+php.Version+"-fpm",
			fmt.Sprintf("Updated pool limits (%s, %ds, %s x%d)", php.MemoryLimit, php.MaxExecutionTime, php.PmMode, php.PmMaxChildren),
			nil, "info", ipAddress)

	case payload.PhpIniSnippet != nil:
		_, _ = server.DB.Exec("UPDATE php_versions SET php_ini_snippet = ? WHERE version = ?", *payload.PhpIniSnippet, php.Version)
		s.AppendAudit(&actor, "PHP_INI_UPDATE", "php"+php.Version+".ini",
			"Updated php.ini directives and reloaded FPM", nil, "info", ipAddress)

	case payload.SetDefault:
		tx, err := server.DB.Begin()
		if err != nil {
			return map[string]any{"error": "Transaction failed."}
		}
		defer func() { _ = tx.Rollback() }()
		_, _ = tx.Exec("UPDATE php_versions SET is_default = 0")
		_, _ = tx.Exec("UPDATE php_versions SET is_default = 1 WHERE version = ?", php.Version)
		s.AppendAudit(&actor, "PHP_SET_DEFAULT", "PHP "+php.Version,
			fmt.Sprintf("Switched CLI & default FPM version to PHP %s", php.Version), nil, "info", ipAddress)
		_ = tx.Commit()
	}

	all := []types.PhpVersionEntry{}
	for _, r := range server.QueryMaps("SELECT * FROM php_versions ORDER BY version DESC") {
		all = append(all, server.MapPhpVersionRow(r))
	}
	return map[string]any{"phpVersions": all}
}

func (s *RuntimeService) RuntimeProcessAction(actor types.UserAccount, id string, action string, ipAddress string) *types.RuntimeProcess {
	numericId := s.ParseNumericId(id)
	if numericId <= 0 {
		return nil
	}
	row, ok := server.GetMap("SELECT * FROM runtime_processes WHERE id = ?", numericId)
	if !ok {
		return nil
	}
	proc := server.MapRuntimeProcessRow(row)
	if action == "stop" {
		proc.Status = "stopped"
		proc.CpuPercent = 0
	} else {
		proc.Status = "running"
		proc.CpuPercent = math.Round((8+rand.Float64()*14)*10) / 10
	}
	_, _ = server.DB.Exec("UPDATE runtime_processes SET status = ?, cpu_percent = ? WHERE id = ?", proc.Status, proc.CpuPercent, numericId)
	s.AppendAudit(&actor, "RUNTIME_PROCESS_CONTROL", proc.Name,
		fmt.Sprintf("%s executed on %s process", action, proc.Runtime), proc.ServerID, "info", ipAddress)
	return &proc
}
