package services

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"nexus-panel-go/internal/db"
	"nexus-panel-go/internal/linux"
	"nexus-panel-go/internal/models"
)

var (
	phpMajorMinorRe = regexp.MustCompile(`^\d+\.\d+$`)
	phpExtSafeRe    = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	procNameSafeRe  = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
)

type PhpActionPayload struct {
	Version       string  `json:"version"`
	Action        string  `json:"action"`
	ExtensionName string  `json:"extensionName"`
	PhpIniSnippet *string `json:"phpIniSnippet"`
	SetDefault    bool    `json:"setDefault"`
	FpmSettings   *struct {
		MemoryLimit       string `json:"memoryLimit"`
		MaxExecutionTime  int    `json:"maxExecutionTime"`
		UploadMaxFilesize string `json:"uploadMaxFilesize"`
		PmMode            string `json:"pmMode"`
		PmMaxChildren     int    `json:"pmMaxChildren"`
	} `json:"fpmSettings"`
}

type RuntimeService struct {
	BaseService
}

func NewRuntimeService(store *db.Store) *RuntimeService {
	return &RuntimeService{BaseService: BaseService{Store: store}}
}

func randomCpuSample() float64 {
	n, err := rand.Int(rand.Reader, big.NewInt(140))
	if err != nil {
		return 12.0
	}
	return math.Round((8.0+float64(n.Int64())/10.0)*10) / 10
}

func (r *RuntimeService) PhpAction(
	actor *models.UserAccount,
	payload PhpActionPayload,
	ipAddress string,
) ([]models.PhpVersionEntry, string) {
	version := payload.Version
	if version == "" {
		version = "8.4"
	}
	row := r.Store.GetMap("SELECT * FROM php_versions WHERE version = ?", version)
	if row == nil {
		row = r.Store.GetMap("SELECT * FROM php_versions LIMIT 1")
	}
	if row == nil {
		return nil, "PHP runtime not found."
	}

	php := db.MapPhpVersionRow(row)
	cleanVer := "8.4"
	if phpMajorMinorRe.MatchString(php.Version) {
		cleanVer = php.Version
	}
	fpmUnit := fmt.Sprintf("php%s-fpm", cleanVer)

	switch {
	case payload.Action == "install":
		osNote := "panel state"
		if linux.IsSystemdAvailable() {
			aptRes := linux.RunSafeCommand("apt-get", []string{"install", "-y", fpmUnit}, &linux.ExecOptions{Timeout: 60 * time.Second})
			if aptRes.Available && aptRes.Success {
				linux.RunSafeCommand("systemctl", []string{"enable", "--now", fpmUnit}, nil)
				osNote = fmt.Sprintf("apt + systemctl active (%s)", fpmUnit)
			} else if aptRes.Available {
				osNote = fmt.Sprintf("apt exit %d; panel state updated", aptRes.Code)
			}
		}
		_, _, _ = r.Store.ExecSQL("UPDATE php_versions SET installed = 1, fpm_status = 'running' WHERE version = ?", php.Version)
		r.AppendAudit(
			actor,
			"PHP_INSTALL",
			"PHP "+php.Version,
			fmt.Sprintf("Installed PHP %s and PHP-FPM service (%s)", php.Version, osNote),
			"info",
			ipAddress,
		)

	case payload.Action == "remove":
		if php.IsDefault {
			return nil, "Cannot remove the active default PHP version."
		}
		osNote := "panel state"
		if linux.IsSystemdAvailable() {
			linux.RunSafeCommand("systemctl", []string{"stop", fpmUnit}, nil)
			aptRes := linux.RunSafeCommand("apt-get", []string{"remove", "-y", fpmUnit}, &linux.ExecOptions{Timeout: 60 * time.Second})
			if aptRes.Available && aptRes.Success {
				osNote = "apt removed " + fpmUnit
			}
		}
		_, _, _ = r.Store.ExecSQL("UPDATE php_versions SET installed = 0, fpm_status = 'stopped' WHERE version = ?", php.Version)
		r.AppendAudit(
			actor,
			"PHP_REMOVE",
			"PHP "+php.Version,
			fmt.Sprintf("Removed PHP %s packages (%s)", php.Version, osNote),
			"warning",
			ipAddress,
		)

	case payload.Action == "toggle-fpm":
		nextStatus := "running"
		if php.FpmStatus == "running" {
			nextStatus = "stopped"
		}
		osNote := "panel state"
		if linux.IsSystemdAvailable() {
			subcmd := "start"
			if nextStatus == "stopped" {
				subcmd = "stop"
			}
			res := linux.RunSafeCommand("systemctl", []string{subcmd, fpmUnit}, nil)
			if res.Success {
				osNote = fmt.Sprintf("systemctl %s %s", subcmd, fpmUnit)
			}
		}
		_, _, _ = r.Store.ExecSQL("UPDATE php_versions SET fpm_status = ? WHERE version = ?", nextStatus, php.Version)
		r.AppendAudit(
			actor,
			"PHP_FPM_TOGGLE",
			fpmUnit,
			fmt.Sprintf("Changed PHP-FPM status to %s (%s)", nextStatus, osNote),
			"info",
			ipAddress,
		)

	case payload.Action == "reload-fpm":
		osNote := "panel state"
		if linux.IsSystemdAvailable() {
			res := linux.RunSafeCommand("systemctl", []string{"reload", fpmUnit}, nil)
			if res.Success {
				osNote = "systemctl reload " + fpmUnit
			}
		}
		_, _, _ = r.Store.ExecSQL("UPDATE php_versions SET fpm_status = 'running' WHERE version = ?", php.Version)
		r.AppendAudit(
			actor,
			"PHP_FPM_RELOAD",
			fpmUnit,
			fmt.Sprintf("Gracefully reloaded PHP %s-FPM master pool (%s)", php.Version, osNote),
			"info",
			ipAddress,
		)

	case payload.ExtensionName != "":
		extIdx := -1
		for i := range php.Extensions {
			if php.Extensions[i].Name == payload.ExtensionName {
				extIdx = i
				break
			}
		}
		if extIdx < 0 {
			return nil, fmt.Sprintf(`Extension "%s" not found.`, payload.ExtensionName)
		}
		php.Extensions[extIdx].Enabled = !php.Extensions[extIdx].Enabled
		enabled := php.Extensions[extIdx].Enabled

		safeExt := ""
		if phpExtSafeRe.MatchString(payload.ExtensionName) {
			safeExt = payload.ExtensionName
		}
		osNote := "panel state"
		if safeExt != "" && linux.IsSystemdAvailable() {
			modCmd := "phpdismod"
			if enabled {
				modCmd = "phpenmod"
			}
			modRes := linux.RunSafeCommand(modCmd, []string{"-v", cleanVer, safeExt}, nil)
			if modRes.Success {
				linux.RunSafeCommand("systemctl", []string{"reload", fpmUnit}, nil)
				osNote = modCmd + " " + safeExt
			}
		}
		extsJSON, _ := json.Marshal(php.Extensions)
		_, _, _ = r.Store.ExecSQL("UPDATE php_versions SET extensions_json = ? WHERE version = ?", string(extsJSON), php.Version)
		verb := "Disabled"
		if enabled {
			verb = "Enabled"
		}
		r.AppendAudit(
			actor,
			"PHP_EXT_TOGGLE",
			fmt.Sprintf("php%s-%s", php.Version, payload.ExtensionName),
			fmt.Sprintf("%s PHP %s extension (%s)", verb, php.Version, osNote),
			"info",
			ipAddress,
		)

	case payload.FpmSettings != nil:
		cfg := payload.FpmSettings
		if cfg.MemoryLimit != "" {
			php.MemoryLimit = cfg.MemoryLimit
		}
		if cfg.MaxExecutionTime > 0 {
			php.MaxExecutionTime = cfg.MaxExecutionTime
		}
		if cfg.UploadMaxFilesize != "" {
			php.UploadMaxFilesize = cfg.UploadMaxFilesize
		}
		if cfg.PmMode == "dynamic" || cfg.PmMode == "ondemand" || cfg.PmMode == "static" {
			php.PmMode = cfg.PmMode
		}
		if cfg.PmMaxChildren > 0 {
			php.PmMaxChildren = cfg.PmMaxChildren
		}

		osNote := "panel state"
		poolDir := fmt.Sprintf("/etc/php/%s/fpm/pool.d", cleanVer)
		customPoolFile := filepath.Clean(filepath.Join(poolDir, "zz-nexus-pool.conf"))
		if info, err := os.Stat(poolDir); err == nil && info.IsDir() && strings.HasPrefix(customPoolFile, poolDir+"/") {
			poolContent := strings.Join([]string{
				"[www]",
				"pm = " + php.PmMode,
				fmt.Sprintf("pm.max_children = %d", php.PmMaxChildren),
				"php_admin_value[memory_limit] = " + php.MemoryLimit,
				fmt.Sprintf("php_admin_value[max_execution_time] = %d", php.MaxExecutionTime),
				"php_admin_value[upload_max_filesize] = " + php.UploadMaxFilesize,
			}, "\n") + "\n"
			if os.WriteFile(customPoolFile, []byte(poolContent), 0o644) == nil {
				if linux.IsSystemdAvailable() {
					linux.RunSafeCommand("systemctl", []string{"reload", fpmUnit}, nil)
				}
				osNote = "wrote " + customPoolFile
			}
		}

		_, _, _ = r.Store.ExecSQL(
			`UPDATE php_versions
			 SET memory_limit = ?, max_execution_time = ?, upload_max_filesize = ?, pm_mode = ?, pm_max_children = ?
			 WHERE version = ?`,
			php.MemoryLimit, php.MaxExecutionTime, php.UploadMaxFilesize, php.PmMode, php.PmMaxChildren, php.Version,
		)
		r.AppendAudit(
			actor,
			"PHP_FPM_POOL_UPDATE",
			fpmUnit,
			fmt.Sprintf("Updated pool limits (%s, %ds, %s x%d) — %s", php.MemoryLimit, php.MaxExecutionTime, php.PmMode, php.PmMaxChildren, osNote),
			"info",
			ipAddress,
		)

	case payload.PhpIniSnippet != nil:
		snippet := *payload.PhpIniSnippet
		osNote := "panel state"
		iniDir := fmt.Sprintf("/etc/php/%s/fpm/conf.d", cleanVer)
		iniPath := filepath.Clean(filepath.Join(iniDir, "99-nexus.ini"))
		if info, err := os.Stat(iniDir); err == nil && info.IsDir() && strings.HasPrefix(iniPath, iniDir+"/") {
			if os.WriteFile(iniPath, []byte(strings.TrimSpace(snippet)+"\n"), 0o644) == nil {
				if linux.IsSystemdAvailable() {
					linux.RunSafeCommand("systemctl", []string{"reload", fpmUnit}, nil)
				}
				osNote = "wrote " + iniPath
			}
		}
		_, _, _ = r.Store.ExecSQL("UPDATE php_versions SET php_ini_snippet = ? WHERE version = ?", snippet, php.Version)
		r.AppendAudit(
			actor,
			"PHP_INI_UPDATE",
			fmt.Sprintf("php%s.ini", php.Version),
			fmt.Sprintf("Updated php.ini directives (%s)", osNote),
			"info",
			ipAddress,
		)

	case payload.SetDefault:
		cliBin := fmt.Sprintf("/usr/bin/php%s", cleanVer)
		if _, err := os.Stat(cliBin); err == nil {
			linux.RunSafeCommand("update-alternatives", []string{"--set", "php", cliBin}, nil)
		}
		_ = r.Store.InTransaction(func(tx *sql.Tx) error {
			if _, err := tx.Exec("UPDATE php_versions SET is_default = 0"); err != nil {
				return err
			}
			_, err := tx.Exec("UPDATE php_versions SET is_default = 1 WHERE version = ?", php.Version)
			return err
		})
		r.AppendAudit(
			actor,
			"PHP_SET_DEFAULT",
			"PHP "+php.Version,
			fmt.Sprintf("Switched CLI & default FPM version to PHP %s", php.Version),
			"info",
			ipAddress,
		)
	}

	rows := r.Store.QueryMaps("SELECT * FROM php_versions ORDER BY version DESC")
	out := make([]models.PhpVersionEntry, 0, len(rows))
	for _, rowItem := range rows {
		out = append(out, db.MapPhpVersionRow(rowItem))
	}
	return out, ""
}

func (r *RuntimeService) RuntimeProcessAction(
	actor *models.UserAccount,
	id, action, ipAddress string,
) *models.RuntimeProcess {
	numericID := r.ParseNumericID(id)
	if numericID <= 0 {
		return nil
	}
	row := r.Store.GetMap("SELECT * FROM runtime_processes WHERE id = ?", numericID)
	if row == nil {
		return nil
	}

	proc := db.MapRuntimeProcessRow(row)
	safeName := ""
	if procNameSafeRe.MatchString(proc.Name) {
		safeName = proc.Name
	}
	osNote := "panel state"

	if linux.FindBinary("pm2") != "" && safeName != "" {
		pm2Verb := "start"
		if action == "stop" {
			pm2Verb = "stop"
		} else if action == "restart" {
			pm2Verb = "restart"
		}
		res := linux.RunSafeCommand("pm2", []string{pm2Verb, safeName}, nil)
		if res.Success {
			osNote = fmt.Sprintf("pm2 %s %s", pm2Verb, safeName)
		}
	} else if action == "stop" && proc.PID > 100 && proc.PID != os.Getpid() {
		if p, err := os.FindProcess(proc.PID); err == nil {
			if err := p.Signal(syscall.Signal(0)); err == nil {
				if p.Signal(syscall.SIGTERM) == nil {
					osNote = fmt.Sprintf("sent SIGTERM to PID %d", proc.PID)
				}
			}
		}
	}

	if action == "stop" {
		proc.Status = "stopped"
		proc.CPUPercent = 0
	} else {
		proc.Status = "running"
		proc.CPUPercent = randomCpuSample()
	}

	_, _, _ = r.Store.ExecSQL(
		"UPDATE runtime_processes SET status = ?, cpu_percent = ? WHERE id = ?",
		proc.Status, proc.CPUPercent, numericID,
	)
	r.AppendAudit(
		actor,
		"RUNTIME_PROCESS_CONTROL",
		proc.Name,
		fmt.Sprintf("%s executed on %s process (%s)", action, proc.Runtime, osNote),
		"info",
		ipAddress,
	)
	return &proc
}
