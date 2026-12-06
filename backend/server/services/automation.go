package services

// Port of server/services/AutomationService.ts

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"nexus-panel/backend/nexusrules"
	"nexus-panel/backend/server"
	"nexus-panel/backend/types"
)

type AutomationService struct{ BaseService }

type CreateCronPayload struct {
	ServerID   string `json:"serverId"`
	Name       string `json:"name"`
	Expression string `json:"expression"`
	Command    string `json:"command"`
	User       string `json:"user"`
}

func (s *AutomationService) CreateCron(actor types.UserAccount, payload CreateCronPayload, ipAddress string) map[string]any {
	parsed := nexusrules.ParseCronExpression(payload.Expression)
	if !parsed.Valid {
		return map[string]any{"error": parsed.Error}
	}
	if strings.TrimSpace(payload.Name) == "" || strings.TrimSpace(payload.Command) == "" {
		return map[string]any{"error": "Cron job name and command are required."}
	}
	resolvedServerId := s.ResolveServerId(payload.ServerID)
	user := strings.TrimSpace(payload.User)
	if user == "" {
		user = "www-data"
	}
	job := types.CronJob{
		ID:            "0",
		ServerID:      fmt.Sprintf("%d", resolvedServerId),
		Name:          strings.TrimSpace(payload.Name),
		Expression:    strings.TrimSpace(payload.Expression),
		HumanSchedule: parsed.Description,
		Command:       strings.TrimSpace(payload.Command),
		User:          user,
		Enabled:       true,
		LastRunAt:     "Never",
		LastExitCode:  0,
		NextRunAt:     time.Now().Add(60 * time.Second).UTC().Format(time.RFC3339Nano),
	}

	newId, err := server.Exec(`
		INSERT INTO cron_jobs (server_id, name, expression, human_schedule, command, sys_user, enabled, last_run_at, last_exit_code, next_run_at)
		VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
	`, resolvedServerId, job.Name, job.Expression, job.HumanSchedule, job.Command, job.User, job.LastRunAt, job.LastExitCode, job.NextRunAt)
	if err != nil {
		return map[string]any{"error": "Failed to schedule cron job."}
	}
	job.ID = fmt.Sprintf("%d", newId)

	s.AppendAudit(&actor, "CRON_CREATE", job.Name,
		fmt.Sprintf("Scheduled %q (%s)", job.Expression, job.HumanSchedule), resolvedServerId, "info", ipAddress)
	return map[string]any{"cronJob": job}
}

func (s *AutomationService) ToggleCron(actor types.UserAccount, id string, ipAddress string) bool {
	numericId := s.ParseNumericId(id)
	if numericId <= 0 {
		return false
	}
	row, ok := server.GetMap("SELECT * FROM cron_jobs WHERE id = ?", numericId)
	if !ok {
		return false
	}
	job := server.MapCronJobRow(row)
	nextEnabled := !job.Enabled
	_, _ = server.DB.Exec("UPDATE cron_jobs SET enabled = ? WHERE id = ?", boolToInt(nextEnabled), numericId)
	state := "Paused"
	if nextEnabled {
		state = "Enabled"
	}
	s.AppendAudit(&actor, "CRON_TOGGLE", job.Name, state+" scheduled job", job.ServerID, "info", ipAddress)
	return true
}

func (s *AutomationService) DeleteCron(actor types.UserAccount, id string, ipAddress string) bool {
	numericId := s.ParseNumericId(id)
	if numericId <= 0 {
		return false
	}
	row, ok := server.GetMap("SELECT * FROM cron_jobs WHERE id = ?", numericId)
	if !ok {
		return false
	}
	removed := server.MapCronJobRow(row)
	_, _ = server.DB.Exec("DELETE FROM cron_jobs WHERE id = ?", numericId)
	s.AppendAudit(&actor, "CRON_DELETE", removed.Name, "Deleted cron job", removed.ServerID, "warning", ipAddress)
	return true
}

type CreateBackupPayload struct {
	ServerID        string `json:"serverId"`
	BackupType      string `json:"backupType"`
	StorageLocation string `json:"storageLocation"`
}

func (s *AutomationService) CreateBackup(actor types.UserAccount, payload CreateBackupPayload, ipAddress string) types.BackupArchive {
	resolvedServerId := s.ResolveServerId(payload.ServerID)
	srvRow, _ := server.GetMap("SELECT * FROM servers WHERE id = ?", resolvedServerId)
	srv := server.MapServerRow(srvRow)

	backupType := payload.BackupType
	if backupType == "" {
		backupType = "Website"
	}
	storageLocation := payload.StorageLocation
	if storageLocation == "" {
		storageLocation = "S3-Compatible"
	}
	sizeGb := 4.2
	if backupType == "Full Server" {
		sizeGb = 32.4
	}
	slug := regexp.MustCompile(`\s+`).ReplaceAllString(strings.ToLower(backupType), "-")
	archive := types.BackupArchive{
		ID:               "0",
		ServerID:         srv.ID,
		Name:             fmt.Sprintf("%s_%s_%s.tar.zst.enc", srv.Name, slug, time.Now().UTC().Format("2006-01-02")),
		BackupType:       backupType,
		StorageLocation:  storageLocation,
		SizeGb:           sizeGb,
		Encrypted:        true,
		ChecksumVerified: true,
		Status:           "completed",
		CreatedAt:        time.Now().UTC().Format(time.RFC3339Nano),
	}

	newId, err := server.Exec(`
		INSERT INTO backups (server_id, name, backup_type, storage_location, size_gb, encrypted, checksum_verified, status, created_at)
		VALUES (?, ?, ?, ?, ?, 1, 1, 'completed', ?)
	`, resolvedServerId, archive.Name, archive.BackupType, archive.StorageLocation, archive.SizeGb, archive.CreatedAt)
	if err == nil {
		archive.ID = fmt.Sprintf("%d", newId)
	}

	s.AppendAudit(&actor, "BACKUP_CREATE", archive.Name,
		fmt.Sprintf("Completed encrypted %s backup to %s", archive.BackupType, archive.StorageLocation),
		resolvedServerId, "info", ipAddress)
	return archive
}

func (s *AutomationService) RestoreBackup(actor types.UserAccount, id string, ipAddress string) map[string]any {
	numericId := s.ParseNumericId(id)
	if numericId <= 0 {
		return map[string]any{}
	}
	row, ok := server.GetMap("SELECT * FROM backups WHERE id = ?", numericId)
	if !ok {
		return map[string]any{}
	}
	bkp := server.MapBackupRow(row)
	s.AppendAudit(&actor, "BACKUP_RESTORE", bkp.Name,
		"Restored verified "+bkp.BackupType+" archive on target server", bkp.ServerID, "high-risk", ipAddress)
	return map[string]any{
		"message": fmt.Sprintf("Archive %s verified (SHA-256) and restored cleanly.", bkp.Name),
	}
}

func (s *AutomationService) DeleteBackup(actor types.UserAccount, id string, ipAddress string) bool {
	numericId := s.ParseNumericId(id)
	if numericId <= 0 {
		return false
	}
	row, ok := server.GetMap("SELECT * FROM backups WHERE id = ?", numericId)
	if !ok {
		return false
	}
	removed := server.MapBackupRow(row)
	_, _ = server.DB.Exec("DELETE FROM backups WHERE id = ?", numericId)
	s.AppendAudit(&actor, "BACKUP_DELETE", removed.Name, "Purged backup archive from storage", removed.ServerID, "high-risk", ipAddress)
	return true
}
