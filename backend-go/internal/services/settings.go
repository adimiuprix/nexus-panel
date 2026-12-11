package services

import (
	"fmt"
	"strings"

	"nexus-panel-go/internal/db"
	"nexus-panel-go/internal/models"
)

type ThresholdsPatch struct {
	CPUPercent      *int  `json:"cpuPercent"`
	RAMPercent      *int  `json:"ramPercent"`
	DiskPercent     *int  `json:"diskPercent"`
	SSLExpiryDays   *int  `json:"sslExpiryDays"`
	EmailEnabled    *bool `json:"emailEnabled"`
	TelegramEnabled *bool `json:"telegramEnabled"`
	InAppEnabled    *bool `json:"inAppEnabled"`
}

type SettingsService struct {
	BaseService
}

func NewSettingsService(store *db.Store) *SettingsService {
	return &SettingsService{BaseService: BaseService{Store: store}}
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *SettingsService) SaveThresholds(
	actor *models.UserAccount,
	next ThresholdsPatch,
	ipAddress string,
) models.AlertRuleThresholds {
	row := s.Store.GetMap("SELECT * FROM alert_thresholds WHERE id = 1")
	current := db.MapThresholdsRow(row)

	merged := current
	if next.CPUPercent != nil && *next.CPUPercent != 0 {
		merged.CPUPercent = *next.CPUPercent
	}
	if next.RAMPercent != nil && *next.RAMPercent != 0 {
		merged.RAMPercent = *next.RAMPercent
	}
	if next.DiskPercent != nil && *next.DiskPercent != 0 {
		merged.DiskPercent = *next.DiskPercent
	}
	if next.SSLExpiryDays != nil && *next.SSLExpiryDays != 0 {
		merged.SSLExpiryDays = *next.SSLExpiryDays
	}
	if next.EmailEnabled != nil {
		merged.EmailEnabled = *next.EmailEnabled
	}
	if next.TelegramEnabled != nil {
		merged.TelegramEnabled = *next.TelegramEnabled
	}
	if next.InAppEnabled != nil {
		merged.InAppEnabled = *next.InAppEnabled
	}

	_, _, _ = s.Store.ExecSQL(
		`INSERT OR REPLACE INTO alert_thresholds (id, cpu_percent, ram_percent, disk_percent, ssl_expiry_days, email_enabled, telegram_enabled, in_app_enabled)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?)`,
		merged.CPUPercent,
		merged.RAMPercent,
		merged.DiskPercent,
		merged.SSLExpiryDays,
		boolToInt(merged.EmailEnabled),
		boolToInt(merged.TelegramEnabled),
		boolToInt(merged.InAppEnabled),
	)

	s.AppendAudit(
		actor,
		"SETTINGS_THRESHOLDS",
		"monitoring.alerts",
		"Updated alert thresholds and notification channels",
		"info",
		ipAddress,
	)
	return merged
}

func (s *SettingsService) CreateToken(
	actor *models.UserAccount,
	name, role, ipAddress string,
) (plaintextOnce string, errMsg string) {
	cleanName := strings.TrimSpace(name)
	if cleanName == "" {
		return "", "Token name is required."
	}
	hexPart, err := db.RandomHex(12)
	if err != nil {
		return "", "Failed to generate token secret."
	}
	rawSecret := "nxp_live_" + hexPart
	prefix := rawSecret[:13]
	cleanRole := strings.TrimSpace(role)
	if cleanRole == "" {
		cleanRole = "Operator"
	}

	_, _, _ = s.Store.ExecSQL(
		`INSERT INTO api_tokens (name, prefix, token_hash, role, last_used_at, expires_at)
		 VALUES (?, ?, ?, ?, 'Never', '2027-12-01')`,
		cleanName, prefix, db.DigestToken(rawSecret), cleanRole,
	)

	s.AppendAudit(
		actor,
		"API_TOKEN_CREATE",
		cleanName,
		fmt.Sprintf("Issued scoped API token (%s)", cleanRole),
		"info",
		ipAddress,
	)
	return rawSecret, ""
}

func (s *SettingsService) RevokeToken(actor *models.UserAccount, id, ipAddress string) bool {
	numericID := s.ParseNumericID(id)
	if numericID <= 0 {
		return false
	}
	row := s.Store.GetMap("SELECT * FROM api_tokens WHERE id = ?", numericID)
	if row == nil {
		return false
	}
	removed := db.MapApiTokenRow(row)
	_, _, _ = s.Store.ExecSQL("DELETE FROM api_tokens WHERE id = ?", numericID)
	s.AppendAudit(actor, "API_TOKEN_REVOKE", removed.Name, "Revoked API token", "warning", ipAddress)
	return true
}
