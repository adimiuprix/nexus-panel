package services

// Port of server/services/SettingsService.ts

import (
	"encoding/hex"
	"strings"

	"nexus-panel/backend/server"
	"nexus-panel/backend/types"
)

type SettingsService struct{ BaseService }

func (s *SettingsService) SaveThresholds(actor types.UserAccount, next types.AlertRuleThresholds, ipAddress string) types.AlertRuleThresholds {
	current := types.InitialThresholds()
	if row, ok := server.GetMap("SELECT * FROM alert_thresholds WHERE id = 1"); ok {
		current = server.MapThresholdsRow(row)
	}
	merged := types.AlertRuleThresholds{
		CpuPercent:      firstNonZero(next.CpuPercent, current.CpuPercent),
		RamPercent:      firstNonZero(next.RamPercent, current.RamPercent),
		DiskPercent:     firstNonZero(next.DiskPercent, current.DiskPercent),
		SSLExpiryDays:   firstNonZero(next.SSLExpiryDays, current.SSLExpiryDays),
		EmailEnabled:    next.EmailEnabled || current.EmailEnabled,
		TelegramEnabled: next.TelegramEnabled || current.TelegramEnabled,
		InAppEnabled:    next.InAppEnabled || current.InAppEnabled,
	}
	_, _ = server.DB.Exec(`
		INSERT OR REPLACE INTO alert_thresholds (id, cpu_percent, ram_percent, disk_percent, ssl_expiry_days, email_enabled, telegram_enabled, in_app_enabled)
		VALUES (1, ?, ?, ?, ?, ?, ?, ?)
	`, merged.CpuPercent, merged.RamPercent, merged.DiskPercent, merged.SSLExpiryDays,
		boolToInt(merged.EmailEnabled), boolToInt(merged.TelegramEnabled), boolToInt(merged.InAppEnabled))
	s.AppendAudit(&actor, "SETTINGS_THRESHOLDS", "monitoring.alerts",
		"Updated alert thresholds and notification channels", nil, "info", ipAddress)
	return merged
}

func (s *SettingsService) CreateToken(actor types.UserAccount, name string, role string, ipAddress string) map[string]any {
	if strings.TrimSpace(name) == "" {
		return map[string]any{"error": "Token name is required."}
	}
	cleanName := strings.TrimSpace(name)
	rawSecret := "nxp_live_" + hex.EncodeToString(randomBytes(12))
	prefix := rawSecret[:13]
	if role == "" {
		role = "Operator"
	}
	_, _ = server.DB.Exec(`
		INSERT INTO api_tokens (name, prefix, token_hash, role, last_used_at, expires_at)
		VALUES (?, ?, ?, ?, 'Never', '2027-12-01')
	`, cleanName, prefix, server.DigestToken(rawSecret), role)
	s.AppendAudit(&actor, "API_TOKEN_CREATE", cleanName,
		"Issued scoped API token ("+role+")", nil, "info", ipAddress)
	return map[string]any{"plaintextOnce": rawSecret}
}

func (s *SettingsService) RevokeToken(actor types.UserAccount, id string, ipAddress string) bool {
	numericId := s.ParseNumericId(id)
	if numericId <= 0 {
		return false
	}
	row, ok := server.GetMap("SELECT * FROM api_tokens WHERE id = ?", numericId)
	if !ok {
		return false
	}
	removed := server.MapApiTokenRow(row)
	_, _ = server.DB.Exec("DELETE FROM api_tokens WHERE id = ?", numericId)
	s.AppendAudit(&actor, "API_TOKEN_REVOKE", removed.Name, "Revoked API token", nil, "warning", ipAddress)
	return true
}

func firstNonZero(a, b int) int {
	if a != 0 {
		return a
	}
	return b
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
