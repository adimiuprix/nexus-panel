package services

// Port of server/services/SecurityService.ts

import (
	"fmt"
	"strings"
	"time"

	"nexus-panel/backend/nexusrules"
	"nexus-panel/backend/server"
	"nexus-panel/backend/types"
)

type SecurityService struct{ BaseService }

type AddFirewallRulePayload struct {
	ServerID          string `json:"serverId"`
	Port              string `json:"port"`
	Protocol          string `json:"protocol"`
	Action            string `json:"action"`
	SourceIP          string `json:"sourceIp"`
	Comment           string `json:"comment"`
	AllowLockoutRisk  bool   `json:"allowLockoutRisk"`
}

func (s *SecurityService) ToggleFirewall(actor types.UserAccount, serverId string, ipAddress string) bool {
	resolvedServerId := s.ResolveServerId(serverId)
	enabled := false
	if row, ok := server.GetMap("SELECT enabled FROM firewall_states WHERE server_id = ?", resolvedServerId); ok {
		enabled = server.RowBool(row, "enabled")
	}
	nextEnabled := !enabled
	_, _ = server.DB.Exec("INSERT OR REPLACE INTO firewall_states (server_id, enabled) VALUES (?, ?)",
		resolvedServerId, boolToInt(nextEnabled))
	state := "Disabled"
	if nextEnabled {
		state = "Enabled"
	}
	s.AppendAudit(&actor, "FIREWALL_TOGGLE", "ufw", state+" UFW firewall", resolvedServerId, "high-risk", ipAddress)
	return nextEnabled
}

func (s *SecurityService) AddFirewallRule(actor types.UserAccount, payload AddFirewallRulePayload, ipAddress string) map[string]any {
	action := "ALLOW"
	if payload.Action == "DENY" {
		action = "DENY"
	}
	check := nexusrules.ValidatePortRule(payload.Port, action, payload.SourceIP, payload.AllowLockoutRisk)
	if !check.Valid {
		return map[string]any{
			"error":                check.Error,
			"requiresConfirmation": check.RequiresConfirmation,
			"warning":              check.Warning,
		}
	}

	resolvedServerId := s.ResolveServerId(payload.ServerID)
	protocol := payload.Protocol
	if protocol == "" {
		protocol = "TCP"
	}
	sourceIp := strings.TrimSpace(payload.SourceIP)
	if sourceIp == "" {
		sourceIp = "0.0.0.0/0"
	}
	comment := strings.TrimSpace(payload.Comment)
	if comment == "" {
		comment = "Custom UFW policy"
	}
	rule := types.FirewallRule{
		ID:        "0",
		ServerID:  fmt.Sprintf("%d", resolvedServerId),
		Port:      strings.TrimSpace(payload.Port),
		Protocol:  protocol,
		Action:    action,
		SourceIP:  sourceIp,
		Comment:   comment,
	}

	newId, err := server.Exec(`
		INSERT INTO firewall_rules (server_id, port, protocol, action, source_ip, comment, protected)
		VALUES (?, ?, ?, ?, ?, ?, 0)
	`, resolvedServerId, rule.Port, rule.Protocol, rule.Action, rule.SourceIP, rule.Comment)
	if err != nil {
		return map[string]any{"error": "Failed to add firewall rule."}
	}
	rule.ID = fmt.Sprintf("%d", newId)

	severity := "info"
	if rule.Action == "DENY" {
		severity = "warning"
	}
	s.AppendAudit(&actor, "FIREWALL_ADD_RULE", fmt.Sprintf("ufw:%s/%s", rule.Port, rule.Protocol),
		fmt.Sprintf("%s from %s", rule.Action, rule.SourceIP), resolvedServerId, severity, ipAddress)
	return map[string]any{"rule": rule}
}

func (s *SecurityService) RemoveFirewallRule(actor types.UserAccount, id string, ipAddress string) bool {
	numericId := s.ParseNumericId(id)
	if numericId <= 0 {
		return false
	}
	row, ok := server.GetMap("SELECT * FROM firewall_rules WHERE id = ?", numericId)
	if !ok {
		return false
	}
	removed := server.MapFirewallRuleRow(row)
	_, _ = server.DB.Exec("DELETE FROM firewall_rules WHERE id = ?", numericId)
	s.AppendAudit(&actor, "FIREWALL_REMOVE_RULE", fmt.Sprintf("ufw:%s/%s", removed.Port, removed.Protocol),
		"Removed "+removed.Action+" rule", removed.ServerID, "warning", ipAddress)
	return true
}

func (s *SecurityService) UnbanIp(actor types.UserAccount, jailId string, ipToUnban string, ipAddress string) *types.Fail2banJail {
	numericJailId := s.ParseNumericId(jailId)
	if numericJailId <= 0 {
		return nil
	}
	row, ok := server.GetMap("SELECT * FROM fail2ban_jails WHERE id = ?", numericJailId)
	if !ok {
		return nil
	}
	jail := server.MapFail2banRow(row)
	kept := []string{}
	for _, b := range jail.BannedIps {
		if b != ipToUnban {
			kept = append(kept, b)
		}
	}
	jail.BannedIps = kept
	_, _ = server.DB.Exec("UPDATE fail2ban_jails SET banned_ips_json = ? WHERE id = ?", mustJson(kept), numericJailId)
	s.AppendAudit(&actor, "FAIL2BAN_UNBAN", jail.Jail, "Unbanned IP "+ipToUnban, jail.ServerID, "info", ipAddress)
	return &jail
}

func (s *SecurityService) IssueSsl(actor types.UserAccount, serverId string, domain string, keyType string, ipAddress string) map[string]any {
	check := nexusrules.ValidateDomainName(domain)
	if !check.Valid {
		return map[string]any{"error": check.Error}
	}
	resolvedServerId := s.ResolveServerId(serverId)
	if keyType == "" {
		keyType = "ECDSA P-256"
	}
	cert := types.SslCertificate{
		ID:            "0",
		ServerID:      fmt.Sprintf("%d", resolvedServerId),
		Domain:        strings.ToLower(strings.TrimSpace(domain)),
		Issuer:        "Let's Encrypt E6",
		ValidFrom:     time.Now().UTC().Format("2006-01-02"),
		ValidUntil:    time.Now().Add(90 * 24 * time.Hour).UTC().Format("2006-01-02"),
		DaysRemaining: 90,
		AutoRenew:     true,
		Status:        "valid",
		KeyType:       keyType,
	}
	newId, err := server.Exec(`
		INSERT INTO ssl_certificates (server_id, domain, issuer, valid_from, valid_until, days_remaining, auto_renew, status, key_type)
		VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
	`, resolvedServerId, cert.Domain, cert.Issuer, cert.ValidFrom, cert.ValidUntil, cert.DaysRemaining, cert.Status, cert.KeyType)
	if err != nil {
		return map[string]any{"error": "Failed to issue certificate."}
	}
	cert.ID = fmt.Sprintf("%d", newId)
	s.AppendAudit(&actor, "SSL_ISSUE", cert.Domain,
		fmt.Sprintf("Issued ACME certificate (%s)", cert.KeyType), resolvedServerId, "info", ipAddress)
	return map[string]any{"certificate": cert}
}

func (s *SecurityService) RenewSsl(actor types.UserAccount, id string, ipAddress string) bool {
	numericId := s.ParseNumericId(id)
	if numericId <= 0 {
		return false
	}
	row, ok := server.GetMap("SELECT * FROM ssl_certificates WHERE id = ?", numericId)
	if !ok {
		return false
	}
	cert := server.MapSslCertRow(row)
	validFrom := time.Now().UTC().Format("2006-01-02")
	validUntil := time.Now().Add(90 * 24 * time.Hour).UTC().Format("2006-01-02")
	_, _ = server.DB.Exec(
		"UPDATE ssl_certificates SET valid_from = ?, valid_until = ?, days_remaining = 90, status = 'valid' WHERE id = ?",
		validFrom, validUntil, numericId)
	s.AppendAudit(&actor, "SSL_RENEW", cert.Domain,
		"Renewed Let's Encrypt certificate (+90 days)", cert.ServerID, "info", ipAddress)
	return true
}

func (s *SecurityService) DeleteSsl(actor types.UserAccount, id string, ipAddress string) bool {
	numericId := s.ParseNumericId(id)
	if numericId <= 0 {
		return false
	}
	row, ok := server.GetMap("SELECT * FROM ssl_certificates WHERE id = ?", numericId)
	if !ok {
		return false
	}
	removed := server.MapSslCertRow(row)
	_, _ = server.DB.Exec("DELETE FROM ssl_certificates WHERE id = ?", numericId)
	s.AppendAudit(&actor, "SSL_DELETE", removed.Domain, "Revoked and deleted SSL certificate", removed.ServerID, "high-risk", ipAddress)
	return true
}
