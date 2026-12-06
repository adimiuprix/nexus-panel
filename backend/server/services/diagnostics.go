package services

// Port of server/services/DiagnosticsService.ts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"strings"
	"time"

	"nexus-panel/backend/server"
	"nexus-panel/backend/types"
)

type DiagnosticsService struct{ BaseService }

type DiagnosticsPayload struct {
	ServerID string `json:"serverId"`
	Question string `json:"question"`
	Focus    string `json:"focus"`
}

func (s *DiagnosticsService) RunDiagnostics(payload DiagnosticsPayload) map[string]any {
	resolvedServerId := s.ResolveServerId(payload.ServerID)
	srvRow, _ := server.GetMap("SELECT * FROM servers WHERE id = ?", resolvedServerId)
	srv := s.GetLiveServerOverlay(server.MapServerRow(srvRow))

	ramPct := int(math.Round((srv.RAMUsedGB / math.Max(1, srv.RAMTotalGB)) * 100))
	diskPct := int(math.Round((srv.DiskUsedGB / math.Max(1, srv.DiskTotalGB)) * 100))

	var serverServices []types.SystemService
	for _, row := range server.QueryMaps("SELECT * FROM services WHERE server_id = ?", resolvedServerId) {
		serverServices = append(serverServices, server.MapServiceRow(row))
	}
	var inactiveServices []string
	for _, svc := range serverServices {
		if svc.Status != "active" {
			inactiveServices = append(inactiveServices, svc.Name)
		}
	}

	var serverAlerts []types.AlertEvent
	for _, row := range server.QueryMaps("SELECT * FROM alerts WHERE server_id = ? AND acknowledged = 0", resolvedServerId) {
		serverAlerts = append(serverAlerts, server.MapAlertRow(row))
	}

	serverRules := server.QueryMaps("SELECT * FROM firewall_rules WHERE server_id = ?", resolvedServerId)

	fwEnabled := false
	if fwRow, ok := server.GetMap("SELECT enabled FROM firewall_states WHERE server_id = ?", resolvedServerId); ok {
		fwEnabled = server.RowBool(fwRow, "enabled")
	}

	bannedCount := 0
	for _, row := range server.QueryMaps("SELECT * FROM fail2ban_jails WHERE server_id = ?", resolvedServerId) {
		bannedCount += len(server.MapFail2banRow(row).BannedIps)
	}

	var expiringSsl []types.SslCertificate
	for _, row := range server.QueryMaps("SELECT * FROM ssl_certificates WHERE server_id = ? AND days_remaining <= 30", resolvedServerId) {
		expiringSsl = append(expiringSsl, server.MapSslCertRow(row))
	}

	defaultPhpRow, ok := server.GetMap("SELECT * FROM php_versions WHERE is_default = 1 LIMIT 1")
	if !ok {
		defaultPhpRow, _ = server.GetMap("SELECT * FROM php_versions LIMIT 1")
	}
	defaultPhp := server.MapPhpVersionRow(defaultPhpRow)

	apiKey := strings.TrimSpace(os.Getenv("GEMINI_API_KEY"))
	if apiKey != "" {
		if analysis, ok := s.callGemini(apiKey, srv, payload, ramPct, diskPct, serverServices, serverAlerts, serverRules, fwEnabled, bannedCount, expiringSsl, defaultPhp); ok {
			return map[string]any{"analysis": analysis}
		}
	}

	if payload.Focus == "security_hardening" {
		lines := []string{
			fmt.Sprintf("Summary (%s · Security Posture)", srv.Name),
			fmt.Sprintf("Query: %q", strings.TrimSpace(payload.Question)),
			fmt.Sprintf("UFW Firewall: %v (%d active rules) · Fail2ban active bans: %d", fwEnabled, len(serverRules), bannedCount),
			"",
			"Root Cause Signals",
			fmt.Sprintf("- %s", map[bool]string{true: "Host firewall policy is enforced on public interfaces.", false: "WARNING: Host UFW firewall is currently disabled on this node."}[fwEnabled]),
		}
		expiringNote := fmt.Sprintf("- Expiring or critical SSL certificates within 30 days: %d.", len(expiringSsl))
		if len(expiringSsl) > 0 {
			parts := []string{}
			for _, c := range expiringSsl {
				parts = append(parts, fmt.Sprintf("%s: %dd", c.Domain, c.DaysRemaining))
			}
			expiringNote += fmt.Sprintf(" (%s).", strings.Join(parts, ", "))
		}
		lines = append(lines, expiringNote)
		lines = append(lines,
			fmt.Sprintf("- Active unacknowledged alerts on %s: %d.", srv.Name, len(serverAlerts)),
			"",
			"Recommended Actions",
		)
		if fwEnabled {
			lines = append(lines, "- ufw status numbered   # Verify SSH (22/tcp) is restricted to bastion CIDR 10.12.0.0/16")
		} else {
			lines = append(lines, "- ufw --force enable && ufw allow 80,443/tcp && ufw allow from 10.12.0.0/16 to any port 22")
		}
		if len(expiringSsl) > 0 {
			lines = append(lines, fmt.Sprintf("- certbot renew --cert-name %s --nginx", expiringSsl[0].Domain))
		} else {
			lines = append(lines, "- certbot renew --dry-run   # Confirm ACME auto-renewal timer health")
		}
		lines = append(lines, "- fail2ban-client status sshd && systemctl reload fail2ban")
		return map[string]any{"analysis": strings.Join(lines, "\n")}
	}

	lines := []string{
		fmt.Sprintf("Summary (%s · %s)", srv.Name, srv.OS),
		fmt.Sprintf("Query: %q", strings.TrimSpace(payload.Question)),
		fmt.Sprintf("CPU: %g%% (%d vCPU, load %s) · RAM: %g/%g GB (%d%%) · Disk: %d%%", srv.CPUUsage, srv.CPUCores, joinFloats(srv.LoadAverage[:]), srv.RAMUsedGB, srv.RAMTotalGB, ramPct, diskPct),
		"",
		"Root Cause Signals",
		fmt.Sprintf("- Systemd unit state: %d/%d active (inactive: %s).", len(serverServices)-len(inactiveServices), len(serverServices), strings.Join(inactiveServices, ", ")),
		fmt.Sprintf("- Active PHP-FPM runtime: PHP %s (%s, pm.max_children=%d, memory_limit=%s).", defaultPhp.Version, defaultPhp.PmMode, defaultPhp.PmMaxChildren, defaultPhp.MemoryLimit),
	}
	alertsNote := fmt.Sprintf("- Unacknowledged server alerts: %d.", len(serverAlerts))
	if len(serverAlerts) > 0 {
		alertsNote += fmt.Sprintf(" (%s)", serverAlerts[0].Title)
	}
	lines = append(lines, alertsNote, "", "Recommended Actions",
		fmt.Sprintf("- php-fpm%s -t && systemctl reload php%s-fpm", defaultPhp.Version, defaultPhp.Version),
		"- nginx -t && systemctl reload nginx",
	)
	if ramPct > 80 {
		reduced := int(math.Max(12, math.Floor(float64(defaultPhp.PmMaxChildren)*0.75)))
		lines = append(lines, fmt.Sprintf("- Reduce pm.max_children from %d to %d in /etc/php/%s/fpm/pool.d/www.conf", defaultPhp.PmMaxChildren, reduced, defaultPhp.Version))
	} else {
		lines = append(lines, "- Current headroom is healthy; monitor p95 worker memory and opcache hit ratio via VPS Monitor.")
	}
	return map[string]any{"analysis": strings.Join(lines, "\n")}
}

func (s *DiagnosticsService) callGemini(
	apiKey string,
	srv types.ServerNode,
	payload DiagnosticsPayload,
	ramPct, diskPct int,
	serverServices []types.SystemService,
	serverAlerts []types.AlertEvent,
	serverRules []server.DbRow,
	fwEnabled bool,
	bannedCount int,
	expiringSsl []types.SslCertificate,
	defaultPhp types.PhpVersionEntry,
) (string, bool) {
	serviceStates := []string{}
	for _, svc := range serverServices {
		serviceStates = append(serviceStates, fmt.Sprintf("%s:%s", svc.Name, svc.Status))
	}
	if len(serviceStates) == 0 {
		serviceStates = []string{"none"}
	}
	alertLines := []string{}
	for _, a := range serverAlerts {
		alertLines = append(alertLines, fmt.Sprintf("[%s] %s", a.Severity, a.Title))
	}
	if len(alertLines) == 0 {
		alertLines = []string{"none"}
	}
	sslLines := []string{}
	for _, c := range expiringSsl {
		sslLines = append(sslLines, fmt.Sprintf("%s (%dd)", c.Domain, c.DaysRemaining))
	}
	if len(sslLines) == 0 {
		sslLines = []string{"none"}
	}

	contextSummary := strings.Join([]string{
		fmt.Sprintf("Target Server: %s (%s, %d vCPU, IP %s)", srv.Name, srv.OS, srv.CPUCores, srv.IPAddress),
		fmt.Sprintf("Focus: %s", payload.Focus),
		fmt.Sprintf("Metrics: CPU %g%%, Load %s, RAM %g/%g GB (%d%%), Disk %d%%", srv.CPUUsage, joinFloats(srv.LoadAverage[:]), srv.RAMUsedGB, srv.RAMTotalGB, ramPct, diskPct),
		fmt.Sprintf("Firewall: %v (%d rules), Fail2ban banned IPs: %d", fwEnabled, len(serverRules), bannedCount),
		fmt.Sprintf("Services: %s", strings.Join(serviceStates, ", ")),
		fmt.Sprintf("Unacknowledged Alerts: %s", strings.Join(alertLines, "; ")),
		fmt.Sprintf("Expiring SSL (<=30d): %s", strings.Join(sslLines, ", ")),
		fmt.Sprintf("Default PHP: %s (%s, max_children=%d, memory_limit=%s)", defaultPhp.Version, defaultPhp.PmMode, defaultPhp.PmMaxChildren, defaultPhp.MemoryLimit),
	}, "\n")

	prompt := fmt.Sprintf("You are an SRE / Linux server engineer assisting inside the NEXUS Server Control Panel.\nProvide a concise, plain-text root-cause diagnosis with sections \"Summary\", \"Root Cause Signals\", and \"Recommended Actions\" (exact safe Linux/nginx/ufw/php-fpm commands).\n\nServer Snapshot:\n%s\n\nOperator Question:\n%s", contextSummary, strings.TrimSpace(payload.Question))

	body := map[string]any{
		"contents": []map[string]any{
			{"parts": []map[string]any{{"text": prompt}}},
		},
	}
	bodyBytes, _ := json.Marshal(body)
	url := "https://generativelanguage.googleapis.com/v1beta/models/gemini-4-hydrogen:generateContent"
	req, err := http.NewRequest("POST", url, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-goog-api-key", apiKey)
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		return "", false
	}
	var parsed struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil || len(parsed.Candidates) == 0 {
		return "", false
	}
	text := ""
	if len(parsed.Candidates[0].Content.Parts) > 0 {
		text = strings.TrimSpace(parsed.Candidates[0].Content.Parts[0].Text)
	}
	if text == "" {
		return "", false
	}
	return text, true
}
