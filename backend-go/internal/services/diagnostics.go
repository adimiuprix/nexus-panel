package services

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"nexus-panel-go/internal/config"
	"nexus-panel-go/internal/db"
	"nexus-panel-go/internal/linux"
	"nexus-panel-go/internal/models"
)

type DiagnosticsPayload struct {
	Question string `json:"question"`
	Focus    string `json:"focus"`
}

type DiagnosticsService struct {
	BaseService
}

func NewDiagnosticsService(store *db.Store) *DiagnosticsService {
	return &DiagnosticsService{BaseService: BaseService{Store: store}}
}

func (d *DiagnosticsService) RunDiagnostics(payload DiagnosticsPayload) string {
	host := linux.BuildLiveVpsHost()

	ramDenom := host.RAMTotalGB
	if ramDenom < 1 {
		ramDenom = 1
	}
	diskDenom := host.DiskTotalGB
	if diskDenom < 1 {
		diskDenom = 1
	}
	ramPct := int(math.Round((host.RAMUsedGB / ramDenom) * 100))
	diskPct := int(math.Round((host.DiskUsedGB / diskDenom) * 100))

	var (
		liveFirewall linux.LiveFirewallState
		liveFail2ban linux.LiveFail2banState
		liveServices []models.SystemService
	)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		liveFirewall = linux.ReadLiveFirewallStateOnOs()
	}()
	go func() {
		defer wg.Done()
		liveFail2ban = linux.ReadLiveFail2banStateOnOs()
	}()
	go func() {
		defer wg.Done()
		_, liveServices = linux.ReadLiveServicesOnOs()
	}()
	wg.Wait()

	var inactiveServices []string
	for _, svc := range liveServices {
		if svc.Status != "active" {
			inactiveServices = append(inactiveServices, svc.Name)
		}
	}

	alertRows := d.Store.QueryMaps("SELECT * FROM alerts WHERE acknowledged = 0")
	serverAlerts := make([]models.AlertEvent, 0, len(alertRows))
	for _, r := range alertRows {
		serverAlerts = append(serverAlerts, db.MapAlertRow(r))
	}

	ruleCount := len(liveFirewall.Rules)
	fwEnabled := liveFirewall.Enabled
	bannedCount := 0
	for _, j := range liveFail2ban.Jails {
		bannedCount += len(j.BannedIPs)
	}

	sslRows := d.Store.QueryMaps("SELECT * FROM ssl_certificates WHERE days_remaining <= 30")
	expiringSsl := make([]models.SslCertificate, 0, len(sslRows))
	for _, r := range sslRows {
		expiringSsl = append(expiringSsl, db.MapSslCertRow(r))
	}

	defaultPhpRow := d.Store.GetMap("SELECT * FROM php_versions WHERE is_default = 1 LIMIT 1")
	if defaultPhpRow == nil {
		defaultPhpRow = d.Store.GetMap("SELECT * FROM php_versions LIMIT 1")
	}
	var defaultPhp models.PhpVersionEntry
	if defaultPhpRow != nil {
		defaultPhp = db.MapPhpVersionRow(defaultPhpRow)
	} else {
		defaultPhp = models.PhpVersionEntry{
			Version:           "8.4",
			Installed:         true,
			IsDefault:         true,
			FpmStatus:         "running",
			MemoryLimit:       "256M",
			MaxExecutionTime:  60,
			UploadMaxFilesize: "64M",
			PmMode:            "dynamic",
			PmMaxChildren:     20,
			Extensions:        []models.PhpExtension{},
		}
	}

	if apiKey := config.GetGeminiApiKey(); apiKey != "" {
		if aiText := d.callGemini(
			apiKey, host, payload, ramPct, diskPct, liveServices, serverAlerts,
			ruleCount, fwEnabled, liveFirewall.Installed,
			liveFail2ban.Installed, liveFail2ban.Running, bannedCount,
			expiringSsl, defaultPhp,
		); aiText != "" {
			return aiText
		}
	}

	if payload.Focus == "security_hardening" {
		fwSummary := "Not installed on host"
		if liveFirewall.Installed {
			if fwEnabled {
				fwSummary = fmt.Sprintf("Active (%d live rule(s))", ruleCount)
			} else {
				fwSummary = fmt.Sprintf("Inactive (%d rule(s))", ruleCount)
			}
		}
		f2bSummary := "Not installed on host"
		if liveFail2ban.Installed {
			if !liveFail2ban.Running {
				f2bSummary = "Installed (daemon stopped)"
			} else {
				f2bSummary = fmt.Sprintf("%d active jail(s), %d banned IP(s)", len(liveFail2ban.Jails), bannedCount)
			}
		}

		fwSignal := "WARNING: UFW firewall binary is not installed on this Linux host."
		if liveFirewall.Installed {
			if fwEnabled {
				fwSignal = "Host UFW firewall policy is enforced on public interfaces."
			} else {
				fwSignal = "WARNING: Host UFW firewall is installed but currently disabled."
			}
		}
		f2bSignal := "WARNING: Fail2ban is not installed on this Linux host."
		if liveFail2ban.Installed {
			if !liveFail2ban.Running {
				f2bSignal = "WARNING: Fail2ban service is currently stopped."
			} else {
				f2bSignal = fmt.Sprintf("Fail2ban is monitoring %d jail(s) with %d currently banned IP(s).", len(liveFail2ban.Jails), bannedCount)
			}
		}

		sslDetail := ""
		if len(expiringSsl) > 0 {
			var parts []string
			for _, c := range expiringSsl {
				parts = append(parts, fmt.Sprintf("%s: %dd", c.Domain, c.DaysRemaining))
			}
			sslDetail = " (" + strings.Join(parts, ", ") + ")."
		}

		fwAction := "- apt-get update && apt-get install -y ufw && ufw allow 22/tcp && ufw allow 80,443/tcp && ufw --force enable"
		if liveFirewall.Installed {
			if fwEnabled {
				fwAction = "- ufw status numbered   # Verify SSH (22/tcp) is restricted to your trusted admin IP or key-only login"
			} else {
				fwAction = "- ufw --force enable && ufw allow 80,443/tcp && ufw allow 22/tcp"
			}
		}
		f2bAction := "- apt-get install -y fail2ban && systemctl enable --now fail2ban"
		if liveFail2ban.Installed {
			if !liveFail2ban.Running {
				f2bAction = "- systemctl enable --now fail2ban && fail2ban-client status"
			} else {
				f2bAction = "- fail2ban-client status sshd && systemctl reload fail2ban"
			}
		}
		sslAction := "- certbot renew --dry-run   # Confirm ACME auto-renewal timer health"
		if len(expiringSsl) > 0 {
			sslAction = fmt.Sprintf("- certbot renew --cert-name %s --nginx", expiringSsl[0].Domain)
		}

		lines := []string{
			fmt.Sprintf("Summary (%s · Security Posture)", host.Hostname),
			fmt.Sprintf(`Query: "%s"`, strings.TrimSpace(payload.Question)),
			fmt.Sprintf("UFW Firewall: %s · Fail2ban: %s", fwSummary, f2bSummary),
			"",
			"Root Cause Signals",
			"- " + fwSignal,
			"- " + f2bSignal,
			fmt.Sprintf("- Expiring or critical SSL certificates within 30 days: %d.%s", len(expiringSsl), sslDetail),
			fmt.Sprintf("- Active unacknowledged alerts on %s: %d.", host.Hostname, len(serverAlerts)),
			"",
			"Recommended Actions",
			fwAction,
			f2bAction,
			sslAction,
		}
		return strings.Join(lines, "\n")
	}

	inactiveStr := "none"
	if len(inactiveServices) > 0 {
		inactiveStr = strings.Join(inactiveServices, ", ")
	}
	alertNote := ""
	if len(serverAlerts) > 0 {
		alertNote = fmt.Sprintf(" (%s)", serverAlerts[0].Title)
	}
	headroomAction := "- Current headroom is healthy; monitor p95 worker memory and opcache hit ratio via VPS Monitor."
	if ramPct > 80 {
		nextMax := int(math.Max(12, math.Floor(float64(defaultPhp.PmMaxChildren)*0.75)))
		headroomAction = fmt.Sprintf("- Reduce pm.max_children from %d to %d in /etc/php/%s/fpm/pool.d/www.conf", defaultPhp.PmMaxChildren, nextMax, defaultPhp.Version)
	}

	lines := []string{
		fmt.Sprintf("Summary (%s · %s)", host.Hostname, host.OS),
		fmt.Sprintf(`Query: "%s"`, strings.TrimSpace(payload.Question)),
		fmt.Sprintf(
			"CPU: %g%% (%d vCPU, load %g, %g, %g) · RAM: %g/%g GB (%d%%) · Disk: %d%%",
			host.CPUUsage, host.CPUCores, host.LoadAverage[0], host.LoadAverage[1], host.LoadAverage[2],
			host.RAMUsedGB, host.RAMTotalGB, ramPct, diskPct,
		),
		"",
		"Root Cause Signals",
		fmt.Sprintf("- Systemd unit state: %d/%d active (inactive: %s).", len(liveServices)-len(inactiveServices), len(liveServices), inactiveStr),
		fmt.Sprintf("- Active PHP-FPM runtime: PHP %s (%s, pm.max_children=%d, memory_limit=%s).", defaultPhp.Version, defaultPhp.PmMode, defaultPhp.PmMaxChildren, defaultPhp.MemoryLimit),
		fmt.Sprintf("- Unacknowledged VPS alerts: %d.%s", len(serverAlerts), alertNote),
		"",
		"Recommended Actions",
		fmt.Sprintf("- php-fpm%s -t && systemctl reload php%s-fpm", defaultPhp.Version, defaultPhp.Version),
		"- nginx -t && systemctl reload nginx",
		headroomAction,
	}
	return strings.Join(lines, "\n")
}

func (d *DiagnosticsService) callGemini(
	apiKey string,
	host models.VpsHost,
	payload DiagnosticsPayload,
	ramPct, diskPct int,
	serverServices []models.SystemService,
	serverAlerts []models.AlertEvent,
	ruleCount int,
	fwEnabled, fwInstalled, f2bInstalled, f2bRunning bool,
	bannedCount int,
	expiringSsl []models.SslCertificate,
	defaultPhp models.PhpVersionEntry,
) string {
	fwText := "not installed"
	if fwInstalled {
		state := "inactive"
		if fwEnabled {
			state = "active"
		}
		fwText = fmt.Sprintf("%s (%d rules)", state, ruleCount)
	}
	f2bText := "not installed"
	if f2bInstalled {
		state := "stopped"
		if f2bRunning {
			state = "running"
		}
		f2bText = fmt.Sprintf("%s (%d banned IPs)", state, bannedCount)
	}

	svcParts := make([]string, 0, len(serverServices))
	for _, s := range serverServices {
		svcParts = append(svcParts, s.Name+":"+s.Status)
	}
	svcText := "none"
	if len(svcParts) > 0 {
		svcText = strings.Join(svcParts, ", ")
	}

	alertParts := make([]string, 0, len(serverAlerts))
	for _, a := range serverAlerts {
		alertParts = append(alertParts, fmt.Sprintf("[%s] %s", a.Severity, a.Title))
	}
	alertText := "none"
	if len(alertParts) > 0 {
		alertText = strings.Join(alertParts, "; ")
	}

	sslParts := make([]string, 0, len(expiringSsl))
	for _, c := range expiringSsl {
		sslParts = append(sslParts, fmt.Sprintf("%s (%dd)", c.Domain, c.DaysRemaining))
	}
	sslText := "none"
	if len(sslParts) > 0 {
		sslText = strings.Join(sslParts, ", ")
	}

	contextSummary := strings.Join([]string{
		fmt.Sprintf("Self-Hosted VPS: %s (%s, %d vCPU, IP %s)", host.Hostname, host.OS, host.CPUCores, host.IPAddress),
		fmt.Sprintf("Focus: %s", payload.Focus),
		fmt.Sprintf("Metrics: CPU %g%%, Load %g, %g, %g, RAM %g/%g GB (%d%%), Disk %d%%", host.CPUUsage, host.LoadAverage[0], host.LoadAverage[1], host.LoadAverage[2], host.RAMUsedGB, host.RAMTotalGB, ramPct, diskPct),
		"Firewall (UFW): " + fwText,
		"Fail2ban: " + f2bText,
		"Services: " + svcText,
		"Unacknowledged Alerts: " + alertText,
		"Expiring SSL (<=30d): " + sslText,
		fmt.Sprintf("Default PHP: %s (%s, max_children=%d, memory_limit=%s)", defaultPhp.Version, defaultPhp.PmMode, defaultPhp.PmMaxChildren, defaultPhp.MemoryLimit),
	}, "\n")

	prompt := fmt.Sprintf(
		"You are an SRE / Linux server engineer assisting inside the NEXUS Self-Hosted VPS Control Panel.\nProvide a concise, plain-text root-cause diagnosis with sections \"Summary\", \"Root Cause Signals\", and \"Recommended Actions\" (exact safe Linux/nginx/ufw/php-fpm commands).\n\nVPS Snapshot:\n%s\n\nOperator Question:\n%s",
		contextSummary,
		strings.TrimSpace(payload.Question),
	)

	reqBody, _ := json.Marshal(map[string]any{
		"contents": []map[string]any{
			{
				"parts": []map[string]string{
					{"text": prompt},
				},
			},
		},
	})

	req, err := http.NewRequest(
		http.MethodPost,
		"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent",
		bytes.NewReader(reqBody),
	)
	if err != nil {
		return ""
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-goog-api-key", apiKey)

	client := &http.Client{Timeout: 25 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return ""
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
	if json.Unmarshal(raw, &parsed) != nil || len(parsed.Candidates) == 0 {
		return ""
	}
	var out strings.Builder
	for _, part := range parsed.Candidates[0].Content.Parts {
		out.WriteString(part.Text)
	}
	return strings.TrimSpace(out.String())
}
