package services

import (
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"nodus-panel-go/internal/db"
	"nodus-panel-go/internal/linux"
	"nodus-panel-go/internal/models"
	"nodus-panel-go/internal/rules"
)

var (
	digitsOnlyRuleRe = regexp.MustCompile(`^\d+$`)
	addedRuleIDRe    = regexp.MustCompile(`^added-\d+$`)
	jailSafeNameRe   = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	certSlugCleanRe  = regexp.MustCompile(`[^a-zA-Z0-9._-]`)
)

type AddFirewallRulePayload struct {
	Port             string `json:"port"`
	Protocol         string `json:"protocol"`
	Action           string `json:"action"`
	SourceIP         string `json:"sourceIp"`
	Comment          string `json:"comment"`
	AllowLockoutRisk bool   `json:"allowLockoutRisk"`
}

type AddFirewallRuleResult struct {
	Rule                 *models.FirewallRule `json:"rule,omitempty"`
	Error                string               `json:"error,omitempty"`
	Status               int                  `json:"-"`
	RequiresConfirmation bool                 `json:"requiresConfirmation,omitempty"`
	Warning              string               `json:"warning,omitempty"`
}

type IssueSslResult struct {
	Certificate *models.SslCertificate `json:"certificate,omitempty"`
	CertPath    string                 `json:"certPath,omitempty"`
	KeyPath     string                 `json:"keyPath,omitempty"`
	Note        string                 `json:"note,omitempty"`
	Error       string                 `json:"error,omitempty"`
}

type SecurityService struct {
	BaseService
}

func NewSecurityService(store *db.Store) *SecurityService {
	return &SecurityService{BaseService: BaseService{Store: store}}
}

func (s *SecurityService) ToggleFirewall(actor *models.UserAccount, ipAddress string) (enabled bool, status int, errMsg string) {
	current := linux.ReadLiveFirewallStateOnOs()
	if !current.Installed {
		return false, http.StatusServiceUnavailable, "UFW is not installed on this Linux host."
	}

	nextEnabled := !current.Enabled
	verb := "disable"
	if nextEnabled {
		verb = "enable"
	}
	res := linux.RunSafeCommand("ufw", []string{"--force", verb}, nil)
	if !res.Success {
		msg := res.Stderr
		if msg == "" {
			msg = res.Stdout
		}
		if msg == "" {
			msg = "Failed to update UFW firewall status."
		}
		return current.Enabled, http.StatusBadRequest, msg
	}

	after := linux.ReadLiveFirewallStateOnOs()
	actionLabel := "Disabled"
	if after.Enabled {
		actionLabel = "Enabled"
	}
	s.AppendAudit(
		actor,
		"FIREWALL_TOGGLE",
		"ufw",
		actionLabel+" UFW firewall on Linux host",
		"high-risk",
		ipAddress,
	)
	return after.Enabled, http.StatusOK, ""
}

func (s *SecurityService) AddFirewallRule(
	actor *models.UserAccount,
	payload AddFirewallRulePayload,
	ipAddress string,
) AddFirewallRuleResult {
	action := "ALLOW"
	if payload.Action == "DENY" {
		action = "DENY"
	}

	check := rules.ValidatePortRule(payload.Port, action, payload.SourceIP, payload.AllowLockoutRisk)
	if !check.Valid {
		return AddFirewallRuleResult{
			Error:                check.Error,
			Status:               http.StatusBadRequest,
			RequiresConfirmation: check.RequiresConfirmation,
			Warning:              check.Warning,
		}
	}

	if linux.FindBinary("ufw") == "" {
		return AddFirewallRuleResult{
			Error:  "UFW is not installed on this Linux host.",
			Status: http.StatusServiceUnavailable,
		}
	}

	protocol := "TCP"
	if payload.Protocol == "UDP" || payload.Protocol == "ANY" {
		protocol = payload.Protocol
	}
	rawSource := strings.TrimSpace(payload.SourceIP)
	sourceIP := rawSource
	if rawSource == "" || rawSource == "0.0.0.0/0" || rawSource == "Anywhere" {
		sourceIP = "Anywhere"
	}

	cleanComment := strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "", "\x00", "", "'", "", `"`, "").Replace(payload.Comment))
	if len(cleanComment) > 120 {
		cleanComment = cleanComment[:120]
	}
	port := strings.TrimSpace(payload.Port)

	verb := "allow"
	if action == "DENY" {
		verb = "deny"
	}
	args := []string{verb}
	if sourceIP != "Anywhere" {
		args = append(args, "from", sourceIP, "to", "any", "port", port)
		if protocol != "ANY" {
			args = append(args, "proto", strings.ToLower(protocol))
		}
	} else {
		if protocol == "ANY" {
			args = append(args, port)
		} else {
			args = append(args, fmt.Sprintf("%s/%s", port, strings.ToLower(protocol)))
		}
	}
	if cleanComment != "" {
		args = append(args, "comment", cleanComment)
	}

	res := linux.RunSafeCommand("ufw", args, nil)
	if !res.Success {
		msg := res.Stderr
		if msg == "" {
			msg = res.Stdout
		}
		if msg == "" {
			msg = "Failed to apply UFW rule on Linux host."
		}
		return AddFirewallRuleResult{Error: msg, Status: http.StatusBadRequest}
	}

	liveFw := linux.ReadLiveFirewallStateOnOs()
	var matched *models.FirewallRule
	for i := len(liveFw.Rules) - 1; i >= 0; i-- {
		r := liveFw.Rules[i]
		if r.Port == port && r.Action == action && (protocol == "ANY" || r.Protocol == protocol || r.Protocol == "ANY") {
			cp := r
			matched = &cp
			break
		}
	}

	if matched == nil {
		commentVal := cleanComment
		if commentVal == "" {
			commentVal = "UFW live rule"
		}
		idNum := len(liveFw.Rules)
		if idNum == 0 {
			idNum = 1
		}
		matched = &models.FirewallRule{
			ID:        fmt.Sprintf("%d", idNum),
			Port:      port,
			Protocol:  protocol,
			Action:    action,
			SourceIP:  sourceIP,
			Comment:   commentVal,
			Protected: action == "ALLOW" && (port == "22" || port == "3000"),
		}
	}

	severity := "info"
	if matched.Action == "DENY" {
		severity = "warning"
	}
	s.AppendAudit(
		actor,
		"FIREWALL_ADD_RULE",
		fmt.Sprintf("ufw:%s/%s", matched.Port, matched.Protocol),
		fmt.Sprintf("%s from %s (live ufw)", matched.Action, matched.SourceIP),
		severity,
		ipAddress,
	)
	return AddFirewallRuleResult{Rule: matched, Status: http.StatusCreated}
}

func (s *SecurityService) RemoveFirewallRule(
	actor *models.UserAccount,
	id, ipAddress string,
) (ok bool, status int, errMsg string) {
	if linux.FindBinary("ufw") == "" {
		return false, http.StatusServiceUnavailable, "UFW is not installed on this Linux host."
	}

	cleanID := strings.TrimSpace(id)
	if digitsOnlyRuleRe.MatchString(cleanID) {
		liveFw := linux.ReadLiveFirewallStateOnOs()
		var existing *models.FirewallRule
		for i := range liveFw.Rules {
			if liveFw.Rules[i].ID == cleanID {
				cp := liveFw.Rules[i]
				existing = &cp
				break
			}
		}
		if existing == nil {
			return false, http.StatusNotFound, "Firewall rule not found."
		}
		res := linux.RunSafeCommand("ufw", []string{"--force", "delete", cleanID}, nil)
		if !res.Success {
			msg := res.Stderr
			if msg == "" {
				msg = res.Stdout
			}
			if msg == "" {
				msg = "Failed to delete UFW rule on host."
			}
			return false, http.StatusBadRequest, msg
		}
		s.AppendAudit(
			actor,
			"FIREWALL_REMOVE_RULE",
			fmt.Sprintf("ufw:%s/%s", existing.Port, existing.Protocol),
			fmt.Sprintf("Removed %s rule #%s (live ufw)", existing.Action, cleanID),
			"warning",
			ipAddress,
		)
		return true, http.StatusOK, ""
	}

	if addedRuleIDRe.MatchString(cleanID) {
		addedRes := linux.RunSafeCommand("ufw", []string{"show", "added"}, nil)
		var tokens []string
		if addedRes.Success {
			tokens = linux.ExtractAddedUfwDeleteTokens(addedRes.Stdout, cleanID)
		}
		if len(tokens) == 0 {
			return false, http.StatusNotFound, "Firewall rule not found."
		}
		args := append([]string{"--force", "delete"}, tokens...)
		res := linux.RunSafeCommand("ufw", args, nil)
		if !res.Success {
			msg := res.Stderr
			if msg == "" {
				msg = res.Stdout
			}
			if msg == "" {
				msg = "Failed to delete queued UFW rule on host."
			}
			return false, http.StatusBadRequest, msg
		}
		s.AppendAudit(
			actor,
			"FIREWALL_REMOVE_RULE",
			"ufw:"+cleanID,
			fmt.Sprintf("Removed queued rule %s (live ufw)", strings.Join(tokens, " ")),
			"warning",
			ipAddress,
		)
		return true, http.StatusOK, ""
	}

	return false, http.StatusNotFound, "Firewall rule not found."
}

func (s *SecurityService) UnbanIP(
	actor *models.UserAccount,
	jailID, ipToUnban, ipAddress string,
) (jail *models.Fail2banJail, status int, errMsg string) {
	cleanIP := strings.TrimSpace(ipToUnban)
	if net.ParseIP(cleanIP) == nil {
		return nil, http.StatusBadRequest, "Invalid IP address."
	}
	cleanJail := strings.TrimSpace(jailID)
	if !jailSafeNameRe.MatchString(cleanJail) {
		return nil, http.StatusNotFound, "Invalid Fail2ban jail identifier."
	}

	liveF2b := linux.ReadLiveFail2banStateOnOs()
	if !liveF2b.Installed {
		return nil, http.StatusServiceUnavailable, "Fail2ban is not installed on this Linux host."
	}
	if !liveF2b.Running {
		return nil, http.StatusServiceUnavailable, "Fail2ban service is not running on this Linux host."
	}

	var matched *models.Fail2banJail
	for i := range liveF2b.Jails {
		if liveF2b.Jails[i].Jail == cleanJail {
			cp := liveF2b.Jails[i]
			matched = &cp
			break
		}
	}
	if matched == nil {
		return nil, http.StatusNotFound, fmt.Sprintf(`Fail2ban jail "%s" not found.`, cleanJail)
	}

	res := linux.RunSafeCommand("fail2ban-client", []string{"set", cleanJail, "unbanip", cleanIP}, nil)
	if !res.Success {
		msg := res.Stderr
		if msg == "" {
			msg = res.Stdout
		}
		if msg == "" {
			msg = fmt.Sprintf("Failed to unban %s from %s.", cleanIP, cleanJail)
		}
		return nil, http.StatusBadRequest, msg
	}

	updated := linux.ReadLiveFail2banJailOnOs(cleanJail)
	if updated == nil {
		filtered := make([]string, 0, len(matched.BannedIPs))
		for _, b := range matched.BannedIPs {
			if b != cleanIP {
				filtered = append(filtered, b)
			}
		}
		matched.BannedIPs = filtered
		updated = matched
	}

	s.AppendAudit(
		actor,
		"FAIL2BAN_UNBAN",
		cleanJail,
		fmt.Sprintf("Unbanned IP %s via fail2ban-client", cleanIP),
		"info",
		ipAddress,
	)
	return updated, http.StatusOK, ""
}

func (s *SecurityService) IssueSSL(actor *models.UserAccount, domain, keyType, ipAddress string) IssueSslResult {
	cleanDomain := strings.ToLower(strings.TrimSpace(domain))
	valid, errStr := rules.ValidateDomainOrWildcard(cleanDomain)
	if !valid {
		return IssueSslResult{Error: errStr}
	}

	existingCert := s.Store.GetMap("SELECT id FROM ssl_certificates WHERE LOWER(domain) = LOWER(?) LIMIT 1", cleanDomain)
	if existingCert != nil {
		return IssueSslResult{
			Error: fmt.Sprintf(`SSL certificate for "%s" already exists. Use Renew Now to renew it.`, cleanDomain),
		}
	}

	cleanKeyType := "ECDSA P-256"
	if keyType == "RSA 2048" || keyType == "RSA 4096" || keyType == "ECDSA P-256" {
		cleanKeyType = keyType
	}

	siteRow := s.Store.GetMap("SELECT * FROM websites WHERE LOWER(domain) = LOWER(?) LIMIT 1", cleanDomain)
	var matchedSite *models.Website
	var aliases []string
	var webroot string
	if siteRow != nil {
		w := db.MapWebsiteRow(siteRow)
		matchedSite = &w
		aliases = w.Aliases
		webroot = w.DocumentRoot
	}

	sslRes := linux.ProvisionSslCertificateOnOs(cleanDomain, cleanKeyType, aliases, webroot)

	lastID, _, _ := s.Store.ExecSQL(
		`INSERT INTO ssl_certificates (domain, issuer, valid_from, valid_until, days_remaining, auto_renew, status, key_type)
		 VALUES (?, ?, ?, ?, ?, 1, 'valid', ?)`,
		cleanDomain, sslRes.Issuer, sslRes.ValidFrom, sslRes.ValidUntil, sslRes.DaysRemaining, sslRes.KeyType,
	)

	if matchedSite != nil {
		lang := matchedSite.Language
		if lang == "" {
			lang = "php"
		}
		var phpSock string
		if lang == "php" && !strings.HasPrefix(matchedSite.PhpVersion, "Static") {
			ver := matchedSite.RuntimeVersion
			if ver == "" {
				ver = matchedSite.PhpVersion
			}
			phpSock = linux.ResolvePhpFpmSocketPath(ver)
		}
		nextVhost := rules.GenerateNginxVhostConfig(rules.NginxVhostOptions{
			Domain:        matchedSite.Domain,
			Aliases:       matchedSite.Aliases,
			Ports:         matchedSite.Ports,
			DocumentRoot:  matchedSite.DocumentRoot,
			Language:      lang,
			PhpVersion:    matchedSite.PhpVersion,
			SslEnabled:    true,
			SslCertPath:   sslRes.CertPath,
			SslKeyPath:    sslRes.KeyPath,
			PhpSocketPath: phpSock,
			ForceHttps:    true,
			EnableLogs:    true,
			SitePreset:    matchedSite.SitePreset,
			ProxyTarget:   matchedSite.ProxyTarget,
		})
		siteNumericID := s.ParseNumericID(matchedSite.ID)
		_, _, _ = s.Store.ExecSQL(
			"UPDATE websites SET ssl_enabled = 1, ssl_expiry_days = ?, vhost_config = ? WHERE id = ?",
			sslRes.DaysRemaining, nextVhost, siteNumericID,
		)
		if matchedSite.WebServer == "Nginx" {
			linux.SyncNginxVhostOnOs(matchedSite.Domain, nextVhost, matchedSite.Status == "active")
		}
	}

	cert := &models.SslCertificate{
		ID:            fmt.Sprintf("%d", lastID),
		Domain:        cleanDomain,
		Issuer:        sslRes.Issuer,
		ValidFrom:     sslRes.ValidFrom,
		ValidUntil:    sslRes.ValidUntil,
		DaysRemaining: sslRes.DaysRemaining,
		AutoRenew:     true,
		Status:        "valid",
		KeyType:       sslRes.KeyType,
	}

	s.AppendAudit(
		actor,
		"SSL_ISSUE",
		cert.Domain,
		fmt.Sprintf("Issued TLS certificate (%s; %s)", cert.KeyType, sslRes.Note),
		"info",
		ipAddress,
	)
	return IssueSslResult{
		Certificate: cert,
		CertPath:    sslRes.CertPath,
		KeyPath:     sslRes.KeyPath,
		Note:        sslRes.Note,
	}
}

func (s *SecurityService) RenewSSL(actor *models.UserAccount, id, ipAddress string) bool {
	numericID := s.ParseNumericID(id)
	if numericID <= 0 {
		return false
	}
	row := s.Store.GetMap("SELECT * FROM ssl_certificates WHERE id = ?", numericID)
	if row == nil {
		return false
	}
	cert := db.MapSslCertRow(row)

	certSlug := certSlugCleanRe.ReplaceAllString(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(cert.Domain)), "*."), "")

	siteRow := s.Store.GetMap("SELECT * FROM websites WHERE LOWER(domain) = LOWER(?) LIMIT 1", cert.Domain)
	var matchedSite *models.Website
	var aliases []string
	var webroot string
	if siteRow != nil {
		w := db.MapWebsiteRow(siteRow)
		matchedSite = &w
		aliases = w.Aliases
		webroot = w.DocumentRoot
	}

	now := time.Now().UTC()
	osNote := "panel state"
	issuer := cert.Issuer
	validFrom := now.Format("2006-01-02")
	validUntil := now.Add(90 * 24 * time.Hour).Format("2006-01-02")
	daysRemaining := 90
	certPath := fmt.Sprintf("/etc/nginx/ssl/%s/fullchain.pem", certSlug)
	keyPath := fmt.Sprintf("/etc/nginx/ssl/%s/privkey.key", certSlug)

	renewedWithCertbot := false
	if linux.FindBinary("certbot") != "" && certSlug != "" && !strings.HasPrefix(cert.Domain, "*.") && !strings.HasSuffix(certSlug, ".local") {
		res := linux.RunSafeCommand("certbot", []string{"renew", "--cert-name", certSlug, "--non-interactive"}, &linux.ExecOptions{Timeout: 60 * time.Second})
		if res.Success {
			synced, sCert, sKey := linux.SyncCertbotLiveFilesToNginxSsl(certSlug)
			certPath = sCert
			keyPath = sKey
			if synced {
				mIssuer, mVF, mVU, mDR, metaOk := linux.ReadCertificateMetadataOnOs(certPath)
				if metaOk {
					if mIssuer != "" {
						issuer = mIssuer
					}
					validFrom = mVF
					validUntil = mVU
					daysRemaining = mDR
				}
			}
			osNote = fmt.Sprintf("certbot renewed %s (%s)", certSlug, certPath)
			renewedWithCertbot = true
		}
	}

	if !renewedWithCertbot {
		sslRes := linux.ProvisionSslCertificateOnOs(cert.Domain, cert.KeyType, aliases, webroot)
		issuer = sslRes.Issuer
		validFrom = sslRes.ValidFrom
		validUntil = sslRes.ValidUntil
		daysRemaining = sslRes.DaysRemaining
		certPath = sslRes.CertPath
		keyPath = sslRes.KeyPath
		osNote = sslRes.Note
	}

	_, _, _ = s.Store.ExecSQL(
		"UPDATE ssl_certificates SET issuer = ?, valid_from = ?, valid_until = ?, days_remaining = ?, status = 'valid' WHERE id = ?",
		issuer, validFrom, validUntil, daysRemaining, numericID,
	)

	if matchedSite != nil {
		lang := matchedSite.Language
		if lang == "" {
			lang = "php"
		}
		var phpSock string
		if lang == "php" && !strings.HasPrefix(matchedSite.PhpVersion, "Static") {
			ver := matchedSite.RuntimeVersion
			if ver == "" {
				ver = matchedSite.PhpVersion
			}
			phpSock = linux.ResolvePhpFpmSocketPath(ver)
		}
		nextVhost := rules.GenerateNginxVhostConfig(rules.NginxVhostOptions{
			Domain:        matchedSite.Domain,
			Aliases:       matchedSite.Aliases,
			Ports:         matchedSite.Ports,
			DocumentRoot:  matchedSite.DocumentRoot,
			Language:      lang,
			PhpVersion:    matchedSite.PhpVersion,
			SslEnabled:    true,
			SslCertPath:   certPath,
			SslKeyPath:    keyPath,
			PhpSocketPath: phpSock,
			ForceHttps:    true,
			EnableLogs:    true,
			SitePreset:    matchedSite.SitePreset,
			ProxyTarget:   matchedSite.ProxyTarget,
		})
		siteNumericID := s.ParseNumericID(matchedSite.ID)
		_, _, _ = s.Store.ExecSQL(
			"UPDATE websites SET ssl_enabled = 1, ssl_expiry_days = ?, vhost_config = ? WHERE id = ?",
			daysRemaining, nextVhost, siteNumericID,
		)
		if matchedSite.WebServer == "Nginx" {
			linux.SyncNginxVhostOnOs(matchedSite.Domain, nextVhost, matchedSite.Status == "active")
		}
	} else if linux.IsSystemdAvailable() {
		linux.RunSafeCommand("systemctl", []string{"reload", "nginx"}, nil)
	} else {
		linux.RunSafeCommand("nginx", []string{"-s", "reload"}, nil)
	}

	s.AppendAudit(
		actor,
		"SSL_RENEW",
		cert.Domain,
		fmt.Sprintf("Renewed TLS certificate (+%d days; %s)", daysRemaining, osNote),
		"info",
		ipAddress,
	)
	return true
}

func (s *SecurityService) DeleteSSL(actor *models.UserAccount, id, ipAddress string) bool {
	numericID := s.ParseNumericID(id)
	if numericID <= 0 {
		return false
	}
	row := s.Store.GetMap("SELECT * FROM ssl_certificates WHERE id = ?", numericID)
	if row == nil {
		return false
	}
	removed := db.MapSslCertRow(row)

	siteRow := s.Store.GetMap("SELECT * FROM websites WHERE LOWER(domain) = LOWER(?) LIMIT 1", removed.Domain)
	if siteRow != nil {
		matchedSite := db.MapWebsiteRow(siteRow)
		if matchedSite.SslEnabled {
			lang := matchedSite.Language
			if lang == "" {
				lang = "php"
			}
			var phpSock string
			if lang == "php" && !strings.HasPrefix(matchedSite.PhpVersion, "Static") {
				ver := matchedSite.RuntimeVersion
				if ver == "" {
					ver = matchedSite.PhpVersion
				}
				phpSock = linux.ResolvePhpFpmSocketPath(ver)
			}
			nextVhost := rules.GenerateNginxVhostConfig(rules.NginxVhostOptions{
				Domain:        matchedSite.Domain,
				Aliases:       matchedSite.Aliases,
				Ports:         matchedSite.Ports,
				DocumentRoot:  matchedSite.DocumentRoot,
				Language:      lang,
				PhpVersion:    matchedSite.PhpVersion,
				SslEnabled:    false,
				PhpSocketPath: phpSock,
				EnableLogs:    true,
				SitePreset:    matchedSite.SitePreset,
				ProxyTarget:   matchedSite.ProxyTarget,
			})
			siteNumericID := s.ParseNumericID(matchedSite.ID)
			_, _, _ = s.Store.ExecSQL(
				"UPDATE websites SET ssl_enabled = 0, ssl_expiry_days = NULL, vhost_config = ? WHERE id = ?",
				nextVhost, siteNumericID,
			)
			if matchedSite.WebServer == "Nginx" {
				linux.SyncNginxVhostOnOs(matchedSite.Domain, nextVhost, matchedSite.Status == "active")
			}
		}
	}

	removedFromOS := linux.RemoveSslCertificateOnOs(removed.Domain)
	_, _, _ = s.Store.ExecSQL("DELETE FROM ssl_certificates WHERE id = ?", numericID)
	detail := "removed from DB"
	if removedFromOS {
		detail = "removed files & DB"
	}
	s.AppendAudit(
		actor,
		"SSL_DELETE",
		removed.Domain,
		fmt.Sprintf("Revoked and deleted SSL certificate (%s)", detail),
		"high-risk",
		ipAddress,
	)
	return true
}
