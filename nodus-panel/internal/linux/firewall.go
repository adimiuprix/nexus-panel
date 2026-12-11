package linux

import (
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"

	"nodus-panel-go/internal/models"
)

type LiveFirewallState struct {
	Installed     bool
	Enabled       bool
	DefaultPolicy string
	Rules         []models.FirewallRule
	Note          string
}

type LiveFail2banState struct {
	Installed bool
	Running   bool
	Jails     []models.Fail2banJail
	Note      string
}

var (
	ufwDefaultRe      = regexp.MustCompile(`(?im)^Default:\s*(.+)$`)
	ufwStatusActiveRe = regexp.MustCompile(`(?im)^Status:\s*active\b`)
	ufwNumberedRowRe  = regexp.MustCompile(`^\[\s*(\d+)\]\s+(.+?)\s*$`)
	ufwCommentRe      = regexp.MustCompile(`^(.*?)\s+#\s*(.+)$`)
	ufwRuleBodyRe     = regexp.MustCompile(`(?i)^(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)(?:\s+(?:IN|OUT|FWD))?\s+(.+?)\s*$`)
	ufwV6TagRe        = regexp.MustCompile(`(?i)\(v6\)`)
	ufwIfaceOnRe      = regexp.MustCompile(`(?i)\s+on\s+[a-zA-Z0-9._:-]+$`)
	ufwProtoSuffixRe  = regexp.MustCompile(`(?i)^(.+?)/(tcp|udp)$`)
	ufwRangeRe        = regexp.MustCompile(`^(\d+):(\d+)$`)
	addedIDRe         = regexp.MustCompile(`^added-(\d+)$`)
	safeTokenRe       = regexp.MustCompile(`^[a-zA-Z0-9.:/_-]+$`)

	f2bJailListRe      = regexp.MustCompile(`(?i)Jail list:\s*(.+)`)
	f2bSafeNameRe      = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	f2bTotalFailedRe   = regexp.MustCompile(`(?i)Total failed:\s*(\d+)`)
	f2bCurrentFailedRe = regexp.MustCompile(`(?i)Currently failed:\s*(\d+)`)
	f2bBannedIPsRe     = regexp.MustCompile(`(?i)Banned IP list:\s*(.*)`)
)

func ParseUfwVerboseDefaultPolicy(verboseStdout string) string {
	m := ufwDefaultRe.FindStringSubmatch(verboseStdout)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func splitUfwPortAndProto(rawTarget string) (port, protocol string, isV6 bool) {
	cleaned := strings.TrimSpace(rawTarget)
	if ufwV6TagRe.MatchString(cleaned) {
		isV6 = true
		cleaned = strings.TrimSpace(ufwV6TagRe.ReplaceAllString(cleaned, ""))
	}
	cleaned = strings.TrimSpace(ufwIfaceOnRe.ReplaceAllString(cleaned, ""))
	if m := ufwProtoSuffixRe.FindStringSubmatch(cleaned); len(m) == 3 {
		return strings.TrimSpace(m[1]), strings.ToUpper(m[2]), isV6
	}
	if cleaned == "" {
		cleaned = "ANY"
	}
	return cleaned, "ANY", isV6
}

func isProtectedPort(portSpec, action string) bool {
	if action != "ALLOW" {
		return false
	}
	for _, rawPart := range strings.Split(portSpec, ",") {
		part := strings.TrimSpace(rawPart)
		if part == "22" || part == "3000" || strings.ToLower(part) == "openssh" {
			return true
		}
		if m := ufwRangeRe.FindStringSubmatch(part); len(m) == 3 {
			start, _ := strconv.Atoi(m[1])
			end, _ := strconv.Atoi(m[2])
			if (start <= 22 && end >= 22) || (start <= 3000 && end >= 3000) {
				return true
			}
		}
	}
	return false
}

func ParseUfwStatusOutput(numberedStdout, verboseStdout string) (enabled bool, defaultPolicy string, rules []models.FirewallRule) {
	combined := verboseStdout + "\n" + numberedStdout
	enabled = ufwStatusActiveRe.MatchString(combined)
	srcForDefault := verboseStdout
	if srcForDefault == "" {
		srcForDefault = numberedStdout
	}
	defaultPolicy = ParseUfwVerboseDefaultPolicy(srcForDefault)
	rules = make([]models.FirewallRule, 0)

	for _, rawLine := range strings.Split(numberedStdout, "\n") {
		rawLine = strings.TrimRight(rawLine, "\r")
		numMatch := ufwNumberedRowRe.FindStringSubmatch(rawLine)
		if len(numMatch) < 3 {
			continue
		}
		id := numMatch[1]
		body := numMatch[2]
		comment := ""
		if cm := ufwCommentRe.FindStringSubmatch(body); len(cm) == 3 {
			body = strings.TrimSpace(cm[1])
			comment = strings.TrimSpace(cm[2])
		}
		rm := ufwRuleBodyRe.FindStringSubmatch(body)
		if len(rm) < 4 {
			continue
		}
		rawTo := strings.TrimSpace(rm[1])
		rawAction := strings.ToUpper(rm[2])
		rawFrom := strings.TrimSpace(rm[3])

		port, protocol, isV6 := splitUfwPortAndProto(rawTo)
		action := "ALLOW"
		if rawAction == "DENY" || rawAction == "REJECT" {
			action = "DENY"
		}
		hasV6Src := ufwV6TagRe.MatchString(rawFrom)
		var notes []string
		if rawAction == "LIMIT" {
			notes = append(notes, "Rate-limited")
		}
		if rawAction == "REJECT" {
			notes = append(notes, "Reject")
		}
		if isV6 || hasV6Src {
			notes = append(notes, "IPv6")
		}
		resolvedComment := comment
		if resolvedComment == "" {
			if len(notes) > 0 {
				resolvedComment = strings.Join(notes, " · ")
			} else {
				resolvedComment = "UFW live rule"
			}
		}
		if rawFrom == "" {
			rawFrom = "Anywhere"
		}

		rules = append(rules, models.FirewallRule{
			ID:        id,
			Port:      port,
			Protocol:  protocol,
			Action:    action,
			SourceIP:  rawFrom,
			Comment:   resolvedComment,
			Protected: isProtectedPort(port, action),
		})
	}
	return enabled, defaultPolicy, rules
}

func TokenizeShellLikeLine(line string) []string {
	var tokens []string
	var cur strings.Builder
	var quote rune
	hasToken := false

	for _, ch := range line {
		if quote != 0 {
			if ch == quote {
				quote = 0
			} else {
				cur.WriteRune(ch)
			}
			hasToken = true
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			hasToken = true
			continue
		}
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			if hasToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				hasToken = false
			}
			continue
		}
		cur.WriteRune(ch)
		hasToken = true
	}
	if hasToken {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func ParseUfwShowAddedOutput(showAddedStdout string) []models.FirewallRule {
	rules := make([]models.FirewallRule, 0)
	idx := 0
	for _, rawLine := range strings.Split(showAddedStdout, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "ufw ") {
			continue
		}
		tokens := TokenizeShellLikeLine(line)
		if len(tokens) < 3 {
			continue
		}
		verb := strings.ToLower(tokens[1])
		if verb != "allow" && verb != "deny" && verb != "limit" && verb != "reject" {
			continue
		}
		idx++
		action := "ALLOW"
		if verb == "deny" || verb == "reject" {
			action = "DENY"
		}
		comment := ""
		sourceIP := "Anywhere"
		port := ""
		protocol := "ANY"

		for i := 2; i < len(tokens); i++ {
			tok := tokens[i]
			switch {
			case tok == "comment" && i+1 < len(tokens):
				comment = tokens[i+1]
				i++
			case tok == "from" && i+1 < len(tokens):
				if tokens[i+1] == "any" {
					sourceIP = "Anywhere"
				} else {
					sourceIP = tokens[i+1]
				}
				i++
			case tok == "port" && i+1 < len(tokens):
				port = tokens[i+1]
				i++
			case tok == "proto" && i+1 < len(tokens):
				p := strings.ToUpper(tokens[i+1])
				if p == "TCP" || p == "UDP" {
					protocol = p
				} else {
					protocol = "ANY"
				}
				i++
			case tok == "to" || tok == "in" || tok == "out" || tok == "on":
				if i+1 < len(tokens) && (tok == "to" || tok == "on") {
					i++
				}
			case port == "" && !strings.HasPrefix(tok, "-"):
				p, pr, _ := splitUfwPortAndProto(tok)
				port = p
				protocol = pr
			}
		}

		if port == "" {
			port = "ANY"
		}
		var notes []string
		if verb == "limit" {
			notes = append(notes, "Rate-limited")
		}
		if verb == "reject" {
			notes = append(notes, "Reject")
		}
		resolvedComment := comment
		if resolvedComment == "" {
			if len(notes) > 0 {
				resolvedComment = strings.Join(notes, " · ")
			} else {
				resolvedComment = "Queued UFW rule (inactive)"
			}
		}
		rules = append(rules, models.FirewallRule{
			ID:        "added-" + strconv.Itoa(idx),
			Port:      port,
			Protocol:  protocol,
			Action:    action,
			SourceIP:  sourceIP,
			Comment:   resolvedComment,
			Protected: isProtectedPort(port, action),
		})
	}
	return rules
}

func ExtractAddedUfwDeleteTokens(showAddedStdout, addedID string) []string {
	m := addedIDRe.FindStringSubmatch(strings.TrimSpace(addedID))
	if len(m) < 2 {
		return nil
	}
	targetIdx, err := strconv.Atoi(m[1])
	if err != nil || targetIdx < 1 {
		return nil
	}
	idx := 0
	for _, rawLine := range strings.Split(showAddedStdout, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "ufw ") {
			continue
		}
		tokens := TokenizeShellLikeLine(line)
		if len(tokens) < 2 {
			continue
		}
		verb := strings.ToLower(tokens[1])
		if verb != "allow" && verb != "deny" && verb != "limit" && verb != "reject" {
			continue
		}
		idx++
		if idx != targetIdx {
			continue
		}
		var spec []string
		for i := 1; i < len(tokens); i++ {
			if tokens[i] == "comment" {
				i++
				continue
			}
			if !safeTokenRe.MatchString(tokens[i]) {
				return nil
			}
			spec = append(spec, tokens[i])
		}
		if len(spec) >= 2 {
			return spec
		}
		return nil
	}
	return nil
}

func ReadLiveFirewallStateOnOs() LiveFirewallState {
	if FindBinary("ufw") == "" {
		return LiveFirewallState{
			Installed: false,
			Rules:     []models.FirewallRule{},
			Note:      "UFW is not installed on this Linux host.",
		}
	}
	numberedRes := RunSafeCommand("ufw", []string{"status", "numbered"}, nil)
	verboseRes := RunSafeCommand("ufw", []string{"status", "verbose"}, nil)
	if !numberedRes.Success && !verboseRes.Success {
		note := numberedRes.Stderr
		if note == "" {
			note = verboseRes.Stderr
		}
		if note == "" {
			note = "Unable to query UFW status on host."
		}
		return LiveFirewallState{
			Installed: true,
			Rules:     []models.FirewallRule{},
			Note:      note,
		}
	}

	enabled, defaultPolicy, rules := ParseUfwStatusOutput(numberedRes.Stdout, verboseRes.Stdout)
	if !enabled && len(rules) == 0 {
		addedRes := RunSafeCommand("ufw", []string{"show", "added"}, nil)
		if addedRes.Success && addedRes.Stdout != "" {
			rules = ParseUfwShowAddedOutput(addedRes.Stdout)
		}
	}
	return LiveFirewallState{
		Installed:     true,
		Enabled:       enabled,
		DefaultPolicy: defaultPolicy,
		Rules:         rules,
	}
}

func ParseFail2banJailListOutput(statusStdout string) []string {
	m := f2bJailListRe.FindStringSubmatch(statusStdout)
	if len(m) < 2 {
		return []string{}
	}
	var out []string
	for _, part := range strings.Split(m[1], ",") {
		name := strings.TrimSpace(part)
		if f2bSafeNameRe.MatchString(name) {
			out = append(out, name)
		}
	}
	return out
}

func ParseFail2banJailDetailOutput(jailName, statusJailStdout, maxRetryStdout, banTimeSecStdout string) models.Fail2banJail {
	failedAttempts := 0
	if m := f2bTotalFailedRe.FindStringSubmatch(statusJailStdout); len(m) >= 2 {
		failedAttempts, _ = strconv.Atoi(m[1])
	} else if m := f2bCurrentFailedRe.FindStringSubmatch(statusJailStdout); len(m) >= 2 {
		failedAttempts, _ = strconv.Atoi(m[1])
	}

	bannedIPs := make([]string, 0)
	if m := f2bBannedIPsRe.FindStringSubmatch(statusJailStdout); len(m) >= 2 {
		for _, field := range strings.Fields(m[1]) {
			ip := strings.TrimSpace(field)
			if ip != "" && net.ParseIP(ip) != nil {
				bannedIPs = append(bannedIPs, ip)
			}
		}
	}

	maxRetry := 5
	if v, err := strconv.Atoi(strings.TrimSpace(maxRetryStdout)); err == nil && v > 0 {
		maxRetry = v
	}

	banTimeMinutes := 10
	if v, err := strconv.Atoi(strings.TrimSpace(banTimeSecStdout)); err == nil {
		if v < 0 {
			banTimeMinutes = -1
		} else {
			mins := int(math.Round(float64(v) / 60.0))
			if mins < 1 {
				mins = 1
			}
			banTimeMinutes = mins
		}
	}

	return models.Fail2banJail{
		ID:                jailName,
		Jail:              jailName,
		Status:            "active",
		FailedAttempts24h: failedAttempts,
		BannedIPs:         bannedIPs,
		MaxRetry:          maxRetry,
		BanTimeMinutes:    banTimeMinutes,
	}
}

func ReadLiveFail2banJailOnOs(jailName string) *models.Fail2banJail {
	if !f2bSafeNameRe.MatchString(jailName) || FindBinary("fail2ban-client") == "" {
		return nil
	}
	statusRes := RunSafeCommand("fail2ban-client", []string{"status", jailName}, nil)
	if !statusRes.Success {
		return nil
	}
	maxRetryRes := RunSafeCommand("fail2ban-client", []string{"get", jailName, "maxretry"}, nil)
	banTimeRes := RunSafeCommand("fail2ban-client", []string{"get", jailName, "bantime"}, nil)
	mr := ""
	if maxRetryRes.Success {
		mr = maxRetryRes.Stdout
	}
	bt := ""
	if banTimeRes.Success {
		bt = banTimeRes.Stdout
	}
	j := ParseFail2banJailDetailOutput(jailName, statusRes.Stdout, mr, bt)
	return &j
}

func ReadLiveFail2banStateOnOs() LiveFail2banState {
	if FindBinary("fail2ban-client") == "" {
		return LiveFail2banState{
			Installed: false,
			Running:   false,
			Jails:     []models.Fail2banJail{},
			Note:      "Fail2ban is not installed on this Linux host.",
		}
	}
	statusRes := RunSafeCommand("fail2ban-client", []string{"status"}, nil)
	if !statusRes.Success {
		note := statusRes.Stderr
		if note == "" {
			note = "Fail2ban service is not running on this host."
		}
		return LiveFail2banState{
			Installed: true,
			Running:   false,
			Jails:     []models.Fail2banJail{},
			Note:      note,
		}
	}

	jailNames := ParseFail2banJailListOutput(statusRes.Stdout)
	jails := make([]models.Fail2banJail, 0, len(jailNames))
	for _, name := range jailNames {
		if j := ReadLiveFail2banJailOnOs(name); j != nil {
			jails = append(jails, *j)
		}
	}
	return LiveFail2banState{
		Installed: true,
		Running:   true,
		Jails:     jails,
	}
}
