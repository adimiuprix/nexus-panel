package nexusrules

// Port of src/utils/nexusRules.ts (server-side subset).

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	domainBody = regexp.MustCompile(`^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$`)
	ipv4Re     = regexp.MustCompile(`^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$`)
	domainLineRe = regexp.MustCompile(`^([^:\s]+)(?::(\d{1,5}))?$`)
	cronFieldRe  = regexp.MustCompile(`^(\*|\d{1,2}|\*/\d{1,2}|\d{1,2}-\d{1,2}|\d{1,2}(,\d{1,2})+)$`)
)

type Validity struct {
	Valid bool
	Error string
}

func ValidateDomainName(domain string) Validity {
	trimmed := strings.ToLower(strings.TrimSpace(domain))
	if trimmed == "" {
		return Validity{false, "Domain name is required."}
	}
	if len(trimmed) > 253 || !domainBody.MatchString(trimmed) {
		return Validity{false, "Enter a valid domain name (e.g., app.example.com)."}
	}
	return Validity{true, ""}
}

type AliasResult struct {
	Valid   bool
	Aliases []string
	Error   string
}

func ParseWebsiteAliases(rawAliases, primaryDomain string) AliasResult {
	trimmed := strings.TrimSpace(rawAliases)
	if trimmed == "" {
		return AliasResult{true, []string{}, ""}
	}
	cleanPrimary := strings.ToLower(strings.TrimSpace(primaryDomain))
	splitRe := regexp.MustCompile(`[\s,]+`)
	tokens := splitRe.Split(trimmed, -1)

	cleaned := []string{}
	for _, t := range tokens {
		t = strings.ToLower(strings.TrimSpace(t))
		t = strings.Trim(t, ".")
		if t != "" {
			cleaned = append(cleaned, t)
		}
	}
	if len(cleaned) == 0 {
		return AliasResult{true, []string{}, ""}
	}

	seen := map[string]bool{}
	aliases := []string{}
	for _, token := range cleaned {
		candidate := token
		if !strings.Contains(token, ".") && cleanPrimary != "" {
			candidate = token + "." + cleanPrimary
		}
		check := ValidateDomainName(candidate)
		if !check.Valid {
			return AliasResult{false, nil, fmt.Sprintf("Invalid subdomain/alias %q. Leave empty or enter a subdomain (e.g., www) or full domain.", token)}
		}
		if candidate != cleanPrimary && !seen[candidate] {
			seen[candidate] = true
			aliases = append(aliases, candidate)
		}
	}
	return AliasResult{true, aliases, ""}
}

type ParsedDomainLineResult struct {
	Valid        bool
	PrimaryDomain string
	PathSlug     string
	Aliases      []string
	Ports        []int
	RawEntries   []string
	Error        string
}

func validateDomainOrWildcard(host string) Validity {
	clean := strings.ToLower(strings.TrimSpace(host))
	if clean == "" {
		return Validity{false, "Please enter the domain name"}
	}
	if strings.HasPrefix(clean, "*.") {
		base := clean[2:]
		if base == "" || len(base) > 253 || !domainBody.MatchString(base) {
			return Validity{false, fmt.Sprintf("Invalid wildcard domain %q. Use format *.domain.com", host)}
		}
		return Validity{true, ""}
	}
	return ValidateDomainName(clean)
}

func invalidDomainLines(err string) ParsedDomainLineResult {
	return ParsedDomainLineResult{false, "", "", nil, []int{80}, nil, err}
}

func ParseWebsiteDomainLines(rawInput string) ParsedDomainLineResult {
	splitRe := regexp.MustCompile(`[\r\n,\s]+`)
	rawLines := splitRe.Split(strings.TrimSpace(rawInput), -1)
	lines := []string{}
	for _, l := range rawLines {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 {
		return invalidDomainLines("Please enter the domain name")
	}

	seenHosts := map[string]bool{}
	serverNames := []string{}
	portSet := map[int]bool{80: true}
	rawEntries := []string{}

	for _, line := range lines {
		m := domainLineRe.FindStringSubmatch(line)
		if m == nil {
			return invalidDomainLines(fmt.Sprintf("Invalid domain line %q. Enter one domain per line (e.g., www.domain.com or www.domain.com:88).", line))
		}
		host := strings.ToLower(m[1])
		port := 80
		if m[2] != "" {
			p, _ := strconv.Atoi(m[2])
			port = p
		}
		if port < 1 || port > 65535 {
			return invalidDomainLines(fmt.Sprintf("Invalid port on %q. Port must be between 1 and 65535.", line))
		}
		hostCheck := validateDomainOrWildcard(host)
		if !hostCheck.Valid {
			return invalidDomainLines(hostCheck.Error)
		}
		portSet[port] = true
		if !seenHosts[host] {
			seenHosts[host] = true
			serverNames = append(serverNames, host)
		}
		if port == 80 {
			rawEntries = append(rawEntries, host)
		} else {
			rawEntries = append(rawEntries, fmt.Sprintf("%s:%d", host, port))
		}
	}

	primaryDomain := serverNames[0]
	pathSlug := strings.TrimPrefix(primaryDomain, "*.")

	ports := []int{}
	for p := range portSet {
		ports = append(ports, p)
	}
	sort.Ints(ports)

	return ParsedDomainLineResult{true, primaryDomain, pathSlug, serverNames[1:], ports, rawEntries, ""}
}

func SanitizeIdentifierFromDomain(domain string) string {
	clean := strings.ToLower(strings.TrimSpace(domain))
	clean = strings.TrimPrefix(clean, "*.")
	nonAlnum := regexp.MustCompile(`[^a-z0-9]+`)
	trimUnderscore := regexp.MustCompile(`^_+|_+$`)
	clean = trimUnderscore.ReplaceAllString(nonAlnum.ReplaceAllString(clean, "_"), "")
	if len(clean) > 32 {
		clean = clean[:32]
	}
	if clean == "" {
		return "site_db"
	}
	if !regexp.MustCompile(`^[a-z]`).MatchString(clean) {
		return "db_" + clean
	}
	return clean
}

func ValidateIpAddress(ip string) Validity {
	trimmed := strings.TrimSpace(ip)
	if trimmed == "" {
		return Validity{false, "IP address is required."}
	}
	if trimmed == "127.0.0.1" || ipv4Re.MatchString(trimmed) {
		return Validity{true, ""}
	}
	return Validity{false, "Enter a valid IPv4 address (e.g., 192.168.10.24)."}
}

type PortRuleValidationResult struct {
	Valid               bool
	RequiresConfirmation bool
	Warning             string
	Error               string
}

func ValidatePortRule(portInput, action, sourceIp string, allowLockoutRisk bool) PortRuleValidationResult {
	cleaned := strings.TrimSpace(portInput)
	if cleaned == "" {
		return PortRuleValidationResult{false, false, "", "Port or port range is required."}
	}
	rangeRe := regexp.MustCompile(`^(\d{1,5})(?::(\d{1,5}))?$`)
	m := rangeRe.FindStringSubmatch(cleaned)
	if m == nil {
		return PortRuleValidationResult{false, false, "", "Port must be a number (1-65535) or range (e.g., 8000:8080)."}
	}
	startPort, _ := strconv.Atoi(m[1])
	endPort := startPort
	if m[2] != "" {
		endPort, _ = strconv.Atoi(m[2])
	}
	if startPort < 1 || endPort > 65535 || startPort > endPort {
		return PortRuleValidationResult{false, false, "", "Port numbers must be between 1 and 65535."}
	}
	src := strings.TrimSpace(sourceIp)
	if src != "" && src != "0.0.0.0/0" && src != "Anywhere" {
		baseIp := strings.Split(src, "/")[0]
		if !ipv4Re.MatchString(baseIp) {
			return PortRuleValidationResult{false, false, "", `Source IP must be "Anywhere", "0.0.0.0/0", or a valid IPv4/CIDR.`}
		}
	}
	coversSsh := startPort <= 22 && endPort >= 22
	coversPanel := startPort <= 3000 && endPort >= 3000
	if action == "DENY" && (coversSsh || coversPanel) && !allowLockoutRisk {
		warning := "Denying port 3000 risks disconnecting the NEXUS Panel control plane."
		if coversSsh {
			warning = "Denying port 22 (SSH) risks locking out administrator access to this server."
		}
		return PortRuleValidationResult{false, true, warning, "High-risk rule requires explicit confirmation."}
	}
	return PortRuleValidationResult{true, action == "DENY" && (coversSsh || coversPanel), "", ""}
}

var restrictedRoots = []string{"/etc/shadow", "/root/.ssh", "/proc", "/sys", "/dev"}

type FilePathResult struct {
	Valid         bool
	NormalizedPath string
	Error         string
}

func ValidateFilePath(baseRoot, requestedPath string) FilePathResult {
	cleanBase := strings.TrimRight(baseRoot, "/")
	if cleanBase == "" {
		cleanBase = "/"
	}
	raw := strings.TrimSpace(requestedPath)
	if raw == "" {
		raw = cleanBase
	}
	if strings.ContainsRune(raw, '\x00') || strings.Contains(raw, "..") {
		return FilePathResult{false, cleanBase, `Path traversal sequences ("..") are blocked by File Manager security policy.`}
	}
	parts := []string{}
	for _, seg := range strings.Split(raw, "/") {
		if seg != "" {
			parts = append(parts, seg)
		}
	}
	normalized := "/" + strings.Join(parts, "/")
	for _, restricted := range restrictedRoots {
		if normalized == restricted || strings.HasPrefix(normalized, restricted+"/") {
			return FilePathResult{false, cleanBase, fmt.Sprintf("Access to restricted system directory %q is denied.", restricted)}
		}
	}
	if cleanBase != "/" && normalized != cleanBase && !strings.HasPrefix(normalized, cleanBase+"/") {
		return FilePathResult{false, cleanBase, fmt.Sprintf("Path must remain within permitted root %q.", cleanBase)}
	}
	return FilePathResult{true, normalized, ""}
}

func NormalizePosixPath(rawPath string) string {
	parts := []string{}
	for _, seg := range strings.Split(strings.TrimSpace(rawPath), "/") {
		if seg != "" {
			parts = append(parts, seg)
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

func JoinPosixPath(dirPath, name string) string {
	cleanDir := NormalizePosixPath(dirPath)
	cleanName := strings.Trim(name, "/")
	if cleanName == "" {
		return cleanDir
	}
	if cleanDir == "/" {
		return "/" + cleanName
	}
	return cleanDir + "/" + cleanName
}

type VhostOptions struct {
	Domain       string
	Aliases      []string
	Ports        []int
	DocumentRoot string
	Language     string
	PhpVersion   string
	SSLEnabled   bool
	ForceHTTPS   *bool
	EnableLogs   *bool
	SitePreset   string
	ProxyTarget  string
}

func boolPtr(v bool) *bool { return &v }

func GenerateNginxVhostConfig(o VhostOptions) string {
	names := append([]string{o.Domain}, o.Aliases...)
	filtered := []string{}
	for _, n := range names {
		if n != "" {
			filtered = append(filtered, n)
		}
	}
	serverNames := strings.Join(filtered, " ")
	certSlug := strings.TrimPrefix(o.Domain, "*.")
	ports := o.Ports
	if len(ports) == 0 {
		ports = []int{80}
	}
	httpListens := []string{}
	for _, p := range ports {
		httpListens = append(httpListens, fmt.Sprintf("    listen %d;", p))
	}
	httpListenBlock := strings.Join(httpListens, "\n")

	lang := o.Language
	if lang == "" {
		if strings.HasPrefix(o.PhpVersion, "None") {
			lang = "nodejs"
		} else {
			lang = "php"
		}
	}
	forceHTTPS := true
	if o.ForceHTTPS != nil {
		forceHTTPS = *o.ForceHTTPS
	}
	enableLogs := true
	if o.EnableLogs != nil {
		enableLogs = *o.EnableLogs
	}
	isStatic := lang == "php" && strings.HasPrefix(o.PhpVersion, "Static")
	isProxy := lang == "nodejs" || lang == "go" || strings.HasPrefix(o.PhpVersion, "None") || o.SitePreset == "Reverse Proxy"
	defaultUpstream := "http://127.0.0.1:3001"
	if lang == "go" {
		defaultUpstream = "http://127.0.0.1:8080"
	}
	proxyTarget := o.ProxyTarget
	if proxyTarget == "" {
		proxyTarget = defaultUpstream
	}
	proxyTarget = strings.TrimRight(proxyTarget, "/")
	phpSocket := fmt.Sprintf("/run/php/php%s-fpm.sock", o.PhpVersion)

	var logsBlock string
	if !enableLogs {
		logsBlock = "    access_log off;\n    error_log /dev/null crit;"
	} else {
		logsBlock = fmt.Sprintf("    access_log /var/log/nginx/%s.access.log;\n    error_log /var/log/nginx/%s.error.log warn;", certSlug, certSlug)
	}

	tryFilesLine := "try_files $uri $uri/ /index.php?$query_string;"
	if o.SitePreset == "SPA (React / Vue)" || isStatic {
		tryFilesLine = "try_files $uri $uri/ /index.html;"
	}

	var locationBlock string
	if isProxy {
		locationBlock = fmt.Sprintf(`    location / {
        proxy_pass %s;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }`, proxyTarget)
	} else if isStatic {
		locationBlock = fmt.Sprintf("    location / {\n        %s\n    }", tryFilesLine)
	} else {
		locationBlock = fmt.Sprintf(`    location / {
        %s
    }

    location ~ \.php$ {
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:%s;
    }

    location ~ /\.ht {
        deny all;
    }`, tryFilesLine, phpSocket)
	}

	if o.SSLEnabled {
		// Note: the upstream generator escapes \\. and /\\ in TS source; Go raw strings
		// reproduce the same emitted text via the strings above.
		var redirectServer string
		if forceHTTPS {
			redirectServer = fmt.Sprintf("server {\n%s\n    server_name %s;\n    return 301 https://$host$request_uri;\n}\n\n", httpListenBlock, serverNames)
		}
		extraHTTPListen := ""
		if !forceHTTPS {
			extraHTTPListen = httpListenBlock + "\n"
		}
		return fmt.Sprintf(`%sserver {
%s    listen 443 ssl http2;
    server_name %s;

    root %s;
    index index.php index.html index.htm;

    ssl_certificate /etc/letsencrypt/live/%s/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/%s/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

%s

%s
}`, redirectServer, extraHTTPListen, serverNames, o.DocumentRoot, certSlug, certSlug, logsBlock, locationBlock)
	}

	return fmt.Sprintf(`server {
%s
    server_name %s;

    root %s;
    index index.php index.html index.htm;

%s

%s
}`, httpListenBlock, serverNames, o.DocumentRoot, logsBlock, locationBlock)
}

type NginxSyntaxResult struct {
	Valid  bool
	Errors []string
}

func ValidateNginxConfigSyntax(config string) NginxSyntaxResult {
	errors := []string{}
	trimmed := strings.TrimSpace(config)
	if trimmed == "" {
		return NginxSyntaxResult{false, []string{"Configuration cannot be empty."}}
	}
	depth := 0
	for _, ch := range trimmed {
		if ch == '{' {
			depth++
		}
		if ch == '}' {
			depth--
		}
		if depth < 0 {
			errors = append(errors, `Unexpected closing brace "}" without matching opening "{".`)
			break
		}
	}
	if depth > 0 {
		errors = append(errors, fmt.Sprintf("Unclosed configuration block: missing %d closing \"}\" brace(s).", depth))
	}
	if !strings.Contains(trimmed, "server_name") && !strings.Contains(trimmed, "worker_processes") {
		errors = append(errors, "Expected at least one server_name or worker_processes directive.")
	}
	for idx, rawLine := range strings.Split(trimmed, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasSuffix(line, "{") || strings.HasSuffix(line, "}") || strings.HasSuffix(line, ";") {
			continue
		}
		snippet := line
		if len(snippet) > 48 {
			snippet = snippet[:48]
		}
		errors = append(errors, fmt.Sprintf("Line %d: directive must end with \";\" or \"{\": %q", idx+1, snippet))
	}
	return NginxSyntaxResult{len(errors) == 0, errors}
}

type CronResult struct {
	Valid       bool
	Description string
	Error       string
}

func ParseCronExpression(expr string) CronResult {
	trimmed := regexp.MustCompile(`\s+`).ReplaceAllString(strings.TrimSpace(expr), " ")
	parts := strings.Split(trimmed, " ")
	if len(parts) != 5 {
		return CronResult{false, "", "Cron expression must have exactly 5 fields: minute hour day month weekday."}
	}
	for _, part := range parts {
		if !cronFieldRe.MatchString(part) {
			return CronResult{false, "", fmt.Sprintf("Invalid cron token %q.", part)}
		}
	}
	switch trimmed {
	case "* * * * *":
		return CronResult{true, "Every minute", ""}
	case "0 * * * *":
		return CronResult{true, "Every hour at minute 0", ""}
	case "0 0 * * *":
		return CronResult{true, "Daily at 00:00 UTC", ""}
	case "0 0 * * 0":
		return CronResult{true, "Weekly on Sunday at 00:00 UTC", ""}
	case "0 0 1 * *":
		return CronResult{true, "Monthly on day 1 at 00:00 UTC", ""}
	}
	allDigits := regexp.MustCompile(`^\d+$`)
	if strings.HasPrefix(parts[0], "*/") && parts[1] == "*" && parts[2] == "*" && parts[3] == "*" && parts[4] == "*" {
		return CronResult{true, fmt.Sprintf("Every %s minutes", parts[0][2:]), ""}
	}
	if allDigits.MatchString(parts[0]) && allDigits.MatchString(parts[1]) && parts[2] == "*" && parts[3] == "*" && parts[4] == "*" {
		return CronResult{true, fmt.Sprintf("Daily at %s:%s UTC", pad2(parts[1]), pad2(parts[0])), ""}
	}
	return CronResult{true, fmt.Sprintf("Custom schedule (%s)", trimmed), ""}
}

func pad2(s string) string {
	for len(s) < 2 {
		s = "0" + s
	}
	return s
}
