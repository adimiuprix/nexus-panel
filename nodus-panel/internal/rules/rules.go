package rules

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	domainLabelRegex = regexp.MustCompile(`^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$`)
	ipv4Regex        = regexp.MustCompile(`^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$`)
	domainLineRegex  = regexp.MustCompile(`^([^:\s]+)(?::(\d{1,5}))?$`)
	portRangeRegex   = regexp.MustCompile(`^(\d{1,5})(?::(\d{1,5}))?$`)
	cronFieldRegex   = regexp.MustCompile(`^(\*|\d{1,2}|\*/\d{1,2}|\d{1,2}-\d{1,2}|\d{1,2}(,\d{1,2})+)$`)
	spaceSplitRegex  = regexp.MustCompile(`\s+`)
	lineSplitRegex   = regexp.MustCompile(`[\r\n,\s]+`)
	aliasSplitRegex  = regexp.MustCompile(`[\s,]+`)
	identCleanRegex  = regexp.MustCompile(`[^a-z0-9]+`)
	trimUnderscores  = regexp.MustCompile(`^_+|_+$`)
	startsLetterRe   = regexp.MustCompile(`^[a-z]`)
	digitsOnlyRe     = regexp.MustCompile(`^\d+$`)
)

var restrictedRoots = []string{"/etc/shadow", "/root/.ssh", "/proc", "/sys", "/dev"}

func ValidateDomainName(domain string) (bool, string) {
	trimmed := strings.ToLower(strings.TrimSpace(domain))
	if trimmed == "" {
		return false, "Domain name is required."
	}
	if len(trimmed) > 253 || !domainLabelRegex.MatchString(trimmed) {
		return false, "Enter a valid domain name (e.g., app.example.com)."
	}
	return true, ""
}

func ValidateDomainOrWildcard(host string) (bool, string) {
	clean := strings.ToLower(strings.TrimSpace(host))
	if clean == "" {
		return false, "Please enter the domain name"
	}
	if strings.HasPrefix(clean, "*.") {
		base := clean[2:]
		if base == "" || len(base) > 253 || !domainLabelRegex.MatchString(base) {
			return false, fmt.Sprintf("Invalid wildcard domain %q. Use format *.domain.com", host)
		}
		return true, ""
	}
	return ValidateDomainName(clean)
}

func ParseWebsiteAliases(rawAliases, primaryDomain string) (bool, []string, string) {
	trimmed := strings.TrimSpace(rawAliases)
	if trimmed == "" {
		return true, []string{}, ""
	}
	cleanPrimary := strings.ToLower(strings.TrimSpace(primaryDomain))
	tokens := aliasSplitRegex.Split(trimmed, -1)
	seen := make(map[string]struct{})
	aliases := make([]string, 0)

	for _, tok := range tokens {
		tok = strings.Trim(strings.ToLower(strings.TrimSpace(tok)), ".")
		if tok == "" {
			continue
		}
		candidate := tok
		if !strings.Contains(tok, ".") && cleanPrimary != "" {
			candidate = tok + "." + cleanPrimary
		}
		if ok, _ := ValidateDomainName(candidate); !ok {
			return false, []string{}, fmt.Sprintf(`Invalid subdomain/alias "%s". Leave empty or enter a subdomain (e.g., www) or full domain.`, tok)
		}
		if candidate != cleanPrimary {
			if _, exists := seen[candidate]; !exists {
				seen[candidate] = struct{}{}
				aliases = append(aliases, candidate)
			}
		}
	}
	return true, aliases, ""
}

type ParsedDomainLineResult struct {
	Valid         bool
	PrimaryDomain string
	PathSlug      string
	Aliases       []string
	Ports         []int
	RawEntries    []string
	Error         string
}

func ParseWebsiteDomainLines(rawInput string) ParsedDomainLineResult {
	parts := lineSplitRegex.Split(rawInput, -1)
	var lines []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			lines = append(lines, p)
		}
	}
	if len(lines) == 0 {
		return ParsedDomainLineResult{Valid: false, Ports: []int{80}, Error: "Please enter the domain name"}
	}

	seenHosts := make(map[string]struct{})
	var serverNames []string
	portSet := map[int]struct{}{80: {}}
	var rawEntries []string

	for _, line := range lines {
		m := domainLineRegex.FindStringSubmatch(line)
		if len(m) == 0 {
			return ParsedDomainLineResult{
				Valid: false,
				Ports: []int{80},
				Error: fmt.Sprintf(`Invalid domain line "%s". Enter one domain per line (e.g., www.domain.com or www.domain.com:88).`, line),
			}
		}
		host := strings.ToLower(m[1])
		port := 80
		if m[2] != "" {
			p, err := strconv.Atoi(m[2])
			if err != nil || p < 1 || p > 65535 {
				return ParsedDomainLineResult{
					Valid: false,
					Ports: []int{80},
					Error: fmt.Sprintf(`Invalid port on "%s". Port must be between 1 and 65535.`, line),
				}
			}
			port = p
		}
		if ok, errMsg := ValidateDomainOrWildcard(host); !ok {
			return ParsedDomainLineResult{Valid: false, Ports: []int{80}, Error: errMsg}
		}
		portSet[port] = struct{}{}
		if _, exists := seenHosts[host]; !exists {
			seenHosts[host] = struct{}{}
			serverNames = append(serverNames, host)
		}
		if port == 80 {
			rawEntries = append(rawEntries, host)
		} else {
			rawEntries = append(rawEntries, fmt.Sprintf("%s:%d", host, port))
		}
	}

	ports := make([]int, 0, len(portSet))
	for p := range portSet {
		ports = append(ports, p)
	}
	sort.Ints(ports)

	primary := serverNames[0]
	pathSlug := strings.TrimPrefix(primary, "*.")
	aliases := []string{}
	if len(serverNames) > 1 {
		aliases = append(aliases, serverNames[1:]...)
	}

	return ParsedDomainLineResult{
		Valid:         true,
		PrimaryDomain: primary,
		PathSlug:      pathSlug,
		Aliases:       aliases,
		Ports:         ports,
		RawEntries:    rawEntries,
	}
}

func SanitizeIdentifierFromDomain(domain string) string {
	clean := strings.ToLower(strings.TrimSpace(domain))
	clean = strings.TrimPrefix(clean, "*.")
	clean = identCleanRegex.ReplaceAllString(clean, "_")
	clean = trimUnderscores.ReplaceAllString(clean, "")
	if len(clean) > 32 {
		clean = clean[:32]
	}
	if clean == "" {
		return "site_db"
	}
	if startsLetterRe.MatchString(clean) {
		return clean
	}
	return "db_" + clean
}

type PortRuleValidationResult struct {
	Valid                bool
	RequiresConfirmation bool
	Warning              string
	Error                string
}

func ValidatePortRule(portInput, action, sourceIP string, allowLockoutRisk bool) PortRuleValidationResult {
	cleaned := strings.TrimSpace(portInput)
	if cleaned == "" {
		return PortRuleValidationResult{Valid: false, Error: "Port or port range is required."}
	}
	m := portRangeRegex.FindStringSubmatch(cleaned)
	if len(m) == 0 {
		return PortRuleValidationResult{Valid: false, Error: "Port must be a number (1-65535) or range (e.g., 8000:8080)."}
	}
	startPort, _ := strconv.Atoi(m[1])
	endPort := startPort
	if m[2] != "" {
		endPort, _ = strconv.Atoi(m[2])
	}
	if startPort < 1 || endPort > 65535 || startPort > endPort {
		return PortRuleValidationResult{Valid: false, Error: "Port numbers must be between 1 and 65535."}
	}

	src := strings.TrimSpace(sourceIP)
	if src != "" && src != "0.0.0.0/0" && src != "Anywhere" {
		baseIP := strings.Split(src, "/")[0]
		if !ipv4Regex.MatchString(baseIP) {
			return PortRuleValidationResult{Valid: false, Error: `Source IP must be "Anywhere", "0.0.0.0/0", or a valid IPv4/CIDR.`}
		}
	}

	coversSSH := startPort <= 22 && endPort >= 22
	coversPanel := startPort <= 3000 && endPort >= 3000
	if action == "DENY" && (coversSSH || coversPanel) && !allowLockoutRisk {
		warn := "Denying port 3000 risks disconnecting the NEXUS Panel control plane."
		if coversSSH {
			warn = "Denying port 22 (SSH) risks locking out administrator access to this server."
		}
		return PortRuleValidationResult{
			Valid:                false,
			RequiresConfirmation: true,
			Warning:              warn,
			Error:                "High-risk rule requires explicit confirmation.",
		}
	}
	return PortRuleValidationResult{
		Valid:                true,
		RequiresConfirmation: action == "DENY" && (coversSSH || coversPanel),
	}
}

func NormalizePosixPath(rawPath string) string {
	parts := strings.Split(strings.TrimSpace(rawPath), "/")
	clean := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			clean = append(clean, p)
		}
	}
	if len(clean) == 0 {
		return "/"
	}
	return "/" + strings.Join(clean, "/")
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

func ValidateFilePath(baseRoot, requestedPath string) (valid bool, normalizedPath string, errMsg string) {
	cleanBase := strings.TrimRight(baseRoot, "/")
	if cleanBase == "" {
		cleanBase = "/"
	}
	raw := strings.TrimSpace(requestedPath)
	if raw == "" {
		raw = cleanBase
	}
	if strings.ContainsRune(raw, 0) || strings.Contains(raw, "..") {
		return false, cleanBase, `Path traversal sequences ("..") are blocked by File Manager security policy.`
	}

	normalized := NormalizePosixPath(raw)
	for _, restricted := range restrictedRoots {
		if normalized == restricted || strings.HasPrefix(normalized, restricted+"/") {
			return false, cleanBase, fmt.Sprintf(`Access to restricted system directory "%s" is denied.`, restricted)
		}
	}

	if cleanBase != "/" && normalized != cleanBase && !strings.HasPrefix(normalized, cleanBase+"/") {
		return false, cleanBase, fmt.Sprintf(`Path must remain within permitted root "%s".`, cleanBase)
	}

	return true, normalized, ""
}

type NginxVhostOptions struct {
	Domain        string
	Aliases       []string
	Ports         []int
	DocumentRoot  string
	Language      string
	PhpVersion    string
	SslEnabled    bool
	SslCertPath   string
	SslKeyPath    string
	PhpSocketPath string
	ForceHttps    bool
	EnableLogs    bool
	SitePreset    string
	ProxyTarget   string
}

func GenerateNginxVhostConfig(opts NginxVhostOptions) string {
	var names []string
	if opts.Domain != "" {
		names = append(names, opts.Domain)
	}
	for _, a := range opts.Aliases {
		if a != "" {
			names = append(names, a)
		}
	}
	serverNames := strings.Join(names, " ")
	certSlug := strings.TrimPrefix(opts.Domain, "*.")
	docRoot := opts.DocumentRoot
	if docRoot == "" {
		docRoot = "/www/wwwroot/" + certSlug
	}
	cleanRoot := NormalizePosixPath(docRoot)

	ports := opts.Ports
	if len(ports) == 0 {
		ports = []int{80}
	}
	var listenLines []string
	for _, p := range ports {
		listenLines = append(listenLines, fmt.Sprintf("    listen %d;\n    listen [::]:%d;", p, p))
	}
	httpListens := strings.Join(listenLines, "\n")

	lang := opts.Language
	if lang == "" {
		if strings.HasPrefix(opts.PhpVersion, "None") {
			lang = "nodejs"
		} else {
			lang = "php"
		}
	}
	isStatic := lang == "php" && strings.HasPrefix(opts.PhpVersion, "Static")
	isProxy := lang == "nodejs" || lang == "go" || strings.HasPrefix(opts.PhpVersion, "None") || opts.SitePreset == "Reverse Proxy"

	defaultUpstream := "http://127.0.0.1:3001"
	if lang == "go" {
		defaultUpstream = "http://127.0.0.1:8080"
	}
	proxyTarget := strings.TrimRight(opts.ProxyTarget, "/")
	if proxyTarget == "" {
		proxyTarget = defaultUpstream
	}
	phpSocket := opts.PhpSocketPath
	if phpSocket == "" {
		phpSocket = fmt.Sprintf("/run/php/php%s-fpm.sock", opts.PhpVersion)
	}
	sslCertPath := opts.SslCertPath
	if sslCertPath == "" {
		sslCertPath = fmt.Sprintf("/etc/nginx/ssl/%s/fullchain.pem", certSlug)
	}
	sslKeyPath := opts.SslKeyPath
	if sslKeyPath == "" {
		sslKeyPath = fmt.Sprintf("/etc/nginx/ssl/%s/privkey.key", certSlug)
	}

	indexLine := "    index index.html index.htm;"
	if lang == "php" && !isStatic && !isProxy {
		indexLine = "    index index.php index.html index.htm;"
	}

	logsBlock := fmt.Sprintf("    access_log /var/log/nginx/%s-access.log;\n    error_log /var/log/nginx/%s-error.log;", certSlug, certSlug)
	if !opts.EnableLogs {
		logsBlock = "    access_log off;\n    error_log /dev/null crit;"
	}

	securityHeaders := "    add_header X-Frame-Options \"SAMEORIGIN\";\n    add_header X-Content-Type-Options \"nosniff\";\n    add_header Referrer-Policy \"strict-origin-when-cross-origin\";"
	if opts.SslEnabled {
		securityHeaders += "\n    add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;"
	}

	tryFilesLine := "try_files $uri $uri/ /index.php?$query_string;"
	if opts.SitePreset == "SPA (React / Vue)" || isStatic {
		tryFilesLine = "try_files $uri $uri/ /index.html;"
	}

	var locationBlock string
	if isProxy {
		locationBlock = fmt.Sprintf(`    client_max_body_size 100m;

    location / {
        proxy_pass %s;
        proxy_http_version 1.1;

        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Port $server_port;

        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";

        proxy_connect_timeout 60s;
        proxy_send_timeout 300s;
        proxy_read_timeout 300s;
        proxy_buffering off;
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

	if opts.SslEnabled {
		redirectServer := ""
		extraHTTP := ""
		if opts.ForceHttps {
			redirectServer = fmt.Sprintf("server {\n%s\n    server_name %s;\n    return 301 https://$host$request_uri;\n}\n\n", httpListens, serverNames)
		} else {
			extraHTTP = httpListens + "\n"
		}
		return fmt.Sprintf(`%sserver {
%s    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name %s;

    root %s;
%s

    ssl_certificate %s;
    ssl_certificate_key %s;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;
    ssl_prefer_server_ciphers off;

%s

%s

%s
}`, redirectServer, extraHTTP, serverNames, cleanRoot, indexLine, sslCertPath, sslKeyPath, securityHeaders, logsBlock, locationBlock)
	}

	return fmt.Sprintf(`server {
%s
    server_name %s;

    root %s;
%s

%s

%s

%s
}`, httpListens, serverNames, cleanRoot, indexLine, securityHeaders, logsBlock, locationBlock)
}

func ValidateNginxConfigSyntax(cfg string) (bool, []string) {
	var errors []string
	trimmed := strings.TrimSpace(cfg)
	if trimmed == "" {
		return false, []string{"Configuration cannot be empty."}
	}
	depth := 0
	for _, ch := range trimmed {
		if ch == '{' {
			depth++
		} else if ch == '}' {
			depth--
			if depth < 0 {
				errors = append(errors, `Unexpected closing brace "}" without matching opening "{".`)
				break
			}
		}
	}
	if depth > 0 {
		errors = append(errors, fmt.Sprintf(`Unclosed configuration block: missing %d closing "}" brace(s).`, depth))
	}
	if !strings.Contains(trimmed, "server_name") && !strings.Contains(trimmed, "worker_processes") {
		errors = append(errors, "Expected at least one server_name or worker_processes directive.")
	}
	lines := strings.Split(trimmed, "\n")
	for idx, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasSuffix(line, "{") || strings.HasSuffix(line, "}") || strings.HasSuffix(line, ";") {
			continue
		}
		preview := line
		if len(preview) > 48 {
			preview = preview[:48]
		}
		errors = append(errors, fmt.Sprintf(`Line %d: directive must end with ";" or "{": "%s"`, idx+1, preview))
	}
	return len(errors) == 0, errors
}

func ParseCronExpression(expr string) (valid bool, description string, errMsg string) {
	trimmed := strings.Join(spaceSplitRegex.Split(strings.TrimSpace(expr), -1), " ")
	parts := strings.Split(trimmed, " ")
	if len(parts) != 5 {
		return false, "", "Cron expression must have exactly 5 fields: minute hour day month weekday."
	}
	for _, part := range parts {
		if !cronFieldRegex.MatchString(part) {
			return false, "", fmt.Sprintf(`Invalid cron token "%s".`, part)
		}
	}

	switch trimmed {
	case "* * * * *":
		return true, "Every minute", ""
	case "0 * * * *":
		return true, "Every hour at minute 0", ""
	case "0 0 * * *":
		return true, "Daily at 00:00 UTC", ""
	case "0 0 * * 0":
		return true, "Weekly on Sunday at 00:00 UTC", ""
	case "0 0 1 * *":
		return true, "Monthly on day 1 at 00:00 UTC", ""
	}

	if strings.HasPrefix(parts[0], "*/") && parts[1] == "*" && parts[2] == "*" && parts[3] == "*" && parts[4] == "*" {
		return true, fmt.Sprintf("Every %s minutes", parts[0][2:]), ""
	}
	if digitsOnlyRe.MatchString(parts[0]) && digitsOnlyRe.MatchString(parts[1]) && parts[2] == "*" && parts[3] == "*" && parts[4] == "*" {
		m, _ := strconv.Atoi(parts[0])
		h, _ := strconv.Atoi(parts[1])
		return true, fmt.Sprintf("Daily at %02d:%02d UTC", h, m), ""
	}

	return true, fmt.Sprintf("Custom schedule (%s)", trimmed), ""
}
