package services

// Port of server/services/WebsiteService.ts

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"nexus-panel/backend/nexusrules"
	"nexus-panel/backend/server"
	"nexus-panel/backend/types"
)

type WebsiteService struct{ BaseService }

type CreateWebsitePayload struct {
	ServerID      string `json:"serverId"`
	DomainInput   *string `json:"domainInput"`
	Domain        *string `json:"domain"`
	Aliases       *string `json:"aliases"`
	DocumentRoot  string  `json:"documentRoot"`
	Description   string  `json:"description"`
	WebServer     string  `json:"webServer"`
	Language      *string `json:"language"`
	RuntimeVersion *string `json:"runtimeVersion"`
	AppPort       *int    `json:"appPort"`
	StartCommand  *string `json:"startCommand"`
	PhpVersion    string  `json:"phpVersion"`
	SitePreset    string  `json:"sitePreset"`
	ProxyTarget   *string `json:"proxyTarget"`
	SSLEnabled    bool    `json:"sslEnabled"`
	ForceHTTPS    bool    `json:"forceHttps"`
	EnableLogs    bool    `json:"enableLogs"`
	FTP          struct {
		Create   bool    `json:"create"`
		Username *string `json:"username"`
		Password *string `json:"password"`
	} `json:"ftp"`
	Database struct {
		Engine    string  `json:"engine"`
		Name      *string `json:"name"`
		Username  *string `json:"username"`
		Password  *string `json:"password"`
		Charset   *string `json:"charset"`
	} `json:"database"`
}

type UpdateWebsitePatch struct {
	VhostConfig   *string `json:"vhostConfig"`
	Language      *string `json:"language"`
	RuntimeVersion *string `json:"runtimeVersion"`
	AppPort       *int    `json:"appPort"`
	StartCommand  *string `json:"startCommand"`
	PhpVersion    *string `json:"phpVersion"`
	Status        *string `json:"status"`
	Redirect      *struct {
		SourcePath string `json:"sourcePath"`
		TargetUrl  string `json:"targetUrl"`
		StatusCode int    `json:"statusCode"`
	} `json:"redirect"`
}

var proxyUrlRe = regexp.MustCompile(`^https?://.+`)

func (s *WebsiteService) CreateWebsite(actor types.UserAccount, payload CreateWebsitePayload, ipAddress string) map[string]any {
	var cleanDomain string
	var cleanAliases []string
	var ports = []int{80}
	var pathSlug string

	if payload.DomainInput != nil && *payload.DomainInput != "" {
		parsed := nexusrules.ParseWebsiteDomainLines(*payload.DomainInput)
		if !parsed.Valid {
			return map[string]any{"error": parsed.Error}
		}
		cleanDomain = parsed.PrimaryDomain
		cleanAliases = parsed.Aliases
		ports = parsed.Ports
		pathSlug = parsed.PathSlug
	} else {
		domain := ""
		if payload.Domain != nil {
			domain = *payload.Domain
		}
		domainCheck := nexusrules.ValidateDomainName(domain)
		if !domainCheck.Valid {
			return map[string]any{"error": domainCheck.Error}
		}
		cleanDomain = strings.ToLower(strings.TrimSpace(domain))
		aliases := ""
		if payload.Aliases != nil {
			aliases = *payload.Aliases
		}
		aliasCheck := nexusrules.ParseWebsiteAliases(aliases, cleanDomain)
		if !aliasCheck.Valid {
			return map[string]any{"error": aliasCheck.Error}
		}
		cleanAliases = aliasCheck.Aliases
		pathSlug = strings.TrimPrefix(cleanDomain, "*.")
	}

	rawRoot := strings.TrimSpace(payload.DocumentRoot)
	candidateRoot := rawRoot
	if candidateRoot == "" || candidateRoot == "/www/wwwroot" {
		candidateRoot = "/www/wwwroot/" + pathSlug
	} else {
		candidateRoot = strings.TrimRight(candidateRoot, "/")
	}
	rootCheck := nexusrules.ValidateFilePath("/", candidateRoot)
	if !rootCheck.Valid {
		return map[string]any{"error": rootCheck.Error}
	}
	root := rootCheck.NormalizedPath

	engine := payload.WebServer
	if engine == "" {
		engine = "Nginx"
	}

	lang := "php"
	if payload.Language != nil && (*payload.Language == "php" || *payload.Language == "nodejs" || *payload.Language == "go") {
		lang = *payload.Language
	} else if strings.Contains(strings.ToLower(payload.PhpVersion), "go") {
		lang = "go"
	} else if strings.HasPrefix(payload.PhpVersion, "None") {
		lang = "nodejs"
	}

	runtimeVersion := ""
	php := ""
	preset := payload.SitePreset
	var appPort *int
	var startCommand *string
	cleanProxyTarget := ""

	if lang == "nodejs" || lang == "go" {
		defaultVer := "22 LTS"
		defaultPort := 3001
		defaultCmd := "npm start"
		defaultPreset := "Express / Fastify"
		if lang == "go" {
			defaultVer = "1.24"
			defaultPort = 8080
			defaultCmd = "./main"
			defaultPreset = "Go Gin / Fiber"
		}
		runtimeVersion = defaultVer
		if payload.RuntimeVersion != nil && strings.TrimSpace(*payload.RuntimeVersion) != "" {
			runtimeVersion = strings.TrimSpace(*payload.RuntimeVersion)
		}
		if lang == "nodejs" {
			php = "None (Node.js Proxy)"
		} else {
			php = "None (Go Proxy)"
		}
		if preset == "" {
			preset = defaultPreset
		}
		rawPort := defaultPort
		if payload.AppPort != nil {
			rawPort = *payload.AppPort
		}
		if rawPort < 1 || rawPort > 65535 {
			return map[string]any{"error": "Application listen port must be an integer between 1 and 65535."}
		}
		appPort = &rawPort
		cmd := defaultCmd
		if payload.StartCommand != nil && strings.TrimSpace(*payload.StartCommand) != "" {
			cmd = strings.TrimSpace(*payload.StartCommand)
		}
		startCommand = &cmd
		cleanProxyTarget = fmt.Sprintf("http://127.0.0.1:%d", rawPort)
		if payload.ProxyTarget != nil && *payload.ProxyTarget != "" {
			cleanProxyTarget = strings.TrimSpace(*payload.ProxyTarget)
		}
		if !proxyUrlRe.MatchString(cleanProxyTarget) {
			return map[string]any{"error": "Upstream proxy URL must start with http:// or https://."}
		}
	} else {
		runtimeVersion = payload.PhpVersion
		if payload.RuntimeVersion != nil && *payload.RuntimeVersion != "" {
			runtimeVersion = *payload.RuntimeVersion
		}
		if runtimeVersion == "" {
			runtimeVersion = "8.4"
		}
		php = runtimeVersion
		if preset == "" {
			preset = "Standard Web"
		}
		if preset == "Reverse Proxy" {
			cleanProxyTarget = "http://127.0.0.1:3001"
			if payload.ProxyTarget != nil && *payload.ProxyTarget != "" {
				cleanProxyTarget = strings.TrimSpace(*payload.ProxyTarget)
			}
			if !proxyUrlRe.MatchString(cleanProxyTarget) {
				return map[string]any{"error": "Upstream proxy URL must start with http:// or https://."}
			}
		}
	}

	ssl := payload.SSLEnabled
	resolvedServerId := s.ResolveServerId(payload.ServerID)
	srvRow, _ := server.GetMap("SELECT * FROM servers WHERE id = ?", resolvedServerId)
	srv := server.MapServerRow(srvRow)

	var createdDbName *string
	dbInstanceToCreate := false
	var dbEngine, dbName, dbUser, dbPassword, dbCharset string
	if payload.Database.Engine != "" && payload.Database.Engine != "Not create" {
		dbEngine = payload.Database.Engine
		dbName = nexusrules.SanitizeIdentifierFromDomain(pathSlug)
		if payload.Database.Name != nil && strings.TrimSpace(*payload.Database.Name) != "" {
			dbName = strings.TrimSpace(*payload.Database.Name)
		}
		dbUser = dbName
		if payload.Database.Username != nil && strings.TrimSpace(*payload.Database.Username) != "" {
			dbUser = strings.TrimSpace(*payload.Database.Username)
		}
		dbPassword = ""
		if payload.Database.Password != nil {
			dbPassword = *payload.Database.Password
		}
		if !regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{1,48}$`).MatchString(dbName) {
			return map[string]any{"error": "Database name must start with a letter and use letters, numbers, or underscores only."}
		}
		if len(dbPassword) < 8 {
			return map[string]any{"error": "Database password must be at least 8 characters."}
		}
		dbCharset = "utf8mb4"
		if payload.Database.Charset != nil && *payload.Database.Charset != "" {
			dbCharset = *payload.Database.Charset
		} else if dbEngine == "PostgreSQL" {
			dbCharset = "UTF8"
		}
		dbInstanceToCreate = true
		combined := fmt.Sprintf("%s: %s", dbEngine, dbName)
		createdDbName = &combined
	}

	var createdFtp *types.FtpAccount
	if payload.FTP.Create {
		ftpUser := nexusrules.SanitizeIdentifierFromDomain(pathSlug)
		if payload.FTP.Username != nil && strings.TrimSpace(*payload.FTP.Username) != "" {
			ftpUser = strings.TrimSpace(*payload.FTP.Username)
		}
		ftpPass := ""
		if payload.FTP.Password != nil {
			ftpPass = *payload.FTP.Password
		}
		if !regexp.MustCompile(`^[a-zA-Z0-9_.-]{3,32}$`).MatchString(ftpUser) {
			return map[string]any{"error": "FTP username must be 3-32 characters (letters, numbers, underscore, dot, hyphen)."}
		}
		if len(ftpPass) < 6 {
			return map[string]any{"error": "FTP password must be at least 6 characters."}
		}
		createdFtp = &types.FtpAccount{Username: ftpUser, Path: root}
	}

	var proxyTargetPtr *string
	if cleanProxyTarget != "" {
		proxyTargetPtr = &cleanProxyTarget
	}
	var sitePresetPtr *string
	if preset != "" {
		sitePresetPtr = &preset
	}
	sslExpiry := 90
	var sslExpiryPtr *int
	if ssl {
		sslExpiryPtr = &sslExpiry
	}
	var descriptionPtr *string
	if strings.TrimSpace(payload.Description) != "" {
		d := strings.TrimSpace(payload.Description)
		descriptionPtr = &d
	}

	forceHTTPS := payload.ForceHTTPS
	enableLogs := payload.EnableLogs
	site := types.Website{
		ID:              "0",
		ServerID:        srv.ID,
		Domain:          cleanDomain,
		Aliases:         cleanAliases,
		Ports:           ports,
		DocumentRoot:    root,
		Description:     descriptionPtr,
		WebServer:       engine,
		Language:         lang,
		RuntimeVersion:  runtimeVersion,
		AppPort:         appPort,
		StartCommand:    startCommand,
		PhpVersion:      php,
		SitePreset:      sitePresetPtr,
		ProxyTarget:    proxyTargetPtr,
		SSLEnabled:      ssl,
		SSLExpiryDays:   sslExpiryPtr,
		FTPAccount:     createdFtp,
		DatabaseName:   createdDbName,
		Status:         "active",
		RequestsPerMin:  0,
		BandwidthMbToday: 0,
		VhostConfig: nexusrules.GenerateNginxVhostConfig(nexusrules.VhostOptions{
			Domain:       cleanDomain,
			Aliases:      cleanAliases,
			Ports:        ports,
			DocumentRoot: root,
			Language:     lang,
			PhpVersion:   php,
			SSLEnabled:   ssl,
			ForceHTTPS:   &forceHTTPS,
			EnableLogs:   &enableLogs,
			SitePreset:   preset,
			ProxyTarget:  cleanProxyTarget,
		}),
		Redirects:   []types.WebsiteRedirect{},
		AccessLogs:  []string{fmt.Sprintf("127.0.0.1 - - [%s] \"GET / HTTP/2.0\" 200 1024 \"-\" \"NEXUS-HealthCheck/1.6\"", time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"))},
		ErrorLogs:   []string{},
		CreatedAt:   time.Now().UTC().Format("2006-01-02"),
	}

	tx, err := server.DB.Begin()
	if err != nil {
		return map[string]any{"error": "Transaction failed."}
	}
	defer func() { _ = tx.Rollback() }()

	if dbInstanceToCreate {
		version := "8.0.40"
		port := 3306
		if dbEngine == "PostgreSQL" {
			version = "16.4"
			port = 5432
		} else if dbEngine == "MariaDB" {
			version = "11.4.3"
		}
		if _, err := tx.Exec(`
			INSERT INTO databases (server_id, name, engine, version, size_mb, tables_count, charset, port, host, status, last_backup_at)
			VALUES (?, ?, ?, ?, 12, 0, ?, ?, ?, 'running', NULL)
		`, resolvedServerId, dbName, dbEngine, version, dbCharset, port, srv.IPAddress); err != nil {
			return map[string]any{"error": "Failed to provision database."}
		}
		if _, err := tx.Exec(`
			INSERT INTO database_users (server_id, username, engine, host_scope, password_hash, privileges_json, databases_json)
			VALUES (?, ?, ?, '127.0.0.1', ?, ?, ?)
		`, resolvedServerId, dbUser, dbEngine, server.HashSecret(dbPassword),
			mustJson([]string{"ALL PRIVILEGES"}), mustJson([]string{dbName})); err != nil {
			return map[string]any{"error": "Failed to provision database user."}
		}
	}

	insRes, err := tx.Exec(`
		INSERT INTO websites (
			server_id, domain, aliases_json, ports_json, document_root, description,
			web_server, language, runtime_version, app_port, start_command, php_version,
			site_preset, proxy_target, ssl_enabled, ssl_expiry_days, ftp_account_json,
			database_name, status, requests_per_min, bandwidth_mb_today, vhost_config,
			redirects_json, access_logs_json, error_logs_json, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, resolvedServerId, site.Domain, mustJson(site.Aliases), mustJson(site.Ports), site.DocumentRoot, site.Description,
		site.WebServer, site.Language, site.RuntimeVersion, site.AppPort, site.StartCommand, site.PhpVersion,
		site.SitePreset, site.ProxyTarget, boolToInt(site.SSLEnabled), site.SSLExpiryDays, ftpAccountJson(site.FTPAccount),
		site.DatabaseName, site.Status, site.RequestsPerMin, site.BandwidthMbToday, site.VhostConfig,
		mustJson(site.Redirects), mustJson(site.AccessLogs), mustJson(site.ErrorLogs), site.CreatedAt)
	if err != nil {
		return map[string]any{"error": "Failed to create website."}
	}
	siteId, _ := insRes.LastInsertId()
	site.ID = fmt.Sprintf("%d", siteId)

	starterFiles := []server.StarterFile{}
	if lang == "nodejs" {
		portVal := 3001
		if appPort != nil {
			portVal = *appPort
		}
		startCmd := "node server.js"
		if startCommand != nil && *startCommand != "" {
			startCmd = *startCommand
		}
		pkgContent, _ := json.MarshalIndent(map[string]any{
			"name":    nexusrules.SanitizeIdentifierFromDomain(pathSlug),
			"version": "1.0.0",
			"private": true,
			"scripts": map[string]any{"start": startCmd},
		}, "", "  ")
		serverJs := fmt.Sprintf("import http from 'node:http';\n\nconst port = Number(process.env.PORT || %d);\nconst server = http.createServer((_req, res) => {\n  res.writeHead(200, { 'Content-Type': 'application/json' });\n  res.end(JSON.stringify({ service: '%s', runtime: 'Node.js %s', status: 'ok' }));\n});\n\nserver.listen(port, '127.0.0.1', () => {\n  console.log('%s listening on :' + port);\n});\n", portVal, cleanDomain, runtimeVersion, cleanDomain)
		starterFiles = append(starterFiles,
			server.StarterFile{Name: "package.json", Content: string(pkgContent)},
			server.StarterFile{Name: "server.js", Content: serverJs})
	} else if lang == "go" {
		portVal := 8080
		if appPort != nil {
			portVal = *appPort
		}
		goVerClean := regexp.MustCompile(`[^0-9.]`).ReplaceAllString(runtimeVersion, "")
		if goVerClean == "" {
			goVerClean = "1.24"
		}
		goMod := fmt.Sprintf("module %s\n\ngo %s\n", cleanDomain, goVerClean)
		mainGo := fmt.Sprintf("package main\n\nimport (\n\t\"fmt\"\n\t\"log\"\n\t\"net/http\"\n)\n\nfunc main() {\n\thttp.HandleFunc(\"/\", func(w http.ResponseWriter, r *http.Request) {\n\t\tfmt.Fprintf(w, \"%s running on Go %s\\n\")\n\t})\n\tlog.Fatal(http.ListenAndServe(\"127.0.0.1:%d\", nil))\n}\n", cleanDomain, goVerClean, portVal)
		starterFiles = append(starterFiles,
			server.StarterFile{Name: "go.mod", Content: goMod},
			server.StarterFile{Name: "main.go", Content: mainGo})
	} else {
		entryFileName := "index.php"
		if strings.HasPrefix(php, "Static") {
			entryFileName = "index.html"
		}
		var starterContent string
		if entryFileName == "index.php" {
			starterContent = fmt.Sprintf("<?php\necho \"Welcome to %s\";\n", cleanDomain)
		} else {
			starterContent = fmt.Sprintf("<!doctype html>\n<html>\n  <head><title>%s</title></head>\n  <body><h1>%s is live</h1></body>\n</html>\n", cleanDomain, cleanDomain)
		}
		starterFiles = append(starterFiles, server.StarterFile{Name: entryFileName, Content: starterContent})
	}
	server.ScaffoldWebsiteRootOnLinux(root, starterFiles)

	if ssl {
		_, _ = tx.Exec(`
			INSERT INTO ssl_certificates (server_id, domain, issuer, valid_from, valid_until, days_remaining, auto_renew, status, key_type)
			VALUES (?, ?, ?, ?, ?, 90, 1, 'valid', 'ECDSA P-256')
		`, resolvedServerId, cleanDomain, "Let's Encrypt E6",
			time.Now().UTC().Format("2006-01-02"),
			time.Now().Add(90*24*time.Hour).UTC().Format("2006-01-02"))
	}

	runtimeLabel := fmt.Sprintf("PHP %s", runtimeVersion)
	if lang == "nodejs" {
		runtimeLabel = fmt.Sprintf("Node.js %s (:%d)", runtimeVersion, derefInt(appPort))
	} else if lang == "go" {
		runtimeLabel = fmt.Sprintf("Go %s (:%d)", runtimeVersion, derefInt(appPort))
	}
	dbNote := ""
	if createdDbName != nil {
		dbNote = ", db: " + *createdDbName
	}
	ftpNote := ""
	if createdFtp != nil {
		ftpNote = ", ftp: " + createdFtp.Username
	}
	s.AppendAudit(&actor, "WEBSITE_CREATE", cleanDomain,
		fmt.Sprintf("Provisioned %s vhost at %s (%s%s%s)", engine, root, runtimeLabel, dbNote, ftpNote),
		resolvedServerId, "info", ipAddress)
	if err := tx.Commit(); err != nil {
		return map[string]any{"error": "Transaction commit failed."}
	}

	return map[string]any{"website": site}
}

func (s *WebsiteService) UpdateWebsite(actor types.UserAccount, id string, patch UpdateWebsitePatch, ipAddress string) map[string]any {
	numericId := s.ParseNumericId(id)
	if numericId <= 0 {
		return map[string]any{"error": "Website not found."}
	}
	row, ok := server.GetMap("SELECT * FROM websites WHERE id = ?", numericId)
	if !ok {
		return map[string]any{"error": "Website not found."}
	}
	site := server.MapWebsiteRow(row)

	if patch.VhostConfig != nil {
		check := nexusrules.ValidateNginxConfigSyntax(*patch.VhostConfig)
		if !check.Valid {
			return map[string]any{"error": check.Errors[0]}
		}
		site.VhostConfig = *patch.VhostConfig
	}
	if patch.Language != nil && (*patch.Language == "php" || *patch.Language == "nodejs" || *patch.Language == "go") {
		site.Language = *patch.Language
	}
	if patch.RuntimeVersion != nil {
		site.RuntimeVersion = *patch.RuntimeVersion
	}
	if patch.AppPort != nil {
		site.AppPort = patch.AppPort
	}
	if patch.StartCommand != nil {
		site.StartCommand = patch.StartCommand
	}
	if patch.PhpVersion != nil {
		site.PhpVersion = *patch.PhpVersion
	}
	if patch.Status != nil {
		if *patch.Status == "suspended" {
			site.Status = "suspended"
		} else {
			site.Status = "active"
		}
	}
	if patch.Redirect != nil {
		statusCode := 301
		if patch.Redirect.StatusCode == 302 {
			statusCode = 302
		}
		source := patch.Redirect.SourcePath
		if source == "" {
			source = "/old"
		}
		target := patch.Redirect.TargetUrl
		if target == "" {
			target = "/new"
		}
		site.Redirects = append(site.Redirects, types.WebsiteRedirect{
			ID:         fmt.Sprintf("red-%d", time.Now().UnixMilli()),
			SourcePath: source,
			TargetURL:  target,
			StatusCode: statusCode,
		})
	}

	_, _ = server.DB.Exec(`
		UPDATE websites
		SET vhost_config = ?, language = ?, runtime_version = ?, app_port = ?, start_command = ?, php_version = ?, status = ?, redirects_json = ?
		WHERE id = ?
	`, site.VhostConfig, site.Language, site.RuntimeVersion, site.AppPort, site.StartCommand, site.PhpVersion, site.Status, mustJson(site.Redirects), numericId)

	s.AppendAudit(&actor, "WEBSITE_UPDATE", site.Domain,
		fmt.Sprintf("Updated configuration / status (%s)", site.Status), site.ServerID, "info", ipAddress)
	return map[string]any{}
}

func (s *WebsiteService) DeleteWebsite(actor types.UserAccount, id string, ipAddress string) bool {
	numericId := s.ParseNumericId(id)
	if numericId <= 0 {
		return false
	}
	row, ok := server.GetMap("SELECT * FROM websites WHERE id = ?", numericId)
	if !ok {
		return false
	}
	removed := server.MapWebsiteRow(row)
	_, _ = server.DB.Exec("DELETE FROM websites WHERE id = ?", numericId)
	s.AppendAudit(&actor, "WEBSITE_DELETE", removed.Domain,
		"Deleted virtual host and document root reference", removed.ServerID, "high-risk", ipAddress)
	return true
}

func ftpAccountJson(ftp *types.FtpAccount) any {
	if ftp == nil {
		return nil
	}
	return mustJson(ftp)
}

func derefInt(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}
