package services

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"strings"
	"time"

	"nexus-panel-go/internal/db"
	"nexus-panel-go/internal/linux"
	"nexus-panel-go/internal/models"
	"nexus-panel-go/internal/rules"
)

var (
	proxyURLRe   = regexp.MustCompile(`^https?://.+`)
	webDbNameRe  = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{1,48}$`)
	webDbUserRe  = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{1,32}$`)
	ftpUserRe    = regexp.MustCompile(`^[a-zA-Z0-9_.-]{3,32}$`)
	goVerCleanRe = regexp.MustCompile(`[^0-9.]`)
)

type CreateWebsitePayload struct {
	DomainInput    string `json:"domainInput"`
	Domain         string `json:"domain"`
	Aliases        string `json:"aliases"`
	DocumentRoot   string `json:"documentRoot"`
	Description    string `json:"description"`
	WebServer      string `json:"webServer"`
	Language       string `json:"language"`
	RuntimeVersion string `json:"runtimeVersion"`
	AppPort        *int   `json:"appPort"`
	StartCommand   string `json:"startCommand"`
	PhpVersion     string `json:"phpVersion"`
	SitePreset     string `json:"sitePreset"`
	ProxyTarget    string `json:"proxyTarget"`
	SslEnabled     bool   `json:"sslEnabled"`
	ForceHttps     *bool  `json:"forceHttps"`
	EnableLogs     *bool  `json:"enableLogs"`
	Ftp            *struct {
		Create   bool   `json:"create"`
		Username string `json:"username"`
		Password string `json:"password"`
	} `json:"ftp"`
	Database *struct {
		Engine   string `json:"engine"`
		Name     string `json:"name"`
		Username string `json:"username"`
		Password string `json:"password"`
		Charset  string `json:"charset"`
	} `json:"database"`
}

type UpdateWebsitePatch struct {
	VhostConfig    *string `json:"vhostConfig"`
	Language       *string `json:"language"`
	RuntimeVersion *string `json:"runtimeVersion"`
	AppPort        *int    `json:"appPort"`
	StartCommand   *string `json:"startCommand"`
	PhpVersion     *string `json:"phpVersion"`
	SslEnabled     *bool   `json:"sslEnabled"`
	ForceHttps     *bool   `json:"forceHttps"`
	Status         *string `json:"status"`
	Redirect       *struct {
		SourcePath string `json:"sourcePath"`
		TargetURL  string `json:"targetUrl"`
		StatusCode int    `json:"statusCode"`
	} `json:"redirect"`
}

type WebsiteService struct {
	BaseService
}

func NewWebsiteService(store *db.Store) *WebsiteService {
	return &WebsiteService{BaseService: BaseService{Store: store}}
}

func randomPortPid() int {
	n, err := rand.Int(rand.Reader, big.NewInt(40000))
	if err != nil {
		return 15000
	}
	return int(n.Int64()) + 10000
}

func (w *WebsiteService) CreateWebsite(
	actor *models.UserAccount,
	payload CreateWebsitePayload,
	ipAddress string,
) (website *models.Website, errMsg string) {
	var cleanDomain string
	cleanAliases := []string{}
	ports := []int{80}
	var pathSlug string

	if strings.TrimSpace(payload.DomainInput) != "" {
		parsed := rules.ParseWebsiteDomainLines(payload.DomainInput)
		if !parsed.Valid {
			return nil, parsed.Error
		}
		cleanDomain = parsed.PrimaryDomain
		cleanAliases = parsed.Aliases
		ports = parsed.Ports
		pathSlug = parsed.PathSlug
	} else {
		validDom, domErr := rules.ValidateDomainName(payload.Domain)
		if !validDom {
			return nil, domErr
		}
		cleanDomain = strings.ToLower(strings.TrimSpace(payload.Domain))
		validAliases, aliases, aliasErr := rules.ParseWebsiteAliases(payload.Aliases, cleanDomain)
		if !validAliases {
			return nil, aliasErr
		}
		cleanAliases = aliases
		pathSlug = strings.TrimPrefix(cleanDomain, "*.")
	}

	rawRoot := strings.TrimSpace(payload.DocumentRoot)
	candidateRoot := "/www/wwwroot/" + pathSlug
	if rawRoot != "" && rawRoot != "/www/wwwroot" {
		candidateRoot = strings.TrimRight(rawRoot, "/")
		if candidateRoot == "" {
			candidateRoot = "/"
		}
	}
	rootValid, root, rootErr := rules.ValidateFilePath("/", candidateRoot)
	if !rootValid {
		return nil, rootErr
	}

	engine := strings.TrimSpace(payload.WebServer)
	if engine == "" {
		engine = "Nginx"
	}

	rawPhp := payload.PhpVersion
	lang := "php"
	switch {
	case payload.Language == "php" || payload.Language == "nodejs" || payload.Language == "go":
		lang = payload.Language
	case strings.Contains(strings.ToLower(rawPhp), "go"):
		lang = "go"
	case strings.HasPrefix(rawPhp, "None"):
		lang = "nodejs"
	}

	var (
		runtimeVersion   string
		php              string
		preset           = payload.SitePreset
		appPort          *int
		startCommand     *string
		cleanProxyTarget string
	)

	if lang == "nodejs" || lang == "go" {
		defaultVer := "22 LTS"
		defaultPort := 3001
		defaultCmd := "npm start"
		defaultPreset := "Express / Fastify"
		php = "None (Node.js Proxy)"
		if lang == "go" {
			defaultVer = "1.24"
			defaultPort = 8080
			defaultCmd = "./main"
			defaultPreset = "Go Gin / Fiber"
			php = "None (Go Proxy)"
		}
		runtimeVersion = strings.TrimSpace(payload.RuntimeVersion)
		if runtimeVersion == "" {
			runtimeVersion = defaultVer
		}
		if preset == "" {
			preset = defaultPreset
		}

		rawPort := defaultPort
		if payload.AppPort != nil {
			rawPort = *payload.AppPort
		}
		if rawPort < 1 || rawPort > 65535 {
			return nil, "Application listen port must be an integer between 1 and 65535."
		}
		appPort = &rawPort

		cmdVal := strings.TrimSpace(payload.StartCommand)
		if cmdVal == "" {
			cmdVal = defaultCmd
		}
		startCommand = &cmdVal

		cleanProxyTarget = strings.TrimSpace(payload.ProxyTarget)
		if cleanProxyTarget == "" {
			cleanProxyTarget = fmt.Sprintf("http://127.0.0.1:%d", rawPort)
		}
		if !proxyURLRe.MatchString(cleanProxyTarget) {
			return nil, "Upstream proxy URL must start with http:// or https://."
		}
	} else {
		runtimeVersion = payload.RuntimeVersion
		if runtimeVersion == "" {
			runtimeVersion = rawPhp
		}
		if runtimeVersion == "" {
			runtimeVersion = "8.4"
		}
		php = runtimeVersion
		if preset == "" {
			preset = "Standard Web"
		}
		if preset == "Reverse Proxy" {
			cleanProxyTarget = strings.TrimSpace(payload.ProxyTarget)
			if cleanProxyTarget == "" {
				cleanProxyTarget = "http://127.0.0.1:3001"
			}
			if !proxyURLRe.MatchString(cleanProxyTarget) {
				return nil, "Upstream proxy URL must start with http:// or https://."
			}
		}
	}

	type pendingDbSpec struct {
		engine        string
		name          string
		user          string
		password      string
		passwordHash  string
		charset       string
		port          int
		version       string
		envConnection string
		dsnProtocol   string
	}
	var dbToCreate *pendingDbSpec
	var createdDbName *string

	if payload.Database != nil && payload.Database.Engine != "" && payload.Database.Engine != "Not create" {
		dbEngine := linux.NormalizeDatabaseEngine(payload.Database.Engine)
		if dbEngine == "" {
			return nil, "Database engine must be MySQL, MariaDB, or PostgreSQL."
		}
		dbName := strings.TrimSpace(payload.Database.Name)
		if dbName == "" {
			dbName = rules.SanitizeIdentifierFromDomain(pathSlug)
		}
		dbUser := strings.TrimSpace(payload.Database.Username)
		if dbUser == "" {
			dbUser = dbName
		}
		if len(dbUser) > 32 {
			dbUser = dbUser[:32]
		}
		dbPassword := payload.Database.Password

		if !webDbNameRe.MatchString(dbName) {
			return nil, "Database name must start with a letter and use letters, numbers, or underscores only."
		}
		if !webDbUserRe.MatchString(dbUser) {
			return nil, "Database username must be 2-32 characters (letters, numbers, underscores)."
		}
		if len(dbPassword) < 8 || strings.ContainsAny(dbPassword, "\x00\r\n") {
			return nil, "Database password must be at least 8 characters without control characters."
		}
		existingDb := w.Store.GetMap(
			"SELECT id FROM databases WHERE LOWER(name) = LOWER(?) AND engine = ? LIMIT 1",
			dbName, dbEngine,
		)
		if existingDb != nil {
			return nil, fmt.Sprintf(`%s database "%s" already exists.`, dbEngine, dbName)
		}
		passHash, err := db.HashSecret(dbPassword)
		if err != nil {
			return nil, "Failed to hash database password."
		}
		dbDefaults := linux.ResolveDatabaseDefaults(dbEngine, payload.Database.Charset)
		dbToCreate = &pendingDbSpec{
			engine:        dbEngine,
			name:          dbName,
			user:          dbUser,
			password:      dbPassword,
			passwordHash:  passHash,
			charset:       dbDefaults.Charset,
			port:          dbDefaults.Port,
			version:       dbDefaults.Version,
			envConnection: dbDefaults.EnvConnection,
			dsnProtocol:   dbDefaults.DsnProtocol,
		}
		label := fmt.Sprintf("%s: %s", dbEngine, dbName)
		createdDbName = &label
	}

	var createdFtp *models.WebsiteFtpAccount
	if payload.Ftp != nil && payload.Ftp.Create {
		ftpUser := strings.TrimSpace(payload.Ftp.Username)
		if ftpUser == "" {
			ftpUser = rules.SanitizeIdentifierFromDomain(pathSlug)
		}
		if !ftpUserRe.MatchString(ftpUser) {
			return nil, "FTP username must be 3-32 characters (letters, numbers, underscore, dot, hyphen)."
		}
		if len(payload.Ftp.Password) < 6 {
			return nil, "FTP password must be at least 6 characters."
		}
		createdFtp = &models.WebsiteFtpAccount{Username: ftpUser, Path: root}
	}

	ssl := payload.SslEnabled
	forceHttps := true
	if payload.ForceHttps != nil {
		forceHttps = *payload.ForceHttps
	}
	enableLogs := true
	if payload.EnableLogs != nil {
		enableLogs = *payload.EnableLogs
	}
	now := time.Now().UTC()

	var sslProvision *linux.SslProvisionResult
	if ssl {
		res := linux.ProvisionSslCertificateOnOs(cleanDomain, "ECDSA P-256", cleanAliases, root)
		sslProvision = &res
	}

	var dbProvisionNote string
	if dbToCreate != nil {
		prov := linux.ProvisionDatabaseOnOs(dbToCreate.engine, dbToCreate.name, dbToCreate.user, dbToCreate.password, dbToCreate.charset)
		dbToCreate.version = prov.Version
		dbToCreate.charset = prov.Charset
		dbToCreate.port = prov.Port
		dbProvisionNote = prov.Note
	}

	phpSocketPath := ""
	if lang == "php" && !strings.HasPrefix(php, "Static") {
		phpSocketPath = linux.ResolvePhpFpmSocketPath(runtimeVersion)
	}

	var sslCertPath, sslKeyPath string
	var sslExpiryDays *int
	if sslProvision != nil {
		sslCertPath = sslProvision.CertPath
		sslKeyPath = sslProvision.KeyPath
		d := sslProvision.DaysRemaining
		sslExpiryDays = &d
	}

	vhostCfg := rules.GenerateNginxVhostConfig(rules.NginxVhostOptions{
		Domain:        cleanDomain,
		Aliases:       cleanAliases,
		Ports:         ports,
		DocumentRoot:  root,
		Language:      lang,
		PhpVersion:    php,
		SslEnabled:    ssl,
		SslCertPath:   sslCertPath,
		SslKeyPath:    sslKeyPath,
		PhpSocketPath: phpSocketPath,
		ForceHttps:    forceHttps,
		EnableLogs:    enableLogs,
		SitePreset:    preset,
		ProxyTarget:   cleanProxyTarget,
	})

	site := models.Website{
		ID:               "0",
		Domain:           cleanDomain,
		Aliases:          cleanAliases,
		Ports:            ports,
		DocumentRoot:     root,
		Description:      strings.TrimSpace(payload.Description),
		WebServer:        engine,
		Language:         lang,
		RuntimeVersion:   runtimeVersion,
		AppPort:          appPort,
		StartCommand:     startCommand,
		PhpVersion:       php,
		SitePreset:       preset,
		ProxyTarget:      cleanProxyTarget,
		SslEnabled:       ssl,
		SslExpiryDays:    sslExpiryDays,
		FtpAccount:       createdFtp,
		DatabaseName:     createdDbName,
		Status:           "active",
		RequestsPerMin:   0,
		BandwidthMbToday: 0,
		VhostConfig:      vhostCfg,
		Redirects:        []models.WebsiteRedirect{},
		AccessLogs: []string{
			fmt.Sprintf(`127.0.0.1 - - [%s] "GET / HTTP/2.0" 200 1024 "-" "NEXUS-HealthCheck/1.6"`, now.Format(time.RFC1123)),
		},
		ErrorLogs: []string{},
		CreatedAt: now.Format("2006-01-02"),
	}

	aliasesJSON, _ := json.Marshal(site.Aliases)
	portsJSON, _ := json.Marshal(site.Ports)
	redirectsJSON, _ := json.Marshal(site.Redirects)
	accessLogsJSON, _ := json.Marshal(site.AccessLogs)
	errorLogsJSON, _ := json.Marshal(site.ErrorLogs)
	var ftpJSON *string
	if site.FtpAccount != nil {
		b, _ := json.Marshal(site.FtpAccount)
		s := string(b)
		ftpJSON = &s
	}

	var siteID int64
	err := w.Store.InTransaction(func(tx *sql.Tx) error {
		if dbToCreate != nil {
			if _, err := tx.Exec(
				`INSERT INTO databases (name, engine, version, size_mb, tables_count, charset, port, host, status, last_backup_at)
				 VALUES (?, ?, ?, 12, 0, ?, ?, '127.0.0.1', 'running', NULL)`,
				dbToCreate.name, dbToCreate.engine, dbToCreate.version, dbToCreate.charset, dbToCreate.port,
			); err != nil {
				return err
			}
			privsJSON, _ := json.Marshal([]string{"ALL PRIVILEGES"})
			dbsJSON, _ := json.Marshal([]string{dbToCreate.name})
			if _, err := tx.Exec(
				`INSERT INTO database_users (username, engine, host_scope, password_hash, privileges_json, databases_json)
				 VALUES (?, ?, '127.0.0.1', ?, ?, ?)`,
				dbToCreate.user, dbToCreate.engine, dbToCreate.passwordHash, string(privsJSON), string(dbsJSON),
			); err != nil {
				return err
			}
		}

		var descArg, runtimeArg, appPortArg, startCmdArg, presetArg, proxyArg, sslExpArg, ftpArg, dbNameArg any
		if site.Description != "" {
			descArg = site.Description
		}
		if site.RuntimeVersion != "" {
			runtimeArg = site.RuntimeVersion
		}
		if site.AppPort != nil {
			appPortArg = *site.AppPort
		}
		if site.StartCommand != nil {
			startCmdArg = *site.StartCommand
		}
		if site.SitePreset != "" {
			presetArg = site.SitePreset
		}
		if site.ProxyTarget != "" {
			proxyArg = site.ProxyTarget
		}
		if site.SslExpiryDays != nil {
			sslExpArg = *site.SslExpiryDays
		}
		if ftpJSON != nil {
			ftpArg = *ftpJSON
		}
		if site.DatabaseName != nil {
			dbNameArg = *site.DatabaseName
		}
		sslInt := 0
		if site.SslEnabled {
			sslInt = 1
		}

		res, err := tx.Exec(
			`INSERT INTO websites (
				domain, aliases_json, ports_json, document_root, description,
				web_server, language, runtime_version, app_port, start_command, php_version,
				site_preset, proxy_target, ssl_enabled, ssl_expiry_days, ftp_account_json,
				database_name, status, requests_per_min, bandwidth_mb_today, vhost_config,
				redirects_json, access_logs_json, error_logs_json, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			site.Domain, string(aliasesJSON), string(portsJSON), site.DocumentRoot, descArg,
			site.WebServer, site.Language, runtimeArg, appPortArg, startCmdArg, site.PhpVersion,
			presetArg, proxyArg, sslInt, sslExpArg, ftpArg,
			dbNameArg, site.Status, site.RequestsPerMin, site.BandwidthMbToday, site.VhostConfig,
			string(redirectsJSON), string(accessLogsJSON), string(errorLogsJSON), site.CreatedAt,
		)
		if err != nil {
			return err
		}
		siteID, _ = res.LastInsertId()

		if sslProvision != nil {
			if _, err := tx.Exec(
				`INSERT INTO ssl_certificates (domain, issuer, valid_from, valid_until, days_remaining, auto_renew, status, key_type)
				 VALUES (?, ?, ?, ?, ?, 1, 'valid', ?)`,
				cleanDomain, sslProvision.Issuer, sslProvision.ValidFrom, sslProvision.ValidUntil, sslProvision.DaysRemaining, sslProvision.KeyType,
			); err != nil {
				return err
			}
		}

		if (lang == "nodejs" || lang == "go") && appPort != nil {
			procName := rules.SanitizeIdentifierFromDomain(pathSlug)
			var existingID int64
			err := tx.QueryRow("SELECT id FROM runtime_processes WHERE port = ? OR name = ? LIMIT 1", *appPort, procName).Scan(&existingID)
			if err != nil {
				rtLabel := "Node.js"
				entryCmd := "npm start"
				if lang == "go" {
					rtLabel = "Go"
					entryCmd = "./main"
				}
				if startCommand != nil && *startCommand != "" {
					entryCmd = *startCommand
				}
				if _, err := tx.Exec(
					`INSERT INTO runtime_processes (name, runtime, version, port, pid, memory_mb, cpu_percent, status, entry_command)
					 VALUES (?, ?, ?, ?, ?, 64, 0.5, 'running', ?)`,
					procName, rtLabel, runtimeVersion, *appPort, randomPortPid(), entryCmd,
				); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, "Failed to persist website configuration: " + err.Error()
	}

	site.ID = fmt.Sprintf("%d", siteID)

	var starterFiles []linux.StarterFile
	switch lang {
	case "nodejs":
		portVal := 3001
		if appPort != nil {
			portVal = *appPort
		}
		startCmd := "node server.js"
		if startCommand != nil && *startCommand != "" {
			startCmd = *startCommand
		}
		pkgBytes, _ := json.MarshalIndent(map[string]any{
			"name":    rules.SanitizeIdentifierFromDomain(pathSlug),
			"version": "1.0.0",
			"private": true,
			"scripts": map[string]string{"start": startCmd},
		}, "", "  ")
		starterFiles = append(starterFiles,
			linux.StarterFile{Name: "package.json", Content: string(pkgBytes)},
			linux.StarterFile{
				Name: "server.js",
				Content: fmt.Sprintf("import http from 'node:http';\n\nconst port = Number(process.env.PORT || %d);\nconst server = http.createServer((_req, res) => {\n  res.writeHead(200, { 'Content-Type': 'application/json' });\n  res.end(JSON.stringify({ service: '%s', runtime: 'Node.js %s', status: 'ok' }));\n});\n\nserver.listen(port, '127.0.0.1', () => {\n  console.log('%s listening on :' + port);\n});\n", portVal, cleanDomain, runtimeVersion, cleanDomain),
			},
		)
	case "go":
		portVal := 8080
		if appPort != nil {
			portVal = *appPort
		}
		goVerClean := goVerCleanRe.ReplaceAllString(runtimeVersion, "")
		if goVerClean == "" {
			goVerClean = "1.24"
		}
		starterFiles = append(starterFiles,
			linux.StarterFile{Name: "go.mod", Content: fmt.Sprintf("module %s\n\ngo %s\n", cleanDomain, goVerClean)},
			linux.StarterFile{
				Name: "main.go",
				Content: fmt.Sprintf("package main\n\nimport (\n\t\"fmt\"\n\t\"log\"\n\t\"net/http\"\n)\n\nfunc main() {\n\thttp.HandleFunc(\"/\", func(w http.ResponseWriter, r *http.Request) {\n\t\tfmt.Fprintf(w, \"%s running on Go %s\\n\")\n\t})\n\tlog.Fatal(http.ListenAndServe(\"127.0.0.1:%d\", nil))\n}\n", cleanDomain, goVerClean, portVal),
			},
		)
	default:
		if strings.HasPrefix(php, "Static") {
			starterFiles = append(starterFiles, linux.StarterFile{
				Name:    "index.html",
				Content: fmt.Sprintf("<!doctype html>\n<html>\n  <head><title>%s</title></head>\n  <body><h1>%s is live</h1></body>\n</html>\n", cleanDomain, cleanDomain),
			})
		} else {
			starterFiles = append(starterFiles, linux.StarterFile{
				Name:    "index.php",
				Content: fmt.Sprintf("<?php\necho \"Welcome to %s\";\n", cleanDomain),
			})
		}
	}

	if dbToCreate != nil {
		encodedUser := url.QueryEscape(dbToCreate.user)
		encodedPass := url.QueryEscape(dbToCreate.password)
		dsn := fmt.Sprintf("%s://%s:%s@127.0.0.1:%d/%s", dbToCreate.dsnProtocol, encodedUser, encodedPass, dbToCreate.port, dbToCreate.name)
		scheme := "http"
		if ssl {
			scheme = "https"
		}
		escapedPass := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`).Replace(dbToCreate.password)
		envLines := []string{
			fmt.Sprintf(`APP_NAME="%s"`, cleanDomain),
			fmt.Sprintf(`APP_URL="%s://%s"`, scheme, cleanDomain),
			fmt.Sprintf(`DB_CONNECTION=%s`, dbToCreate.envConnection),
			fmt.Sprintf(`DB_ENGINE=%s`, dbToCreate.engine),
			"DB_HOST=127.0.0.1",
			fmt.Sprintf("DB_PORT=%d", dbToCreate.port),
			fmt.Sprintf("DB_DATABASE=%s", dbToCreate.name),
			fmt.Sprintf("DB_USERNAME=%s", dbToCreate.user),
			fmt.Sprintf(`DB_PASSWORD="%s"`, escapedPass),
			fmt.Sprintf("DB_CHARSET=%s", dbToCreate.charset),
			fmt.Sprintf(`DATABASE_URL="%s"`, dsn),
		}
		starterFiles = append(starterFiles, linux.StarterFile{
			Name:    ".env",
			Content: strings.Join(envLines, "\n") + "\n",
			Mode:    0o600,
		})
	}
	linux.ScaffoldWebsiteRootOnLinux(root, starterFiles)

	nginxNote := fmt.Sprintf("Saved %s virtual host configuration.", engine)
	if engine == "Nginx" {
		_, nginxNote = linux.SyncNginxVhostOnOs(cleanDomain, site.VhostConfig, true)
	}

	runtimeLabel := fmt.Sprintf("PHP %s", runtimeVersion)
	if lang == "nodejs" && appPort != nil {
		runtimeLabel = fmt.Sprintf("Node.js %s (:%d)", runtimeVersion, *appPort)
	} else if lang == "go" && appPort != nil {
		runtimeLabel = fmt.Sprintf("Go %s (:%d)", runtimeVersion, *appPort)
	}
	dbNote := ""
	if createdDbName != nil {
		if dbProvisionNote == "" {
			dbProvisionNote = "saved"
		}
		dbNote = fmt.Sprintf(", db: %s (%s)", *createdDbName, dbProvisionNote)
	}
	ftpNote := ""
	if createdFtp != nil {
		ftpNote = ", ftp: " + createdFtp.Username
	}
	sslNote := ""
	if sslProvision != nil {
		sslNote = ", ssl: " + sslProvision.CertPath
	}

	w.AppendAudit(
		actor,
		"WEBSITE_CREATE",
		cleanDomain,
		fmt.Sprintf("Provisioned %s vhost at %s (%s%s%s%s) — %s", engine, root, runtimeLabel, dbNote, ftpNote, sslNote, nginxNote),
		"info",
		ipAddress,
	)

	return &site, ""
}

func (w *WebsiteService) UpdateWebsite(
	actor *models.UserAccount,
	id string,
	patch UpdateWebsitePatch,
	ipAddress string,
) string {
	numericID := w.ParseNumericID(id)
	if numericID <= 0 {
		return "Website not found."
	}
	row := w.Store.GetMap("SELECT * FROM websites WHERE id = ?", numericID)
	if row == nil {
		return "Website not found."
	}
	site := db.MapWebsiteRow(row)

	var sslProvision *linux.SslProvisionResult
	if patch.SslEnabled != nil {
		if *patch.SslEnabled && !site.SslEnabled {
			res := linux.ProvisionSslCertificateOnOs(site.Domain, "ECDSA P-256", site.Aliases, site.DocumentRoot)
			sslProvision = &res
			site.SslEnabled = true
			d := res.DaysRemaining
			site.SslExpiryDays = &d
			existingSSL := w.Store.GetMap("SELECT id FROM ssl_certificates WHERE LOWER(domain) = LOWER(?) LIMIT 1", site.Domain)
			if existingSSL == nil {
				_, _, _ = w.Store.ExecSQL(
					`INSERT INTO ssl_certificates (domain, issuer, valid_from, valid_until, days_remaining, auto_renew, status, key_type)
					 VALUES (?, ?, ?, ?, ?, 1, 'valid', ?)`,
					site.Domain, res.Issuer, res.ValidFrom, res.ValidUntil, res.DaysRemaining, res.KeyType,
				)
			}
		} else if !*patch.SslEnabled {
			site.SslEnabled = false
			site.SslExpiryDays = nil
		}
	}

	if patch.VhostConfig != nil {
		valid, errs := rules.ValidateNginxConfigSyntax(*patch.VhostConfig)
		if !valid && len(errs) > 0 {
			return errs[0]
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
		src := patch.Redirect.SourcePath
		if src == "" {
			src = "/old"
		}
		tgt := patch.Redirect.TargetURL
		if tgt == "" {
			tgt = "/new"
		}
		code := 301
		if patch.Redirect.StatusCode == 302 {
			code = 302
		}
		site.Redirects = append(site.Redirects, models.WebsiteRedirect{
			ID:         fmt.Sprintf("red-%d", time.Now().UnixMilli()),
			SourcePath: src,
			TargetURL:  tgt,
			StatusCode: code,
		})
	}

	if patch.VhostConfig == nil && (patch.SslEnabled != nil || patch.ForceHttps != nil) {
		lang := site.Language
		if lang == "" {
			lang = "php"
		}
		forceHTTPS := true
		if patch.ForceHttps != nil {
			forceHTTPS = *patch.ForceHttps
		}
		var certPath, keyPath, phpSock string
		if sslProvision != nil {
			certPath = sslProvision.CertPath
			keyPath = sslProvision.KeyPath
		}
		if lang == "php" && !strings.HasPrefix(site.PhpVersion, "Static") {
			ver := site.RuntimeVersion
			if ver == "" {
				ver = site.PhpVersion
			}
			phpSock = linux.ResolvePhpFpmSocketPath(ver)
		}
		site.VhostConfig = rules.GenerateNginxVhostConfig(rules.NginxVhostOptions{
			Domain:        site.Domain,
			Aliases:       site.Aliases,
			Ports:         site.Ports,
			DocumentRoot:  site.DocumentRoot,
			Language:      lang,
			PhpVersion:    site.PhpVersion,
			SslEnabled:    site.SslEnabled,
			SslCertPath:   certPath,
			SslKeyPath:    keyPath,
			PhpSocketPath: phpSock,
			ForceHttps:    forceHTTPS,
			EnableLogs:    true,
			SitePreset:    site.SitePreset,
			ProxyTarget:   site.ProxyTarget,
		})
	}

	var runtimeArg, appPortArg, startCmdArg, sslExpArg any
	if site.RuntimeVersion != "" {
		runtimeArg = site.RuntimeVersion
	}
	if site.AppPort != nil {
		appPortArg = *site.AppPort
	}
	if site.StartCommand != nil {
		startCmdArg = *site.StartCommand
	}
	if site.SslExpiryDays != nil {
		sslExpArg = *site.SslExpiryDays
	}
	sslInt := 0
	if site.SslEnabled {
		sslInt = 1
	}
	redirectsJSON, _ := json.Marshal(site.Redirects)

	_, _, _ = w.Store.ExecSQL(
		`UPDATE websites
		 SET vhost_config = ?, language = ?, runtime_version = ?, app_port = ?, start_command = ?, php_version = ?, ssl_enabled = ?, ssl_expiry_days = ?, status = ?, redirects_json = ?
		 WHERE id = ?`,
		site.VhostConfig, site.Language, runtimeArg, appPortArg, startCmdArg, site.PhpVersion,
		sslInt, sslExpArg, site.Status, string(redirectsJSON), numericID,
	)

	nginxNote := "Saved in panel DB."
	if site.WebServer == "Nginx" {
		_, nginxNote = linux.SyncNginxVhostOnOs(site.Domain, site.VhostConfig, site.Status == "active")
	}

	w.AppendAudit(
		actor,
		"WEBSITE_UPDATE",
		site.Domain,
		fmt.Sprintf("Updated configuration / status (%s) — %s", site.Status, nginxNote),
		"info",
		ipAddress,
	)
	return ""
}

func (w *WebsiteService) DeleteWebsite(actor *models.UserAccount, id, ipAddress string) bool {
	numericID := w.ParseNumericID(id)
	if numericID <= 0 {
		return false
	}
	row := w.Store.GetMap("SELECT * FROM websites WHERE id = ?", numericID)
	if row == nil {
		return false
	}
	removed := db.MapWebsiteRow(row)
	_, _, _ = w.Store.ExecSQL("DELETE FROM websites WHERE id = ?", numericID)
	_, note := linux.RemoveNginxVhostOnOs(removed.Domain)
	w.AppendAudit(
		actor,
		"WEBSITE_DELETE",
		removed.Domain,
		fmt.Sprintf("Deleted virtual host reference (%s)", note),
		"high-risk",
		ipAddress,
	)
	return true
}
