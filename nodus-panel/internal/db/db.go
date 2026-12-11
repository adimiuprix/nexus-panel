package db

import (
	_ "embed"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"nodus-panel-go/internal/models"

	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var embeddedSchemaSQL string

type Store struct {
	sql *sql.DB
	mu  sync.Mutex
}

var (
	defaultStore *Store
	storeMu      sync.Mutex
)

func ResolveDBPath() string {
	if envPath := strings.TrimSpace(os.Getenv("NEXUS_DB_PATH")); envPath != "" {
		abs, err := filepath.Abs(envPath)
		if err == nil {
			return abs
		}
		return envPath
	}
	cwd, err := os.Getwd()
	if err != nil {
		return filepath.Join("nodus-panel", "db", "nexus-panel.sqlite")
	}
	// If started from project root (containing nodus-panel/go.mod), use <cwd>/nodus-panel/db/nexus-panel.sqlite.
	if info, err := os.Stat(filepath.Join(cwd, "nodus-panel", "go.mod")); err == nil && !info.IsDir() {
		return filepath.Join(cwd, "nodus-panel", "db", "nexus-panel.sqlite")
	}
	// If started directly inside nodus-panel/ (containing go.mod), use <cwd>/db/nexus-panel.sqlite.
	if info, err := os.Stat(filepath.Join(cwd, "go.mod")); err == nil && !info.IsDir() {
		return filepath.Join(cwd, "db", "nexus-panel.sqlite")
	}
	return filepath.Join(cwd, "nodus-panel", "db", "nexus-panel.sqlite")
}

func loadSchemaSQL() string {
	return embeddedSchemaSQL
}

func Open() (*Store, error) {
	storeMu.Lock()
	defer storeMu.Unlock()
	if defaultStore != nil {
		return defaultStore, nil
	}

	p := ResolveDBPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return nil, err
	}

	conn, err := sql.Open("sqlite", p)
	if err != nil {
		return nil, err
	}
	conn.SetMaxOpenConns(1)

	for _, pragma := range []string{
		"PRAGMA journal_mode = DELETE;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA foreign_keys = ON;",
	} {
		if _, err := conn.Exec(pragma); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}

	schemaSQL := loadSchemaSQL()
	if err := migrateRemoveServerIDColumns(conn, schemaSQL); err != nil {
		_ = conn.Close()
		return nil, err
	}

	if _, err := conn.Exec(`
		DROP TABLE IF EXISTS firewall_states;
		DROP TABLE IF EXISTS firewall_rules;
		DROP TABLE IF EXISTS fail2ban_jails;
		DROP TABLE IF EXISTS services;
		DROP TABLE IF EXISTS cron_jobs;
	`); err != nil {
		_ = conn.Close()
		return nil, err
	}

	if _, err := conn.Exec(schemaSQL); err != nil {
		_ = conn.Close()
		return nil, err
	}

	if err := ensureDeploymentColumns(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}

	s := &Store{sql: conn}
	if err := s.seedDatabaseIfEmpty(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	defaultStore = s
	return s, nil
}

func Close() {
	storeMu.Lock()
	defer storeMu.Unlock()
	if defaultStore != nil {
		_ = defaultStore.sql.Close()
		defaultStore = nil
	}
}

func (s *Store) DB() *sql.DB {
	return s.sql
}

func getColumnNames(conn *sql.DB, table string) ([]string, error) {
	rows, err := conn.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var cols []string
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err == nil && name != "" {
			cols = append(cols, name)
		}
	}
	return cols, nil
}

func containsStr(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func ensureDeploymentColumns(conn *sql.DB) error {
	cols, err := getColumnNames(conn, "deployments")
	if err != nil {
		return err
	}
	if !containsStr(cols, "target_path") {
		if _, err := conn.Exec("ALTER TABLE deployments ADD COLUMN target_path TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	if !containsStr(cols, "previous_commit_hash") {
		if _, err := conn.Exec("ALTER TABLE deployments ADD COLUMN previous_commit_hash TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	if !containsStr(cols, "commit_message") {
		if _, err := conn.Exec("ALTER TABLE deployments ADD COLUMN commit_message TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	return nil
}

func migrateRemoveServerIDColumns(conn *sql.DB, schemaSQL string) error {
	candidateTables := []string{
		"websites",
		"runtime_processes",
		"databases",
		"database_users",
		"ssl_certificates",
		"deployments",
		"backups",
		"alerts",
		"audit_logs",
	}

	var tablesToMigrate []string
	for _, t := range candidateTables {
		cols, err := getColumnNames(conn, t)
		if err == nil && containsStr(cols, "server_id") {
			tablesToMigrate = append(tablesToMigrate, t)
		}
	}
	if len(tablesToMigrate) == 0 {
		return nil
	}

	_, _ = conn.Exec("PRAGMA foreign_keys = OFF;")
	if _, err := conn.Exec("BEGIN IMMEDIATE;"); err != nil {
		_, _ = conn.Exec("PRAGMA foreign_keys = ON;")
		return err
	}

	legacyColsMap := make(map[string][]string)
	for _, table := range tablesToMigrate {
		cols, _ := getColumnNames(conn, table)
		var kept []string
		for _, c := range cols {
			if c != "server_id" {
				kept = append(kept, c)
			}
		}
		legacyColsMap[table] = kept
		legacyName := table + "__legacy_server_id"
		if _, err := conn.Exec(fmt.Sprintf("ALTER TABLE %s RENAME TO %s;", table, legacyName)); err != nil {
			_, _ = conn.Exec("ROLLBACK;")
			_, _ = conn.Exec("PRAGMA foreign_keys = ON;")
			return err
		}
	}

	if _, err := conn.Exec(schemaSQL); err != nil {
		_, _ = conn.Exec("ROLLBACK;")
		_, _ = conn.Exec("PRAGMA foreign_keys = ON;")
		return err
	}

	for _, table := range tablesToMigrate {
		legacyName := table + "__legacy_server_id"
		newCols, _ := getColumnNames(conn, table)
		var shared []string
		for _, c := range legacyColsMap[table] {
			if containsStr(newCols, c) {
				shared = append(shared, c)
			}
		}
		if len(shared) > 0 {
			colList := strings.Join(shared, ", ")
			if _, err := conn.Exec(fmt.Sprintf("INSERT INTO %s (%s) SELECT %s FROM %s;", table, colList, colList, legacyName)); err != nil {
				_, _ = conn.Exec("ROLLBACK;")
				_, _ = conn.Exec("PRAGMA foreign_keys = ON;")
				return err
			}
		}
		if _, err := conn.Exec(fmt.Sprintf("DROP TABLE %s;", legacyName)); err != nil {
			_, _ = conn.Exec("ROLLBACK;")
			_, _ = conn.Exec("PRAGMA foreign_keys = ON;")
			return err
		}
	}

	if _, err := conn.Exec("COMMIT;"); err != nil {
		_, _ = conn.Exec("ROLLBACK;")
		_, _ = conn.Exec("PRAGMA foreign_keys = ON;")
		return err
	}
	_, _ = conn.Exec("PRAGMA foreign_keys = ON;")
	return nil
}

func (s *Store) seedDatabaseIfEmpty() error {
	var cnt int
	if err := s.sql.QueryRow("SELECT COUNT(*) FROM users").Scan(&cnt); err != nil {
		return err
	}
	if cnt > 0 {
		return nil
	}
	_, err := s.sql.Exec(
		`INSERT INTO users (name, email, role, status, two_factor_enabled, password_hash, last_login_at, avatar_url)
		 VALUES (?, ?, ?, ?, 0, NULL, ?, NULL)`,
		"Nexus Administrator", "admin@nexuspanel.io", "Super Administrator", "Active", "Never",
	)
	return err
}

// Generic query helpers mirroring server/db.ts

type RowMap map[string]any

func (s *Store) QueryMaps(query string, args ...any) []RowMap {
	rows, err := s.sql.Query(query, args...)
	if err != nil {
		return []RowMap{}
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return []RowMap{}
	}

	var out []RowMap
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			continue
		}
		m := make(RowMap, len(cols))
		for i, col := range cols {
			if b, ok := vals[i].([]byte); ok {
				m[col] = string(b)
			} else {
				m[col] = vals[i]
			}
		}
		out = append(out, m)
	}
	return out
}

func (s *Store) GetMap(query string, args ...any) RowMap {
	list := s.QueryMaps(query, args...)
	if len(list) == 0 {
		return nil
	}
	return list[0]
}

func (s *Store) ExecSQL(query string, args ...any) (lastInsertID int64, changes int64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.sql.Exec(query, args...)
	if err != nil {
		return 0, 0, err
	}
	id, _ := res.LastInsertId()
	ch, _ := res.RowsAffected()
	return id, ch, nil
}

func (s *Store) InTransaction(fn func(tx *sql.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.sql.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// Row value extractors

func RowStr(r RowMap, key string) string {
	v, ok := r[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case []byte:
		return string(t)
	default:
		return fmt.Sprint(t)
	}
}

func RowStrPtr(r RowMap, key string) *string {
	v, ok := r[key]
	if !ok || v == nil {
		return nil
	}
	str := RowStr(r, key)
	return &str
}

func RowInt(r RowMap, key string) int {
	v, ok := r[key]
	if !ok || v == nil {
		return 0
	}
	switch t := v.(type) {
	case int64:
		return int(t)
	case int:
		return t
	case float64:
		return int(t)
	case string:
		n, _ := strconv.Atoi(t)
		return n
	default:
		return 0
	}
}

func RowInt64(r RowMap, key string) int64 {
	v, ok := r[key]
	if !ok || v == nil {
		return 0
	}
	switch t := v.(type) {
	case int64:
		return t
	case int:
		return int64(t)
	case float64:
		return int64(t)
	case string:
		n, _ := strconv.ParseInt(t, 10, 64)
		return n
	default:
		return 0
	}
}

func RowIntPtr(r RowMap, key string) *int {
	v, ok := r[key]
	if !ok || v == nil {
		return nil
	}
	n := RowInt(r, key)
	return &n
}

func RowFloat(r RowMap, key string) float64 {
	v, ok := r[key]
	if !ok || v == nil {
		return 0
	}
	switch t := v.(type) {
	case float64:
		return t
	case int64:
		return float64(t)
	case int:
		return float64(t)
	case string:
		f, _ := strconv.ParseFloat(t, 64)
		return f
	default:
		return 0
	}
}

func RowBool(r RowMap, key string) bool {
	v, ok := r[key]
	if !ok || v == nil {
		return false
	}
	switch t := v.(type) {
	case bool:
		return t
	case int64:
		return t != 0
	case int:
		return t != 0
	case float64:
		return t != 0
	case string:
		return t == "1" || t == "true"
	default:
		return false
	}
}

func safeJSON[T any](raw string, fallback T) T {
	if raw == "" {
		return fallback
	}
	var out T
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return fallback
	}
	return out
}

// Row Mappers matching server/db.ts 1:1

func MapUserRow(r RowMap) models.UserAccount {
	status := RowStr(r, "status")
	if status == "" {
		status = "Active"
	}
	return models.UserAccount{
		ID:               RowInt64(r, "id"),
		Name:             RowStr(r, "name"),
		Email:            RowStr(r, "email"),
		Role:             RowStr(r, "role"),
		Status:           status,
		TwoFactorEnabled: RowBool(r, "two_factor_enabled"),
		LastLoginAt:      RowStr(r, "last_login_at"),
		AvatarURL:        RowStrPtr(r, "avatar_url"),
	}
}

var proxyPortRegex = regexp.MustCompile(`:(\d{1,5})(?:/|$)`)

func inferWebsiteLanguage(phpVersion, explicitLang string) string {
	if explicitLang == "php" || explicitLang == "nodejs" || explicitLang == "go" {
		return explicitLang
	}
	lower := strings.ToLower(phpVersion)
	if strings.Contains(lower, "go") {
		return "go"
	}
	if strings.HasPrefix(lower, "none") || strings.Contains(lower, "node") {
		return "nodejs"
	}
	return "php"
}

func extractPortFromProxyTarget(proxyTarget string) *int {
	trimmed := strings.TrimSpace(proxyTarget)
	if trimmed == "" {
		return nil
	}
	m := proxyPortRegex.FindStringSubmatch(trimmed)
	if len(m) < 2 {
		return nil
	}
	port, err := strconv.Atoi(m[1])
	if err != nil || port < 1 || port > 65535 {
		return nil
	}
	return &port
}

func MapWebsiteRow(r RowMap) models.Website {
	phpVersion := RowStr(r, "php_version")
	if phpVersion == "" {
		phpVersion = "8.4"
	}
	language := inferWebsiteLanguage(phpVersion, RowStr(r, "language"))
	runtimeVersion := RowStr(r, "runtime_version")
	if strings.TrimSpace(runtimeVersion) == "" {
		switch language {
		case "nodejs":
			runtimeVersion = "22 LTS"
		case "go":
			runtimeVersion = "1.24"
		default:
			runtimeVersion = phpVersion
		}
	}

	aliases := safeJSON[[]string](RowStr(r, "aliases_json"), []string{})
	if aliases == nil {
		aliases = []string{}
	}
	ports := safeJSON[[]int](RowStr(r, "ports_json"), []int{80})
	if len(ports) == 0 {
		ports = []int{80}
	}

	var ftpAccount *models.WebsiteFtpAccount
	if ftpRaw := RowStr(r, "ftp_account_json"); ftpRaw != "" {
		var parsed struct {
			Username string `json:"username"`
			Path     string `json:"path"`
		}
		if err := json.Unmarshal([]byte(ftpRaw), &parsed); err == nil && parsed.Username != "" {
			ftpAccount = &models.WebsiteFtpAccount{Username: parsed.Username, Path: parsed.Path}
		}
	}

	redirects := safeJSON[[]models.WebsiteRedirect](RowStr(r, "redirects_json"), []models.WebsiteRedirect{})
	if redirects == nil {
		redirects = []models.WebsiteRedirect{}
	}
	accessLogs := safeJSON[[]string](RowStr(r, "access_logs_json"), []string{})
	if accessLogs == nil {
		accessLogs = []string{}
	}
	errorLogs := safeJSON[[]string](RowStr(r, "error_logs_json"), []string{})
	if errorLogs == nil {
		errorLogs = []string{}
	}

	proxyTarget := RowStr(r, "proxy_target")
	appPort := RowIntPtr(r, "app_port")
	if appPort == nil {
		appPort = extractPortFromProxyTarget(proxyTarget)
		if appPort == nil {
			if language == "nodejs" {
				p := 3001
				appPort = &p
			} else if language == "go" {
				p := 8080
				appPort = &p
			}
		}
	}

	startCommand := RowStrPtr(r, "start_command")
	if startCommand == nil || *startCommand == "" {
		if language == "nodejs" {
			s := "node dist/server.js --cluster"
			startCommand = &s
		} else if language == "go" {
			s := "./bin/app"
			startCommand = &s
		}
	}

	webServer := RowStr(r, "web_server")
	if webServer == "" {
		webServer = "Nginx"
	}
	status := RowStr(r, "status")
	if status == "" {
		status = "active"
	}

	return models.Website{
		ID:               RowStr(r, "id"),
		Domain:           RowStr(r, "domain"),
		Aliases:          aliases,
		Ports:            ports,
		DocumentRoot:     RowStr(r, "document_root"),
		Description:      RowStr(r, "description"),
		WebServer:        webServer,
		Language:         language,
		RuntimeVersion:   runtimeVersion,
		AppPort:          appPort,
		StartCommand:     startCommand,
		PhpVersion:       phpVersion,
		SitePreset:       RowStr(r, "site_preset"),
		ProxyTarget:      proxyTarget,
		SslEnabled:       RowBool(r, "ssl_enabled"),
		SslExpiryDays:    RowIntPtr(r, "ssl_expiry_days"),
		FtpAccount:       ftpAccount,
		DatabaseName:     RowStrPtr(r, "database_name"),
		Status:           status,
		RequestsPerMin:   RowInt(r, "requests_per_min"),
		BandwidthMbToday: RowFloat(r, "bandwidth_mb_today"),
		VhostConfig:      RowStr(r, "vhost_config"),
		Redirects:        redirects,
		AccessLogs:       accessLogs,
		ErrorLogs:        errorLogs,
		CreatedAt:        RowStr(r, "created_at"),
	}
}

func MapPhpVersionRow(r RowMap) models.PhpVersionEntry {
	exts := safeJSON[[]models.PhpExtension](RowStr(r, "extensions_json"), []models.PhpExtension{})
	if exts == nil {
		exts = []models.PhpExtension{}
	}
	fpmStatus := RowStr(r, "fpm_status")
	if fpmStatus == "" {
		fpmStatus = "running"
	}
	pmMode := RowStr(r, "pm_mode")
	if pmMode == "" {
		pmMode = "dynamic"
	}
	return models.PhpVersionEntry{
		Version:           RowStr(r, "version"),
		Installed:         RowBool(r, "installed"),
		IsDefault:         RowBool(r, "is_default"),
		FpmStatus:         fpmStatus,
		MemoryLimit:       RowStr(r, "memory_limit"),
		MaxExecutionTime:  RowInt(r, "max_execution_time"),
		UploadMaxFilesize: RowStr(r, "upload_max_filesize"),
		PmMode:            pmMode,
		PmMaxChildren:     RowInt(r, "pm_max_children"),
		Extensions:        exts,
		PhpIniSnippet:     RowStr(r, "php_ini_snippet"),
	}
}

func MapRuntimeProcessRow(r RowMap) models.RuntimeProcess {
	return models.RuntimeProcess{
		ID:           RowStr(r, "id"),
		Name:         RowStr(r, "name"),
		Runtime:      RowStr(r, "runtime"),
		Version:      RowStr(r, "version"),
		Port:         RowInt(r, "port"),
		PID:          RowInt(r, "pid"),
		MemoryMB:     RowFloat(r, "memory_mb"),
		CPUPercent:   RowFloat(r, "cpu_percent"),
		Status:       RowStr(r, "status"),
		EntryCommand: RowStr(r, "entry_command"),
	}
}

func MapDatabaseRow(r RowMap) models.DatabaseInstance {
	return models.DatabaseInstance{
		ID:           RowStr(r, "id"),
		Name:         RowStr(r, "name"),
		Engine:       RowStr(r, "engine"),
		Version:      RowStr(r, "version"),
		SizeMB:       RowFloat(r, "size_mb"),
		TablesCount:  RowInt(r, "tables_count"),
		Charset:      RowStr(r, "charset"),
		Port:         RowInt(r, "port"),
		Host:         RowStr(r, "host"),
		Status:       RowStr(r, "status"),
		LastBackupAt: RowStrPtr(r, "last_backup_at"),
	}
}

func MapDatabaseUserRow(r RowMap) models.DatabaseUser {
	privs := safeJSON[[]string](RowStr(r, "privileges_json"), []string{})
	if privs == nil {
		privs = []string{}
	}
	dbs := safeJSON[[]string](RowStr(r, "databases_json"), []string{})
	if dbs == nil {
		dbs = []string{}
	}
	return models.DatabaseUser{
		ID:         RowStr(r, "id"),
		Username:   RowStr(r, "username"),
		Engine:     RowStr(r, "engine"),
		HostScope:  RowStr(r, "host_scope"),
		Privileges: privs,
		Databases:  dbs,
	}
}

func MapSslCertRow(r RowMap) models.SslCertificate {
	return models.SslCertificate{
		ID:            RowStr(r, "id"),
		Domain:        RowStr(r, "domain"),
		Issuer:        RowStr(r, "issuer"),
		ValidFrom:     RowStr(r, "valid_from"),
		ValidUntil:    RowStr(r, "valid_until"),
		DaysRemaining: RowInt(r, "days_remaining"),
		AutoRenew:     RowBool(r, "auto_renew"),
		Status:        RowStr(r, "status"),
		KeyType:       RowStr(r, "key_type"),
	}
}

func MapDeploymentRow(r RowMap) models.DeploymentRecord {
	envVars := safeJSON[[]models.DeploymentEnvVar](RowStr(r, "env_vars_json"), []models.DeploymentEnvVar{})
	if envVars == nil {
		envVars = []models.DeploymentEnvVar{}
	}
	logLines := safeJSON[[]string](RowStr(r, "log_lines_json"), []string{})
	if logLines == nil {
		logLines = []string{}
	}
	return models.DeploymentRecord{
		ID:                 RowStr(r, "id"),
		WebsiteID:          RowStr(r, "website_id"),
		AppName:            RowStr(r, "app_name"),
		Framework:          RowStr(r, "framework"),
		Repository:         RowStr(r, "repository"),
		Branch:             RowStr(r, "branch"),
		TargetPath:         RowStr(r, "target_path"),
		CommitHash:         RowStr(r, "commit_hash"),
		PreviousCommitHash: RowStr(r, "previous_commit_hash"),
		CommitMessage:      RowStr(r, "commit_message"),
		BuildCommand:       RowStr(r, "build_command"),
		DeployCommand:      RowStr(r, "deploy_command"),
		EnvVars:            envVars,
		Status:             RowStr(r, "status"),
		DurationSec:        RowInt(r, "duration_sec"),
		DeployedAt:         RowStr(r, "deployed_at"),
		LogLines:           logLines,
	}
}

func MapBackupRow(r RowMap) models.BackupArchive {
	return models.BackupArchive{
		ID:               RowStr(r, "id"),
		Name:             RowStr(r, "name"),
		BackupType:       RowStr(r, "backup_type"),
		StorageLocation:  RowStr(r, "storage_location"),
		SizeGB:           RowFloat(r, "size_gb"),
		Encrypted:        RowBool(r, "encrypted"),
		ChecksumVerified: RowBool(r, "checksum_verified"),
		Status:           RowStr(r, "status"),
		CreatedAt:        RowStr(r, "created_at"),
	}
}

func MapAlertRow(r RowMap) models.AlertEvent {
	return models.AlertEvent{
		ID:           RowStr(r, "id"),
		ServerName:   RowStr(r, "server_name"),
		Severity:     RowStr(r, "severity"),
		Category:     RowStr(r, "category"),
		Title:        RowStr(r, "title"),
		Detail:       RowStr(r, "detail"),
		Acknowledged: RowBool(r, "acknowledged"),
		CreatedAt:    RowStr(r, "created_at"),
	}
}

func MapThresholdsRow(r RowMap) models.AlertRuleThresholds {
	if r == nil {
		return models.InitialThresholds()
	}
	return models.AlertRuleThresholds{
		CPUPercent:      RowInt(r, "cpu_percent"),
		RAMPercent:      RowInt(r, "ram_percent"),
		DiskPercent:     RowInt(r, "disk_percent"),
		SSLExpiryDays:   RowInt(r, "ssl_expiry_days"),
		EmailEnabled:    RowBool(r, "email_enabled"),
		TelegramEnabled: RowBool(r, "telegram_enabled"),
		InAppEnabled:    RowBool(r, "in_app_enabled"),
	}
}

func MapApiTokenRow(r RowMap) models.ApiToken {
	return models.ApiToken{
		ID:         RowStr(r, "id"),
		Name:       RowStr(r, "name"),
		Prefix:     RowStr(r, "prefix"),
		Role:       RowStr(r, "role"),
		LastUsedAt: RowStr(r, "last_used_at"),
		ExpiresAt:  RowStr(r, "expires_at"),
	}
}

func MapAuditLogRow(r RowMap) models.AuditLogEntry {
	uid := "system"
	if s := RowStr(r, "user_id"); s != "" {
		uid = s
	}
	return models.AuditLogEntry{
		ID:         RowStr(r, "id"),
		UserID:     uid,
		UserEmail:  RowStr(r, "user_email"),
		ServerName: RowStr(r, "server_name"),
		Action:     RowStr(r, "action"),
		Resource:   RowStr(r, "resource"),
		Details:    RowStr(r, "details"),
		Severity:   RowStr(r, "severity"),
		IPAddress:  RowStr(r, "ip_address"),
		CreatedAt:  RowStr(r, "created_at"),
	}
}
