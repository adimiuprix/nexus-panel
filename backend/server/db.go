package server

// Port of server/db.ts — same SQLite database, same scrypt password hashing,
// same SHA-256 token digests, same row mappers.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	_ "github.com/glebarez/sqlite"
	"golang.org/x/crypto/scrypt"
	"nexus-panel/backend/types"
)

var regexpPort = regexp.MustCompile(`:(\d{1,5})(?:/|$)`)

func jsonUnmarshal(data []byte, dest any) error {
	return json.Unmarshal(data, dest)
}

var DB *sql.DB

// DbRow mirrors the TS Record<string, unknown> row shape.
type DbRow = map[string]any

func dbPath() string {
	if p := os.Getenv("NEXUS_DB_PATH"); p != "" {
		if abs, err := filepath.Abs(p); err == nil {
			return abs
		}
		return p
	}
	cwd, _ := os.Getwd()
	return filepath.Join(filepath.Dir(cwd), "db", "nexus-panel.sqlite")
}

func schemaPath() string {
	cwd, _ := os.Getwd()
	return filepath.Join(filepath.Dir(cwd), "db", "schema.sql")
}

func OpenDatabase() error {
	p := dbPath()
	_ = os.MkdirAll(filepath.Dir(p), 0o755)

	var err error
	DB, err = sql.Open("sqlite", p)
	if err != nil {
		return err
	}
	DB.SetMaxOpenConns(1)
	DB.SetMaxIdleConns(1)
	DB.SetConnMaxIdleTime(0)
	DB.SetConnMaxLifetime(0)

	for _, pragma := range []string{
		"PRAGMA journal_mode = DELETE;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA foreign_keys = ON;",
	} {
		if _, err := DB.Exec(pragma); err != nil {
			return fmt.Errorf("pragma %q: %w", pragma, err)
		}
	}

	schemaBytes, err := os.ReadFile(schemaPath())
	if err != nil {
		return fmt.Errorf("read schema.sql: %w", err)
	}
	if _, err := DB.Exec(string(schemaBytes)); err != nil {
		return fmt.Errorf("apply schema: %w", err)
	}

	if err := seedDatabaseIfEmpty(); err != nil {
		return fmt.Errorf("seed: %w", err)
	}
	return nil
}

func CloseDatabase() {
	if DB != nil {
		_ = DB.Close()
	}
}

// seedDatabaseIfEmpty inserts the single administrator account that the
// initial-setup flow requires (mirrors INITIAL_USERS from seedData.ts).
func seedDatabaseIfEmpty() error {
	var userCount int
	if err := DB.QueryRow("SELECT COUNT(*) FROM users").Scan(&userCount); err != nil {
		return err
	}
	if userCount > 0 {
		return nil
	}
	_, err := DB.Exec(`
		INSERT INTO users (name, email, role, status, two_factor_enabled, password_hash, last_login_at, avatar_url)
		VALUES (?, ?, ?, ?, 0, NULL, ?, NULL)
	`, "Nexus Administrator", "admin@nexuspanel.io", "Super Administrator", "Active", "Never")
	return err
}

/* --- Query helpers --- */

func QueryMaps(query string, args ...any) []DbRow {
	rows, err := DB.Query(query, args...)
	if err != nil {
		return []DbRow{}
	}
	defer rows.Close()
	out := []DbRow{}
	for rows.Next() {
		m, err := scanMap(rows)
		if err != nil {
			continue
		}
		out = append(out, m)
	}
	return out
}

func GetMap(query string, args ...any) (DbRow, bool) {
	rows, err := DB.Query(query, args...)
	if err != nil {
		return nil, false
	}
	defer rows.Close()
	if rows.Next() {
		m, err := scanMap(rows)
		if err != nil {
			return nil, false
		}
		return m, true
	}
	return nil, false
}

func scanMap(rows *sql.Rows) (DbRow, error) {
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	if err := rows.Scan(ptrs...); err != nil {
		return nil, err
	}
	m := DbRow{}
	for i, c := range cols {
		v := vals[i]
		if b, ok := v.([]byte); ok {
			m[c] = string(b)
		} else {
			m[c] = v
		}
	}
	return m, nil
}

func Exec(query string, args ...any) (int64, error) {
	res, err := DB.Exec(query, args...)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	return id, nil
}

// Row value getters (mirror JS Number()/String()/Boolean() coercions).

func rowStr(row DbRow, key string) string {
	v, ok := row[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		return fmt.Sprintf("%v", t)
	}
}

func rowNum(row DbRow, key string) float64 {
	v, ok := row[key]
	if !ok || v == nil {
		return 0
	}
	switch t := v.(type) {
	case int64:
		return float64(t)
	case float64:
		return t
	case string:
		n, _ := strconv.ParseFloat(t, 64)
		return n
	default:
		return 0
	}
}

func rowInt(row DbRow, key string) int64 {
	return int64(rowNum(row, key))
}

func rowBool(row DbRow, key string) bool {
	v, ok := row[key]
	if !ok || v == nil {
		return false
	}
	switch t := v.(type) {
	case bool:
		return t
	case int64:
		return t != 0
	case float64:
		return t != 0
	default:
		return false
	}
}

func rowIntPtr(row DbRow, key string) *int {
	v, ok := row[key]
	if !ok || v == nil {
		return nil
	}
	n := int(rowInt(row, key))
	return &n
}

func rowFloatPtr(row DbRow, key string) *float64 {
	v, ok := row[key]
	if !ok || v == nil {
		return nil
	}
	n := rowNum(row, key)
	return &n
}

func rowStrPtr(row DbRow, key string) *string {
	v, ok := row[key]
	if !ok || v == nil {
		return nil
	}
	s := rowStr(row, key)
	return &s
}

func safeJsonStrings(raw any) []string {
	out := []string{}
	s, ok := raw.(string)
	if !ok || s == "" {
		return out
	}
	var arr []string
	if err := jsonUnmarshal([]byte(s), &arr); err != nil {
		return out
	}
	return arr
}

func safeJsonRaw(raw any, dest any) bool {
	s, ok := raw.(string)
	if !ok || s == "" {
		return false
	}
	return jsonUnmarshal([]byte(s), dest) == nil
}

/* --- Secret hashing (identical to Node's server/db.ts) --- */

func HashSecret(secret string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	derived, err := scrypt.Key([]byte(secret), salt, 16384, 8, 1, 64)
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%s:%s", hex.EncodeToString(salt), hex.EncodeToString(derived))
}

func VerifySecret(secret, storedHash string) bool {
	if storedHash == "" || !strings.Contains(storedHash, ":") {
		return false
	}
	parts := strings.SplitN(storedHash, ":", 2)
	saltHex, expectedHex := parts[0], parts[1]
	if saltHex == "" || expectedHex == "" {
		return false
	}
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		return false
	}
	expected, err := hex.DecodeString(expectedHex)
	if err != nil {
		return false
	}
	actual, err := scrypt.Key([]byte(secret), salt, 16384, 8, 1, 64)
	if err != nil {
		return false
	}
	return hmac.Equal(actual, expected)
}

func TimingSafeStringMatch(input, expected string) bool {
	a := sha256.Sum256([]byte(input))
	b := sha256.Sum256([]byte(expected))
	return hmac.Equal(a[:], b[:])
}

func DigestToken(rawToken string) string {
	h := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(h[:])
}

/* --- Row Mappers (port of db.ts map*Row) --- */

func MapUserRow(row DbRow) types.UserAccount {
	return types.UserAccount{
		ID:               uint(rowInt(row, "id")),
		Name:             rowStr(row, "name"),
		Email:            rowStr(row, "email"),
		Role:             rowStr(row, "role"),
		Status:           rowStr(row, "status"),
		TwoFactorEnabled: rowBool(row, "two_factor_enabled"),
		LastLoginAt:      rowStr(row, "last_login_at"),
		AvatarURL:        rowStrPtr(row, "avatar_url"),
	}
}

func MapServerRow(row DbRow) types.ServerNode {
	tags := safeJsonStrings(row["tags_json"])
	if tags == nil {
		tags = []string{}
	}
	partitions := []types.DiskPartition{}
	_ = safeJsonRaw(row["partitions_json"], &partitions)
	interfaces := []types.NetworkInterface{}
	_ = safeJsonRaw(row["interfaces_json"], &interfaces)
	return types.ServerNode{
		ID:                rowStr(row, "id"),
		Name:              rowStr(row, "name"),
		Hostname:          rowStr(row, "hostname"),
		IPAddress:         rowStr(row, "ip_address"),
		PublicIP:          rowStr(row, "public_ip"),
		OS:                rowStr(row, "os"),
		KernelVersion:     rowStr(row, "kernel_version"),
		Architecture:      rowStr(row, "architecture"),
		CPUModel:          rowStr(row, "cpu_model"),
		CPUCores:          int(rowInt(row, "cpu_cores")),
		RAMTotalGB:        rowNum(row, "ram_total_gb"),
		RAMUsedGB:         rowNum(row, "ram_used_gb"),
		SwapTotalGB:       rowNum(row, "swap_total_gb"),
		SwapUsedGB:        rowNum(row, "swap_used_gb"),
		DiskTotalGB:       rowNum(row, "disk_total_gb"),
		DiskUsedGB:        rowNum(row, "disk_used_gb"),
		CPUUsage:          rowNum(row, "cpu_usage"),
		LoadAverage:       [3]float64{rowNum(row, "load_avg_1"), rowNum(row, "load_avg_5"), rowNum(row, "load_avg_15")},
		NetworkInMbps:     rowNum(row, "network_in_mbps"),
		NetworkOutMbps:    rowNum(row, "network_out_mbps"),
		UptimeSeconds:     rowInt(row, "uptime_seconds"),
		ProcessCount:      int(rowInt(row, "process_count")),
		TemperatureCelsius: rowFloatPtr(row, "temperature_celsius"),
		Status:            rowStr(row, "status"),
		AgentStatus:       rowStr(row, "agent_status"),
		AgentVersion:      rowStr(row, "agent_version"),
		EnrollmentToken:   rowStrPtr(row, "enrollment_token"),
		Group:             rowStr(row, "server_group"),
		Tags:              tags,
		Region:            rowStr(row, "region"),
		LastSeenAt:        rowStr(row, "last_seen_at"),
		IsLiveHost:        rowBool(row, "is_live_host"),
		Partitions:        partitions,
		Interfaces:        interfaces,
	}
}

func inferWebsiteLanguage(phpVersion string, explicitLang any) string {
	if s, ok := explicitLang.(string); ok && s == "php" || s == "nodejs" || s == "go" {
		return s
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

func extractPortFromProxyTarget(proxyTarget any) *int {
	s, ok := proxyTarget.(string)
	if !ok || strings.TrimSpace(s) == "" {
		return nil
	}
	m := regexpPort.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return nil
	}
	port, err := strconv.Atoi(m[1])
	if err != nil || port < 1 || port > 65535 {
		return nil
	}
	return &port
}

func MapWebsiteRow(row DbRow) types.Website {
	phpVersion := rowStr(row, "php_version")
	if phpVersion == "" {
		phpVersion = "8.4"
	}
	language := inferWebsiteLanguage(phpVersion, row["language"])
	runtimeVersion := rowStr(row, "runtime_version")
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
	aliases := safeJsonStrings(row["aliases_json"])
	if aliases == nil {
		aliases = []string{}
	}
	ports := []int{}
	_ = safeJsonRaw(row["ports_json"], &ports)
	if len(ports) == 0 {
		ports = []int{80}
	}
	ftp := types.FtpAccount{}
	var ftpAccount *types.FtpAccount
	if safeJsonRaw(row["ftp_account_json"], &ftp) && ftp.Username != "" {
		ftpAccount = &ftp
	}
	redirects := []types.WebsiteRedirect{}
	_ = safeJsonRaw(row["redirects_json"], &redirects)
	accessLogs := []string{}
	_ = safeJsonRaw(row["access_logs_json"], &accessLogs)
	errorLogs := []string{}
	_ = safeJsonRaw(row["error_logs_json"], &errorLogs)
	_ = extractPortFromProxyTarget(row["proxy_target"])
	appPort := rowIntPtr(row, "app_port")
	if appPort == nil {
		appPort = extractPortFromProxyTarget(row["proxy_target"])
		if appPort == nil {
			if language == "nodejs" {
				v := 3001
				appPort = &v
			} else if language == "go" {
				v := 8080
				appPort = &v
			}
		}
	}
	var startCommand *string
	if sc := rowStrPtr(row, "start_command"); sc != nil && *sc != "" {
		startCommand = sc
	} else {
		switch language {
		case "nodejs":
			s := "node dist/server.js --cluster"
			startCommand = &s
		case "go":
			s := "./bin/app"
			startCommand = &s
		}
	}
	return types.Website{
		ID:               rowStr(row, "id"),
		ServerID:         rowStr(row, "server_id"),
		Domain:           rowStr(row, "domain"),
		Aliases:          aliases,
		Ports:            ports,
		DocumentRoot:     rowStr(row, "document_root"),
		Description:      rowStrPtr(row, "description"),
		WebServer:        rowStr(row, "web_server"),
		Language:         language,
		RuntimeVersion:   runtimeVersion,
		AppPort:          appPort,
		StartCommand:     startCommand,
		PhpVersion:       phpVersion,
		SitePreset:       rowStrPtr(row, "site_preset"),
		ProxyTarget:     rowStrPtr(row, "proxy_target"),
		SSLEnabled:       rowBool(row, "ssl_enabled"),
		SSLExpiryDays:   rowIntPtr(row, "ssl_expiry_days"),
		FTPAccount:      ftpAccount,
		DatabaseName:    rowStrPtr(row, "database_name"),
		Status:          rowStr(row, "status"),
		RequestsPerMin:   int(rowInt(row, "requests_per_min")),
		BandwidthMbToday: rowNum(row, "bandwidth_mb_today"),
		VhostConfig:     rowStr(row, "vhost_config"),
		Redirects:        redirects,
		AccessLogs:       accessLogs,
		ErrorLogs:        errorLogs,
		CreatedAt:        rowStr(row, "created_at"),
	}
}

func MapPhpVersionRow(row DbRow) types.PhpVersionEntry {
	extensions := []types.PhpExtension{}
	_ = safeJsonRaw(row["extensions_json"], &extensions)
	return types.PhpVersionEntry{
		Version:           rowStr(row, "version"),
		Installed:         rowBool(row, "installed"),
		IsDefault:         rowBool(row, "is_default"),
		FpmStatus:         rowStr(row, "fpm_status"),
		MemoryLimit:       rowStr(row, "memory_limit"),
		MaxExecutionTime:  int(rowInt(row, "max_execution_time")),
		UploadMaxFilesize: rowStr(row, "upload_max_filesize"),
		PmMode:            rowStr(row, "pm_mode"),
		PmMaxChildren:     int(rowInt(row, "pm_max_children")),
		Extensions:        extensions,
		PhpIniSnippet:     rowStr(row, "php_ini_snippet"),
	}
}

func MapRuntimeProcessRow(row DbRow) types.RuntimeProcess {
	return types.RuntimeProcess{
		ID:           rowStr(row, "id"),
		ServerID:     rowStr(row, "server_id"),
		Name:         rowStr(row, "name"),
		Runtime:      rowStr(row, "runtime"),
		Version:      rowStr(row, "version"),
		Port:         int(rowInt(row, "port")),
		Pid:          int(rowInt(row, "pid")),
		MemoryMB:     rowNum(row, "memory_mb"),
		CpuPercent:   rowNum(row, "cpu_percent"),
		Status:       rowStr(row, "status"),
		EntryCommand: rowStr(row, "entry_command"),
	}
}

func MapDatabaseRow(row DbRow) types.DatabaseInstance {
	return types.DatabaseInstance{
		ID:           rowStr(row, "id"),
		ServerID:     rowStr(row, "server_id"),
		Name:         rowStr(row, "name"),
		Engine:       rowStr(row, "engine"),
		Version:      rowStr(row, "version"),
		SizeMB:       rowNum(row, "size_mb"),
		TablesCount:  int(rowInt(row, "tables_count")),
		Charset:      rowStr(row, "charset"),
		Port:         int(rowInt(row, "port")),
		Host:         rowStr(row, "host"),
		Status:       rowStr(row, "status"),
		LastBackupAt: rowStrPtr(row, "last_backup_at"),
	}
}

func MapDatabaseUserRow(row DbRow) types.DatabaseUser {
	privileges := safeJsonStrings(row["privileges_json"])
	if privileges == nil {
		privileges = []string{}
	}
	databases := safeJsonStrings(row["databases_json"])
	if databases == nil {
		databases = []string{}
	}
	return types.DatabaseUser{
		ID:         rowStr(row, "id"),
		ServerID:   rowStr(row, "server_id"),
		Username:   rowStr(row, "username"),
		Engine:     rowStr(row, "engine"),
		HostScope:  rowStr(row, "host_scope"),
		Privileges: privileges,
		Databases:  databases,
	}
}

func MapFileRow(row DbRow) types.FileEntry {
	return types.FileEntry{
		Name:        rowStr(row, "name"),
		Path:        rowStr(row, "path"),
		Type:        rowStr(row, "type"),
		SizeBytes:   rowInt(row, "size_bytes"),
		Permissions: rowStr(row, "permissions"),
		Owner:       rowStr(row, "owner"),
		ModifiedAt:  rowStr(row, "modified_at"),
		Content:     rowStrPtr(row, "content"),
		OriginalDir: rowStrPtr(row, "original_dir"),
	}
}

func MapFirewallRuleRow(row DbRow) types.FirewallRule {
	return types.FirewallRule{
		ID:        rowStr(row, "id"),
		ServerID:  rowStr(row, "server_id"),
		Port:      rowStr(row, "port"),
		Protocol:  rowStr(row, "protocol"),
		Action:    rowStr(row, "action"),
		SourceIP:  rowStr(row, "source_ip"),
		Comment:   rowStr(row, "comment"),
		Protected: rowBool(row, "protected"),
	}
}

func MapFail2banRow(row DbRow) types.Fail2banJail {
	banned := safeJsonStrings(row["banned_ips_json"])
	if banned == nil {
		banned = []string{}
	}
	return types.Fail2banJail{
		ID:                rowStr(row, "id"),
		ServerID:          rowStr(row, "server_id"),
		Jail:              rowStr(row, "jail"),
		Status:            rowStr(row, "status"),
		FailedAttempts24h: int(rowInt(row, "failed_attempts_24h")),
		BannedIps:         banned,
		MaxRetry:          int(rowInt(row, "max_retry")),
		BanTimeMinutes:    int(rowInt(row, "ban_time_minutes")),
	}
}

func MapSslCertRow(row DbRow) types.SslCertificate {
	return types.SslCertificate{
		ID:            rowStr(row, "id"),
		ServerID:      rowStr(row, "server_id"),
		Domain:        rowStr(row, "domain"),
		Issuer:        rowStr(row, "issuer"),
		ValidFrom:     rowStr(row, "valid_from"),
		ValidUntil:    rowStr(row, "valid_until"),
		DaysRemaining: int(rowInt(row, "days_remaining")),
		AutoRenew:     rowBool(row, "auto_renew"),
		Status:        rowStr(row, "status"),
		KeyType:       rowStr(row, "key_type"),
	}
}

func MapDeploymentRow(row DbRow) types.DeploymentRecord {
	envVars := []types.EnvVar{}
	_ = safeJsonRaw(row["env_vars_json"], &envVars)
	logLines := []string{}
	_ = safeJsonRaw(row["log_lines_json"], &logLines)
	return types.DeploymentRecord{
		ID:            rowStr(row, "id"),
		ServerID:      rowStr(row, "server_id"),
		WebsiteID:     rowStr(row, "website_id"),
		AppName:       rowStr(row, "app_name"),
		Framework:     rowStr(row, "framework"),
		Repository:    rowStr(row, "repository"),
		Branch:        rowStr(row, "branch"),
		CommitHash:    rowStr(row, "commit_hash"),
		BuildCommand:  rowStr(row, "build_command"),
		DeployCommand: rowStr(row, "deploy_command"),
		EnvVars:       envVars,
		Status:        rowStr(row, "status"),
		DurationSec:   int(rowInt(row, "duration_sec")),
		DeployedAt:    rowStr(row, "deployed_at"),
		LogLines:      logLines,
	}
}

func MapServiceRow(row DbRow) types.SystemService {
	logs := []string{}
	_ = safeJsonRaw(row["recent_logs_json"], &logs)
	return types.SystemService{
		Name:          rowStr(row, "name"),
		ServerID:      rowStr(row, "server_id"),
		DisplayName:   rowStr(row, "display_name"),
		Category:      rowStr(row, "category"),
		Status:        rowStr(row, "status"),
		EnabledOnBoot: rowBool(row, "enabled_on_boot"),
		MemoryMB:      rowNum(row, "memory_mb"),
		CpuPercent:    rowNum(row, "cpu_percent"),
		Uptime:        rowStr(row, "uptime"),
		RecentLogs:    logs,
	}
}

func MapCronJobRow(row DbRow) types.CronJob {
	return types.CronJob{
		ID:            rowStr(row, "id"),
		ServerID:      rowStr(row, "server_id"),
		Name:          rowStr(row, "name"),
		Expression:    rowStr(row, "expression"),
		HumanSchedule: rowStr(row, "human_schedule"),
		Command:       rowStr(row, "command"),
		User:          rowStr(row, "sys_user"),
		Enabled:       rowBool(row, "enabled"),
		LastRunAt:     rowStr(row, "last_run_at"),
		LastExitCode:  int(rowInt(row, "last_exit_code")),
		NextRunAt:     rowStr(row, "next_run_at"),
	}
}

func MapBackupRow(row DbRow) types.BackupArchive {
	return types.BackupArchive{
		ID:               rowStr(row, "id"),
		ServerID:         rowStr(row, "server_id"),
		Name:             rowStr(row, "name"),
		BackupType:       rowStr(row, "backup_type"),
		StorageLocation:  rowStr(row, "storage_location"),
		SizeGb:           rowNum(row, "size_gb"),
		Encrypted:        rowBool(row, "encrypted"),
		ChecksumVerified: rowBool(row, "checksum_verified"),
		Status:           rowStr(row, "status"),
		CreatedAt:        rowStr(row, "created_at"),
	}
}

func MapAlertRow(row DbRow) types.AlertEvent {
	return types.AlertEvent{
		ID:           rowStr(row, "id"),
		ServerID:     rowStr(row, "server_id"),
		ServerName:   rowStr(row, "server_name"),
		Severity:     rowStr(row, "severity"),
		Category:     rowStr(row, "category"),
		Title:        rowStr(row, "title"),
		Detail:       rowStr(row, "detail"),
		Acknowledged: rowBool(row, "acknowledged"),
		CreatedAt:    rowStr(row, "created_at"),
	}
}

func MapThresholdsRow(row DbRow) types.AlertRuleThresholds {
	if row == nil {
		return types.InitialThresholds()
	}
	return types.AlertRuleThresholds{
		CpuPercent:      int(rowInt(row, "cpu_percent")),
		RamPercent:      int(rowInt(row, "ram_percent")),
		DiskPercent:     int(rowInt(row, "disk_percent")),
		SSLExpiryDays:   int(rowInt(row, "ssl_expiry_days")),
		EmailEnabled:    rowBool(row, "email_enabled"),
		TelegramEnabled: rowBool(row, "telegram_enabled"),
		InAppEnabled:    rowBool(row, "in_app_enabled"),
	}
}

func MapApiTokenRow(row DbRow) types.ApiToken {
	return types.ApiToken{
		ID:         rowStr(row, "id"),
		Name:       rowStr(row, "name"),
		Prefix:     rowStr(row, "prefix"),
		Role:       rowStr(row, "role"),
		LastUsedAt: rowStr(row, "last_used_at"),
		ExpiresAt:  rowStr(row, "expires_at"),
	}
}

func MapAuditLogRow(row DbRow) types.AuditLogEntry {
	userID := "system"
	if v, ok := row["user_id"]; ok && v != nil {
		userID = rowStr(row, "user_id")
	}
	return types.AuditLogEntry{
		ID:         rowStr(row, "id"),
		UserID:     userID,
		UserEmail:  rowStr(row, "user_email"),
		ServerID:   rowStr(row, "server_id"),
		ServerName: rowStr(row, "server_name"),
		Action:     rowStr(row, "action"),
		Resource:   rowStr(row, "resource"),
		Details:    rowStr(row, "details"),
		Severity:   rowStr(row, "severity"),
		IPAddress:  rowStr(row, "ip_address"),
		CreatedAt:  rowStr(row, "created_at"),
	}
}


/* --- Exported row getter aliases for the services package --- */

func RowStr(row DbRow, key string) string { return rowStr(row, key) }
func RowNum(row DbRow, key string) float64 { return rowNum(row, key) }
func RowInt(row DbRow, key string) int64 { return rowInt(row, key) }
func RowBool(row DbRow, key string) bool { return rowBool(row, key) }
