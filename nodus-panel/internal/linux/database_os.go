package linux

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type DbDefaults struct {
	Engine        string
	Version       string
	Port          int
	Charset       string
	Collation     string
	EnvConnection string
	DsnProtocol   string
}

type DbProvisionResult struct {
	DbDefaults
	SyncedToOs bool
	Note       string
}

var (
	dbNameIdentRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{1,48}$`)
	dbUserIdentRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{1,32}$`)
	psqlCleanDbRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,62}$`)
	pgVerRe       = regexp.MustCompile(`\d+\.\d+`)
	mysqlVerRe    = regexp.MustCompile(`\d+\.\d+\.\d+`)
	safeArchiveRe = regexp.MustCompile(`[^a-zA-Z0-9._-]`)
)

func NormalizeDatabaseEngine(raw string) string {
	key := strings.ToLower(strings.NewReplacer(" ", "", "_", "", "-", "").Replace(strings.TrimSpace(raw)))
	switch key {
	case "mysql":
		return "MySQL"
	case "mariadb", "mariadbsql":
		return "MariaDB"
	case "postgresql", "postgres", "pgsql":
		return "PostgreSQL"
	default:
		return ""
	}
}

func ResolveDatabaseDefaults(engine, rawCharset string) DbDefaults {
	cleaned := strings.TrimSpace(rawCharset)
	if engine == "PostgreSQL" {
		upper := strings.ToUpper(cleaned)
		charset := "UTF8"
		if upper == "LATIN1" || upper == "SQL_ASCII" {
			charset = upper
		}
		return DbDefaults{
			Engine:        engine,
			Version:       "16.4",
			Port:          5432,
			Charset:       charset,
			Collation:     "en_US.UTF-8",
			EnvConnection: "pgsql",
			DsnProtocol:   "postgresql",
		}
	}

	lower := strings.ToLower(cleaned)
	charset := "utf8mb4"
	if lower == "utf8mb3" || lower == "utf8" || lower == "latin1" || lower == "ascii" {
		charset = lower
	}
	collation := "ascii_general_ci"
	switch {
	case charset == "utf8mb4":
		collation = "utf8mb4_unicode_ci"
	case charset == "utf8" || charset == "utf8mb3":
		collation = charset + "_unicode_ci"
	case charset == "latin1":
		collation = "latin1_swedish_ci"
	}

	ver := "8.0.40"
	if engine == "MariaDB" {
		ver = "11.4.3"
	}
	return DbDefaults{
		Engine:        engine,
		Version:       ver,
		Port:          3306,
		Charset:       charset,
		Collation:     collation,
		EnvConnection: "mysql",
		DsnProtocol:   "mysql",
	}
}

func escapeMySQLLiteral(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	return strings.ReplaceAll(v, `'`, `\'`)
}

func escapePgLiteral(v string) string {
	return strings.ReplaceAll(v, `'`, `''`)
}

func runPsqlCommand(database, sqlInput string) SafeExecResult {
	psqlBin := FindBinary("psql")
	if psqlBin == "" {
		return SafeExecResult{Available: false, Code: 127, Stderr: `Executable "psql" is not installed on this host.`}
	}
	cleanDb := "postgres"
	if psqlCleanDbRe.MatchString(database) {
		cleanDb = database
	}
	opts := &ExecOptions{Input: sqlInput, Timeout: 20 * time.Second}
	if os.Geteuid() == 0 && FindBinary("runuser") != "" {
		res := RunSafeCommand("runuser", []string{"-u", "postgres", "--", psqlBin, "-v", "ON_ERROR_STOP=1", "-tA", "-d", cleanDb}, opts)
		if res.Success || !strings.Contains(res.Stderr, "user postgres does not exist") {
			return res
		}
	}
	return RunSafeCommand(psqlBin, []string{"-v", "ON_ERROR_STOP=1", "-tA", "-d", cleanDb}, opts)
}

func ProvisionDatabaseOnOs(engine, name, username, password, charset string) DbProvisionResult {
	defaults := ResolveDatabaseDefaults(engine, charset)
	cleanName := strings.TrimSpace(name)
	cleanUser := strings.TrimSpace(username)

	if !dbNameIdentRe.MatchString(cleanName) {
		return DbProvisionResult{DbDefaults: defaults, Note: "Invalid database name identifier."}
	}
	if cleanUser != "" && !dbUserIdentRe.MatchString(cleanUser) {
		return DbProvisionResult{DbDefaults: defaults, Note: "Invalid database username identifier."}
	}
	if len(password) < 8 || strings.ContainsAny(password, "\x00\r\n") {
		return DbProvisionResult{DbDefaults: defaults, Note: "Invalid database password."}
	}

	if defaults.Engine == "PostgreSQL" {
		ready := RunSafeCommand("pg_isready", []string{"-q"}, nil)
		if !ready.Available || !ready.Success {
			return DbProvisionResult{DbDefaults: defaults, Note: "PostgreSQL daemon unavailable on host; saved configuration in panel DB."}
		}
		escPass := escapePgLiteral(password)
		if cleanUser != "" {
			roleSQL := fmt.Sprintf("DO $$\nBEGIN\n  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '%s') THEN\n    CREATE ROLE \"%s\" WITH LOGIN PASSWORD '%s';\n  ELSE\n    ALTER ROLE \"%s\" WITH LOGIN PASSWORD '%s';\n  END IF;\nEND\n$$;\n", cleanUser, cleanUser, escPass, cleanUser, escPass)
			roleRes := runPsqlCommand("postgres", roleSQL)
			if !roleRes.Success {
				return DbProvisionResult{DbDefaults: defaults, Note: fmt.Sprintf("PostgreSQL role setup warning (%s); saved in panel DB.", roleRes.Stderr)}
			}
		}
		existsRes := runPsqlCommand("postgres", fmt.Sprintf("SELECT 1 FROM pg_database WHERE datname = '%s';\n", cleanName))
		if existsRes.Success && !strings.Contains(existsRes.Stdout, "1") {
			ownerClause := ""
			if cleanUser != "" {
				ownerClause = fmt.Sprintf(` OWNER "%s"`, cleanUser)
			}
			createRes := runPsqlCommand("postgres", fmt.Sprintf(`CREATE DATABASE "%s" WITH%s ENCODING '%s' TEMPLATE template0;`+"\n", cleanName, ownerClause, defaults.Charset))
			if !createRes.Success {
				return DbProvisionResult{DbDefaults: defaults, Note: fmt.Sprintf("PostgreSQL database creation failed (%s); saved in panel DB.", createRes.Stderr)}
			}
		}
		if cleanUser != "" {
			runPsqlCommand(cleanName, fmt.Sprintf("GRANT ALL PRIVILEGES ON DATABASE \"%s\" TO \"%s\";\nALTER SCHEMA public OWNER TO \"%s\";\nGRANT ALL ON SCHEMA public TO \"%s\";\n", cleanName, cleanUser, cleanUser, cleanUser))
		}
		if verRes := runPsqlCommand("postgres", "SHOW server_version;\n"); verRes.Success && verRes.Stdout != "" {
			if m := pgVerRe.FindString(verRes.Stdout); m != "" {
				defaults.Version = m
			}
		}
		userSuffix := ""
		if cleanUser != "" {
			userSuffix = fmt.Sprintf(` and role "%s"`, cleanUser)
		}
		return DbProvisionResult{
			DbDefaults: defaults,
			SyncedToOs: true,
			Note:       fmt.Sprintf(`Provisioned PostgreSQL database "%s" (%s)%s.`, cleanName, defaults.Charset, userSuffix),
		}
	}

	adminBin := FindBinary("mysqladmin")
	if adminBin == "" {
		adminBin = FindBinary("mariadb-admin")
	}
	cliBin := FindBinary("mysql")
	if cliBin == "" {
		cliBin = FindBinary("mariadb")
	}
	if defaults.Engine == "MariaDB" {
		if b := FindBinary("mariadb-admin"); b != "" {
			adminBin = b
		}
		if b := FindBinary("mariadb"); b != "" {
			cliBin = b
		}
	}
	if adminBin == "" || cliBin == "" {
		return DbProvisionResult{DbDefaults: defaults, Note: defaults.Engine + " client/daemon unavailable on host; saved configuration in panel DB."}
	}
	if ping := RunSafeCommand(adminBin, []string{"ping", "--silent"}, nil); !ping.Success {
		return DbProvisionResult{DbDefaults: defaults, Note: defaults.Engine + " service is stopped/unreachable; saved configuration in panel DB."}
	}

	escPass := escapeMySQLLiteral(password)
	stmts := []string{
		fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET %s COLLATE %s;", cleanName, defaults.Charset, defaults.Collation),
	}
	if cleanUser != "" {
		stmts = append(stmts,
			fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'127.0.0.1' IDENTIFIED BY '%s';", cleanUser, escPass),
			fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'localhost' IDENTIFIED BY '%s';", cleanUser, escPass),
			fmt.Sprintf("ALTER USER '%s'@'127.0.0.1' IDENTIFIED BY '%s';", cleanUser, escPass),
			fmt.Sprintf("ALTER USER '%s'@'localhost' IDENTIFIED BY '%s';", cleanUser, escPass),
			fmt.Sprintf("GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'127.0.0.1';", cleanName, cleanUser),
			fmt.Sprintf("GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'localhost';", cleanName, cleanUser),
			"FLUSH PRIVILEGES;",
		)
	}
	execRes := RunSafeCommand(cliBin, []string{"--batch"}, &ExecOptions{Input: strings.Join(stmts, "\n") + "\n", Timeout: 20 * time.Second})
	if !execRes.Success {
		return DbProvisionResult{DbDefaults: defaults, Note: fmt.Sprintf("%s provisioning warning (%s); saved in panel DB.", defaults.Engine, execRes.Stderr)}
	}
	if verRes := RunSafeCommand(cliBin, []string{"-Nse", "SELECT VERSION();"}, nil); verRes.Success && verRes.Stdout != "" {
		if m := mysqlVerRe.FindString(verRes.Stdout); m != "" {
			defaults.Version = m
		}
	}
	userSuffix := ""
	if cleanUser != "" {
		userSuffix = fmt.Sprintf(` and user "%s"@127.0.0.1/localhost`, cleanUser)
	}
	return DbProvisionResult{
		DbDefaults: defaults,
		SyncedToOs: true,
		Note:       fmt.Sprintf(`Provisioned %s database "%s" (%s)%s.`, defaults.Engine, cleanName, defaults.Charset, userSuffix),
	}
}

func DropDatabaseOnOs(name, engine string) (removed bool, note string) {
	cleanName := strings.TrimSpace(name)
	if !dbNameIdentRe.MatchString(cleanName) {
		return false, "Invalid database identifier."
	}
	if engine == "PostgreSQL" {
		ready := RunSafeCommand("pg_isready", []string{"-q"}, nil)
		if !ready.Available || !ready.Success {
			return false, "PostgreSQL unavailable on host."
		}
		res := runPsqlCommand("postgres", fmt.Sprintf("DROP DATABASE IF EXISTS \"%s\";\n", cleanName))
		if res.Success {
			return true, "Dropped PostgreSQL database " + cleanName + "."
		}
		if res.Stderr != "" {
			return false, res.Stderr
		}
		return false, "Drop skipped."
	}

	adminBin := FindBinary("mysqladmin")
	if adminBin == "" {
		adminBin = FindBinary("mariadb-admin")
	}
	cliBin := FindBinary("mysql")
	if cliBin == "" {
		cliBin = FindBinary("mariadb")
	}
	if engine == "MariaDB" {
		if b := FindBinary("mariadb-admin"); b != "" {
			adminBin = b
		}
		if b := FindBinary("mariadb"); b != "" {
			cliBin = b
		}
	}
	if adminBin == "" || cliBin == "" {
		return false, engine + " CLI unavailable on host."
	}
	if ping := RunSafeCommand(adminBin, []string{"ping", "--silent"}, nil); !ping.Success {
		return false, engine + " daemon not running."
	}
	res := RunSafeCommand(cliBin, []string{"--batch"}, &ExecOptions{Input: fmt.Sprintf("DROP DATABASE IF EXISTS `%s`;\n", cleanName), Timeout: 15 * time.Second})
	if res.Success {
		return true, fmt.Sprintf("Dropped %s database %s.", engine, cleanName)
	}
	if res.Stderr != "" {
		return false, res.Stderr
	}
	return false, "Drop skipped."
}

func ResolveBackupStorageDir() string {
	sysDir := "/var/backups/nexus"
	if os.MkdirAll(sysDir, 0o755) == nil {
		probe := filepath.Join(sysDir, ".writecheck")
		if os.WriteFile(probe, []byte("ok"), 0o644) == nil {
			_ = os.Remove(probe)
			return sysDir
		}
	}
	cwd, _ := os.Getwd()
	local := filepath.Join(cwd, "db", "backups")
	if _, err := os.Stat(filepath.Join(cwd, "db")); err != nil {
		if _, err2 := os.Stat(filepath.Join(cwd, "..", "db")); err2 == nil {
			local = filepath.Join(cwd, "..", "db", "backups")
		}
	}
	_ = os.MkdirAll(local, 0o755)
	return local
}

func CreateBackupArchiveOnDisk(archiveName, backupType, sqlitePath string) (filePath string, sizeGb float64, sha256Hex string, err error) {
	backupDir := ResolveBackupStorageDir()
	safeName := safeArchiveRe.ReplaceAllString(filepath.Base(archiveName), "_")
	destPath := filepath.Clean(filepath.Join(backupDir, safeName))
	if !strings.HasPrefix(destPath, backupDir+"/") {
		return "", 0, "", fmt.Errorf("invalid backup archive path")
	}

	var targets []string
	if backupType == "Website" || backupType == "Full Server" {
		if _, err := os.Stat("/www/wwwroot"); err == nil {
			targets = append(targets, "/www/wwwroot")
		}
	}
	if backupType == "Configuration" || backupType == "Full Server" {
		if _, err := os.Stat("/etc/nginx"); err == nil {
			targets = append(targets, "/etc/nginx")
		}
	}
	if backupType == "Database" || backupType == "Full Server" || len(targets) == 0 {
		if sqlitePath != "" {
			if _, err := os.Stat(sqlitePath); err == nil {
				targets = append(targets, sqlitePath)
			}
		}
	}

	created := false
	if FindBinary("tar") != "" && len(targets) > 0 {
		args := append([]string{"-czf", destPath}, targets...)
		res := RunSafeCommand("tar", args, &ExecOptions{Timeout: 60 * time.Second})
		if res.Success {
			if _, err := os.Stat(destPath); err == nil {
				created = true
			}
		}
	}
	if !created {
		if err := createTarGzArchive(destPath, targets); err != nil {
			return "", 0, "", err
		}
	}

	data, err := os.ReadFile(destPath)
	if err != nil {
		return destPath, 0.01, "", err
	}
	sum := sha256.Sum256(data)
	gb := math.Round((float64(len(data))/(1024*1024*1024))*1000) / 1000
	if gb < 0.01 {
		gb = 0.01
	}
	return destPath, gb, hex.EncodeToString(sum[:]), nil
}

func createTarGzArchive(destPath string, targets []string) error {
	f, err := os.Create(destPath)
	if err != nil {
		return err
	}
	defer f.Close()
	gw := gzip.NewWriter(f)
	defer gw.Close()
	tw := tar.NewWriter(gw)
	defer tw.Close()

	for _, t := range targets {
		baseParent := filepath.Dir(t)
		_ = filepath.Walk(t, func(p string, info os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			rel, err := filepath.Rel(baseParent, p)
			if err != nil {
				return nil
			}
			hdr, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return nil
			}
			hdr.Name = filepath.ToSlash(rel)
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if info.Mode().IsRegular() {
				src, err := os.Open(p)
				if err != nil {
					return nil
				}
				_, _ = io.Copy(tw, src)
				_ = src.Close()
			}
			return nil
		})
	}
	return nil
}

func VerifyBackupArchiveOnDisk(archiveName string) (exists, verified bool, entryCount int, filePath string) {
	backupDir := ResolveBackupStorageDir()
	safeName := safeArchiveRe.ReplaceAllString(filepath.Base(archiveName), "_")
	filePath = filepath.Clean(filepath.Join(backupDir, safeName))
	if !strings.HasPrefix(filePath, backupDir+"/") {
		return false, false, 0, filePath
	}
	if _, err := os.Stat(filePath); err != nil {
		return false, false, 0, filePath
	}
	res := RunSafeCommand("tar", []string{"-tzf", filePath}, &ExecOptions{Timeout: 30 * time.Second})
	if res.Available && res.Success {
		cnt := 0
		for _, l := range strings.Split(res.Stdout, "\n") {
			if strings.TrimSpace(l) != "" {
				cnt++
			}
		}
		return true, true, cnt, filePath
	}
	f, err := os.Open(filePath)
	if err != nil {
		return true, false, 0, filePath
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		return true, false, 0, filePath
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	cnt := 0
	for {
		_, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return true, false, 0, filePath
		}
		cnt++
	}
	return true, true, cnt, filePath
}

func DeleteBackupArchiveOnDisk(archiveName string) bool {
	backupDir := ResolveBackupStorageDir()
	safeName := safeArchiveRe.ReplaceAllString(filepath.Base(archiveName), "_")
	filePath := filepath.Clean(filepath.Join(backupDir, safeName))
	if !strings.HasPrefix(filePath, backupDir+"/") {
		return false
	}
	if _, err := os.Stat(filePath); err != nil {
		return false
	}
	return os.Remove(filePath) == nil
}
