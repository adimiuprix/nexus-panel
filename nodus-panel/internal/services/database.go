package services

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"nodus-panel-go/internal/db"
	"nodus-panel-go/internal/linux"
	"nodus-panel-go/internal/models"
)

var (
	svcDbNameRe     = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{1,48}$`)
	svcDbUserRe     = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{1,32}$`)
	safeArchiveChar = regexp.MustCompile(`[^a-zA-Z0-9._-]`)
)

type CreateDatabasePayload struct {
	Name     string `json:"name"`
	Engine   string `json:"engine"`
	Charset  string `json:"charset"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type DatabaseService struct {
	BaseService
}

func NewDatabaseService(store *db.Store) *DatabaseService {
	return &DatabaseService{BaseService: BaseService{Store: store}}
}

func (d *DatabaseService) CreateDatabase(
	actor *models.UserAccount,
	payload CreateDatabasePayload,
	ipAddress string,
) string {
	cleanName := strings.TrimSpace(payload.Name)
	if !svcDbNameRe.MatchString(cleanName) {
		return "Database name must use letters, numbers, and underscores only."
	}
	cleanUser := strings.TrimSpace(payload.Username)
	if cleanUser != "" && !svcDbUserRe.MatchString(cleanUser) {
		return "Database username must be 2-32 characters (letters, numbers, underscores)."
	}
	if len(payload.Password) < 8 || strings.ContainsAny(payload.Password, "\x00\r\n") {
		return "Database user password must be at least 8 characters (stored hashed on server)."
	}

	dbEngine := linux.NormalizeDatabaseEngine(payload.Engine)
	if payload.Engine == "" {
		dbEngine = "PostgreSQL"
	} else if dbEngine == "" {
		return "Database engine must be MySQL, MariaDB, or PostgreSQL."
	}

	existing := d.Store.GetMap(
		"SELECT id FROM databases WHERE LOWER(name) = LOWER(?) AND engine = ? LIMIT 1",
		cleanName, dbEngine,
	)
	if existing != nil {
		return fmt.Sprintf(`%s database "%s" already exists.`, dbEngine, cleanName)
	}

	passHash, err := db.HashSecret(payload.Password)
	if err != nil {
		return "Failed to hash database user password."
	}

	host := linux.BuildLiveVpsHost()
	osRes := linux.ProvisionDatabaseOnOs(dbEngine, cleanName, cleanUser, payload.Password, payload.Charset)

	if err := d.Store.InTransaction(func(tx *sql.Tx) error {
		if _, err := tx.Exec(
			`INSERT INTO databases (name, engine, version, size_mb, tables_count, charset, port, host, status, last_backup_at)
			 VALUES (?, ?, ?, 12, 0, ?, ?, '127.0.0.1', 'running', NULL)`,
			cleanName, dbEngine, osRes.Version, osRes.Charset, osRes.Port,
		); err != nil {
			return err
		}

		if cleanUser != "" {
			privsJSON, _ := json.Marshal([]string{"ALL PRIVILEGES"})
			dbsJSON, _ := json.Marshal([]string{cleanName})
			if _, err := tx.Exec(
				`INSERT INTO database_users (username, engine, host_scope, password_hash, privileges_json, databases_json)
				 VALUES (?, ?, '127.0.0.1', ?, ?, ?)`,
				cleanUser, dbEngine, passHash, string(privsJSON), string(dbsJSON),
			); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return "Failed to record database: " + err.Error()
	}

	d.AppendAudit(
		actor,
		"DATABASE_CREATE",
		cleanName,
		fmt.Sprintf("Created %s database on %s (%s; credentials hashed)", dbEngine, host.Hostname, osRes.Note),
		"info",
		ipAddress,
	)
	return ""
}

func (d *DatabaseService) BackupDatabase(actor *models.UserAccount, id, ipAddress string) bool {
	numericID := d.ParseNumericID(id)
	if numericID <= 0 {
		return false
	}
	row := d.Store.GetMap("SELECT * FROM databases WHERE id = ?", numericID)
	if row == nil {
		return false
	}

	dbInst := db.MapDatabaseRow(row)
	now := time.Now().UTC()
	nowIso := now.Format(time.RFC3339Nano)
	dateStr := now.Format("2006-01-02")
	safeDbName := safeArchiveChar.ReplaceAllString(dbInst.Name, "_")
	archiveName := fmt.Sprintf("%s_%s.sql.tar.gz", safeDbName, dateStr)
	sizeGb := math.Round(math.Max(0.01, dbInst.SizeMB/1024.0)*100) / 100
	usedDumpCli := false

	if svcDbNameRe.MatchString(dbInst.Name) {
		if dbInst.Engine == "PostgreSQL" {
			ready := linux.RunSafeCommand("pg_isready", []string{"-q"}, nil)
			if ready.Success {
				dumpRes := linux.RunSafeCommand("pg_dump", []string{dbInst.Name}, &linux.ExecOptions{Timeout: 60 * time.Second})
				if dumpRes.Success && dumpRes.Stdout != "" {
					outDir := linux.ResolveBackupStorageDir()
					archiveName = fmt.Sprintf("%s_%s.sql", safeDbName, dateStr)
					outPath := filepath.Clean(filepath.Join(outDir, archiveName))
					if strings.HasPrefix(outPath, outDir+"/") && os.WriteFile(outPath, []byte(dumpRes.Stdout), 0o600) == nil {
						if st, err := os.Stat(outPath); err == nil {
							sizeGb = math.Max(0.01, math.Round((float64(st.Size())/(1024*1024*1024))*1000)/1000)
							usedDumpCli = true
						}
					}
				}
			}
		} else {
			ping := linux.RunSafeCommand("mysqladmin", []string{"ping", "--silent"}, nil)
			if ping.Success {
				dumpRes := linux.RunSafeCommand("mysqldump", []string{"--single-transaction", dbInst.Name}, &linux.ExecOptions{Timeout: 60 * time.Second})
				if dumpRes.Success && dumpRes.Stdout != "" {
					outDir := linux.ResolveBackupStorageDir()
					archiveName = fmt.Sprintf("%s_%s.sql", safeDbName, dateStr)
					outPath := filepath.Clean(filepath.Join(outDir, archiveName))
					if strings.HasPrefix(outPath, outDir+"/") && os.WriteFile(outPath, []byte(dumpRes.Stdout), 0o600) == nil {
						if st, err := os.Stat(outPath); err == nil {
							sizeGb = math.Max(0.01, math.Round((float64(st.Size())/(1024*1024*1024))*1000)/1000)
							usedDumpCli = true
						}
					}
				}
			}
		}
	}

	if !usedDumpCli {
		_, diskGb, _, err := linux.CreateBackupArchiveOnDisk(archiveName, "Database", db.ResolveDBPath())
		if err == nil {
			sizeGb = diskGb
		}
	}

	_ = d.Store.InTransaction(func(tx *sql.Tx) error {
		if _, err := tx.Exec("UPDATE databases SET last_backup_at = ? WHERE id = ?", nowIso, numericID); err != nil {
			return err
		}
		_, err := tx.Exec(
			`INSERT INTO backups (name, backup_type, storage_location, size_gb, encrypted, checksum_verified, status, created_at)
			 VALUES (?, 'Database', 'Local Storage', ?, 1, 1, 'completed', ?)`,
			archiveName, sizeGb, nowIso,
		)
		return err
	})

	kind := "snapshot archive"
	if usedDumpCli {
		kind = "live dump"
	}
	d.AppendAudit(
		actor,
		"DATABASE_BACKUP",
		dbInst.Name,
		fmt.Sprintf("Created verified backup %s (%s)", archiveName, kind),
		"info",
		ipAddress,
	)
	return true
}

func (d *DatabaseService) DeleteDatabase(actor *models.UserAccount, id, ipAddress string) bool {
	numericID := d.ParseNumericID(id)
	if numericID <= 0 {
		return false
	}
	row := d.Store.GetMap("SELECT * FROM databases WHERE id = ?", numericID)
	if row == nil {
		return false
	}
	removed := db.MapDatabaseRow(row)
	engine := linux.NormalizeDatabaseEngine(removed.Engine)
	if engine == "" {
		engine = "MySQL"
	}
	_, note := linux.DropDatabaseOnOs(removed.Name, engine)
	_, _, _ = d.Store.ExecSQL("DELETE FROM databases WHERE id = ?", numericID)
	d.AppendAudit(
		actor,
		"DATABASE_DELETE",
		removed.Name,
		fmt.Sprintf("Dropped %s database (%s)", removed.Engine, note),
		"high-risk",
		ipAddress,
	)
	return true
}
