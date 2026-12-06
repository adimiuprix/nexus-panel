package services

// Port of server/services/DatabaseService.ts

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"nexus-panel/backend/server"
	"nexus-panel/backend/types"
)

type DatabaseService struct{ BaseService }

type CreateDatabasePayload struct {
	ServerID string `json:"serverId"`
	Name     string `json:"name"`
	Engine   string `json:"engine"`
	Charset  string `json:"charset"`
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *DatabaseService) CreateDatabase(actor types.UserAccount, payload CreateDatabasePayload, ipAddress string) map[string]any {
	cleanName := strings.TrimSpace(payload.Name)
	if !regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{1,48}$`).MatchString(cleanName) {
		return map[string]any{"error": "Database name must use letters, numbers, and underscores only."}
	}
	if payload.Password == "" || len(payload.Password) < 8 {
		return map[string]any{"error": "Database user password must be at least 8 characters (stored hashed on server)."}
	}

	resolvedServerId := s.ResolveServerId(payload.ServerID)
	srvRow, _ := server.GetMap("SELECT * FROM servers WHERE id = ?", resolvedServerId)
	srv := server.MapServerRow(srvRow)
	dbEngine := payload.Engine
	if dbEngine == "" {
		dbEngine = "PostgreSQL"
	}
	version := "8.0.40"
	port := 3306
	if dbEngine == "PostgreSQL" {
		version = "16.4"
		port = 5432
	} else if dbEngine == "MariaDB" {
		version = "11.4.3"
	}
	charset := payload.Charset
	if charset == "" {
		if dbEngine == "PostgreSQL" {
			charset = "UTF8"
		} else {
			charset = "utf8mb4"
		}
	}

	tx, err := server.DB.Begin()
	if err != nil {
		return map[string]any{"error": "Transaction failed."}
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`
		INSERT INTO databases (server_id, name, engine, version, size_mb, tables_count, charset, port, host, status, last_backup_at)
		VALUES (?, ?, ?, ?, 12, 0, ?, ?, ?, 'running', NULL)
	`, resolvedServerId, cleanName, dbEngine, version, charset, port, srv.IPAddress); err != nil {
		return map[string]any{"error": "Failed to create database."}
	}

	if strings.TrimSpace(payload.Username) != "" {
		if _, err := tx.Exec(`
			INSERT INTO database_users (server_id, username, engine, host_scope, password_hash, privileges_json, databases_json)
			VALUES (?, ?, ?, '10.12.0.0/16', ?, ?, ?)
		`, resolvedServerId, strings.TrimSpace(payload.Username), dbEngine, server.HashSecret(payload.Password),
			mustJson([]string{"ALL PRIVILEGES"}), mustJson([]string{cleanName})); err != nil {
			return map[string]any{"error": "Failed to create database user."}
		}
	}

	s.AppendAudit(&actor, "DATABASE_CREATE", cleanName,
		fmt.Sprintf("Created %s database on %s (credentials hashed)", dbEngine, srv.Name),
		resolvedServerId, "info", ipAddress)
	if err := tx.Commit(); err != nil {
		return map[string]any{"error": "Transaction commit failed."}
	}
	return map[string]any{}
}

func (s *DatabaseService) BackupDatabase(actor types.UserAccount, id string, ipAddress string) bool {
	numericId := s.ParseNumericId(id)
	if numericId <= 0 {
		return false
	}
	row, ok := server.GetMap("SELECT * FROM databases WHERE id = ?", numericId)
	if !ok {
		return false
	}
	dbInst := server.MapDatabaseRow(row)
	nowIso := time.Now().UTC().Format(time.RFC3339Nano)
	archiveName := dbInst.Name + "_" + nowIso[:10] + ".sql.zst.enc"
	sizeGb := dbInst.SizeMB / 1024
	if sizeGb < 0.05 {
		sizeGb = 0.05
	}
	sizeGb = float64(int(sizeGb*100+0.5)) / 100

	tx, err := server.DB.Begin()
	if err != nil {
		return false
	}
	defer func() { _ = tx.Rollback() }()
	_, _ = tx.Exec("UPDATE databases SET last_backup_at = ? WHERE id = ?", nowIso, numericId)
	_, _ = tx.Exec(`
		INSERT INTO backups (server_id, name, backup_type, storage_location, size_gb, encrypted, checksum_verified, status, created_at)
		VALUES (?, ?, 'Database', 'S3-Compatible', ?, 1, 1, 'completed', ?)
	`, server.RowInt(row, "server_id"), archiveName, sizeGb, nowIso)
	s.AppendAudit(&actor, "DATABASE_BACKUP", dbInst.Name,
		"Created encrypted backup "+archiveName, dbInst.ServerID, "info", ipAddress)
	_ = tx.Commit()
	return true
}

func (s *DatabaseService) DeleteDatabase(actor types.UserAccount, id string, ipAddress string) bool {
	numericId := s.ParseNumericId(id)
	if numericId <= 0 {
		return false
	}
	row, ok := server.GetMap("SELECT * FROM databases WHERE id = ?", numericId)
	if !ok {
		return false
	}
	removed := server.MapDatabaseRow(row)
	_, _ = server.DB.Exec("DELETE FROM databases WHERE id = ?", numericId)
	s.AppendAudit(&actor, "DATABASE_DELETE", removed.Name,
		"Dropped "+removed.Engine+" database", removed.ServerID, "high-risk", ipAddress)
	return true
}
