package services

import (
	"strconv"
	"strings"
	"time"

	"nodus-panel-go/internal/config"
	"nodus-panel-go/internal/db"
	"nodus-panel-go/internal/linux"
	"nodus-panel-go/internal/models"
)

type BaseService struct {
	Store *db.Store
}

func (b *BaseService) GetEnvPasscode() string {
	return config.GetAdminPasscode()
}

func (b *BaseService) ParseNumericID(raw string) int64 {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

func (b *BaseService) GetServerName() string {
	h := linux.GetCachedMetrics().Hostname
	if h == "" {
		return "nexus-panel"
	}
	return h
}

func (b *BaseService) AppendAudit(
	actor *models.UserAccount,
	action, resource, details, severity, ipAddress string,
) {
	serverName := b.GetServerName()
	var userID any = nil
	email := "system@nexuspanel.io"
	if actor != nil {
		userID = actor.ID
		email = actor.Email
	}
	if severity == "" {
		severity = "info"
	}
	if ipAddress == "" {
		ipAddress = "127.0.0.1"
	}
	_, _, _ = b.Store.ExecSQL(
		`INSERT INTO audit_logs (
			user_id, user_email, server_name, action, resource, details, severity, ip_address, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		userID, email, serverName, action, resource, details, severity, ipAddress, time.Now().UTC().Format(time.RFC3339Nano),
	)
}
