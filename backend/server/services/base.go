package services

// Port of server/services/BaseService.ts

import (
	"encoding/json"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"nexus-panel/backend/server"
	"nexus-panel/backend/types"
)

type BaseService struct{}

func mustJson(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func (b *BaseService) FormatNowTimestamp() string {
	return time.Now().UTC().Format("2006-01-02 15:04")
}

func (b *BaseService) GetEnvPasscode() string {
	return strings.TrimSpace(getenv("NEXUS_ADMIN_PASSCODE"))
}

func (b *BaseService) ParseNumericId(raw any) int64 {
	switch t := raw.(type) {
	case int64:
		if t > 0 {
			return t
		}
		return 0
	case int:
		if t > 0 {
			return int64(t)
		}
		return 0
	case float64:
		if t > 0 && t == math.Trunc(t) {
			return int64(t)
		}
		return 0
	case string:
		s := strings.TrimSpace(t)
		if !regexp.MustCompile(`^\d+$`).MatchString(s) {
			return 0
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n <= 0 {
			return 0
		}
		return n
	default:
		return 0
	}
}

func (b *BaseService) ResolveServerId(preferredId any) int64 {
	numeric := b.ParseNumericId(preferredId)
	if numeric > 0 {
		if row, ok := server.GetMap("SELECT id FROM servers WHERE id = ? LIMIT 1", numeric); ok {
			return int64(row["id"].(int64))
		}
	}
	if row, ok := server.GetMap("SELECT id FROM servers ORDER BY sort_order ASC, id ASC LIMIT 1"); ok {
		if id, ok := row["id"].(int64); ok && id > 0 {
			return id
		}
	}
	return 1
}

func (b *BaseService) GetServerNameById(serverId int64) string {
	if row, ok := server.GetMap("SELECT name FROM servers WHERE id = ?", serverId); ok {
		return server.RowStr(row, "name")
	}
	return "control-plane"
}

func (b *BaseService) AppendAudit(
	actor *types.UserAccount,
	action, resource, details string,
	serverId any,
	severity string,
	ipAddress string,
) {
	if severity == "" {
		severity = "info"
	}
	if ipAddress == "" {
		ipAddress = "127.0.0.1"
	}
	resolvedServerId := b.ResolveServerId(serverId)
	serverName := b.GetServerNameById(resolvedServerId)

	var userId any
	email := "system@nexuspanel.io"
	if actor != nil {
		userId = int64(actor.ID)
		email = actor.Email
	}

	_, _ = server.DB.Exec(`
		INSERT INTO audit_logs (
			user_id, user_email, server_id, server_name, action, resource, details, severity, ip_address, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, userId, email, resolvedServerId, serverName, action, resource, details, severity, ipAddress, time.Now().UTC().Format(time.RFC3339Nano))
}

func (b *BaseService) GetLiveServerOverlay(server types.ServerNode) types.ServerNode {
	if server.Status == "offline" {
		return server
	}
	jitter := math.Sin(float64(time.Now().UnixMilli())/4000.0 + float64(len(server.Name))) * 1.8
	round1 := func(v float64) float64 { n := math.Round(v*10) / 10; return n }
	round2 := func(v float64) float64 { n := math.Round(v*100) / 100; return n }

	nextCpu := round1(math.Max(2, math.Min(99, server.CPUUsage+jitter)))
	nextLoad0 := round2(math.Max(0.08, server.LoadAverage[0]+jitter*0.05))
	overlay := server
	overlay.CPUUsage = nextCpu
	overlay.LoadAverage = [3]float64{nextLoad0, server.LoadAverage[1], server.LoadAverage[2]}
	overlay.NetworkInMbps = round1(math.Max(1, server.NetworkInMbps+jitter*4))
	overlay.NetworkOutMbps = round1(math.Max(1, server.NetworkOutMbps+jitter*5))
	overlay.LastSeenAt = time.Now().UTC().Format(time.RFC3339Nano)
	return overlay
}
