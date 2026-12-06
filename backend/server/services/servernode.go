package services

// Port of server/services/ServerNodeService.ts

import (
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"nexus-panel/backend/nexusrules"
	"nexus-panel/backend/server"
	"nexus-panel/backend/types"
)

type ServerNodeService struct{ BaseService }

type AddServerPayload struct {
	Name      string `json:"name"`
	Hostname  string `json:"hostname"`
	IPAddress string `json:"ipAddress"`
	OS        string `json:"os"`
	Region    string `json:"region"`
	Group     string `json:"group"`
	Tags      string `json:"tags"`
}

func (s *ServerNodeService) AddServer(actor types.UserAccount, payload AddServerPayload, ipAddress string) map[string]any {
	if strings.TrimSpace(payload.Name) == "" || strings.TrimSpace(payload.Hostname) == "" {
		return map[string]any{"error": "Server name and hostname are required."}
	}
	ipCheck := nexusrules.ValidateIpAddress(payload.IPAddress)
	if !ipCheck.Valid {
		return map[string]any{"error": ipCheck.Error}
	}

	enrollmentToken := "nxp_enroll_" + hex.EncodeToString(randomBytes(8))
	cleanIp := strings.TrimSpace(payload.IPAddress)
	osName := payload.OS
	if osName == "" {
		osName = "Ubuntu 24.04.1 LTS"
	}
	group := payload.Group
	if group == "" {
		group = "General Pool"
	}
	region := payload.Region
	if region == "" {
		region = "Frankfurt (eu-central-1)"
	}
	tags := []string{}
	for _, t := range strings.Split(payload.Tags, ",") {
		if t = strings.TrimSpace(t); t != "" {
			tags = append(tags, t)
		}
	}
	if len(tags) == 0 {
		tags = []string{"vps"}
	}
	newServer := types.ServerNode{
		ID:            "0",
		Name:          strings.TrimSpace(payload.Name),
		Hostname:      strings.TrimSpace(payload.Hostname),
		IPAddress:     cleanIp,
		PublicIP:      cleanIp,
		OS:            osName,
		KernelVersion: "6.8.0-48-generic",
		Architecture:  "x86_64",
		CPUModel:      "AMD EPYC Virtual Core",
		CPUCores:      4,
		RAMTotalGB:    16,
		RAMUsedGB:     2.1,
		SwapTotalGB:   2,
		DiskTotalGB:   160,
		DiskUsedGB:    24,
		CPUUsage:      11.4,
		LoadAverage:   [3]float64{0.32, 0.28, 0.21},
		NetworkInMbps:  14.2,
		NetworkOutMbps: 19.6,
		UptimeSeconds:  180,
		ProcessCount:   94,
		Status:         "enrolling",
		AgentStatus:    "pending",
		AgentVersion:   "1.6.0",
		EnrollmentToken: &enrollmentToken,
		Group:          group,
		Tags:           tags,
		Region:         region,
		LastSeenAt:     time.Now().UTC().Format(time.RFC3339Nano),
		Partitions: []types.DiskPartition{{
			MountPoint: "/", Filesystem: "ext4", UsedGB: 24, TotalGB: 160, IOReadMbps: 4.1, IOWriteMbps: 2.3,
		}},
		Interfaces: []types.NetworkInterface{{
			Name: "eth0", IPv4: cleanIp, RxMbps: 14.2, TxMbps: 19.6, PacketsPerSec: 1200,
		}},
	}

	tx, err := server.DB.Begin()
	if err != nil {
		return map[string]any{"error": "Transaction failed."}
	}
	defer func() { _ = tx.Rollback() }()

	maxOrder := 0.0
	_ = tx.QueryRow("SELECT COALESCE(MAX(sort_order), 0) AS m FROM servers").Scan(&maxOrder)
	tagsJson := mustJson(newServer.Tags)
	partitionsJson := mustJson(newServer.Partitions)
	interfacesJson := mustJson(newServer.Interfaces)
	res, err := tx.Exec(`
		INSERT INTO servers (
			name, hostname, ip_address, public_ip, os, kernel_version, architecture,
			cpu_model, cpu_cores, ram_total_gb, ram_used_gb, swap_total_gb, swap_used_gb,
			disk_total_gb, disk_used_gb, cpu_usage, load_avg_1, load_avg_5, load_avg_15,
			network_in_mbps, network_out_mbps, uptime_seconds, process_count, temperature_celsius,
			status, agent_status, agent_version, enrollment_token, server_group, tags_json,
			region, last_seen_at, is_live_host, partitions_json, interfaces_json, sort_order
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
	`, newServer.Name, newServer.Hostname, newServer.IPAddress, newServer.PublicIP, newServer.OS, newServer.KernelVersion,
		newServer.Architecture, newServer.CPUModel, newServer.CPUCores, newServer.RAMTotalGB, newServer.RAMUsedGB,
		newServer.SwapTotalGB, newServer.SwapUsedGB, newServer.DiskTotalGB, newServer.DiskUsedGB, newServer.CPUUsage,
		newServer.LoadAverage[0], newServer.LoadAverage[1], newServer.LoadAverage[2], newServer.NetworkInMbps,
		newServer.NetworkOutMbps, newServer.UptimeSeconds, newServer.ProcessCount, newServer.Status, newServer.AgentStatus,
		newServer.AgentVersion, newServer.EnrollmentToken, newServer.Group, tagsJson, newServer.Region,
		newServer.LastSeenAt, partitionsJson, interfacesJson, maxOrder+1)
	if err != nil {
		return map[string]any{"error": "Failed to register server."}
	}
	numericServerId, _ := res.LastInsertId()
	newServer.ID = fmt.Sprintf("%d", numericServerId)

	if _, err := tx.Exec("INSERT INTO firewall_states (server_id, enabled) VALUES (?, 1)", numericServerId); err != nil {
		return map[string]any{"error": "Failed to initialize firewall state."}
	}
	if _, err := tx.Exec(`
		INSERT INTO firewall_rules (server_id, port, protocol, action, source_ip, comment, protected)
		VALUES (?, '22', 'TCP', 'ALLOW', '0.0.0.0/0', 'Default SSH access', 1)
	`, numericServerId); err != nil {
		return map[string]any{"error": "Failed to add default firewall rule."}
	}

	s.AppendAudit(&actor, "SERVER_REGISTER", newServer.Name,
		fmt.Sprintf("Registered VPS %s with pending agent enrollment", newServer.IPAddress),
		numericServerId, "info", ipAddress)
	if err := tx.Commit(); err != nil {
		return map[string]any{"error": "Transaction commit failed."}
	}

	return map[string]any{"server": newServer}
}

func (s *ServerNodeService) EnrollServer(actor types.UserAccount, id string, ipAddress string) bool {
	numericId := s.ParseNumericId(id)
	if numericId <= 0 {
		return false
	}
	row, ok := server.GetMap("SELECT * FROM servers WHERE id = ?", numericId)
	if !ok {
		return false
	}
	srv := server.MapServerRow(row)
	_, _ = server.DB.Exec("UPDATE servers SET agent_status = 'connected', status = 'online', last_seen_at = ? WHERE id = ?",
		time.Now().UTC().Format(time.RFC3339Nano), numericId)
	s.AppendAudit(&actor, "AGENT_ENROLLED", srv.Name,
		fmt.Sprintf("mTLS agent handshake verified (v%s)", srv.AgentVersion), srv.ID, "info", ipAddress)
	return true
}

func (s *ServerNodeService) HealthCheckServer(actor types.UserAccount, id string, ipAddress string) bool {
	numericId := s.ParseNumericId(id)
	if numericId <= 0 {
		return false
	}
	row, ok := server.GetMap("SELECT * FROM servers WHERE id = ?", numericId)
	if !ok {
		return false
	}
	srv := server.MapServerRow(row)
	nextAgentStatus := srv.AgentStatus
	if nextAgentStatus == "pending" {
		nextAgentStatus = "connected"
	}
	nextStatus := "online"
	if nextAgentStatus == "disconnected" {
		nextStatus = "offline"
	} else if srv.CPUUsage > 85 {
		nextStatus = "warning"
	}
	_, _ = server.DB.Exec("UPDATE servers SET agent_status = ?, status = ?, last_seen_at = ? WHERE id = ?",
		nextAgentStatus, nextStatus, time.Now().UTC().Format(time.RFC3339Nano), numericId)
	s.AppendAudit(&actor, "SERVER_HEALTH_CHECK", srv.Name,
		fmt.Sprintf("Health probe completed: status %s", nextStatus), srv.ID, "info", ipAddress)
	return true
}

func (s *ServerNodeService) ToggleServerConnection(actor types.UserAccount, id string, ipAddress string) bool {
	numericId := s.ParseNumericId(id)
	if numericId <= 0 {
		return false
	}
	row, ok := server.GetMap("SELECT * FROM servers WHERE id = ?", numericId)
	if !ok {
		return false
	}
	srv := server.MapServerRow(row)
	if srv.AgentStatus == "connected" {
		_, _ = server.DB.Exec("UPDATE servers SET agent_status = 'disconnected', status = 'offline' WHERE id = ?", numericId)
		s.AppendAudit(&actor, "SERVER_DISCONNECT", srv.Name,
			"Agent connection suspended by administrator", srv.ID, "warning", ipAddress)
	} else {
		_, _ = server.DB.Exec("UPDATE servers SET agent_status = 'connected', status = 'online', last_seen_at = ? WHERE id = ?",
			time.Now().UTC().Format(time.RFC3339Nano), numericId)
		s.AppendAudit(&actor, "SERVER_CONNECT", srv.Name,
			"Agent reconnected and telemetry stream resumed", srv.ID, "info", ipAddress)
	}
	return true
}

func (s *ServerNodeService) RemoveServer(actor types.UserAccount, id string, ipAddress string) bool {
	numericId := s.ParseNumericId(id)
	if numericId <= 0 {
		return false
	}
	row, ok := server.GetMap("SELECT * FROM servers WHERE id = ?", numericId)
	if !ok {
		return false
	}
	removed := server.MapServerRow(row)
	_, _ = server.DB.Exec("DELETE FROM servers WHERE id = ?", numericId)
	s.AppendAudit(&actor, "SERVER_REMOVE", removed.Name,
		fmt.Sprintf("Removed server %s from control plane", removed.IPAddress), nil, "high-risk", ipAddress)
	return true
}
