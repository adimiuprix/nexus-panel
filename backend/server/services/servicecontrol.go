package services

// Port of server/services/ServiceControlService.ts

import (
	"time"

	"nexus-panel/backend/server"
	"nexus-panel/backend/types"
)

type ServiceControlService struct{ BaseService }

func (s *ServiceControlService) AckAlert(actor types.UserAccount, id string, ipAddress string) bool {
	numericId := s.ParseNumericId(id)
	if numericId <= 0 {
		return false
	}
	row, ok := server.GetMap("SELECT * FROM alerts WHERE id = ?", numericId)
	if !ok {
		return false
	}
	alert := server.MapAlertRow(row)
	_, _ = server.DB.Exec("UPDATE alerts SET acknowledged = 1 WHERE id = ?", numericId)
	s.AppendAudit(&actor, "ALERT_ACK", alert.Title,
		"Acknowledged alert on "+alert.ServerName, alert.ServerID, "info", ipAddress)
	return true
}

func (s *ServiceControlService) ServiceAction(
	actor types.UserAccount,
	name string,
	serverId string,
	action string,
	ipAddress string,
) *types.SystemService {
	numericServerId := s.ResolveServerId(serverId)
	row, ok := server.GetMap("SELECT * FROM services WHERE name = ? AND server_id = ? LIMIT 1", name, numericServerId)
	if !ok {
		row, ok = server.GetMap("SELECT * FROM services WHERE name = ? LIMIT 1", name)
	}
	if !ok {
		return nil
	}

	svc := server.MapServiceRow(row)
	if action == "toggle-boot" {
		svc.EnabledOnBoot = !svc.EnabledOnBoot
		enabled := 0
		if svc.EnabledOnBoot {
			enabled = 1
		}
		_, _ = server.DB.Exec("UPDATE services SET enabled_on_boot = ? WHERE server_id = ? AND name = ?",
			enabled, int64(server.RowNum(row, "server_id")), svc.Name)
		state := "Disabled"
		if svc.EnabledOnBoot {
			state = "Enabled"
		}
		s.AppendAudit(&actor, "SERVICE_BOOT_POLICY", svc.Name+".service", state+" on boot", svc.ServerID, "info", ipAddress)
		return &svc
	}

	if action == "stop" {
		svc.Status = "inactive"
		svc.CpuPercent = 0
		svc.Uptime = "Stopped"
	} else {
		svc.Status = "active"
		if action != "reload" {
			svc.Uptime = "0d 0h"
		}
		if svc.CpuPercent == 0 {
			svc.CpuPercent = 1.4
		}
	}

	logs := append([]string{
		time.Now().UTC().Format(time.RFC3339Nano) + " " + svc.Name + ": systemd unit " + action + " completed.",
	}, svc.RecentLogs...)
	if len(logs) > 50 {
		logs = logs[:50]
	}
	svc.RecentLogs = logs

	_, _ = server.DB.Exec(
		"UPDATE services SET status = ?, cpu_percent = ?, uptime = ?, recent_logs_json = ? WHERE server_id = ? AND name = ?",
		svc.Status, svc.CpuPercent, svc.Uptime, mustJson(svc.RecentLogs), int64(server.RowNum(row, "server_id")), svc.Name)

	severity := "info"
	if svc.Name == "ssh" && action == "stop" {
		severity = "high-risk"
	}
	s.AppendAudit(&actor, "SERVICE_CONTROL", svc.Name+".service", "Executed systemctl "+action, svc.ServerID, severity, ipAddress)
	return &svc
}
