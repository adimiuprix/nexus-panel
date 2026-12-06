package services

// Port of server/services/TelemetryService.ts

import (
	"math"
	"time"

	"nexus-panel/backend/server"
	"nexus-panel/backend/types"
)

type TelemetryService struct{ BaseService }

func (s *TelemetryService) generateTimeSeries(server types.ServerNode, timeRange string) []types.MetricSample {
	counts := map[string]int{"5m": 15, "15m": 18, "1h": 24, "24h": 24, "7d": 21}
	stepMs := map[string]int64{"5m": 20_000, "15m": 50_000, "1h": 150_000, "24h": 3_600_000, "7d": 28_800_000}

	totalPoints := counts[timeRange]
	if totalPoints == 0 {
		totalPoints = 24
	}
	interval := stepMs[timeRange]
	if interval == 0 {
		interval = 150_000
	}
	now := time.Now()
	offline := server.Status == "offline"
	baseCpu := 0.0
	baseRam := 0.0
	baseNetIn := 0.0
	baseNetOut := 0.0
	if !offline {
		baseCpu = server.CPUUsage
		baseRam = (server.RAMUsedGB / math.Max(1, server.RAMTotalGB)) * 100
		baseNetIn = server.NetworkInMbps
		baseNetOut = server.NetworkOutMbps
	}

	round1 := func(v float64) float64 { return math.Round(v*10) / 10 }
	round2 := func(v float64) float64 { return math.Round(v*100) / 100 }

	samples := []types.MetricSample{}
	for i := totalPoints - 1; i >= 0; i-- {
		t := now.Add(-time.Duration(int64(i) * interval * int64(time.Millisecond)))
		wave := math.Sin(float64(i)*0.65+float64(len(server.Name)))*6 + math.Cos(float64(i)*0.3)*3
		label := t.Format("15:04")
		if timeRange == "7d" {
			label = t.Format("Jan 2")
		}
		cpu, ram, diskIo, netIn, netOut, load := 0.0, 0.0, 0.0, 0.0, 0.0, 0.0
		if !offline {
			cpu = round1(math.Max(2, math.Min(99, baseCpu+wave)))
			ram = round1(math.Max(8, math.Min(98, baseRam+wave*0.35)))
			diskIo = round1(math.Max(2, 24+wave*1.4))
			netIn = round1(math.Max(2, baseNetIn+wave*8))
			netOut = round1(math.Max(4, baseNetOut+wave*11))
			load = round2(math.Max(0.1, server.LoadAverage[0]+wave*0.06))
		}
		samples = append(samples, types.MetricSample{
			Timestamp: t.UTC().Format(time.RFC3339Nano),
			Label:     label,
			CPU:       cpu,
			RAM:       ram,
			DiskIO:    diskIo,
			NetIn:     netIn,
			NetOut:    netOut,
			Load:      load,
		})
	}
	return samples
}

func (s *TelemetryService) GetAppState(currentUser types.UserAccount) types.AppStatePayload {
	servers := []types.ServerNode{}
	for _, row := range server.QueryMaps("SELECT * FROM servers ORDER BY sort_order ASC, id ASC") {
		servers = append(servers, s.GetLiveServerOverlay(server.MapServerRow(row)))
	}
	websites := []types.Website{}
	for _, row := range server.QueryMaps("SELECT * FROM websites ORDER BY id DESC") {
		websites = append(websites, server.MapWebsiteRow(row))
	}
	phpVersions := []types.PhpVersionEntry{}
	for _, row := range server.QueryMaps("SELECT * FROM php_versions ORDER BY version DESC") {
		phpVersions = append(phpVersions, server.MapPhpVersionRow(row))
	}
	runtimeProcesses := []types.RuntimeProcess{}
	for _, row := range server.QueryMaps("SELECT * FROM runtime_processes ORDER BY id ASC") {
		runtimeProcesses = append(runtimeProcesses, server.MapRuntimeProcessRow(row))
	}
	databases := []types.DatabaseInstance{}
	for _, row := range server.QueryMaps("SELECT * FROM databases ORDER BY id DESC") {
		databases = append(databases, server.MapDatabaseRow(row))
	}
	databaseUsers := []types.DatabaseUser{}
	for _, row := range server.QueryMaps("SELECT * FROM database_users ORDER BY id DESC") {
		databaseUsers = append(databaseUsers, server.MapDatabaseUserRow(row))
	}
	firewallRules := []types.FirewallRule{}
	for _, row := range server.QueryMaps("SELECT * FROM firewall_rules ORDER BY id ASC") {
		firewallRules = append(firewallRules, server.MapFirewallRuleRow(row))
	}
	firewallEnabled := map[string]bool{}
	for _, row := range server.QueryMaps("SELECT server_id, enabled FROM firewall_states") {
		firewallEnabled[server.RowStr(row, "server_id")] = server.RowBool(row, "enabled")
	}
	fail2banJails := []types.Fail2banJail{}
	for _, row := range server.QueryMaps("SELECT * FROM fail2ban_jails ORDER BY id ASC") {
		fail2banJails = append(fail2banJails, server.MapFail2banRow(row))
	}
	sslCertificates := []types.SslCertificate{}
	for _, row := range server.QueryMaps("SELECT * FROM ssl_certificates ORDER BY id DESC") {
		sslCertificates = append(sslCertificates, server.MapSslCertRow(row))
	}
	deployments := []types.DeploymentRecord{}
	for _, row := range server.QueryMaps("SELECT * FROM deployments ORDER BY id DESC") {
		deployments = append(deployments, server.MapDeploymentRow(row))
	}
	servicesList := []types.SystemService{}
	for _, row := range server.QueryMaps("SELECT * FROM services ORDER BY id ASC") {
		servicesList = append(servicesList, server.MapServiceRow(row))
	}
	cronJobs := []types.CronJob{}
	for _, row := range server.QueryMaps("SELECT * FROM cron_jobs ORDER BY id DESC") {
		cronJobs = append(cronJobs, server.MapCronJobRow(row))
	}
	backups := []types.BackupArchive{}
	for _, row := range server.QueryMaps("SELECT * FROM backups ORDER BY id DESC") {
		backups = append(backups, server.MapBackupRow(row))
	}
	alerts := []types.AlertEvent{}
	for _, row := range server.QueryMaps("SELECT * FROM alerts ORDER BY id DESC") {
		alerts = append(alerts, server.MapAlertRow(row))
	}
	thresholdsRow, _ := server.GetMap("SELECT * FROM alert_thresholds WHERE id = 1")
	users := []types.UserAccount{}
	for _, row := range server.QueryMaps("SELECT * FROM users ORDER BY id ASC") {
		users = append(users, server.MapUserRow(row))
	}
	apiTokens := []types.ApiToken{}
	for _, row := range server.QueryMaps("SELECT * FROM api_tokens ORDER BY id DESC") {
		apiTokens = append(apiTokens, server.MapApiTokenRow(row))
	}
	auditLogs := []types.AuditLogEntry{}
	for _, row := range server.QueryMaps("SELECT * FROM audit_logs ORDER BY created_at DESC, id DESC LIMIT 200") {
		auditLogs = append(auditLogs, server.MapAuditLogRow(row))
	}

	return types.AppStatePayload{
		CurrentUser:      &currentUser,
		Servers:          servers,
		Websites:         websites,
		PhpVersions:      phpVersions,
		RuntimeProcesses: runtimeProcesses,
		Databases:        databases,
		DatabaseUsers:    databaseUsers,
		FirewallRules:    firewallRules,
		FirewallEnabled:  firewallEnabled,
		Fail2banJails:    fail2banJails,
		SslCertificates:  sslCertificates,
		Deployments:      deployments,
		Services:         servicesList,
		CronJobs:         cronJobs,
		Backups:          backups,
		Alerts:           alerts,
		AlertThresholds:  server.MapThresholdsRow(thresholdsRow),
		Users:            users,
		ApiTokens:        apiTokens,
		AuditLogs:        auditLogs,
	}
}

func (s *TelemetryService) GetTelemetry(serverId string, timeRange string) map[string]any {
	numericServerId := s.ResolveServerId(serverId)
	row, ok := server.GetMap("SELECT * FROM servers WHERE id = ?", numericServerId)
	if !ok {
		row, _ = server.GetMap("SELECT * FROM servers ORDER BY sort_order ASC, id ASC LIMIT 1")
	}
	liveServer := s.GetLiveServerOverlay(server.MapServerRow(row))
	return map[string]any{
		"server": liveServer,
		"series": s.generateTimeSeries(liveServer, timeRange),
	}
}
