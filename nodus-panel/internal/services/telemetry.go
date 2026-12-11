package services

import (
	"fmt"
	"math"
	"sync"
	"time"

	"nodus-panel-go/internal/db"
	"nodus-panel-go/internal/linux"
	"nodus-panel-go/internal/models"
)

var (
	telemetryCounts = map[string]int{
		"5m":  15,
		"15m": 18,
		"1h":  24,
		"24h": 24,
		"7d":  21,
	}
	telemetryStep = map[string]time.Duration{
		"5m":  20 * time.Second,
		"15m": 50 * time.Second,
		"1h":  150 * time.Second,
		"24h": 3600 * time.Second,
		"7d":  28800 * time.Second,
	}
	shortMonths = []string{"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"}
)

type TelemetryService struct {
	BaseService
}

func NewTelemetryService(store *db.Store) *TelemetryService {
	return &TelemetryService{BaseService: BaseService{Store: store}}
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func formatMetricLabel(t time.Time, timeRange string) string {
	if timeRange == "7d" {
		mIdx := int(t.Month()) - 1
		if mIdx < 0 || mIdx >= len(shortMonths) {
			mIdx = 0
		}
		return fmt.Sprintf("%s %d", shortMonths[mIdx], t.Day())
	}
	return fmt.Sprintf("%02d:%02d", t.Hour(), t.Minute())
}

func (t *TelemetryService) GenerateTimeSeries(host models.VpsHost, timeRange string) []models.MetricSample {
	totalPoints, ok := telemetryCounts[timeRange]
	if !ok {
		totalPoints = 24
	}
	interval, ok := telemetryStep[timeRange]
	if !ok {
		interval = 150 * time.Second
	}

	now := time.Now().UTC()
	offline := host.Status == "offline"
	live := linux.GetCachedMetrics()

	var baseCPU, baseRAM, baseDiskIO, baseNetIn, baseNetOut, baseLoad float64
	if !offline {
		baseCPU = live.CPUPercent
		if live.RAMTotalGB > 0 {
			baseRAM = math.Round((live.RAMUsedGB/live.RAMTotalGB)*1000) / 10
		}
		baseDiskIO = live.DiskReadMBps + live.DiskWriteMBps
		baseNetIn = live.NetInMbps
		baseNetOut = live.NetOutMbps
		baseLoad = live.Load1
	}

	samples := make([]models.MetricSample, 0, totalPoints)
	for i := totalPoints - 1; i >= 0; i-- {
		sampleTime := now.Add(-time.Duration(i) * interval)
		label := formatMetricLabel(sampleTime, timeRange)
		var cpu, ram, diskIO, netIn, netOut, load float64

		if !offline {
			if i == 0 {
				cpu = round1(baseCPU)
				ram = round1(baseRAM)
				diskIO = round1(baseDiskIO)
				netIn = round1(baseNetIn)
				netOut = round1(baseNetOut)
				load = round2(baseLoad)
			} else {
				noise := math.Sin(float64(i)*0.7) * 4
				cpu = round1(math.Max(0, math.Min(100, baseCPU+noise)))
				ram = round1(math.Max(0, math.Min(100, baseRAM+noise*0.3)))
				diskIO = round1(math.Max(0, baseDiskIO+math.Abs(noise)*0.5))
				netIn = round1(math.Max(0, baseNetIn+math.Abs(noise)*0.4))
				netOut = round1(math.Max(0, baseNetOut+math.Abs(noise)*0.4))
				load = round2(math.Max(0, baseLoad+noise*0.02))
			}
		}

		samples = append(samples, models.MetricSample{
			Timestamp: sampleTime.Format(time.RFC3339Nano),
			Label:     label,
			CPU:       cpu,
			RAM:       ram,
			DiskIO:    diskIO,
			NetIn:     netIn,
			NetOut:    netOut,
			Load:      load,
		})
	}
	return samples
}

func (t *TelemetryService) GetAppState(currentUser *models.UserAccount) models.AppStatePayload {
	liveHost := linux.BuildLiveVpsHost()
	thresholdsRow := t.Store.GetMap("SELECT * FROM alert_thresholds WHERE id = 1")

	var (
		liveFirewall linux.LiveFirewallState
		liveFail2ban linux.LiveFail2banState
		initSystem   string
		liveServices []models.SystemService
		cronJobs     []models.CronJob
		cronInst     bool
		cronRun      bool
	)

	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		liveFirewall = linux.ReadLiveFirewallStateOnOs()
	}()
	go func() {
		defer wg.Done()
		liveFail2ban = linux.ReadLiveFail2banStateOnOs()
	}()
	go func() {
		defer wg.Done()
		initSystem, liveServices = linux.ReadLiveServicesOnOs()
	}()
	go func() {
		defer wg.Done()
		cronJobs, cronInst, cronRun = linux.ReadLiveCronJobsOnOs()
	}()
	wg.Wait()

	if liveServices == nil {
		liveServices = []models.SystemService{}
	}
	if cronJobs == nil {
		cronJobs = []models.CronJob{}
	}
	if liveFirewall.Rules == nil {
		liveFirewall.Rules = []models.FirewallRule{}
	}
	if liveFail2ban.Jails == nil {
		liveFail2ban.Jails = []models.Fail2banJail{}
	}

	websiteRows := t.Store.QueryMaps("SELECT * FROM websites ORDER BY id DESC")
	websites := make([]models.Website, 0, len(websiteRows))
	for _, r := range websiteRows {
		websites = append(websites, db.MapWebsiteRow(r))
	}

	phpRows := t.Store.QueryMaps("SELECT * FROM php_versions ORDER BY version DESC")
	phpVersions := make([]models.PhpVersionEntry, 0, len(phpRows))
	for _, r := range phpRows {
		phpVersions = append(phpVersions, db.MapPhpVersionRow(r))
	}

	procRows := t.Store.QueryMaps("SELECT * FROM runtime_processes ORDER BY id ASC")
	runtimeProcs := make([]models.RuntimeProcess, 0, len(procRows))
	for _, r := range procRows {
		runtimeProcs = append(runtimeProcs, db.MapRuntimeProcessRow(r))
	}

	dbRows := t.Store.QueryMaps("SELECT * FROM databases ORDER BY id DESC")
	databases := make([]models.DatabaseInstance, 0, len(dbRows))
	for _, r := range dbRows {
		databases = append(databases, db.MapDatabaseRow(r))
	}

	dbUserRows := t.Store.QueryMaps("SELECT * FROM database_users ORDER BY id DESC")
	databaseUsers := make([]models.DatabaseUser, 0, len(dbUserRows))
	for _, r := range dbUserRows {
		databaseUsers = append(databaseUsers, db.MapDatabaseUserRow(r))
	}

	sslRows := t.Store.QueryMaps("SELECT * FROM ssl_certificates ORDER BY id DESC")
	sslCerts := make([]models.SslCertificate, 0, len(sslRows))
	for _, r := range sslRows {
		sslCerts = append(sslCerts, db.MapSslCertRow(r))
	}

	depRows := t.Store.QueryMaps("SELECT * FROM deployments ORDER BY id DESC")
	deployments := make([]models.DeploymentRecord, 0, len(depRows))
	for _, r := range depRows {
		deployments = append(deployments, db.MapDeploymentRow(r))
	}

	bkpRows := t.Store.QueryMaps("SELECT * FROM backups ORDER BY id DESC")
	backups := make([]models.BackupArchive, 0, len(bkpRows))
	for _, r := range bkpRows {
		backups = append(backups, db.MapBackupRow(r))
	}

	alertRows := t.Store.QueryMaps("SELECT * FROM alerts ORDER BY id DESC")
	alerts := make([]models.AlertEvent, 0, len(alertRows))
	for _, r := range alertRows {
		alerts = append(alerts, db.MapAlertRow(r))
	}

	userRows := t.Store.QueryMaps("SELECT * FROM users ORDER BY id ASC")
	users := make([]models.UserAccount, 0, len(userRows))
	for _, r := range userRows {
		users = append(users, db.MapUserRow(r))
	}

	tokRows := t.Store.QueryMaps("SELECT * FROM api_tokens ORDER BY id DESC")
	apiTokens := make([]models.ApiToken, 0, len(tokRows))
	for _, r := range tokRows {
		apiTokens = append(apiTokens, db.MapApiTokenRow(r))
	}

	auditRows := t.Store.QueryMaps("SELECT * FROM audit_logs ORDER BY created_at DESC, id DESC LIMIT 200")
	auditLogs := make([]models.AuditLogEntry, 0, len(auditRows))
	for _, r := range auditRows {
		auditLogs = append(auditLogs, db.MapAuditLogRow(r))
	}

	return models.AppStatePayload{
		CurrentUser:           currentUser,
		Host:                  liveHost,
		Websites:              websites,
		PhpVersions:           phpVersions,
		RuntimeProcesses:      runtimeProcs,
		Databases:             databases,
		DatabaseUsers:         databaseUsers,
		FirewallRules:         liveFirewall.Rules,
		FirewallEnabled:       liveFirewall.Enabled,
		FirewallInstalled:     liveFirewall.Installed,
		FirewallDefaultPolicy: liveFirewall.DefaultPolicy,
		Fail2banJails:         liveFail2ban.Jails,
		Fail2banInstalled:     liveFail2ban.Installed,
		Fail2banRunning:       liveFail2ban.Running,
		SslCertificates:       sslCerts,
		Deployments:           deployments,
		Services:              liveServices,
		InitSystem:            initSystem,
		CronJobs:              cronJobs,
		CronDaemonInstalled:   cronInst,
		CronDaemonRunning:     cronRun,
		Backups:               backups,
		Alerts:                alerts,
		AlertThresholds:       db.MapThresholdsRow(thresholdsRow),
		Users:                 users,
		ApiTokens:             apiTokens,
		AuditLogs:             auditLogs,
	}
}

func (t *TelemetryService) GetTelemetry(timeRange string) map[string]any {
	liveHost := linux.BuildLiveVpsHost()
	return map[string]any{
		"host":   liveHost,
		"series": t.GenerateTimeSeries(liveHost, timeRange),
	}
}
