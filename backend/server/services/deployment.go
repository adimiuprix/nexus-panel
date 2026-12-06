package services

// Port of server/services/DeploymentService.ts

import (
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"nexus-panel/backend/server"
	"nexus-panel/backend/types"
)

type DeploymentService struct{ BaseService }

type CreateDeploymentPayload struct {
	ServerID      string `json:"serverId"`
	AppName       string `json:"appName"`
	Framework     string `json:"framework"`
	Repository    string `json:"repository"`
	Branch        string `json:"branch"`
	BuildCommand  string `json:"buildCommand"`
	DeployCommand string `json:"deployCommand"`
}

func randomHex7() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)[:7]
}

func (s *DeploymentService) CreateDeployment(actor types.UserAccount, payload CreateDeploymentPayload, ipAddress string) map[string]any {
	if strings.TrimSpace(payload.AppName) == "" || strings.TrimSpace(payload.Repository) == "" {
		return map[string]any{"error": "Application name and Git repository URL are required."}
	}
	resolvedServerId := s.ResolveServerId(payload.ServerID)
	resolvedWebsiteId := int64(1)
	if siteRow, ok := server.GetMap("SELECT id FROM websites ORDER BY id ASC LIMIT 1"); ok {
		if id := server.RowInt(siteRow, "id"); id > 0 {
			resolvedWebsiteId = id
		}
	}
	nowIso := time.Now().UTC().Format(time.RFC3339Nano)
	timeStamp := nowIso[11:19]
	branch := strings.TrimSpace(payload.Branch)
	if branch == "" {
		branch = "main"
	}
	framework := payload.Framework
	if framework == "" {
		framework = "Node.js"
	}
	buildCommand := payload.BuildCommand
	if buildCommand == "" {
		buildCommand = "npm ci && npm run build"
	}
	deployCommand := payload.DeployCommand
	if deployCommand == "" {
		deployCommand = "systemctl reload app.service"
	}
	dep := types.DeploymentRecord{
		ID:            "0",
		ServerID:      fmtInt64(resolvedServerId),
		WebsiteID:     fmtInt64(resolvedWebsiteId),
		AppName:       strings.TrimSpace(payload.AppName),
		Framework:     framework,
		Repository:    strings.TrimSpace(payload.Repository),
		Branch:        branch,
		CommitHash:    randomHex7(),
		BuildCommand:  buildCommand,
		DeployCommand: deployCommand,
		EnvVars:       []types.EnvVar{{Key: "NODE_ENV", Value: "production", Masked: false}},
		Status:        "succeeded",
		DurationSec:   24,
		DeployedAt:    nowIso,
		LogLines: []string{
			"[" + timeStamp + "] Cloned " + payload.Repository + " (" + branch + ")",
			"[" + timeStamp + "] Build succeeded cleanly.",
			"[" + timeStamp + "] Service health verified.",
		},
	}

	newId, err := server.Exec(`
		INSERT INTO deployments (server_id, website_id, app_name, framework, repository, branch, commit_hash, build_command, deploy_command, env_vars_json, status, duration_sec, deployed_at, log_lines_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, resolvedServerId, resolvedWebsiteId, dep.AppName, dep.Framework, dep.Repository, dep.Branch, dep.CommitHash,
		dep.BuildCommand, dep.DeployCommand, mustJson(dep.EnvVars), dep.Status, dep.DurationSec, dep.DeployedAt, mustJson(dep.LogLines))
	if err != nil {
		return map[string]any{"error": "Failed to create deployment."}
	}
	dep.ID = fmtInt64(newId)

	s.AppendAudit(&actor, "DEPLOY_CREATE", dep.AppName, "Configured and deployed "+dep.Branch, resolvedServerId, "info", ipAddress)
	return map[string]any{"deployment": dep}
}

func (s *DeploymentService) TriggerDeploy(actor types.UserAccount, id string, ipAddress string) bool {
	numericId := s.ParseNumericId(id)
	if numericId <= 0 {
		return false
	}
	row, ok := server.GetMap("SELECT * FROM deployments WHERE id = ?", numericId)
	if !ok {
		return false
	}
	dep := server.MapDeploymentRow(row)
	dep.CommitHash = randomHex7()
	dep.Status = "succeeded"
	deployedAt := time.Now().UTC().Format(time.RFC3339Nano)
	dep.DeployedAt = deployedAt
	dep.LogLines = append(dep.LogLines, "["+deployedAt[11:19]+"] Pulled commit "+dep.CommitHash+" on "+dep.Branch+" -> deployed successfully.")
	_, _ = server.DB.Exec(
		"UPDATE deployments SET commit_hash = ?, status = ?, deployed_at = ?, log_lines_json = ? WHERE id = ?",
		dep.CommitHash, dep.Status, deployedAt, mustJson(dep.LogLines), numericId)
	s.AppendAudit(&actor, "DEPLOY_TRIGGER", dep.AppName,
		"Deployed "+dep.Branch+" ("+dep.CommitHash+")", dep.ServerID, "info", ipAddress)
	return true
}

func (s *DeploymentService) RollbackDeployment(actor types.UserAccount, id string, ipAddress string) bool {
	numericId := s.ParseNumericId(id)
	if numericId <= 0 {
		return false
	}
	row, ok := server.GetMap("SELECT * FROM deployments WHERE id = ?", numericId)
	if !ok {
		return false
	}
	dep := server.MapDeploymentRow(row)
	dep.Status = "rolled_back"
	nowIso := time.Now().UTC().Format(time.RFC3339Nano)
	dep.LogLines = append(dep.LogLines, "["+nowIso[11:19]+"] Rolled back release to previous verified snapshot.")
	_, _ = server.DB.Exec("UPDATE deployments SET status = 'rolled_back', log_lines_json = ? WHERE id = ?",
		mustJson(dep.LogLines), numericId)
	s.AppendAudit(&actor, "DEPLOY_ROLLBACK", dep.AppName, "Rolled back application release", dep.ServerID, "warning", ipAddress)
	return true
}

func fmtInt64(v int64) string {
	return strconv.FormatInt(v, 10)
}
