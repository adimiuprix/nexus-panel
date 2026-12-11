package services

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"nexus-panel-go/internal/db"
	"nexus-panel-go/internal/linux"
	"nexus-panel-go/internal/models"
)

var (
	validDeployFrameworks = map[string]bool{
		"Laravel": true,
		"Next.js": true,
		"Node.js": true,
		"PHP":     true,
		"Python":  true,
		"Go":      true,
	}
	hexCommitHashRe = regexp.MustCompile(`^[a-fA-F0-9]{4,40}$`)
)

type DeploymentStreamEvent struct {
	Type       string                   `json:"type"`
	Deployment *models.DeploymentRecord `json:"deployment,omitempty"`
	Line       *string                  `json:"line,omitempty"`
}

type CreateDeploymentPayload struct {
	WebsiteID     string                    `json:"websiteId"`
	AppName       string                    `json:"appName"`
	Framework     string                    `json:"framework"`
	Repository    string                    `json:"repository"`
	Branch        string                    `json:"branch"`
	TargetPath    string                    `json:"targetPath"`
	BuildCommand  string                    `json:"buildCommand"`
	DeployCommand string                    `json:"deployCommand"`
	EnvVars       []models.DeploymentEnvVar `json:"envVars"`
	HasEnvVars    bool                      `json:"-"`
}

type UpdateDeploymentPayload struct {
	WebsiteID     *string `json:"websiteId"`
	Branch        *string `json:"branch"`
	TargetPath    *string `json:"targetPath"`
	BuildCommand  *string `json:"buildCommand"`
	DeployCommand *string `json:"deployCommand"`
}

type DeploymentService struct {
	BaseService
	mu         sync.RWMutex
	runningIDs map[int64]bool
	subs       map[int64]map[uint64]chan DeploymentStreamEvent
	nextSubID  uint64
}

func NewDeploymentService(store *db.Store) *DeploymentService {
	return &DeploymentService{
		BaseService: BaseService{Store: store},
		runningIDs:  make(map[int64]bool),
		subs:        make(map[int64]map[uint64]chan DeploymentStreamEvent),
	}
}

func (d *DeploymentService) emitStreamEvent(id int64, event DeploymentStreamEvent) {
	d.mu.RLock()
	chans := make([]chan DeploymentStreamEvent, 0, len(d.subs[id]))
	for _, ch := range d.subs[id] {
		chans = append(chans, ch)
	}
	d.mu.RUnlock()

	for _, ch := range chans {
		select {
		case ch <- event:
		default:
		}
	}
}

func (d *DeploymentService) SubscribeStream(id string) (<-chan DeploymentStreamEvent, func()) {
	numericID := d.ParseNumericID(id)
	if numericID <= 0 {
		ch := make(chan DeploymentStreamEvent)
		close(ch)
		return ch, func() {}
	}

	ch := make(chan DeploymentStreamEvent, 128)
	d.mu.Lock()
	d.nextSubID++
	subID := d.nextSubID
	if d.subs[numericID] == nil {
		d.subs[numericID] = make(map[uint64]chan DeploymentStreamEvent)
	}
	d.subs[numericID][subID] = ch
	d.mu.Unlock()

	unsubscribe := func() {
		d.mu.Lock()
		if m, ok := d.subs[numericID]; ok {
			delete(m, subID)
			if len(m) == 0 {
				delete(d.subs, numericID)
			}
		}
		d.mu.Unlock()
	}
	return ch, unsubscribe
}

func (d *DeploymentService) GetDeploymentByID(id string) *models.DeploymentRecord {
	numericID := d.ParseNumericID(id)
	if numericID <= 0 {
		return nil
	}
	row := d.Store.GetMap("SELECT * FROM deployments WHERE id = ?", numericID)
	if row == nil {
		return nil
	}
	rec := db.MapDeploymentRow(row)
	return &rec
}

func (d *DeploymentService) IsRunning(id string) bool {
	numericID := d.ParseNumericID(id)
	if numericID <= 0 {
		return false
	}
	d.mu.RLock()
	running := d.runningIDs[numericID]
	d.mu.RUnlock()
	return running
}

func (d *DeploymentService) CreateDeployment(
	actor *models.UserAccount,
	payload CreateDeploymentPayload,
	ipAddress string,
) (dep *models.DeploymentRecord, errMsg string) {
	appName := strings.TrimSpace(payload.AppName)
	if appName == "" || len(appName) > 80 || strings.ContainsAny(appName, "\r\n\x00") {
		return nil, "Application name is required (max 80 chars, no control characters)."
	}

	repoValid, repository, repoErr := linux.ValidateDeploymentRepoUrl(payload.Repository)
	if !repoValid || repository == "" {
		if repoErr == "" {
			repoErr = "Invalid Git repository URL."
		}
		return nil, repoErr
	}

	branch := strings.TrimSpace(payload.Branch)
	if branch == "" {
		branch = "main"
	}
	if !linux.ValidateGitBranchOrRef(branch) {
		return nil, "Invalid Git branch name."
	}

	framework := "Node.js"
	if validDeployFrameworks[payload.Framework] {
		framework = payload.Framework
	}

	buildCommand := strings.TrimSpace(payload.BuildCommand)
	deployCommand := strings.TrimSpace(payload.DeployCommand)
	if valid, _, errStr := linux.ParseDeploymentCommandChain(buildCommand); !valid {
		return nil, "Invalid build command: " + errStr
	}
	if valid, _, errStr := linux.ParseDeploymentCommandChain(deployCommand); !valid {
		return nil, "Invalid deploy command: " + errStr
	}

	envInput := payload.EnvVars
	if !payload.HasEnvVars && payload.EnvVars == nil {
		envInput = []models.DeploymentEnvVar{{Key: "NODE_ENV", Value: "production", Masked: false}}
	}
	envValid, normalizedEnv, envErr := linux.ValidateDeploymentEnvVars(envInput)
	if !envValid {
		if envErr == "" {
			envErr = "Invalid environment variables."
		}
		return nil, envErr
	}

	var resolvedWebsiteID int64
	preferredPath := strings.TrimSpace(payload.TargetPath)
	if payload.WebsiteID != "" && payload.WebsiteID != "0" {
		wID := d.ParseNumericID(payload.WebsiteID)
		if wID <= 0 {
			return nil, "Selected website does not exist."
		}
		siteRow := d.Store.GetMap("SELECT id, document_root FROM websites WHERE id = ?", wID)
		if siteRow == nil {
			return nil, "Selected website does not exist."
		}
		resolvedWebsiteID = db.RowInt64(siteRow, "id")
		if preferredPath == "" {
			preferredPath = db.RowStr(siteRow, "document_root")
		}
	}

	pathValid, targetPath, pathErr := linux.ValidateDeploymentTargetPath(preferredPath, appName)
	if !pathValid || targetPath == "" {
		if pathErr == "" {
			pathErr = "Invalid target deployment directory."
		}
		return nil, pathErr
	}

	now := time.Now().UTC()
	nowIso := now.Format(time.RFC3339Nano)
	ts := now.Format("15:04:05")
	initialLogs := []string{
		fmt.Sprintf(`[%s] Pipeline "%s" (%s) initialized`, ts, appName, framework),
		fmt.Sprintf("[%s] Repository: %s (branch: %s)", ts, repository, branch),
		fmt.Sprintf("[%s] Target path: %s", ts, targetPath),
	}

	envJSON, _ := json.Marshal(normalizedEnv)
	logsJSON, _ := json.Marshal(initialLogs)

	numericID, _, err := d.Store.ExecSQL(
		`INSERT INTO deployments (
			website_id, app_name, framework, repository, branch, target_path,
			commit_hash, previous_commit_hash, commit_message,
			build_command, deploy_command, env_vars_json, status, duration_sec, deployed_at, log_lines_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		resolvedWebsiteID, appName, framework, repository, branch, targetPath,
		"pending", "", "",
		buildCommand, deployCommand, string(envJSON), "running", 0, nowIso, string(logsJSON),
	)
	if err != nil {
		return nil, "Failed to persist deployment pipeline."
	}

	created := d.GetDeploymentByID(fmt.Sprintf("%d", numericID))
	d.AppendAudit(
		actor,
		"DEPLOY_CREATE",
		appName,
		fmt.Sprintf("Created Git pipeline (%s) -> %s", branch, targetPath),
		"info",
		ipAddress,
	)

	go d.executePipelineInBackground(numericID, "deploy", "", actor, ipAddress)
	return created, ""
}

func (d *DeploymentService) TriggerDeploy(
	actor *models.UserAccount,
	id, ipAddress string,
) (dep *models.DeploymentRecord, status int, errMsg string) {
	numericID := d.ParseNumericID(id)
	if numericID <= 0 {
		return nil, http.StatusNotFound, "Deployment pipeline not found."
	}
	row := d.Store.GetMap("SELECT * FROM deployments WHERE id = ?", numericID)
	if row == nil {
		return nil, http.StatusNotFound, "Deployment pipeline not found."
	}

	d.mu.Lock()
	if d.runningIDs[numericID] {
		d.mu.Unlock()
		return nil, http.StatusConflict, "Deployment pipeline is already running."
	}
	d.runningIDs[numericID] = true
	d.mu.Unlock()

	cur := db.MapDeploymentRow(row)
	if valid, _, errStr := linux.ParseDeploymentCommandChain(cur.BuildCommand); !valid {
		d.clearRunning(numericID)
		return nil, http.StatusBadRequest, "Invalid build command: " + errStr
	}
	if valid, _, errStr := linux.ParseDeploymentCommandChain(cur.DeployCommand); !valid {
		d.clearRunning(numericID)
		return nil, http.StatusBadRequest, "Invalid deploy command: " + errStr
	}

	now := time.Now().UTC()
	nowIso := now.Format(time.RFC3339Nano)
	ts := now.Format("15:04:05")
	prevHash := cur.PreviousCommitHash
	if cur.CommitHash != "" && cur.CommitHash != "pending" {
		prevHash = cur.CommitHash
	}

	nextLogs := tailStrings(cur.LogLines, 120)
	nextLogs = append(nextLogs, fmt.Sprintf("[%s] ── Triggered Pull & Deploy (%s) ──", ts, cur.Branch))
	nextLogsJSON, _ := json.Marshal(nextLogs)

	_, _, _ = d.Store.ExecSQL(
		`UPDATE deployments
		 SET status = 'running', previous_commit_hash = ?, deployed_at = ?, duration_sec = 0, log_lines_json = ?
		 WHERE id = ?`,
		prevHash, nowIso, string(nextLogsJSON), numericID,
	)

	updated := d.GetDeploymentByID(id)
	d.emitStreamEvent(numericID, DeploymentStreamEvent{Type: "snapshot", Deployment: updated})

	go d.executePipelineInBackground(numericID, "deploy", "", actor, ipAddress)
	return updated, http.StatusAccepted, ""
}

func (d *DeploymentService) RollbackDeployment(
	actor *models.UserAccount,
	id, targetCommit, ipAddress string,
) (dep *models.DeploymentRecord, status int, errMsg string) {
	numericID := d.ParseNumericID(id)
	if numericID <= 0 {
		return nil, http.StatusNotFound, "Deployment pipeline not found."
	}
	row := d.Store.GetMap("SELECT * FROM deployments WHERE id = ?", numericID)
	if row == nil {
		return nil, http.StatusNotFound, "Deployment pipeline not found."
	}

	d.mu.Lock()
	if d.runningIDs[numericID] {
		d.mu.Unlock()
		return nil, http.StatusConflict, "Deployment pipeline is currently running."
	}
	d.runningIDs[numericID] = true
	d.mu.Unlock()

	cur := db.MapDeploymentRow(row)
	ref := "HEAD~1"
	cleanTarget := strings.TrimSpace(targetCommit)
	if cleanTarget != "" {
		if !hexCommitHashRe.MatchString(cleanTarget) {
			d.clearRunning(numericID)
			return nil, http.StatusBadRequest, "Target commit hash must be 4–40 hexadecimal characters."
		}
		ref = cleanTarget
	} else if cur.PreviousCommitHash != "" && hexCommitHashRe.MatchString(cur.PreviousCommitHash) {
		ref = cur.PreviousCommitHash
	}

	if valid, _, errStr := linux.ParseDeploymentCommandChain(cur.BuildCommand); !valid {
		d.clearRunning(numericID)
		return nil, http.StatusBadRequest, "Invalid build command: " + errStr
	}
	if valid, _, errStr := linux.ParseDeploymentCommandChain(cur.DeployCommand); !valid {
		d.clearRunning(numericID)
		return nil, http.StatusBadRequest, "Invalid deploy command: " + errStr
	}

	now := time.Now().UTC()
	nowIso := now.Format(time.RFC3339Nano)
	ts := now.Format("15:04:05")
	prevHash := cur.PreviousCommitHash
	if cur.CommitHash != "" && cur.CommitHash != "pending" {
		prevHash = cur.CommitHash
	}
	nextLogs := tailStrings(cur.LogLines, 120)
	nextLogs = append(nextLogs, fmt.Sprintf("[%s] ── Rollback Initiated -> %s ──", ts, ref))
	nextLogsJSON, _ := json.Marshal(nextLogs)

	_, _, _ = d.Store.ExecSQL(
		`UPDATE deployments
		 SET status = 'running', previous_commit_hash = ?, deployed_at = ?, duration_sec = 0, log_lines_json = ?
		 WHERE id = ?`,
		prevHash, nowIso, string(nextLogsJSON), numericID,
	)

	updated := d.GetDeploymentByID(id)
	d.emitStreamEvent(numericID, DeploymentStreamEvent{Type: "snapshot", Deployment: updated})

	go d.executePipelineInBackground(numericID, "rollback", ref, actor, ipAddress)
	return updated, http.StatusAccepted, ""
}

func (d *DeploymentService) clearRunning(numericID int64) {
	d.mu.Lock()
	delete(d.runningIDs, numericID)
	d.mu.Unlock()
}

func (d *DeploymentService) executePipelineInBackground(
	numericID int64,
	mode, rollbackRef string,
	actor *models.UserAccount,
	ipAddress string,
) {
	d.mu.Lock()
	d.runningIDs[numericID] = true
	d.mu.Unlock()
	defer d.clearRunning(numericID)

	startedAt := time.Now()
	row := d.Store.GetMap("SELECT * FROM deployments WHERE id = ?", numericID)
	if row == nil {
		return
	}

	cur := db.MapDeploymentRow(row)
	logs := append([]string{}, cur.LogLines...)

	appendLine := func(line string) {
		logs = append(logs, line)
		if len(logs) > 500 {
			logs = logs[len(logs)-500:]
		}
		logsJSON, _ := json.Marshal(logs)
		_, _, _ = d.Store.ExecSQL("UPDATE deployments SET log_lines_json = ? WHERE id = ?", string(logsJSON), numericID)
		lineCopy := line
		d.emitStreamEvent(numericID, DeploymentStreamEvent{Type: "log", Line: &lineCopy})
	}

	elapsedSec := func() int {
		s := int(time.Since(startedAt).Seconds() + 0.5)
		if s < 1 {
			return 1
		}
		return s
	}

	failRun := func(reason, currentHash, commitMsg string) {
		elapsed := elapsedSec()
		ts := time.Now().UTC().Format("15:04:05")
		appendLine(fmt.Sprintf("[%s] Pipeline failed after %ds: %s", ts, elapsed, reason))
		finalHash := currentHash
		if finalHash == "pending" {
			finalHash = "none"
		}
		logsJSON, _ := json.Marshal(logs)
		_, _, _ = d.Store.ExecSQL(
			`UPDATE deployments
			 SET commit_hash = ?, commit_message = ?, status = 'failed', duration_sec = ?, deployed_at = ?, log_lines_json = ?
			 WHERE id = ?`,
			finalHash, commitMsg, elapsed, time.Now().UTC().Format(time.RFC3339Nano), string(logsJSON), numericID,
		)
		auditAction := "DEPLOY_FAILED"
		if mode == "rollback" {
			auditAction = "DEPLOY_ROLLBACK_FAILED"
		}
		d.AppendAudit(actor, auditAction, cur.AppName, reason, "warning", ipAddress)
		if finalDep := d.GetDeploymentByID(fmt.Sprintf("%d", numericID)); finalDep != nil {
			d.emitStreamEvent(numericID, DeploymentStreamEvent{Type: "done", Deployment: finalDep})
		}
	}

	targetValid, targetPath, targetErr := linux.ValidateDeploymentTargetPath(cur.TargetPath, cur.AppName)
	if !targetValid || targetPath == "" {
		if targetErr == "" {
			targetErr = "Invalid target deployment path."
		}
		failRun(targetErr, cur.CommitHash, cur.CommitMessage)
		return
	}

	if linux.FindBinary("git") == "" {
		failRun("Git binary is not installed on this Linux server.", cur.CommitHash, cur.CommitMessage)
		return
	}

	nowTS := func() string { return time.Now().UTC().Format("15:04:05") }

	if mode == "deploy" {
		_ = os.MkdirAll(path.Dir(targetPath), 0o755)
		_, gitErr := os.Stat(path.Join(targetPath, ".git"))
		hasGitRepo := gitErr == nil

		if !hasGitRepo {
			if entries, err := os.ReadDir(targetPath); err == nil && len(entries) > 0 {
				failRun(
					fmt.Sprintf("Target directory %s is not empty and is not a Git repository. Clean the directory or use a dedicated target path.", targetPath),
					cur.CommitHash, cur.CommitMessage,
				)
				return
			}
			appendLine(fmt.Sprintf("[%s] Cloning %s (branch: %s) into %s...", nowTS(), cur.Repository, cur.Branch, targetPath))
			cloneRes := linux.RunSafeCommand(
				"git",
				[]string{"clone", "--depth", "50", "--branch", cur.Branch, "--", cur.Repository, targetPath},
				&linux.ExecOptions{Timeout: 120 * time.Second},
			)
			appendCommandOutput(appendLine, cloneRes.Stdout)
			appendCommandOutput(appendLine, cloneRes.Stderr)
			if !cloneRes.Success {
				msg := cloneRes.Stderr
				if msg == "" {
					msg = fmt.Sprintf("git clone failed (exit %d)", cloneRes.Code)
				}
				failRun(msg, cur.CommitHash, cur.CommitMessage)
				return
			}
		} else {
			appendLine(fmt.Sprintf("[%s] Fetching latest commits from origin (%s) in %s...", nowTS(), cur.Branch, targetPath))
			linux.RunSafeCommand("git", []string{"remote", "set-url", "origin", cur.Repository}, &linux.ExecOptions{
				Cwd: targetPath, Timeout: 15 * time.Second,
			})
			fetchRes := linux.RunSafeCommand("git", []string{"fetch", "origin", cur.Branch}, &linux.ExecOptions{
				Cwd: targetPath, Timeout: 90 * time.Second,
			})
			appendCommandOutput(appendLine, fetchRes.Stderr)
			if !fetchRes.Success {
				msg := fetchRes.Stderr
				if msg == "" {
					msg = fmt.Sprintf("git fetch failed (exit %d)", fetchRes.Code)
				}
				failRun(msg, cur.CommitHash, cur.CommitMessage)
				return
			}

			checkoutRes := linux.RunSafeCommand("git", []string{"checkout", cur.Branch}, &linux.ExecOptions{
				Cwd: targetPath, Timeout: 30 * time.Second,
			})
			if !checkoutRes.Success {
				fallback := linux.RunSafeCommand("git", []string{"checkout", "-B", cur.Branch, "origin/" + cur.Branch}, &linux.ExecOptions{
					Cwd: targetPath, Timeout: 30 * time.Second,
				})
				if !fallback.Success {
					msg := fallback.Stderr
					if msg == "" {
						msg = checkoutRes.Stderr
					}
					if msg == "" {
						msg = fmt.Sprintf("git checkout %s failed", cur.Branch)
					}
					failRun(msg, cur.CommitHash, cur.CommitMessage)
					return
				}
			}

			pullRes := linux.RunSafeCommand("git", []string{"pull", "--ff-only", "origin", cur.Branch}, &linux.ExecOptions{
				Cwd: targetPath, Timeout: 90 * time.Second,
			})
			appendCommandOutput(appendLine, pullRes.Stdout)
			appendCommandOutput(appendLine, pullRes.Stderr)
			if !pullRes.Success {
				msg := pullRes.Stderr
				if msg == "" {
					msg = fmt.Sprintf("git pull --ff-only failed (exit %d)", pullRes.Code)
				}
				failRun(msg, cur.CommitHash, cur.CommitMessage)
				return
			}
		}
	} else {
		if _, err := os.Stat(path.Join(targetPath, ".git")); err != nil {
			failRun(fmt.Sprintf("Cannot rollback: %s has no cloned .git repository.", targetPath), cur.CommitHash, cur.CommitMessage)
			return
		}
		ref := rollbackRef
		if ref == "" {
			ref = "HEAD~1"
		}
		appendLine(fmt.Sprintf("[%s] Resetting repository in %s to %s...", nowTS(), targetPath, ref))
		resetRes := linux.RunSafeCommand("git", []string{"reset", "--hard", ref}, &linux.ExecOptions{
			Cwd: targetPath, Timeout: 30 * time.Second,
		})
		appendCommandOutput(appendLine, resetRes.Stdout)
		appendCommandOutput(appendLine, resetRes.Stderr)
		if !resetRes.Success {
			msg := resetRes.Stderr
			if msg == "" {
				msg = fmt.Sprintf("git reset --hard %s failed (exit %d)", ref, resetRes.Code)
			}
			failRun(msg, cur.CommitHash, cur.CommitMessage)
			return
		}
	}

	headOk, headHash, _, headMsg := linux.ReadGitHeadInfoOnOs(targetPath)
	if !headOk || headHash == "" {
		failRun("Could not resolve Git HEAD commit hash after checkout.", cur.CommitHash, cur.CommitMessage)
		return
	}
	msgSuffix := ""
	if headMsg != "" {
		msgSuffix = fmt.Sprintf(` — "%s"`, headMsg)
	}
	appendLine(fmt.Sprintf("[%s] Checked out commit %s%s", nowTS(), headHash, msgSuffix))

	envOk, envPath, envErr := linux.SyncDeploymentDotEnvOnOs(targetPath, cur.EnvVars)
	if !envOk {
		failRun(fmt.Sprintf("Failed writing %s: %s", envPath, envErr), headHash, headMsg)
		return
	}
	appendLine(fmt.Sprintf("[%s] Synced %d environment variables to %s (0600)", nowTS(), len(cur.EnvVars), envPath))

	buildValid, buildSteps, buildErr := linux.ParseDeploymentCommandChain(cur.BuildCommand)
	if !buildValid {
		if buildErr == "" {
			buildErr = "Invalid build command."
		}
		failRun(buildErr, headHash, headMsg)
		return
	}
	if len(buildSteps) > 0 {
		appendLine(fmt.Sprintf("[%s] Running build steps...", nowTS()))
		execOk, execErr := linux.RunParsedCommandChainOnOs(buildSteps, targetPath, cur.EnvVars, appendLine, 120*time.Second)
		if !execOk {
			if execErr == "" {
				execErr = "Build command failed."
			}
			failRun(execErr, headHash, headMsg)
			return
		}
	} else {
		appendLine(fmt.Sprintf("[%s] No build command configured; skipping build phase.", nowTS()))
	}

	deployValid, deploySteps, deployErr := linux.ParseDeploymentCommandChain(cur.DeployCommand)
	if !deployValid {
		if deployErr == "" {
			deployErr = "Invalid deploy command."
		}
		failRun(deployErr, headHash, headMsg)
		return
	}
	if len(deploySteps) > 0 {
		appendLine(fmt.Sprintf("[%s] Running deploy / reload steps...", nowTS()))
		execOk, execErr := linux.RunParsedCommandChainOnOs(deploySteps, targetPath, cur.EnvVars, appendLine, 120*time.Second)
		if !execOk {
			if execErr == "" {
				execErr = "Deploy command failed."
			}
			failRun(execErr, headHash, headMsg)
			return
		}
	} else {
		appendLine(fmt.Sprintf("[%s] No deploy command configured; release files are live.", nowTS()))
	}

	elapsed := elapsedSec()
	finalStatus := "succeeded"
	doneWord := "Deployment"
	auditAction := "DEPLOY_TRIGGER"
	auditVerb := "Deployed"
	auditSeverity := "info"
	if mode == "rollback" {
		finalStatus = "rolled_back"
		doneWord = "Rollback"
		auditAction = "DEPLOY_ROLLBACK"
		auditVerb = "Rolled back"
		auditSeverity = "warning"
	}

	appendLine(fmt.Sprintf("[%s] %s completed (%s) in %ds.", nowTS(), doneWord, headHash, elapsed))
	logsJSON, _ := json.Marshal(logs)
	_, _, _ = d.Store.ExecSQL(
		`UPDATE deployments
		 SET target_path = ?, commit_hash = ?, commit_message = ?, status = ?, duration_sec = ?, deployed_at = ?, log_lines_json = ?
		 WHERE id = ?`,
		targetPath, headHash, headMsg, finalStatus, elapsed, time.Now().UTC().Format(time.RFC3339Nano), string(logsJSON), numericID,
	)

	d.AppendAudit(
		actor,
		auditAction,
		cur.AppName,
		fmt.Sprintf("%s %s @ %s (%ds)", auditVerb, cur.Branch, headHash, elapsed),
		auditSeverity,
		ipAddress,
	)

	if finalDep := d.GetDeploymentByID(fmt.Sprintf("%d", numericID)); finalDep != nil {
		d.emitStreamEvent(numericID, DeploymentStreamEvent{Type: "done", Deployment: finalDep})
	}
}

func (d *DeploymentService) UpdateDeploymentEnv(
	actor *models.UserAccount,
	id string,
	envInput []models.DeploymentEnvVar,
	ipAddress string,
) (dep *models.DeploymentRecord, status int, errMsg string) {
	numericID := d.ParseNumericID(id)
	if numericID <= 0 {
		return nil, http.StatusNotFound, "Deployment pipeline not found."
	}
	row := d.Store.GetMap("SELECT * FROM deployments WHERE id = ?", numericID)
	if row == nil {
		return nil, http.StatusNotFound, "Deployment pipeline not found."
	}

	envValid, normalizedEnv, envErr := linux.ValidateDeploymentEnvVars(envInput)
	if !envValid {
		if envErr == "" {
			envErr = "Invalid environment variables."
		}
		return nil, http.StatusBadRequest, envErr
	}

	cur := db.MapDeploymentRow(row)
	pathValid, targetPath, pathErr := linux.ValidateDeploymentTargetPath(cur.TargetPath, cur.AppName)
	if !pathValid || targetPath == "" {
		if pathErr == "" {
			pathErr = "Invalid target directory."
		}
		return nil, http.StatusBadRequest, pathErr
	}

	syncOk, envPath, syncErr := linux.SyncDeploymentDotEnvOnOs(targetPath, normalizedEnv)
	if !syncOk {
		return nil, http.StatusBadRequest, fmt.Sprintf("Failed syncing %s: %s", envPath, syncErr)
	}

	ts := time.Now().UTC().Format("15:04:05")
	nextLogs := tailStrings(cur.LogLines, 490)
	nextLogs = append(nextLogs, fmt.Sprintf("[%s] Updated %d .env variables in %s (0600)", ts, len(normalizedEnv), envPath))

	envJSON, _ := json.Marshal(normalizedEnv)
	logsJSON, _ := json.Marshal(nextLogs)
	_, _, _ = d.Store.ExecSQL(
		"UPDATE deployments SET env_vars_json = ?, target_path = ?, log_lines_json = ? WHERE id = ?",
		string(envJSON), targetPath, string(logsJSON), numericID,
	)

	d.AppendAudit(
		actor,
		"DEPLOY_ENV_UPDATE",
		cur.AppName,
		fmt.Sprintf("Updated %d environment variables in %s", len(normalizedEnv), envPath),
		"info",
		ipAddress,
	)
	return d.GetDeploymentByID(id), http.StatusOK, ""
}

func (d *DeploymentService) UpdateDeploymentConfig(
	actor *models.UserAccount,
	id string,
	patch UpdateDeploymentPayload,
	ipAddress string,
) (dep *models.DeploymentRecord, status int, errMsg string) {
	numericID := d.ParseNumericID(id)
	if numericID <= 0 {
		return nil, http.StatusNotFound, "Deployment pipeline not found."
	}
	row := d.Store.GetMap("SELECT * FROM deployments WHERE id = ?", numericID)
	if row == nil {
		return nil, http.StatusNotFound, "Deployment pipeline not found."
	}
	if d.IsRunning(id) {
		return nil, http.StatusConflict, "Cannot edit pipeline configuration while deployment is running."
	}

	cur := db.MapDeploymentRow(row)
	nextBranch := cur.Branch
	if patch.Branch != nil {
		nextBranch = strings.TrimSpace(*patch.Branch)
	}
	if !linux.ValidateGitBranchOrRef(nextBranch) {
		return nil, http.StatusBadRequest, "Invalid Git branch name."
	}

	nextBuild := cur.BuildCommand
	if patch.BuildCommand != nil {
		nextBuild = strings.TrimSpace(*patch.BuildCommand)
	}
	nextDeploy := cur.DeployCommand
	if patch.DeployCommand != nil {
		nextDeploy = strings.TrimSpace(*patch.DeployCommand)
	}
	if valid, _, errStr := linux.ParseDeploymentCommandChain(nextBuild); !valid {
		return nil, http.StatusBadRequest, "Invalid build command: " + errStr
	}
	if valid, _, errStr := linux.ParseDeploymentCommandChain(nextDeploy); !valid {
		return nil, http.StatusBadRequest, "Invalid deploy command: " + errStr
	}

	nextWebsiteID := d.ParseNumericID(cur.WebsiteID)
	preferredPath := cur.TargetPath
	if patch.TargetPath != nil {
		preferredPath = strings.TrimSpace(*patch.TargetPath)
	}
	if patch.WebsiteID != nil {
		wStr := strings.TrimSpace(*patch.WebsiteID)
		if wStr == "" || wStr == "0" {
			nextWebsiteID = 0
		} else {
			wID := d.ParseNumericID(wStr)
			var siteRow db.RowMap
			if wID > 0 {
				siteRow = d.Store.GetMap("SELECT id, document_root FROM websites WHERE id = ?", wID)
			}
			if siteRow == nil {
				return nil, http.StatusBadRequest, "Selected website does not exist."
			}
			nextWebsiteID = db.RowInt64(siteRow, "id")
			if patch.TargetPath == nil {
				preferredPath = db.RowStr(siteRow, "document_root")
			}
		}
	}

	pathValid, targetPath, pathErr := linux.ValidateDeploymentTargetPath(preferredPath, cur.AppName)
	if !pathValid || targetPath == "" {
		if pathErr == "" {
			pathErr = "Invalid target directory."
		}
		return nil, http.StatusBadRequest, pathErr
	}

	_, _, _ = d.Store.ExecSQL(
		`UPDATE deployments
		 SET website_id = ?, branch = ?, target_path = ?, build_command = ?, deploy_command = ?
		 WHERE id = ?`,
		nextWebsiteID, nextBranch, targetPath, nextBuild, nextDeploy, numericID,
	)

	d.AppendAudit(
		actor,
		"DEPLOY_CONFIG_UPDATE",
		cur.AppName,
		fmt.Sprintf("Updated pipeline config (branch: %s, target: %s)", nextBranch, targetPath),
		"info",
		ipAddress,
	)
	return d.GetDeploymentByID(id), http.StatusOK, ""
}

func (d *DeploymentService) GetDeploymentCommits(id string) (commits []models.DeploymentCommit, notFound bool, errMsg string) {
	dep := d.GetDeploymentByID(id)
	if dep == nil {
		return []models.DeploymentCommit{}, true, "Deployment pipeline not found."
	}

	pathValid, targetPath, pathErr := linux.ValidateDeploymentTargetPath(dep.TargetPath, dep.AppName)
	if !pathValid || targetPath == "" {
		if pathErr == "" {
			pathErr = "Invalid target directory."
		}
		return []models.DeploymentCommit{}, false, pathErr
	}

	_, list, errStr := linux.ReadGitCommitsOnOs(targetPath, 15)
	return list, false, errStr
}

func (d *DeploymentService) DeleteDeployment(
	actor *models.UserAccount,
	id string,
	purgeFiles bool,
	ipAddress string,
) (ok bool, purged bool, status int, errMsg string) {
	numericID := d.ParseNumericID(id)
	if numericID <= 0 {
		return false, false, http.StatusNotFound, "Deployment pipeline not found."
	}
	row := d.Store.GetMap("SELECT * FROM deployments WHERE id = ?", numericID)
	if row == nil {
		return false, false, http.StatusNotFound, "Deployment pipeline not found."
	}
	if d.IsRunning(id) {
		return false, false, http.StatusConflict, "Cannot delete a deployment while it is running."
	}

	cur := db.MapDeploymentRow(row)
	_, _, _ = d.Store.ExecSQL("DELETE FROM deployments WHERE id = ?", numericID)

	if purgeFiles && cur.TargetPath != "" && linux.IsSafeNonWebsitePurgePath(cur.TargetPath) {
		refRow := d.Store.GetMap("SELECT COUNT(*) AS cnt FROM websites WHERE document_root = ?", cur.TargetPath)
		referenced := refRow != nil && db.RowInt(refRow, "cnt") > 0
		if !referenced {
			if _, err := os.Stat(cur.TargetPath); err == nil {
				if os.RemoveAll(cur.TargetPath) == nil {
					purged = true
				}
			}
		}
	}

	purgeNote := ""
	if purged {
		purgeNote = " and purged " + cur.TargetPath
	}
	d.AppendAudit(
		actor,
		"DEPLOY_DELETE",
		cur.AppName,
		fmt.Sprintf("Deleted Git pipeline %s%s", cur.AppName, purgeNote),
		"warning",
		ipAddress,
	)
	return true, purged, http.StatusOK, ""
}

func tailStrings(items []string, max int) []string {
	if len(items) <= max {
		out := make([]string, len(items))
		copy(out, items)
		return out
	}
	out := make([]string, max)
	copy(out, items[len(items)-max:])
	return out
}

func appendCommandOutput(appendLine func(string), raw string) {
	if raw == "" {
		return
	}
	for _, line := range strings.Split(raw, "\n") {
		if strings.TrimSpace(line) != "" {
			appendLine("  " + line)
		}
	}
}
