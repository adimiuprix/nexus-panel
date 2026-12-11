package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"nexus-panel-go/internal/linux"
	"nexus-panel-go/internal/models"
	"nexus-panel-go/internal/services"
)

func writeSSEEvent(w http.ResponseWriter, event string, data any) {
	b, err := json.Marshal(data)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
}

/* --- Git Deployments --- */

func handleDeploymentStream(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAuth(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		ch, unsub := cp.Deployments.SubscribeStream(id)
		defer unsub()

		dep := cp.Deployments.GetDeploymentByID(id)
		if dep == nil {
			WriteError(w, http.StatusNotFound, "Deployment not found.")
			return
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache, no-transform")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")

		flusher, _ := w.(http.Flusher)
		writeSSEEvent(w, "snapshot", map[string]any{"deployment": dep})
		if flusher != nil {
			flusher.Flush()
		}

		if !cp.Deployments.IsRunning(id) && dep.Status != "running" {
			writeSSEEvent(w, "done", map[string]any{"deployment": dep})
			if flusher != nil {
				flusher.Flush()
			}
			return
		}

		heartbeat := time.NewTicker(15 * time.Second)
		defer heartbeat.Stop()

		for {
			select {
			case <-r.Context().Done():
				return
			case <-heartbeat.C:
				_, _ = w.Write([]byte(": keepalive\n\n"))
				if flusher != nil {
					flusher.Flush()
				}
			case ev, ok := <-ch:
				if !ok {
					return
				}
				switch ev.Type {
				case "snapshot":
					if ev.Deployment != nil {
						writeSSEEvent(w, "snapshot", map[string]any{"deployment": ev.Deployment})
					}
				case "log":
					if ev.Line != nil {
						writeSSEEvent(w, "log", map[string]any{"line": *ev.Line})
					}
				case "done":
					if ev.Deployment != nil {
						writeSSEEvent(w, "done", map[string]any{"deployment": ev.Deployment})
						if flusher != nil {
							flusher.Flush()
						}
						return
					}
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
		}
	})
}

func handleDeploymentCommits(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAuth(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		commits, notFound, errMsg := cp.Deployments.GetDeploymentCommits(id)
		if notFound {
			if errMsg == "" {
				errMsg = "Deployment not found."
			}
			WriteError(w, http.StatusNotFound, errMsg)
			return
		}
		resp := map[string]any{"commits": commits}
		if errMsg != "" {
			resp["error"] = errMsg
		}
		WriteJSON(w, http.StatusOK, resp)
	})
}

func handleCreateDeployment(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			WebsiteID     string          `json:"websiteId"`
			AppName       string          `json:"appName"`
			Framework     string          `json:"framework"`
			Repository    string          `json:"repository"`
			Branch        string          `json:"branch"`
			TargetPath    string          `json:"targetPath"`
			BuildCommand  string          `json:"buildCommand"`
			DeployCommand string          `json:"deployCommand"`
			EnvVars       json.RawMessage `json:"envVars"`
		}
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}

		var envVars []models.DeploymentEnvVar
		hasEnv := false
		trimmedEnv := bytes.TrimSpace(body.EnvVars)
		if len(trimmedEnv) > 0 && string(trimmedEnv) != "null" {
			if err := json.Unmarshal(trimmedEnv, &envVars); err != nil {
				WriteError(w, http.StatusBadRequest, "Environment variables payload must be an array.")
				return
			}
			hasEnv = true
		}

		actor := ActorFromContext(r)
		dep, errMsg := cp.Deployments.CreateDeployment(actor, services.CreateDeploymentPayload{
			WebsiteID:     body.WebsiteID,
			AppName:       body.AppName,
			Framework:     body.Framework,
			Repository:    body.Repository,
			Branch:        body.Branch,
			TargetPath:    body.TargetPath,
			BuildCommand:  body.BuildCommand,
			DeployCommand: body.DeployCommand,
			EnvVars:       envVars,
			HasEnvVars:    hasEnv,
		}, GetClientIP(r))
		if errMsg != "" {
			WriteError(w, http.StatusBadRequest, errMsg)
			return
		}
		WriteJSON(w, http.StatusCreated, map[string]any{"deployment": dep})
	})
}

func handleTriggerDeployment(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		actor := ActorFromContext(r)
		id := r.PathValue("id")
		dep, status, errMsg := cp.Deployments.TriggerDeploy(actor, id, GetClientIP(r))
		if errMsg != "" {
			if status == 0 {
				status = http.StatusBadRequest
			}
			WriteError(w, status, errMsg)
			return
		}
		WriteJSON(w, http.StatusAccepted, map[string]any{
			"ok":         true,
			"deployment": dep,
		})
	})
}

func handleRollbackDeployment(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			TargetCommit string `json:"targetCommit"`
		}
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		actor := ActorFromContext(r)
		id := r.PathValue("id")
		dep, status, errMsg := cp.Deployments.RollbackDeployment(actor, id, body.TargetCommit, GetClientIP(r))
		if errMsg != "" {
			if status == 0 {
				status = http.StatusBadRequest
			}
			WriteError(w, status, errMsg)
			return
		}
		WriteJSON(w, http.StatusAccepted, map[string]any{
			"ok":         true,
			"deployment": dep,
		})
	})
}

func handleUpdateDeploymentEnv(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			EnvVars json.RawMessage `json:"envVars"`
		}
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		var envVars []models.DeploymentEnvVar
		trimmed := bytes.TrimSpace(body.EnvVars)
		if len(trimmed) > 0 && string(trimmed) != "null" {
			if err := json.Unmarshal(trimmed, &envVars); err != nil {
				WriteError(w, http.StatusBadRequest, "Environment variables payload must be an array.")
				return
			}
		}

		actor := ActorFromContext(r)
		id := r.PathValue("id")
		dep, status, errMsg := cp.Deployments.UpdateDeploymentEnv(actor, id, envVars, GetClientIP(r))
		if errMsg != "" {
			if status == 0 {
				status = http.StatusBadRequest
			}
			WriteError(w, status, errMsg)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{"deployment": dep})
	})
}

func handleUpdateDeploymentConfig(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body services.UpdateDeploymentPayload
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		actor := ActorFromContext(r)
		id := r.PathValue("id")
		dep, status, errMsg := cp.Deployments.UpdateDeploymentConfig(actor, id, body, GetClientIP(r))
		if errMsg != "" {
			if status == 0 {
				status = http.StatusBadRequest
			}
			WriteError(w, status, errMsg)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{"deployment": dep})
	})
}

func handleDeleteDeployment(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("purgeFiles")
		purgeFiles := q == "true" || q == "1"
		actor := ActorFromContext(r)
		id := r.PathValue("id")
		ok, purged, status, errMsg := cp.Deployments.DeleteDeployment(actor, id, purgeFiles, GetClientIP(r))
		if !ok {
			if status == 0 {
				status = http.StatusBadRequest
			}
			if errMsg == "" {
				errMsg = "Failed deleting deployment."
			}
			WriteError(w, status, errMsg)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{
			"ok":     true,
			"purged": purged,
		})
	})
}

/* --- Cron & Backups --- */

func handleCreateCron(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body services.CreateCronPayload
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		actor := ActorFromContext(r)
		job, errMsg := cp.Automation.CreateCron(actor, body, GetClientIP(r))
		if errMsg != "" {
			WriteError(w, http.StatusBadRequest, errMsg)
			return
		}
		WriteJSON(w, http.StatusCreated, map[string]any{"cronJob": job})
	})
}

func handleToggleCron(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		actor := ActorFromContext(r)
		id := r.PathValue("id")
		ok, notFound, errMsg := cp.Automation.ToggleCron(actor, id, GetClientIP(r))
		if !ok {
			status := http.StatusBadRequest
			if notFound {
				status = http.StatusNotFound
			}
			if errMsg == "" {
				errMsg = "Cron job not found."
			}
			WriteError(w, status, errMsg)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

func handleDeleteCron(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		actor := ActorFromContext(r)
		id := r.PathValue("id")
		ok, notFound, errMsg := cp.Automation.DeleteCron(actor, id, GetClientIP(r))
		if !ok {
			status := http.StatusBadRequest
			if notFound {
				status = http.StatusNotFound
			}
			if errMsg == "" {
				errMsg = "Cron job not found."
			}
			WriteError(w, status, errMsg)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

func handleCreateBackup(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body services.CreateBackupPayload
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		actor := ActorFromContext(r)
		archive := cp.Automation.CreateBackup(actor, body, GetClientIP(r))
		WriteJSON(w, http.StatusCreated, map[string]any{"archive": archive})
	})
}

func handleRestoreBackup(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		actor := ActorFromContext(r)
		id := r.PathValue("id")
		message, found := cp.Automation.RestoreBackup(actor, id, GetClientIP(r))
		if !found || message == "" {
			WriteError(w, http.StatusNotFound, "Backup archive not found.")
			return
		}
		WriteJSON(w, http.StatusOK, map[string]string{"message": message})
	})
}

func handleDeleteBackup(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		actor := ActorFromContext(r)
		id := r.PathValue("id")
		if !cp.Automation.DeleteBackup(actor, id, GetClientIP(r)) {
			WriteError(w, http.StatusNotFound, "Backup archive not found.")
			return
		}
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

/* --- File Manager --- */

func handleListFiles(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAuth(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		dirPath := r.URL.Query().Get("path")
		if dirPath == "" {
			dirPath = "/var/www"
		}
		dir, entries, errMsg := cp.Files.ListFiles(dirPath)
		if errMsg != "" {
			WriteError(w, http.StatusBadRequest, errMsg)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{
			"path":    dir,
			"entries": entries,
		})
	})
}

func handleFilesTree(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAuth(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		focusPath := r.URL.Query().Get("path")
		if focusPath == "" {
			focusPath = "/var/www"
		}
		rawExpanded := r.URL.Query().Get("expanded")
		var expanded []string
		for _, part := range strings.Split(rawExpanded, ",") {
			t := strings.TrimSpace(part)
			if t != "" {
				expanded = append(expanded, t)
			}
		}
		WriteJSON(w, http.StatusOK, map[string]any{
			"tree": cp.Files.GetFileTree(focusPath, expanded),
		})
	})
}

func handleReadFile(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAuth(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		filePath := r.URL.Query().Get("path")
		entry, content, errMsg := cp.Files.ReadFileContent(filePath)
		if errMsg != "" {
			WriteError(w, http.StatusBadRequest, errMsg)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{
			"entry":   entry,
			"content": content,
		})
	})
}

func handleDownloadFile(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAuth(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		filePath := r.URL.Query().Get("path")
		resolvedPath, fileName, errMsg := cp.Files.GetFileDownload(filePath)
		if errMsg != "" || resolvedPath == "" || fileName == "" {
			if errMsg == "" {
				errMsg = "File cannot be downloaded."
			}
			WriteError(w, http.StatusBadRequest, errMsg)
			return
		}
		safeName := strings.NewReplacer(`"`, "", `\`, "", "\r", "", "\n", "").Replace(filepath.Base(fileName))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, safeName))
		http.ServeFile(w, r, resolvedPath)
	})
}

func handleSearchFiles(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAuth(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query().Get("q")
		scope := "all"
		if r.URL.Query().Get("scope") == "current" {
			scope = "current"
		}
		dirPath := r.URL.Query().Get("path")
		if dirPath == "" {
			dirPath = "/var/www"
		}
		WriteJSON(w, http.StatusOK, map[string]any{
			"entries": cp.Files.SearchFiles(query, scope, dirPath),
		})
	})
}

func handleMutateFiles(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body linux.FileMutationRequest
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		actor := ActorFromContext(r)
		entries, errMsg := cp.Files.MutateFiles(actor, body, GetClientIP(r))
		if errMsg != "" {
			WriteError(w, http.StatusBadRequest, errMsg)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{"entries": entries})
	})
}

/* --- Live Linux PTY Web Terminal --- */

func handleListTerminalSessions(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAdmin(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		actor := ActorFromContext(r)
		WriteJSON(w, http.StatusOK, cp.Terminal.ListSessions(actor))
	})
}

func handleCreateTerminalSession(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAdmin(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Cwd   string `json:"cwd"`
			Cols  int    `json:"cols"`
			Rows  int    `json:"rows"`
			Title string `json:"title"`
		}
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		actor := ActorFromContext(r)
		session, errMsg := cp.Terminal.CreateSession(actor, body.Cwd, body.Title, body.Cols, body.Rows, GetClientIP(r))
		if errMsg != "" || session == nil {
			if errMsg == "" {
				errMsg = "Failed to open Linux PTY session."
			}
			WriteError(w, http.StatusBadRequest, errMsg)
			return
		}
		WriteJSON(w, http.StatusCreated, map[string]any{"session": session})
	})
}

func handleTerminalSessionStream(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAdmin(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		actor := ActorFromContext(r)
		sessionID := r.PathValue("id")
		events, replayB64, summary, unsub, errMsg := cp.Terminal.SubscribeSessionStream(actor.ID, sessionID)
		if errMsg != "" || summary == nil || unsub == nil {
			if errMsg == "" {
				errMsg = "Terminal session not found."
			}
			WriteError(w, http.StatusNotFound, errMsg)
			return
		}
		defer unsub()

		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache, no-transform")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")

		flusher, _ := w.(http.Flusher)

		writeSSEEvent(w, "meta", models.TerminalSessionStreamEvent{
			Type:   "meta",
			PID:    summary.PID,
			Cwd:    summary.Cwd,
			Status: summary.Status,
			Code:   summary.ExitCode,
		})

		if replayB64 != "" {
			writeSSEEvent(w, "output", models.TerminalSessionStreamEvent{
				Type:       "output",
				DataBase64: replayB64,
			})
		}

		if summary.Status == "exited" {
			code := 0
			if summary.ExitCode != nil {
				code = *summary.ExitCode
			}
			writeSSEEvent(w, "exit", models.TerminalSessionStreamEvent{
				Type:   "exit",
				Code:   &code,
				Status: "exited",
			})
		}

		if flusher != nil {
			flusher.Flush()
		}

		keepalive := time.NewTicker(15 * time.Second)
		defer keepalive.Stop()

		for {
			select {
			case <-r.Context().Done():
				return
			case <-keepalive.C:
				_, _ = w.Write([]byte(": keepalive\n\n"))
				if flusher != nil {
					flusher.Flush()
				}
			case evt, ok := <-events:
				if !ok {
					return
				}
				writeSSEEvent(w, evt.Type, evt)
				if flusher != nil {
					flusher.Flush()
				}
			}
		}
	})
}

func handleTerminalSessionInput(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAdmin(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Data string `json:"data"`
		}
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		actor := ActorFromContext(r)
		sessionID := r.PathValue("id")
		ok, errMsg := cp.Terminal.WriteSessionInput(actor.ID, sessionID, body.Data)
		if !ok {
			if errMsg == "" {
				errMsg = "Failed to write terminal input."
			}
			WriteError(w, http.StatusBadRequest, errMsg)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

func handleTerminalSessionResize(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAdmin(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Cols int `json:"cols"`
			Rows int `json:"rows"`
		}
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		cols := body.Cols
		if cols == 0 {
			cols = 120
		}
		rows := body.Rows
		if rows == 0 {
			rows = 32
		}
		actor := ActorFromContext(r)
		sessionID := r.PathValue("id")
		ok, errMsg := cp.Terminal.ResizeSession(actor.ID, sessionID, cols, rows)
		if !ok {
			if errMsg == "" {
				errMsg = "Terminal session not found."
			}
			WriteError(w, http.StatusNotFound, errMsg)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

func handleTerminalSessionSignal(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAdmin(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Signal string `json:"signal"`
		}
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		sig := body.Signal
		if sig == "" {
			sig = "SIGINT"
		}
		actor := ActorFromContext(r)
		sessionID := r.PathValue("id")
		ok, errMsg := cp.Terminal.SendSessionSignal(actor.ID, sessionID, sig)
		if !ok {
			if errMsg == "" {
				errMsg = "Failed to send signal."
			}
			WriteError(w, http.StatusBadRequest, errMsg)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

func handleCloseTerminalSession(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAdmin(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		actor := ActorFromContext(r)
		sessionID := r.PathValue("id")
		ok, errMsg := cp.Terminal.CloseSession(actor, sessionID, GetClientIP(r))
		if !ok {
			if errMsg == "" {
				errMsg = "Terminal session not found."
			}
			WriteError(w, http.StatusNotFound, errMsg)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

func handleTerminalExec(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAdmin(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Command string `json:"command"`
		}
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		actor := ActorFromContext(r)
		output, exitCode, errMsg := cp.Terminal.ExecTerminalCommand(actor, body.Command, GetClientIP(r))
		if errMsg != "" {
			WriteError(w, http.StatusBadRequest, errMsg)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{
			"output":   output,
			"exitCode": exitCode,
		})
	})
}

/* --- Diagnostics --- */

func handleAIDiagnose(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAuth(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body services.DiagnosticsPayload
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		if strings.TrimSpace(body.Question) == "" {
			WriteError(w, http.StatusBadRequest, "Diagnostic question is required.")
			return
		}
		if body.Focus != "security_hardening" && body.Focus != "webserver_tuning" {
			body.Focus = "infrastructure_root_cause"
		}
		analysis := cp.Diagnostics.RunDiagnostics(body)
		WriteJSON(w, http.StatusOK, map[string]string{"analysis": analysis})
	})
}
