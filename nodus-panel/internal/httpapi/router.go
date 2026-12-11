package httpapi

import (
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"nodus-panel-go/internal/services"
)

func resolveDistDir() string {
	cwd, err := os.Getwd()
	if err != nil {
		return ""
	}
	candidates := []string{
		filepath.Join(cwd, "dist"),
		filepath.Join(cwd, "frontend", "dist"),
		filepath.Join(cwd, "..", "dist"),
		filepath.Join(cwd, "..", "frontend", "dist"),
	}
	for _, abs := range candidates {
		index := filepath.Join(abs, "index.html")
		if info, err := os.Stat(index); err == nil && !info.IsDir() {
			return abs
		}
	}
	return ""
}

func isBlockedDirectPath(urlPath string) bool {
	p := strings.ToLower(urlPath)
	if strings.HasPrefix(p, "/db/") || strings.HasPrefix(p, "/server/") || strings.HasPrefix(p, "/nodus-panel/") || strings.HasPrefix(p, "/backend-go/") {
		return true
	}
	for _, ext := range []string{
		".sqlite", ".sqlite3", ".sqlite-journal", ".sqlite-wal", ".sqlite-shm",
		".db", ".db-wal", ".db-shm", ".sql",
	} {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

func NewRouter(cp *services.ControlPlane) http.Handler {
	mux := http.NewServeMux()

	/* --- Public Auth Routes --- */
	mux.HandleFunc("GET /api/auth/status", handleAuthStatus(cp))
	mux.HandleFunc("POST /api/auth/setup", handleAuthSetup(cp))
	mux.HandleFunc("POST /api/auth/login", handleAuthLogin(cp))
	mux.HandleFunc("POST /api/auth/refresh", handleAuthRefresh(cp))

	/* --- Authenticated Auth Management --- */
	mux.HandleFunc("POST /api/auth/logout", handleAuthLogout(cp))
	mux.HandleFunc("POST /api/auth/2fa", handleAuthToggle2FA(cp))

	/* --- Control Plane State & Telemetry --- */
	mux.HandleFunc("GET /api/state", handleGetState(cp))
	mux.HandleFunc("GET /api/telemetry", handleGetTelemetry(cp))

	/* --- Alerts & Thresholds --- */
	mux.HandleFunc("POST /api/alerts/{id}/acknowledge", handleAckAlert(cp))
	mux.HandleFunc("PATCH /api/alerts/thresholds", handleSaveThresholds(cp))

	/* --- Linux System Services --- */
	mux.HandleFunc("POST /api/services", handleCreateService(cp))
	mux.HandleFunc("POST /api/services/{name}/{action}", handleServiceAction(cp))
	mux.HandleFunc("DELETE /api/services/{name}", handleDeleteService(cp))

	/* --- Websites --- */
	mux.HandleFunc("POST /api/websites", handleCreateWebsite(cp))
	mux.HandleFunc("PATCH /api/websites/{id}", handleUpdateWebsite(cp))
	mux.HandleFunc("DELETE /api/websites/{id}", handleDeleteWebsite(cp))

	/* --- PHP & Runtime Processes --- */
	mux.HandleFunc("POST /api/runtimes/php", handlePhpAction(cp))
	mux.HandleFunc("POST /api/runtimes/process/{id}/action", handleRuntimeProcessAction(cp))

	/* --- Databases --- */
	mux.HandleFunc("POST /api/databases", handleCreateDatabase(cp))
	mux.HandleFunc("POST /api/databases/{id}/backup", handleBackupDatabase(cp))
	mux.HandleFunc("DELETE /api/databases/{id}", handleDeleteDatabase(cp))

	/* --- Firewall, Fail2ban & SSL --- */
	mux.HandleFunc("POST /api/firewall/toggle", handleToggleFirewall(cp))
	mux.HandleFunc("POST /api/firewall/rules", handleAddFirewallRule(cp))
	mux.HandleFunc("DELETE /api/firewall/rules/{id}", handleRemoveFirewallRule(cp))
	mux.HandleFunc("POST /api/fail2ban/{jailId}/unban", handleFail2banUnban(cp))
	mux.HandleFunc("POST /api/ssl", handleIssueSSL(cp))
	mux.HandleFunc("POST /api/ssl/{id}/renew", handleRenewSSL(cp))
	mux.HandleFunc("DELETE /api/ssl/{id}", handleDeleteSSL(cp))

	/* --- Git Deployments --- */
	mux.HandleFunc("GET /api/deployments/{id}/stream", handleDeploymentStream(cp))
	mux.HandleFunc("GET /api/deployments/{id}/commits", handleDeploymentCommits(cp))
	mux.HandleFunc("POST /api/deployments", handleCreateDeployment(cp))
	mux.HandleFunc("POST /api/deployments/{id}/trigger", handleTriggerDeployment(cp))
	mux.HandleFunc("POST /api/deployments/{id}/rollback", handleRollbackDeployment(cp))
	mux.HandleFunc("PUT /api/deployments/{id}/env", handleUpdateDeploymentEnv(cp))
	mux.HandleFunc("PATCH /api/deployments/{id}", handleUpdateDeploymentConfig(cp))
	mux.HandleFunc("DELETE /api/deployments/{id}", handleDeleteDeployment(cp))

	/* --- Cron & Backups --- */
	mux.HandleFunc("POST /api/cron", handleCreateCron(cp))
	mux.HandleFunc("POST /api/cron/{id}/toggle", handleToggleCron(cp))
	mux.HandleFunc("DELETE /api/cron/{id}", handleDeleteCron(cp))
	mux.HandleFunc("POST /api/backups", handleCreateBackup(cp))
	mux.HandleFunc("POST /api/backups/{id}/restore", handleRestoreBackup(cp))
	mux.HandleFunc("DELETE /api/backups/{id}", handleDeleteBackup(cp))

	/* --- API Tokens --- */
	mux.HandleFunc("POST /api/tokens", handleCreateToken(cp))
	mux.HandleFunc("DELETE /api/tokens/{id}", handleRevokeToken(cp))

	/* --- File Manager --- */
	mux.HandleFunc("GET /api/files", handleListFiles(cp))
	mux.HandleFunc("GET /api/files/tree", handleFilesTree(cp))
	mux.HandleFunc("GET /api/files/read", handleReadFile(cp))
	mux.HandleFunc("GET /api/files/download", handleDownloadFile(cp))
	mux.HandleFunc("GET /api/files/search", handleSearchFiles(cp))
	mux.HandleFunc("POST /api/files/mutate", handleMutateFiles(cp))

	/* --- Live Linux PTY Web Terminal --- */
	mux.HandleFunc("GET /api/terminal/sessions", handleListTerminalSessions(cp))
	mux.HandleFunc("POST /api/terminal/sessions", handleCreateTerminalSession(cp))
	mux.HandleFunc("GET /api/terminal/sessions/{id}/stream", handleTerminalSessionStream(cp))
	mux.HandleFunc("POST /api/terminal/sessions/{id}/input", handleTerminalSessionInput(cp))
	mux.HandleFunc("POST /api/terminal/sessions/{id}/resize", handleTerminalSessionResize(cp))
	mux.HandleFunc("POST /api/terminal/sessions/{id}/signal", handleTerminalSessionSignal(cp))
	mux.HandleFunc("DELETE /api/terminal/sessions/{id}", handleCloseTerminalSession(cp))
	mux.HandleFunc("POST /api/terminal/exec", handleTerminalExec(cp))

	/* --- Server-Side AI / Rule Diagnostics --- */
	mux.HandleFunc("POST /api/ai/diagnose", handleAIDiagnose(cp))

	/* --- Unknown API Routes --- */
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, http.StatusNotFound, "API endpoint not found.")
	})
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, http.StatusNotFound, "API endpoint not found.")
	})

	/* --- Static Frontend SPA Serving --- */
	distDir := resolveDistDir()
	var fileServer http.Handler
	if distDir != "" {
		fileServer = http.FileServer(http.Dir(distDir))
	}

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if isBlockedDirectPath(r.URL.Path) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if distDir == "" || fileServer == nil {
			WriteError(w, http.StatusNotFound, "Frontend bundle not built. Run Vite dev server or npm run build.")
			return
		}
		rel := strings.TrimPrefix(filepath.Clean(r.URL.Path), "/")
		candidate := filepath.Join(distDir, rel)
		if rel != "" && rel != "." && strings.HasPrefix(candidate, distDir+string(filepath.Separator)) {
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				fileServer.ServeHTTP(w, r)
				return
			}
		}
		http.ServeFile(w, r, filepath.Join(distDir, "index.html"))
	})

	return recoverMiddleware(mux)
}

func recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[NEXUS API Error] panic: %v", rec)
				WriteError(w, http.StatusInternalServerError, "Internal server error.")
			}
		}()
		next.ServeHTTP(w, r)
	})
}
