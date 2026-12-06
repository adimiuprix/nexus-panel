package main

// Port of server.ts (Express) to Go Fiber — same helper names, same route order,
// same response shapes as the original Node implementation.

import (
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/joho/godotenv"
	"nexus-panel/backend/server"
	"nexus-panel/backend/server/services"
	"nexus-panel/backend/types"
)

type authenticatedRequest struct {
	user      *types.UserAccount
	authToken string
}

const refreshCookieName = "nexus_refresh"
const refreshCookieMaxAgeSeconds = 7 * 24 * 60 * 60

func getClientIp(c fiber.Ctx) string {
	fwd := c.Get("X-Forwarded-For")
	if fwd != "" {
		return strings.TrimSpace(strings.Split(fwd, ",")[0])
	}
	ip := c.IP()
	if ip == "" {
		return "127.0.0.1"
	}
	return ip
}

func extractBearerToken(c fiber.Ctx) string {
	header := c.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return ""
	}
	return strings.TrimSpace(header[len("Bearer "):])
}

func parseCookies(cookieHeader string) map[string]string {
	out := map[string]string{}
	if cookieHeader == "" {
		return out
	}
	for _, part := range strings.Split(cookieHeader, ";") {
		eqIdx := strings.Index(part, "=")
		if eqIdx <= 0 {
			continue
		}
		key := strings.TrimSpace(part[:eqIdx])
		rawVal := strings.TrimSpace(part[eqIdx+1:])
		if key == "" {
			continue
		}
		if decoded, err := url.QueryUnescape(rawVal); err == nil {
			out[key] = decoded
		} else {
			out[key] = rawVal
		}
	}
	return out
}

func setRefreshCookie(c fiber.Ctx, refreshToken string) {
	value := refreshCookieName + "=" + url.QueryEscape(refreshToken) +
		"; HttpOnly; Secure; SameSite=None; Partitioned; Path=/api/auth; Max-Age=" + strconv.Itoa(refreshCookieMaxAgeSeconds)
	c.Set("Set-Cookie", value)
}

func clearRefreshCookie(c fiber.Ctx) {
	value := refreshCookieName + "=; HttpOnly; Secure; SameSite=None; Partitioned; Path=/api/auth; Max-Age=0"
	c.Set("Set-Cookie", value)
}

func verifyCsrfForCookieRoute(c fiber.Ctx) bool {
	requestedWith := c.Get("X-Requested-With")
	if requestedWith != "XMLHttpRequest" {
		c.Status(403).JSON(fiber.Map{"error": "Missing required CSRF verification header."})
		return false
	}
	origin := c.Get("Origin")
	if strings.TrimSpace(origin) != "" {
		originUrl, err := url.Parse(origin)
		if err != nil {
			c.Status(403).JSON(fiber.Map{"error": "Invalid Origin header."})
			return false
		}
		originHost := strings.ToLower(originUrl.Host)
		rawTargetHost := c.Get("X-Forwarded-Host")
		if rawTargetHost == "" {
			rawTargetHost = string(c.Hostname())
		}
		expectedHost := strings.ToLower(strings.TrimSpace(strings.Split(rawTargetHost, ",")[0]))
		if expectedHost == "" || originHost != expectedHost {
			c.Status(403).JSON(fiber.Map{"error": "Origin mismatch rejected."})
			return false
		}
	}
	return true
}

func requireAuth() fiber.Handler {
	return func(c fiber.Ctx) error {
		token := extractBearerToken(c)
		user := services.ControlPlane.Auth.AuthenticateBearerToken(token)
		if user == nil || token == "" {
			return c.Status(401).JSON(fiber.Map{"error": "Authentication required."})
		}
		c.Locals("user", user)
		c.Locals("authToken", token)
		return c.Next()
	}
}

func requireWriteAccess() fiber.Handler {
	return func(c fiber.Ctx) error {
		user, _ := c.Locals("user").(*types.UserAccount)
		if user == nil || user.Role == "Read Only" {
			return c.Status(403).JSON(fiber.Map{"error": "Read Only accounts cannot perform write operations."})
		}
		return c.Next()
	}
}

func requireAdminAccess() fiber.Handler {
	return func(c fiber.Ctx) error {
		user, _ := c.Locals("user").(*types.UserAccount)
		if user == nil || (user.Role != "Super Administrator" && user.Role != "Administrator") {
			return c.Status(403).JSON(fiber.Map{"error": "Administrator privileges required."})
		}
		return c.Next()
	}
}

func currentUser(c fiber.Ctx) *types.UserAccount {
	user, _ := c.Locals("user").(*types.UserAccount)
	return user
}

func paramStr(val string) string { return val }

func main() {
	if err := godotenv.Load(); err != nil {
		log.Println("No .env file found, using system environment variables")
	}

	if err := server.OpenDatabase(); err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}
	defer server.CloseDatabase()

	app := fiber.New(fiber.Config{
		AppName:   "NEXUS Panel API",
		BodyLimit: 2 * 1024 * 1024,
		ErrorHandler: func(c fiber.Ctx, err error) error {
			log.Printf("[NEXUS API Error] %v", err)
			return c.Status(500).JSON(fiber.Map{"error": "Internal server error."})
		},
	})

	// Request logger (same info as the Express logger middleware).
	app.Use(func(c fiber.Ctx) error {
		start := time.Now()
		err := c.Next()
		log.Printf("%s | %d | %s | %s | %s | %s",
			start.Format("2006-01-02 15:04:05"), c.Response().StatusCode(),
			time.Since(start).String(), c.IP(), c.Method(), c.Path())
		return err
	})

	cp := services.ControlPlane

	/* --- Public Auth Routes --- */
	app.Get("/api/auth/status", func(c fiber.Ctx) error {
		return c.JSON(cp.Auth.GetAuthStatus())
	})

	app.Post("/api/auth/setup", func(c fiber.Ctx) error {
		var body services.SetupPayload
		_ = c.Bind().Body(&body)
		result := cp.Auth.SetupInitialAdmin(body)
		if result.Error != "" || result.User == nil || result.AccessToken == "" || result.RefreshToken == "" {
			return c.Status(400).JSON(fiber.Map{"error": orDefault(result.Error, "Setup failed.")})
		}
		setRefreshCookie(c, result.RefreshToken)
		return c.JSON(fiber.Map{"user": result.User, "token": result.AccessToken})
	})

	app.Post("/api/auth/login", func(c fiber.Ctx) error {
		var body services.LoginPayload
		_ = c.Bind().Body(&body)
		body.IPAddress = getClientIp(c)
		result := cp.Auth.LoginUser(body)
		if result.Error != "" || result.User == nil || result.AccessToken == "" || result.RefreshToken == "" {
			return c.Status(401).JSON(fiber.Map{"error": orDefault(result.Error, "Authentication failed.")})
		}
		setRefreshCookie(c, result.RefreshToken)
		return c.JSON(fiber.Map{"user": result.User, "token": result.AccessToken})
	})

	app.Post("/api/auth/refresh", func(c fiber.Ctx) error {
		if !verifyCsrfForCookieRoute(c) {
			return nil
		}
		cookies := parseCookies(c.Get("Cookie"))
		result := cp.Auth.RefreshAccessSession(cookies[refreshCookieName], getClientIp(c))
		if result.Error != "" || result.User == nil || result.AccessToken == "" || result.RefreshToken == "" {
			clearRefreshCookie(c)
			return c.Status(401).JSON(fiber.Map{"error": orDefault(result.Error, "Session refresh failed.")})
		}
		setRefreshCookie(c, result.RefreshToken)
		return c.JSON(fiber.Map{"user": result.User, "token": result.AccessToken})
	})

	/* --- Authenticated Auth Management --- */
	app.Post("/api/auth/logout", func(c fiber.Ctx) error {
		if !verifyCsrfForCookieRoute(c) {
			return nil
		}
		cookies := parseCookies(c.Get("Cookie"))
		bearer := extractBearerToken(c)
		actor := cp.Auth.AuthenticateBearerToken(bearer)
		cp.Auth.LogoutSession(cookies[refreshCookieName], actor, getClientIp(c))
		clearRefreshCookie(c)
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Post("/api/auth/2fa", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		var body struct {
			Enabled bool `json:"enabled"`
		}
		_ = c.Bind().Body(&body)
		updated := cp.Auth.Toggle2fa(*currentUser(c), body.Enabled, getClientIp(c))
		if updated == nil {
			return c.Status(404).JSON(fiber.Map{"error": "User not found."})
		}
		return c.JSON(fiber.Map{"user": updated})
	})

	/* --- Control Plane State & Telemetry --- */
	app.Get("/api/state", requireAuth(), func(c fiber.Ctx) error {
		return c.JSON(cp.Telemetry.GetAppState(*currentUser(c)))
	})

	app.Get("/api/telemetry", requireAuth(), func(c fiber.Ctx) error {
		serverId := c.Query("serverId")
		rawRange := c.Query("range")
		if rawRange == "" {
			rawRange = "5m"
		}
		validRanges := map[string]bool{"5m": true, "15m": true, "1h": true, "24h": true, "7d": true}
		if !validRanges[rawRange] {
			rawRange = "5m"
		}
		return c.JSON(cp.Telemetry.GetTelemetry(serverId, rawRange))
	})

	/* --- Servers --- */
	app.Post("/api/servers", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		var body services.AddServerPayload
		_ = c.Bind().Body(&body)
		result := cp.Servers.AddServer(*currentUser(c), body, getClientIp(c))
		if errMsg, ok := result["error"].(string); ok && errMsg != "" {
			return c.Status(400).JSON(fiber.Map{"error": errMsg})
		}
		if result["server"] == nil {
			return c.Status(400).JSON(fiber.Map{"error": "Failed to add server."})
		}
		return c.Status(201).JSON(result)
	})

	app.Post("/api/servers/:id/enroll", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		if !cp.Servers.EnrollServer(*currentUser(c), paramStr(c.Params("id")), getClientIp(c)) {
			return c.Status(404).JSON(fiber.Map{"error": "Server not found."})
		}
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Post("/api/servers/:id/health", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		if !cp.Servers.HealthCheckServer(*currentUser(c), paramStr(c.Params("id")), getClientIp(c)) {
			return c.Status(404).JSON(fiber.Map{"error": "Server not found."})
		}
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Post("/api/servers/:id/toggle-connection", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		if !cp.Servers.ToggleServerConnection(*currentUser(c), paramStr(c.Params("id")), getClientIp(c)) {
			return c.Status(404).JSON(fiber.Map{"error": "Server not found."})
		}
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Delete("/api/servers/:id", requireAuth(), requireAdminAccess(), func(c fiber.Ctx) error {
		if !cp.Servers.RemoveServer(*currentUser(c), paramStr(c.Params("id")), getClientIp(c)) {
			return c.Status(404).JSON(fiber.Map{"error": "Server not found."})
		}
		return c.JSON(fiber.Map{"ok": true})
	})

	/* --- Alerts & Thresholds --- */
	app.Post("/api/alerts/:id/acknowledge", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		if !cp.ServiceCtl.AckAlert(*currentUser(c), paramStr(c.Params("id")), getClientIp(c)) {
			return c.Status(404).JSON(fiber.Map{"error": "Alert not found."})
		}
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Patch("/api/alerts/thresholds", requireAuth(), requireAdminAccess(), func(c fiber.Ctx) error {
		var body types.AlertRuleThresholds
		_ = c.Bind().Body(&body)
		thresholds := cp.Settings.SaveThresholds(*currentUser(c), body, getClientIp(c))
		return c.JSON(fiber.Map{"alertThresholds": thresholds})
	})

	/* --- Systemd Services --- */
	app.Post("/api/services/:name/:action", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		action := paramStr(c.Params("action"))
		validActions := map[string]bool{"start": true, "stop": true, "restart": true, "reload": true, "toggle-boot": true}
		if !validActions[action] {
			return c.Status(400).JSON(fiber.Map{"error": "Invalid service action."})
		}
		var body struct {
			ServerID string `json:"serverId"`
		}
		_ = c.Bind().Body(&body)
		svc := cp.ServiceCtl.ServiceAction(*currentUser(c), paramStr(c.Params("name")), body.ServerID, action, getClientIp(c))
		if svc == nil {
			return c.Status(404).JSON(fiber.Map{"error": "Service not found."})
		}
		return c.JSON(fiber.Map{"service": svc})
	})

	/* --- Websites --- */
	app.Post("/api/websites", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		var body services.CreateWebsitePayload
		_ = c.Bind().Body(&body)
		result := cp.Websites.CreateWebsite(*currentUser(c), body, getClientIp(c))
		if errMsg, ok := result["error"].(string); ok && errMsg != "" {
			return c.Status(400).JSON(fiber.Map{"error": errMsg})
		}
		if result["website"] == nil {
			return c.Status(400).JSON(fiber.Map{"error": "Failed to create website."})
		}
		return c.Status(201).JSON(result)
	})

	app.Patch("/api/websites/:id", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		var patch services.UpdateWebsitePatch
		_ = c.Bind().Body(&patch)
		result := cp.Websites.UpdateWebsite(*currentUser(c), paramStr(c.Params("id")), patch, getClientIp(c))
		if errMsg, ok := result["error"].(string); ok && errMsg != "" {
			if errMsg == "Website not found." {
				return c.Status(404).JSON(fiber.Map{"error": errMsg})
			}
			return c.Status(400).JSON(fiber.Map{"error": errMsg})
		}
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Delete("/api/websites/:id", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		if !cp.Websites.DeleteWebsite(*currentUser(c), paramStr(c.Params("id")), getClientIp(c)) {
			return c.Status(404).JSON(fiber.Map{"error": "Website not found."})
		}
		return c.JSON(fiber.Map{"ok": true})
	})

	/* --- PHP & Runtime Processes --- */
	app.Post("/api/runtimes/php", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		var body services.PhpActionPayload
		_ = c.Bind().Body(&body)
		result := cp.Runtimes.PhpAction(*currentUser(c), body, getClientIp(c))
		if errMsg, ok := result["error"].(string); ok && errMsg != "" {
			return c.Status(400).JSON(fiber.Map{"error": errMsg})
		}
		return c.JSON(result)
	})

	app.Post("/api/runtimes/process/:id/action", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		var body struct {
			Action string `json:"action"`
		}
		_ = c.Bind().Body(&body)
		if body.Action != "start" && body.Action != "stop" && body.Action != "restart" {
			return c.Status(400).JSON(fiber.Map{"error": "Invalid process action."})
		}
		proc := cp.Runtimes.RuntimeProcessAction(*currentUser(c), paramStr(c.Params("id")), body.Action, getClientIp(c))
		if proc == nil {
			return c.Status(404).JSON(fiber.Map{"error": "Runtime process not found."})
		}
		return c.JSON(fiber.Map{"process": proc})
	})

	/* --- Databases --- */
	app.Post("/api/databases", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		var body services.CreateDatabasePayload
		_ = c.Bind().Body(&body)
		result := cp.Databases.CreateDatabase(*currentUser(c), body, getClientIp(c))
		if errMsg, ok := result["error"].(string); ok && errMsg != "" {
			return c.Status(400).JSON(fiber.Map{"error": errMsg})
		}
		return c.Status(201).JSON(fiber.Map{"ok": true})
	})

	app.Post("/api/databases/:id/backup", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		if !cp.Databases.BackupDatabase(*currentUser(c), paramStr(c.Params("id")), getClientIp(c)) {
			return c.Status(404).JSON(fiber.Map{"error": "Database not found."})
		}
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Delete("/api/databases/:id", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		if !cp.Databases.DeleteDatabase(*currentUser(c), paramStr(c.Params("id")), getClientIp(c)) {
			return c.Status(404).JSON(fiber.Map{"error": "Database not found."})
		}
		return c.JSON(fiber.Map{"ok": true})
	})

	/* --- Firewall, Fail2ban & SSL --- */
	app.Post("/api/firewall/:serverId/toggle", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		enabled := cp.Security.ToggleFirewall(*currentUser(c), paramStr(c.Params("serverId")), getClientIp(c))
		return c.JSON(fiber.Map{"enabled": enabled})
	})

	app.Post("/api/firewall/rules", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		var body services.AddFirewallRulePayload
		_ = c.Bind().Body(&body)
		result := cp.Security.AddFirewallRule(*currentUser(c), body, getClientIp(c))
		if errMsg, ok := result["error"].(string); ok && errMsg != "" {
			return c.Status(400).JSON(fiber.Map{
				"error":                errMsg,
				"requiresConfirmation": result["requiresConfirmation"],
				"warning":               result["warning"],
			})
		}
		return c.Status(201).JSON(result)
	})

	app.Delete("/api/firewall/rules/:id", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		if !cp.Security.RemoveFirewallRule(*currentUser(c), paramStr(c.Params("id")), getClientIp(c)) {
			return c.Status(404).JSON(fiber.Map{"error": "Firewall rule not found."})
		}
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Post("/api/fail2ban/:jailId/unban", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		var body struct {
			IP string `json:"ip"`
		}
		_ = c.Bind().Body(&body)
		if body.IP == "" {
			return c.Status(400).JSON(fiber.Map{"error": "IP address is required."})
		}
		jail := cp.Security.UnbanIp(*currentUser(c), paramStr(c.Params("jailId")), body.IP, getClientIp(c))
		if jail == nil {
			return c.Status(404).JSON(fiber.Map{"error": "Fail2ban jail not found."})
		}
		return c.JSON(fiber.Map{"jail": jail})
	})

	app.Post("/api/ssl", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		var body struct {
			ServerID string `json:"serverId"`
			Domain   string `json:"domain"`
			KeyType  string `json:"keyType"`
		}
		_ = c.Bind().Body(&body)
		if body.KeyType == "" {
			body.KeyType = "ECDSA P-256"
		}
		result := cp.Security.IssueSsl(*currentUser(c), body.ServerID, body.Domain, body.KeyType, getClientIp(c))
		if errMsg, ok := result["error"].(string); ok && errMsg != "" {
			return c.Status(400).JSON(fiber.Map{"error": errMsg})
		}
		return c.Status(201).JSON(result)
	})

	app.Post("/api/ssl/:id/renew", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		if !cp.Security.RenewSsl(*currentUser(c), paramStr(c.Params("id")), getClientIp(c)) {
			return c.Status(404).JSON(fiber.Map{"error": "SSL certificate not found."})
		}
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Delete("/api/ssl/:id", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		if !cp.Security.DeleteSsl(*currentUser(c), paramStr(c.Params("id")), getClientIp(c)) {
			return c.Status(404).JSON(fiber.Map{"error": "SSL certificate not found."})
		}
		return c.JSON(fiber.Map{"ok": true})
	})

	/* --- Deployments --- */
	app.Post("/api/deployments", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		var body services.CreateDeploymentPayload
		_ = c.Bind().Body(&body)
		result := cp.Deployments.CreateDeployment(*currentUser(c), body, getClientIp(c))
		if errMsg, ok := result["error"].(string); ok && errMsg != "" {
			return c.Status(400).JSON(fiber.Map{"error": errMsg})
		}
		return c.Status(201).JSON(result)
	})

	app.Post("/api/deployments/:id/trigger", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		if !cp.Deployments.TriggerDeploy(*currentUser(c), paramStr(c.Params("id")), getClientIp(c)) {
			return c.Status(404).JSON(fiber.Map{"error": "Deployment not found."})
		}
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Post("/api/deployments/:id/rollback", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		if !cp.Deployments.RollbackDeployment(*currentUser(c), paramStr(c.Params("id")), getClientIp(c)) {
			return c.Status(404).JSON(fiber.Map{"error": "Deployment not found."})
		}
		return c.JSON(fiber.Map{"ok": true})
	})

	/* --- Cron & Backups --- */
	app.Post("/api/cron", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		var body services.CreateCronPayload
		_ = c.Bind().Body(&body)
		result := cp.Automation.CreateCron(*currentUser(c), body, getClientIp(c))
		if errMsg, ok := result["error"].(string); ok && errMsg != "" {
			return c.Status(400).JSON(fiber.Map{"error": errMsg})
		}
		return c.Status(201).JSON(result)
	})

	app.Post("/api/cron/:id/toggle", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		if !cp.Automation.ToggleCron(*currentUser(c), paramStr(c.Params("id")), getClientIp(c)) {
			return c.Status(404).JSON(fiber.Map{"error": "Cron job not found."})
		}
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Delete("/api/cron/:id", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		if !cp.Automation.DeleteCron(*currentUser(c), paramStr(c.Params("id")), getClientIp(c)) {
			return c.Status(404).JSON(fiber.Map{"error": "Cron job not found."})
		}
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Post("/api/backups", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		var body services.CreateBackupPayload
		_ = c.Bind().Body(&body)
		archive := cp.Automation.CreateBackup(*currentUser(c), body, getClientIp(c))
		return c.Status(201).JSON(fiber.Map{"archive": archive})
	})

	app.Post("/api/backups/:id/restore", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		result := cp.Automation.RestoreBackup(*currentUser(c), paramStr(c.Params("id")), getClientIp(c))
		if result["message"] == nil {
			return c.Status(404).JSON(fiber.Map{"error": "Backup archive not found."})
		}
		return c.JSON(result)
	})

	app.Delete("/api/backups/:id", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		if !cp.Automation.DeleteBackup(*currentUser(c), paramStr(c.Params("id")), getClientIp(c)) {
			return c.Status(404).JSON(fiber.Map{"error": "Backup archive not found."})
		}
		return c.JSON(fiber.Map{"ok": true})
	})

	/* --- API Tokens --- */
	app.Post("/api/tokens", requireAuth(), requireAdminAccess(), func(c fiber.Ctx) error {
		var body struct {
			Name string `json:"name"`
			Role string `json:"role"`
		}
		_ = c.Bind().Body(&body)
		if body.Role == "" {
			body.Role = "Operator"
		}
		result := cp.Settings.CreateToken(*currentUser(c), body.Name, body.Role, getClientIp(c))
		if errMsg, ok := result["error"].(string); ok && errMsg != "" {
			return c.Status(400).JSON(fiber.Map{"error": errMsg})
		}
		return c.Status(201).JSON(result)
	})

	app.Delete("/api/tokens/:id", requireAuth(), requireAdminAccess(), func(c fiber.Ctx) error {
		if !cp.Settings.RevokeToken(*currentUser(c), paramStr(c.Params("id")), getClientIp(c)) {
			return c.Status(404).JSON(fiber.Map{"error": "API token not found."})
		}
		return c.JSON(fiber.Map{"ok": true})
	})

	/* --- File Manager --- */
	app.Get("/api/files", requireAuth(), func(c fiber.Ctx) error {
		dirPath := c.Query("path", "/var/www")
		result := cp.Files.ListFiles(dirPath)
		if errMsg, ok := result["error"].(string); ok && errMsg != "" {
			return c.Status(400).JSON(fiber.Map{"error": errMsg})
		}
		return c.JSON(result)
	})

	app.Get("/api/files/tree", requireAuth(), func(c fiber.Ctx) error {
		focusPath := c.Query("path", "/var/www")
		var expanded []string
		if raw := c.Query("expanded"); raw != "" {
			for _, s := range strings.Split(raw, ",") {
				if s = strings.TrimSpace(s); s != "" {
					expanded = append(expanded, s)
				}
			}
		}
		return c.JSON(fiber.Map{"tree": cp.Files.GetFileTree(focusPath, expanded)})
	})

	app.Get("/api/files/read", requireAuth(), func(c fiber.Ctx) error {
		filePath := c.Query("path")
		result := cp.Files.ReadFileContent(filePath)
		if errMsg, ok := result["error"].(string); ok && errMsg != "" {
			return c.Status(400).JSON(fiber.Map{"error": errMsg})
		}
		return c.JSON(result)
	})

	app.Get("/api/files/download", requireAuth(), func(c fiber.Ctx) error {
		filePath := c.Query("path")
		result := cp.Files.GetFileDownload(filePath)
		filePathVal, _ := result["filePath"].(string)
		fileNameVal, _ := result["fileName"].(string)
		if errMsg, ok := result["error"].(string); (ok && errMsg != "") || filePathVal == "" || fileNameVal == "" {
			msg, _ := result["error"].(string)
			if msg == "" {
				msg = "File cannot be downloaded."
			}
			return c.Status(400).JSON(fiber.Map{"error": msg})
		}
		c.Set("X-Content-Type-Options", "nosniff")
		return c.Download(filePathVal, fileNameVal)
	})

	app.Get("/api/files/search", requireAuth(), func(c fiber.Ctx) error {
		query := c.Query("q")
		scope := "all"
		if c.Query("scope") == "current" {
			scope = "current"
		}
		dirPath := c.Query("path", "/var/www")
		return c.JSON(fiber.Map{"entries": cp.Files.SearchFiles(query, scope, dirPath)})
	})

	app.Post("/api/files/mutate", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		var body server.FileMutationRequest
		_ = c.Bind().Body(&body)
		result := cp.Files.MutateFiles(*currentUser(c), body, getClientIp(c))
		if errMsg, ok := result["error"].(string); ok && errMsg != "" {
			return c.Status(400).JSON(fiber.Map{"error": errMsg})
		}
		return c.JSON(result)
	})

	/* --- Allowlisted Web Terminal --- */
	app.Post("/api/terminal/exec", requireAuth(), requireWriteAccess(), func(c fiber.Ctx) error {
		var body struct {
			ServerID string `json:"serverId"`
			Command  string `json:"command"`
		}
		_ = c.Bind().Body(&body)
		result := cp.Terminal.ExecTerminalCommand(*currentUser(c), body.ServerID, body.Command, getClientIp(c))
		if errMsg, ok := result["error"].(string); ok && errMsg != "" {
			return c.Status(400).JSON(fiber.Map{"error": errMsg})
		}
		return c.JSON(result)
	})

	/* --- Server-Side AI / Rule Diagnostics --- */
	app.Post("/api/ai/diagnose", requireAuth(), func(c fiber.Ctx) error {
		var body struct {
			ServerID string `json:"serverId"`
			Question string `json:"question"`
			Focus    string `json:"focus"`
		}
		_ = c.Bind().Body(&body)
		if strings.TrimSpace(body.Question) == "" {
			return c.Status(400).JSON(fiber.Map{"error": "Diagnostic question is required."})
		}
		if body.Focus != "security_hardening" && body.Focus != "webserver_tuning" {
			body.Focus = "infrastructure_root_cause"
		}
		result := cp.Diagnostics.RunDiagnostics(services.DiagnosticsPayload{
			ServerID: body.ServerID,
			Question: body.Question,
			Focus:    body.Focus,
		})
		return c.JSON(result)
	})

	/* --- Unknown API Routes --- */
	app.Use("/api", func(c fiber.Ctx) error {
		return c.Status(404).JSON(fiber.Map{"error": "API endpoint not found."})
	})

	/* --- Block Direct HTTP Access to Database, Schema & Server Files --- */
	app.Use(func(c fiber.Ctx) error {
		p := strings.ToLower(c.Path())
		if strings.HasPrefix(p, "/db/") || strings.HasPrefix(p, "/server/") ||
			strings.HasSuffix(p, ".sqlite") || strings.HasSuffix(p, ".sqlite3") ||
			strings.HasSuffix(p, ".sqlite-journal") || strings.HasSuffix(p, ".sqlite-wal") ||
			strings.HasSuffix(p, ".sqlite-shm") || strings.HasSuffix(p, ".db") ||
			strings.HasSuffix(p, ".db-wal") || strings.HasSuffix(p, ".db-shm") ||
			strings.HasSuffix(p, ".sql") {
			return c.Status(404).SendString("")
		}
		return c.Next()
	})

	/* --- Frontend Serving (Production Dist; dev uses `vite` proxy) --- */
	distDir := resolveDistDir()
	if distDir != "" {
		app.Use(func(c fiber.Ctx) error {
			p := c.Path()
			if strings.HasPrefix(p, "/api") {
				return c.Next()
			}
			clean := filepath.Clean("/" + strings.TrimPrefix(p, "/"))
			full := filepath.Join(distDir, clean)
			if fi, err := os.Stat(full); err == nil && !fi.IsDir() {
				return c.SendFile(full)
			}
			if strings.Contains(p, ".") {
				// Asset-like path that does not exist.
				return c.Status(404).SendString("")
			}
			// SPA fallback
			index := filepath.Join(distDir, "index.html")
			if fi, err := os.Stat(index); err == nil && !fi.IsDir() {
				return c.SendFile(index)
			}
			return c.Next()
		})
	} else {
		app.Get("/*", func(c fiber.Ctx) error {
			return c.Status(404).JSON(fiber.Map{"error": "Not Found"})
		})
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = "3000"
	}

	log.Printf("NEXUS Panel server (Go/Fiber) listening on http://0.0.0.0:%s\n", port)
	if err := app.Listen(":" + port); err != nil {
		log.Fatalf("Failed to start NEXUS Panel server: %v", err)
	}
}

func orDefault(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func resolveDistDir() string {
	candidates := []string{"dist", "../dist"}
	for _, c := range candidates {
		abs, err := filepath.Abs(c)
		if err != nil {
			continue
		}
		if fi, err := os.Stat(filepath.Join(abs, "index.html")); err == nil && !fi.IsDir() {
			return abs
		}
	}
	return ""
}
