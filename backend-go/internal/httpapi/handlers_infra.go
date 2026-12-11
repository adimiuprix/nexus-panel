package httpapi

import (
	"net/http"

	"nexus-panel-go/internal/models"
	"nexus-panel-go/internal/services"
)

func handleCreateService(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body models.CreateServicePayload
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		actor := ActorFromContext(r)
		svc, errMsg := cp.ServiceCtl.CreateService(actor, body, GetClientIP(r))
		if errMsg != "" || svc == nil {
			if errMsg == "" {
				errMsg = "Failed to create service."
			}
			WriteError(w, http.StatusBadRequest, errMsg)
			return
		}
		WriteJSON(w, http.StatusCreated, map[string]any{"service": svc})
	})
}

func handleServiceAction(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		action := r.PathValue("action")
		switch action {
		case "start", "stop", "restart", "reload", "toggle-boot":
		default:
			WriteError(w, http.StatusBadRequest, "Invalid service action.")
			return
		}
		actor := ActorFromContext(r)
		svc, status, errMsg := cp.ServiceCtl.ServiceAction(actor, name, action, GetClientIP(r))
		if errMsg != "" || svc == nil {
			if status == 0 {
				status = http.StatusBadRequest
			}
			if errMsg == "" {
				errMsg = "Service operation failed."
			}
			WriteError(w, status, errMsg)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{"service": svc})
	})
}

func handleDeleteService(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		actor := ActorFromContext(r)
		name := r.PathValue("name")
		ok, status, errMsg := cp.ServiceCtl.DeleteService(actor, name, GetClientIP(r))
		if !ok {
			if status == 0 {
				status = http.StatusBadRequest
			}
			if errMsg == "" {
				errMsg = "Failed to delete service."
			}
			WriteError(w, status, errMsg)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

func handleCreateWebsite(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body services.CreateWebsitePayload
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		actor := ActorFromContext(r)
		site, errMsg := cp.Websites.CreateWebsite(actor, body, GetClientIP(r))
		if errMsg != "" {
			WriteError(w, http.StatusBadRequest, errMsg)
			return
		}
		if site == nil {
			WriteError(w, http.StatusBadRequest, "Failed to create website.")
			return
		}
		WriteJSON(w, http.StatusCreated, map[string]any{"website": site})
	})
}

func handleUpdateWebsite(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body services.UpdateWebsitePatch
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		actor := ActorFromContext(r)
		id := r.PathValue("id")
		errMsg := cp.Websites.UpdateWebsite(actor, id, body, GetClientIP(r))
		if errMsg != "" {
			status := http.StatusBadRequest
			if errMsg == "Website not found." {
				status = http.StatusNotFound
			}
			WriteError(w, status, errMsg)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

func handleDeleteWebsite(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		actor := ActorFromContext(r)
		id := r.PathValue("id")
		if !cp.Websites.DeleteWebsite(actor, id, GetClientIP(r)) {
			WriteError(w, http.StatusNotFound, "Website not found.")
			return
		}
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

func handlePhpAction(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body services.PhpActionPayload
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		actor := ActorFromContext(r)
		versions, errMsg := cp.Runtimes.PhpAction(actor, body, GetClientIP(r))
		if errMsg != "" {
			WriteError(w, http.StatusBadRequest, errMsg)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{"phpVersions": versions})
	})
}

func handleRuntimeProcessAction(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Action string `json:"action"`
		}
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		if body.Action != "start" && body.Action != "stop" && body.Action != "restart" {
			WriteError(w, http.StatusBadRequest, "Invalid process action.")
			return
		}
		actor := ActorFromContext(r)
		id := r.PathValue("id")
		proc := cp.Runtimes.RuntimeProcessAction(actor, id, body.Action, GetClientIP(r))
		if proc == nil {
			WriteError(w, http.StatusNotFound, "Runtime process not found.")
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{"process": proc})
	})
}

func handleCreateDatabase(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body services.CreateDatabasePayload
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		actor := ActorFromContext(r)
		errMsg := cp.Databases.CreateDatabase(actor, body, GetClientIP(r))
		if errMsg != "" {
			WriteError(w, http.StatusBadRequest, errMsg)
			return
		}
		WriteJSON(w, http.StatusCreated, map[string]bool{"ok": true})
	})
}

func handleBackupDatabase(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		actor := ActorFromContext(r)
		id := r.PathValue("id")
		if !cp.Databases.BackupDatabase(actor, id, GetClientIP(r)) {
			WriteError(w, http.StatusNotFound, "Database not found.")
			return
		}
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

func handleDeleteDatabase(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		actor := ActorFromContext(r)
		id := r.PathValue("id")
		if !cp.Databases.DeleteDatabase(actor, id, GetClientIP(r)) {
			WriteError(w, http.StatusNotFound, "Database not found.")
			return
		}
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

func handleToggleFirewall(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		actor := ActorFromContext(r)
		enabled, status, errMsg := cp.Security.ToggleFirewall(actor, GetClientIP(r))
		if errMsg != "" {
			if status == 0 {
				status = http.StatusBadRequest
			}
			WriteJSON(w, status, map[string]any{
				"error":   errMsg,
				"enabled": enabled,
			})
			return
		}
		WriteJSON(w, http.StatusOK, map[string]bool{"enabled": enabled})
	})
}

func handleAddFirewallRule(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body services.AddFirewallRulePayload
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		actor := ActorFromContext(r)
		res := cp.Security.AddFirewallRule(actor, body, GetClientIP(r))
		if res.Error != "" {
			status := res.Status
			if status == 0 {
				status = http.StatusBadRequest
			}
			WriteJSON(w, status, map[string]any{
				"error":                res.Error,
				"requiresConfirmation": res.RequiresConfirmation,
				"warning":              res.Warning,
			})
			return
		}
		WriteJSON(w, http.StatusCreated, res)
	})
}

func handleRemoveFirewallRule(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		actor := ActorFromContext(r)
		id := r.PathValue("id")
		ok, status, errMsg := cp.Security.RemoveFirewallRule(actor, id, GetClientIP(r))
		if !ok {
			if status == 0 {
				status = http.StatusNotFound
			}
			if errMsg == "" {
				errMsg = "Firewall rule not found."
			}
			WriteError(w, status, errMsg)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

func handleFail2banUnban(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			IP string `json:"ip"`
		}
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		if body.IP == "" {
			WriteError(w, http.StatusBadRequest, "IP address is required.")
			return
		}
		actor := ActorFromContext(r)
		jailID := r.PathValue("jailId")
		jail, status, errMsg := cp.Security.UnbanIP(actor, jailID, body.IP, GetClientIP(r))
		if errMsg != "" || jail == nil {
			if status == 0 {
				status = http.StatusNotFound
			}
			if errMsg == "" {
				errMsg = "Fail2ban jail not found or invalid IP address."
			}
			WriteError(w, status, errMsg)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{"jail": jail})
	})
}

func handleIssueSSL(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Domain  string `json:"domain"`
			KeyType string `json:"keyType"`
		}
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		if body.KeyType == "" {
			body.KeyType = "ECDSA P-256"
		}
		actor := ActorFromContext(r)
		res := cp.Security.IssueSSL(actor, body.Domain, body.KeyType, GetClientIP(r))
		if res.Error != "" {
			WriteError(w, http.StatusBadRequest, res.Error)
			return
		}
		WriteJSON(w, http.StatusCreated, res)
	})
}

func handleRenewSSL(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		actor := ActorFromContext(r)
		id := r.PathValue("id")
		if !cp.Security.RenewSSL(actor, id, GetClientIP(r)) {
			WriteError(w, http.StatusNotFound, "SSL certificate not found.")
			return
		}
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

func handleDeleteSSL(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		actor := ActorFromContext(r)
		id := r.PathValue("id")
		if !cp.Security.DeleteSSL(actor, id, GetClientIP(r)) {
			WriteError(w, http.StatusNotFound, "SSL certificate not found.")
			return
		}
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}
