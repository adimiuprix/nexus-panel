package httpapi

import (
	"net/http"

	"nodus-panel-go/internal/services"
)

func handleAuthStatus(cp *services.ControlPlane) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookies := ParseCookies(r.Header.Get("Cookie"))
		WriteJSON(w, http.StatusOK, cp.Auth.GetAuthStatus(cookies[RefreshCookieName]))
	}
}

func handleAuthSetup(cp *services.ControlPlane) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		res := cp.Auth.SetupInitialAdmin(body.Email, body.Password, GetClientIP(r))
		if res.Error != "" || res.User == nil || res.AccessToken == "" || res.RefreshToken == "" {
			msg := res.Error
			if msg == "" {
				msg = "Setup failed."
			}
			WriteError(w, http.StatusBadRequest, msg)
			return
		}
		SetRefreshCookie(r, w, res.RefreshToken)
		WriteJSON(w, http.StatusOK, map[string]any{
			"user":  res.User,
			"token": res.AccessToken,
		})
	}
}

func handleAuthLogin(cp *services.ControlPlane) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Email         string `json:"email"`
			Password      string `json:"password"`
			TwoFactorCode string `json:"twoFactorCode"`
		}
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		res := cp.Auth.LoginUser(body.Email, body.Password, body.TwoFactorCode, GetClientIP(r))
		if res.Error != "" || res.User == nil || res.AccessToken == "" || res.RefreshToken == "" {
			msg := res.Error
			if msg == "" {
				msg = "Authentication failed."
			}
			WriteError(w, http.StatusUnauthorized, msg)
			return
		}
		SetRefreshCookie(r, w, res.RefreshToken)
		WriteJSON(w, http.StatusOK, map[string]any{
			"user":  res.User,
			"token": res.AccessToken,
		})
	}
}

func handleAuthRefresh(cp *services.ControlPlane) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !VerifyCsrfForCookieRoute(w, r) {
			return
		}
		cookies := ParseCookies(r.Header.Get("Cookie"))
		res := cp.Auth.RefreshAccessSession(cookies[RefreshCookieName], GetClientIP(r))
		if res.Error != "" || res.User == nil || res.AccessToken == "" || res.RefreshToken == "" {
			ClearRefreshCookie(r, w)
			msg := res.Error
			if msg == "" {
				msg = "Session refresh failed."
			}
			WriteError(w, http.StatusUnauthorized, msg)
			return
		}
		SetRefreshCookie(r, w, res.RefreshToken)
		WriteJSON(w, http.StatusOK, map[string]any{
			"user":  res.User,
			"token": res.AccessToken,
		})
	}
}

func handleAuthLogout(cp *services.ControlPlane) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !VerifyCsrfForCookieRoute(w, r) {
			return
		}
		cookies := ParseCookies(r.Header.Get("Cookie"))
		bearer := ExtractBearerToken(r)
		actor := cp.Auth.AuthenticateBearerToken(bearer)
		cp.Auth.LogoutSession(cookies[RefreshCookieName], actor, GetClientIP(r))
		ClearRefreshCookie(r, w)
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func handleAuthToggle2FA(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Enabled bool `json:"enabled"`
		}
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		actor := ActorFromContext(r)
		updated := cp.Auth.Toggle2FA(*actor, body.Enabled, GetClientIP(r))
		if updated == nil {
			WriteError(w, http.StatusNotFound, "User not found.")
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{"user": updated})
	})
}

func handleGetState(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAuth(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		actor := ActorFromContext(r)
		WriteJSON(w, http.StatusOK, cp.Telemetry.GetAppState(actor))
	})
}

func handleGetTelemetry(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAuth(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		rawRange := r.URL.Query().Get("range")
		switch rawRange {
		case "5m", "15m", "1h", "24h", "7d":
		default:
			rawRange = "5m"
		}
		WriteJSON(w, http.StatusOK, cp.Telemetry.GetTelemetry(rawRange))
	})
}

func handleAckAlert(cp *services.ControlPlane) http.HandlerFunc {
	return RequireWrite(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		actor := ActorFromContext(r)
		id := r.PathValue("id")
		if !cp.ServiceCtl.AckAlert(actor, id, GetClientIP(r)) {
			WriteError(w, http.StatusNotFound, "Alert not found.")
			return
		}
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

func handleSaveThresholds(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAdmin(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body services.ThresholdsPatch
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		actor := ActorFromContext(r)
		thresholds := cp.Settings.SaveThresholds(actor, body, GetClientIP(r))
		WriteJSON(w, http.StatusOK, map[string]any{"alertThresholds": thresholds})
	})
}

func handleCreateToken(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAdmin(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name string `json:"name"`
			Role string `json:"role"`
		}
		if err := DecodeJSONBody(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		actor := ActorFromContext(r)
		plaintext, errMsg := cp.Settings.CreateToken(actor, body.Name, body.Role, GetClientIP(r))
		if errMsg != "" {
			WriteError(w, http.StatusBadRequest, errMsg)
			return
		}
		WriteJSON(w, http.StatusCreated, map[string]string{"plaintextOnce": plaintext})
	})
}

func handleRevokeToken(cp *services.ControlPlane) http.HandlerFunc {
	return RequireAdmin(cp.Auth, func(w http.ResponseWriter, r *http.Request) {
		actor := ActorFromContext(r)
		id := r.PathValue("id")
		if !cp.Settings.RevokeToken(actor, id, GetClientIP(r)) {
			WriteError(w, http.StatusNotFound, "API token not found.")
			return
		}
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}
