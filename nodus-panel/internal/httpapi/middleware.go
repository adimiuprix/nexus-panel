package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"nodus-panel-go/internal/models"
	"nodus-panel-go/internal/services"
)

const (
	RefreshCookieName          = "nexus_refresh"
	RefreshCookieMaxAgeSeconds = 7 * 24 * 60 * 60
	MaxJSONBodyBytes           = 2 * 1024 * 1024
)

type ctxKey string

const (
	ctxUserKey  ctxKey = "nexus_user"
	ctxTokenKey ctxKey = "nexus_token"
)

func ActorFromContext(r *http.Request) *models.UserAccount {
	u, _ := r.Context().Value(ctxUserKey).(*models.UserAccount)
	return u
}

func WriteJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func WriteError(w http.ResponseWriter, status int, msg string) {
	WriteJSON(w, status, map[string]string{"error": msg})
}

func DecodeJSONBody(r *http.Request, dst any) error {
	defer r.Body.Close()
	limited := io.LimitReader(r.Body, MaxJSONBodyBytes)
	data, err := io.ReadAll(limited)
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	return json.Unmarshal(data, dst)
}

func GetClientIP(r *http.Request) string {
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		first := strings.TrimSpace(strings.Split(fwd, ",")[0])
		if first != "" {
			return first
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	if r.RemoteAddr != "" {
		return r.RemoteAddr
	}
	return "127.0.0.1"
}

func ExtractBearerToken(r *http.Request) string {
	hdr := r.Header.Get("Authorization")
	if !strings.HasPrefix(hdr, "Bearer ") {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(hdr, "Bearer "))
}

func ParseCookies(cookieHeader string) map[string]string {
	out := make(map[string]string)
	if cookieHeader == "" {
		return out
	}
	for _, part := range strings.Split(cookieHeader, ";") {
		eqIdx := strings.IndexByte(part, '=')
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

func IsHTTPSRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	rawProto := r.Header.Get("X-Forwarded-Proto")
	if rawProto == "" {
		return false
	}
	proto := strings.ToLower(strings.TrimSpace(strings.Split(rawProto, ",")[0]))
	return proto == "https"
}

func SetRefreshCookie(r *http.Request, w http.ResponseWriter, refreshToken string) {
	secure := "SameSite=Lax; "
	if IsHTTPSRequest(r) {
		secure = "Secure; SameSite=None; Partitioned; "
	}
	w.Header().Set(
		"Set-Cookie",
		RefreshCookieName+"="+url.QueryEscape(refreshToken)+"; HttpOnly; "+secure+"Path=/api/auth; Max-Age=604800",
	)
}

func ClearRefreshCookie(r *http.Request, w http.ResponseWriter) {
	secure := "SameSite=Lax; "
	if IsHTTPSRequest(r) {
		secure = "Secure; SameSite=None; Partitioned; "
	}
	w.Header().Set(
		"Set-Cookie",
		RefreshCookieName+"=; HttpOnly; "+secure+"Path=/api/auth; Max-Age=0",
	)
}

func VerifyCsrfForCookieRoute(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("X-Requested-With") != "XMLHttpRequest" {
		WriteError(w, http.StatusForbidden, "Missing required CSRF verification header.")
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Host == "" {
			WriteError(w, http.StatusForbidden, "Invalid Origin header.")
			return false
		}
		originHost := strings.ToLower(u.Host)
		rawTargetHost := r.Header.Get("X-Forwarded-Host")
		if rawTargetHost == "" {
			rawTargetHost = r.Host
		}
		expectedHost := strings.ToLower(strings.TrimSpace(strings.Split(rawTargetHost, ",")[0]))
		if expectedHost == "" || originHost != expectedHost {
			WriteError(w, http.StatusForbidden, "Origin mismatch rejected.")
			return false
		}
	}
	return true
}

func RequireAuth(authSvc *services.AuthService, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := ExtractBearerToken(r)
		user := authSvc.AuthenticateBearerToken(token)
		if user == nil || token == "" {
			WriteError(w, http.StatusUnauthorized, "Authentication required.")
			return
		}
		ctx := context.WithValue(r.Context(), ctxUserKey, user)
		ctx = context.WithValue(ctx, ctxTokenKey, token)
		next(w, r.WithContext(ctx))
	}
}

func RequireWrite(authSvc *services.AuthService, next http.HandlerFunc) http.HandlerFunc {
	return RequireAuth(authSvc, func(w http.ResponseWriter, r *http.Request) {
		user := ActorFromContext(r)
		if user == nil || user.Role == "Read Only" {
			WriteError(w, http.StatusForbidden, "Read Only accounts cannot perform write operations.")
			return
		}
		next(w, r)
	})
}

func RequireAdmin(authSvc *services.AuthService, next http.HandlerFunc) http.HandlerFunc {
	return RequireAuth(authSvc, func(w http.ResponseWriter, r *http.Request) {
		user := ActorFromContext(r)
		if user == nil || (user.Role != "Super Administrator" && user.Role != "Administrator") {
			WriteError(w, http.StatusForbidden, "Administrator privileges required.")
			return
		}
		next(w, r)
	})
}
