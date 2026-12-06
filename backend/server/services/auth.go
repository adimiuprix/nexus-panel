package services

// Port of server/services/AuthService.ts

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"nexus-panel/backend/server"
	"nexus-panel/backend/types"
)

const accessTokenTTLSeconds = 15 * 60
const refreshTokenTTLSeconds = 7 * 24 * 60 * 60

var ephemeralJwtSecret = randomBytes(32)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func getenv(key string) string { return os.Getenv(key) }

type AuthService struct{ BaseService }

type accessJwtPayload struct {
	Sub   string `json:"sub"`
	Email string `json:"email"`
	Role  string `json:"role"`
	Typ   string `json:"typ"`
	Jti   string `json:"jti"`
	Iat   int64  `json:"iat"`
	Exp   int64  `json:"exp"`
}

func (s *AuthService) getJwtSigningKey() []byte {
	envSecret := strings.TrimSpace(getenv("NEXUS_JWT_SECRET"))
	if envSecret != "" {
		return []byte(envSecret)
	}
	return ephemeralJwtSecret
}

func b64url(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func (s *AuthService) SignAccessJwt(user types.UserAccount) string {
	headerB64 := b64url([]byte(`{"alg":"HS256","typ":"JWT"}`))
	nowSec := time.Now().Unix()
	payload := accessJwtPayload{
		Sub:   fmt.Sprintf("%d", user.ID),
		Email: user.Email,
		Role:  user.Role,
		Typ:   "access",
		Jti:   hex.EncodeToString(randomBytes(16)),
		Iat:   nowSec,
		Exp:   nowSec + accessTokenTTLSeconds,
	}
	payloadBytes, _ := json.Marshal(payload)
	payloadB64 := b64url(payloadBytes)
	signingInput := headerB64 + "." + payloadB64
	mac := hmac.New(sha256.New, s.getJwtSigningKey())
	mac.Write([]byte(signingInput))
	sigB64 := b64url(mac.Sum(nil))
	return signingInput + "." + sigB64
}

func (s *AuthService) VerifyAccessJwt(token string) *accessJwtPayload {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	headerB64, payloadB64, sigB64 := parts[0], parts[1], parts[2]
	if headerB64 == "" || payloadB64 == "" || sigB64 == "" {
		return nil
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(headerB64)
	if err != nil {
		return nil
	}
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		return nil
	}
	if header.Alg != "HS256" || header.Typ != "JWT" {
		return nil
	}
	mac := hmac.New(sha256.New, s.getJwtSigningKey())
	mac.Write([]byte(headerB64 + "." + payloadB64))
	expectedSig := b64url(mac.Sum(nil))
	if !hmac.Equal([]byte(sigB64), []byte(expectedSig)) {
		return nil
	}
	payloadRaw, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return nil
	}
	var payload accessJwtPayload
	if err := json.Unmarshal(payloadRaw, &payload); err != nil {
		return nil
	}
	nowSec := time.Now().Unix()
	if !regexp.MustCompile(`^\d+$`).MatchString(payload.Sub) || payload.Typ != "access" || payload.Exp <= nowSec {
		return nil
	}
	return &payload
}

func (s *AuthService) issueRefreshSession(userId int64, ipAddress string) string {
	nowIso := time.Now().UTC().Format(time.RFC3339Nano)
	_, _ = server.DB.Exec("DELETE FROM sessions WHERE expires_at <= ?", nowIso)
	rawToken := "nxp_rt_" + hex.EncodeToString(randomBytes(32))
	expiresAt := time.Now().Add(refreshTokenTTLSeconds * time.Second).UTC().Format(time.RFC3339Nano)
	_, _ = server.DB.Exec(`
		INSERT INTO sessions (token_hash, user_id, ip_address, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?)
	`, server.DigestToken(rawToken), userId, ipAddress, expiresAt, nowIso)
	return rawToken
}

func (s *AuthService) GetAuthStatus() types.AuthStatusPayload {
	envPasscode := s.GetEnvPasscode()
	envPasscodeConfigured := len(envPasscode) > 0

	claimedCount := 0
	_ = server.DB.QueryRow("SELECT COUNT(*) FROM users WHERE password_hash IS NOT NULL").Scan(&claimedCount)

	defaultEmail := "admin@nexuspanel.io"
	if row, ok := server.GetMap("SELECT email FROM users WHERE role = 'Super Administrator' ORDER BY rowid ASC LIMIT 1"); ok {
		if e := server.RowStr(row, "email"); e != "" {
			defaultEmail = e
		}
	}
	return types.AuthStatusPayload{
		SetupRequired:         !envPasscodeConfigured && claimedCount == 0,
		EnvPasscodeConfigured: envPasscodeConfigured,
		DefaultEmail:          defaultEmail,
	}
}

func (s *AuthService) AuthenticateBearerToken(rawToken string) *types.UserAccount {
	token := strings.TrimSpace(rawToken)
	if token == "" {
		return nil
	}
	payload := s.VerifyAccessJwt(token)
	if payload == nil {
		return nil
	}
	numericId := s.ParseNumericId(payload.Sub)
	if numericId <= 0 {
		return nil
	}
	row, ok := server.GetMap("SELECT * FROM users WHERE id = ? AND status = 'Active' LIMIT 1", numericId)
	if !ok {
		return nil
	}
	user := server.MapUserRow(row)
	return &user
}

type SetupPayload struct {
	Email          string  `json:"email"`
	Password       string  `json:"password"`
	TwoFactorCode  *string `json:"twoFactorCode"`
	IPAddress      string  `json:"ipAddress"`
}

type AuthResult struct {
	User         *types.UserAccount `json:"user,omitempty"`
	AccessToken  string             `json:"accessToken,omitempty"`
	RefreshToken string             `json:"refreshToken,omitempty"`
	Error        string             `json:"error,omitempty"`
}

func (s *AuthService) SetupInitialAdmin(payload SetupPayload) AuthResult {
	cleanEmail := strings.ToLower(strings.TrimSpace(payload.Email))
	password := payload.Password
	ip := payload.IPAddress
	if ip == "" {
		ip = "127.0.0.1"
	}

	emailRe := regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
	if cleanEmail == "" || !emailRe.MatchString(cleanEmail) {
		return AuthResult{Error: "Enter a valid administrator email address."}
	}
	if len(password) < 8 {
		return AuthResult{Error: "Administrator password must be at least 8 characters."}
	}
	if len(s.GetEnvPasscode()) > 0 {
		return AuthResult{Error: "Initial setup is disabled when NEXUS_ADMIN_PASSCODE is configured."}
	}

	tx, err := server.DB.Begin()
	if err != nil {
		return AuthResult{Error: "Transaction failed."}
	}
	defer func() { _ = tx.Rollback() }()

	claimedCount := 0
	_ = tx.QueryRow("SELECT COUNT(*) FROM users WHERE password_hash IS NOT NULL").Scan(&claimedCount)
	if claimedCount > 0 {
		return AuthResult{Error: "Initial administrator password is already configured. Please sign in."}
	}

	targetRow, ok := server.GetMap("SELECT * FROM users WHERE LOWER(email) = LOWER(?) AND status = 'Active' LIMIT 1", cleanEmail)
	if !ok {
		targetRow, ok = server.GetMap("SELECT * FROM users WHERE role = 'Super Administrator' AND status = 'Active' ORDER BY rowid ASC LIMIT 1")
		if !ok {
			return AuthResult{Error: "No active administrator account found to configure."}
		}
		if _, err := tx.Exec("UPDATE users SET email = ? WHERE id = ?", cleanEmail, int64(server.RowNum(targetRow, "id"))); err != nil {
			return AuthResult{Error: "Failed to update administrator."}
		}
		targetRow, _ = server.GetMap("SELECT * FROM users WHERE id = ?", int64(server.RowNum(targetRow, "id")))
	}

	passwordHash := server.HashSecret(password)
	nowIso := time.Now().UTC().Format(time.RFC3339Nano)
	userId := int64(server.RowNum(targetRow, "id"))
	if _, err := tx.Exec("UPDATE users SET password_hash = ?, last_login_at = ? WHERE id = ?", passwordHash, nowIso, userId); err != nil {
		return AuthResult{Error: "Failed to configure administrator."}
	}

	updatedRow, ok := server.GetMap("SELECT * FROM users WHERE id = ?", userId)
	if !ok {
		return AuthResult{Error: "Failed to reload administrator."}
	}
	user := server.MapUserRow(updatedRow)
	accessToken := s.SignAccessJwt(user)
	refreshToken := s.issueRefreshSession(int64(user.ID), ip)
	s.AppendAudit(&user, "AUTH_INITIAL_SETUP", user.Email, fmt.Sprintf("Configured initial administrator credentials (%s)", user.Role), nil, "info", ip)
	if err := tx.Commit(); err != nil {
		return AuthResult{Error: "Transaction commit failed."}
	}
	return AuthResult{User: &user, AccessToken: accessToken, RefreshToken: refreshToken}
}

type LoginPayload struct {
	Email         string  `json:"email"`
	Password      string  `json:"password"`
	TwoFactorCode *string `json:"twoFactorCode"`
	IPAddress     string  `json:"ipAddress"`
}

func (s *AuthService) LoginUser(payload LoginPayload) AuthResult {
	email := strings.TrimSpace(payload.Email)
	password := payload.Password
	ip := payload.IPAddress
	if ip == "" {
		ip = "127.0.0.1"
	}
	if email == "" || password == "" {
		return AuthResult{Error: "Email and password are required."}
	}

	envPasscode := s.GetEnvPasscode()
	if s.GetAuthStatus().SetupRequired {
		return AuthResult{Error: "Initial administrator setup is required before signing in."}
	}

	row, ok := server.GetMap("SELECT * FROM users WHERE LOWER(email) = LOWER(?) LIMIT 1", email)
	if !ok || server.RowStr(row, "status") != "Active" {
		return AuthResult{Error: "Invalid email or password."}
	}

	storedHash := ""
	if v, ok := row["password_hash"]; ok && v != nil {
		storedHash = server.RowStr(row, "password_hash")
	}
	credentialValid := false
	if envPasscode != "" {
		credentialValid = server.TimingSafeStringMatch(password, envPasscode)
		if !credentialValid && storedHash != "" {
			credentialValid = server.VerifySecret(password, storedHash)
		}
	} else if storedHash != "" {
		credentialValid = server.VerifySecret(password, storedHash)
	}
	if !credentialValid {
		return AuthResult{Error: "Invalid email or password."}
	}

	user := server.MapUserRow(row)
	if payload.TwoFactorCode != nil {
		code := strings.TrimSpace(*payload.TwoFactorCode)
		if user.TwoFactorEnabled && code != "" && len(code) < 6 {
			return AuthResult{Error: "Enter a valid 6-digit 2FA verification code."}
		}
	}

	nowIso := time.Now().UTC().Format(time.RFC3339Nano)
	_, _ = server.DB.Exec("UPDATE users SET last_login_at = ? WHERE id = ?", nowIso, int64(user.ID))
	user.LastLoginAt = nowIso

	accessToken := s.SignAccessJwt(user)
	refreshToken := s.issueRefreshSession(int64(user.ID), ip)
	s.AppendAudit(&user, "AUTH_LOGIN", user.Email, fmt.Sprintf("Authenticated session (%s)", user.Role), nil, "info", ip)
	return AuthResult{User: &user, AccessToken: accessToken, RefreshToken: refreshToken}
}

func (s *AuthService) RefreshAccessSession(rawRefreshToken string, ipAddress string) AuthResult {
	token := strings.TrimSpace(rawRefreshToken)
	if token == "" {
		return AuthResult{Error: "Refresh session missing."}
	}
	tokenHash := server.DigestToken(token)
	nowIso := time.Now().UTC().Format(time.RFC3339Nano)

	tx, err := server.DB.Begin()
	if err != nil {
		return AuthResult{Error: "Transaction failed."}
	}
	defer func() { _ = tx.Rollback() }()

	_, _ = tx.Exec("DELETE FROM sessions WHERE expires_at <= ?", nowIso)
	row, ok := server.GetMap(`
		SELECT u.*
		FROM sessions s
		INNER JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = ? AND s.expires_at > ? AND u.status = 'Active'
		LIMIT 1
	`, tokenHash, nowIso)
	if !ok {
		return AuthResult{Error: "Refresh session expired or invalid."}
	}
	_, _ = tx.Exec("DELETE FROM sessions WHERE token_hash = ?", tokenHash)
	user := server.MapUserRow(row)
	accessToken := s.SignAccessJwt(user)
	refreshToken := s.issueRefreshSession(int64(user.ID), ipAddress)
	if err := tx.Commit(); err != nil {
		return AuthResult{Error: "Transaction commit failed."}
	}
	return AuthResult{User: &user, AccessToken: accessToken, RefreshToken: refreshToken}
}

func (s *AuthService) LogoutSession(rawRefreshToken string, actor *types.UserAccount, ipAddress string) {
	resolvedActor := actor
	token := strings.TrimSpace(rawRefreshToken)
	if token != "" {
		tokenHash := server.DigestToken(token)
		if resolvedActor == nil {
			if row, ok := server.GetMap(`
				SELECT u.*
				FROM sessions s
				INNER JOIN users u ON u.id = s.user_id
				WHERE s.token_hash = ?
				LIMIT 1
			`, tokenHash); ok {
				u := server.MapUserRow(row)
				resolvedActor = &u
			}
		}
		_, _ = server.DB.Exec("DELETE FROM sessions WHERE token_hash = ?", tokenHash)
	}
	if resolvedActor != nil {
		s.AppendAudit(resolvedActor, "AUTH_LOGOUT", resolvedActor.Email, "Signed out of NEXUS Panel session", nil, "info", ipAddress)
	}
}

func (s *AuthService) Toggle2fa(actor types.UserAccount, enabled bool, ipAddress string) *types.UserAccount {
	enabledInt := 0
	if enabled {
		enabledInt = 1
	}
	_, _ = server.DB.Exec("UPDATE users SET two_factor_enabled = ? WHERE id = ?", enabledInt, int64(actor.ID))
	row, ok := server.GetMap("SELECT * FROM users WHERE id = ?", int64(actor.ID))
	if !ok {
		return nil
	}
	updated := server.MapUserRow(row)
	s.AppendAudit(&updated, "SECURITY_2FA_UPDATE", updated.Email, fmt.Sprintf("%v Two-Factor Authentication", map[bool]string{true: "Enabled", false: "Disabled"}[enabled]), nil, "info", ipAddress)
	return &updated
}
