package services

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"nodus-panel-go/internal/config"
	"nodus-panel-go/internal/db"
	"nodus-panel-go/internal/models"
)

const (
	accessTokenTTLSeconds  = 15 * 60
	refreshTokenTTLSeconds = 7 * 24 * 60 * 60
)

var (
	ephemeralJWTSecret = func() []byte {
		buf := make([]byte, 32)
		_, _ = rand.Read(buf)
		return buf
	}()
	emailSimpleRe = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
	digitsOnlyRe  = regexp.MustCompile(`^\d+$`)
)

type AccessJwtPayload struct {
	Sub   string `json:"sub"`
	Email string `json:"email"`
	Role  string `json:"role"`
	Typ   string `json:"typ"`
	Jti   string `json:"jti"`
	Iat   int64  `json:"iat"`
	Exp   int64  `json:"exp"`
}

type AuthResult struct {
	User         *models.UserAccount
	AccessToken  string
	RefreshToken string
	Error        string
}

type AuthService struct {
	BaseService
}

func NewAuthService(store *db.Store) *AuthService {
	return &AuthService{BaseService: BaseService{Store: store}}
}

func (a *AuthService) getJWTSigningKey() []byte {
	if s := config.GetJwtSecretEnv(); s != "" {
		return []byte(s)
	}
	return ephemeralJWTSecret
}

func (a *AuthService) SignAccessJWT(user models.UserAccount) (string, error) {
	headerBytes, _ := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	headerB64 := base64.RawURLEncoding.EncodeToString(headerBytes)

	jti, err := db.RandomHex(16)
	if err != nil {
		return "", err
	}
	nowSec := time.Now().Unix()
	payload := AccessJwtPayload{
		Sub:   strconv.FormatInt(user.ID, 10),
		Email: user.Email,
		Role:  user.Role,
		Typ:   "access",
		Jti:   jti,
		Iat:   nowSec,
		Exp:   nowSec + accessTokenTTLSeconds,
	}
	payloadBytes, _ := json.Marshal(payload)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadBytes)

	signingInput := headerB64 + "." + payloadB64
	mac := hmac.New(sha256.New, a.getJWTSigningKey())
	_, _ = mac.Write([]byte(signingInput))
	sigB64 := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sigB64, nil
}

func (a *AuthService) VerifyAccessJWT(token string) *AccessJwtPayload {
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
	var hdr struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerRaw, &hdr); err != nil || hdr.Alg != "HS256" || hdr.Typ != "JWT" {
		return nil
	}

	mac := hmac.New(sha256.New, a.getJWTSigningKey())
	_, _ = mac.Write([]byte(headerB64 + "." + payloadB64))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sigB64), []byte(expectedSig)) {
		return nil
	}

	payloadRaw, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return nil
	}
	var payload AccessJwtPayload
	if err := json.Unmarshal(payloadRaw, &payload); err != nil {
		return nil
	}
	nowSec := time.Now().Unix()
	if !digitsOnlyRe.MatchString(payload.Sub) || payload.Typ != "access" || payload.Exp <= nowSec {
		return nil
	}
	return &payload
}

func (a *AuthService) issueRefreshSession(userID int64, ipAddress string) (string, error) {
	now := time.Now().UTC()
	nowISO := now.Format(time.RFC3339Nano)
	_, _, _ = a.Store.ExecSQL("DELETE FROM sessions WHERE expires_at <= ?", nowISO)

	randHex, err := db.RandomHex(32)
	if err != nil {
		return "", err
	}
	rawToken := "nxp_rt_" + randHex
	expiresAt := now.Add(refreshTokenTTLSeconds * time.Second).Format(time.RFC3339Nano)
	if ipAddress == "" {
		ipAddress = "127.0.0.1"
	}
	_, _, err = a.Store.ExecSQL(
		`INSERT INTO sessions (token_hash, user_id, ip_address, expires_at, created_at)
		 VALUES (?, ?, ?, ?, ?)`,
		db.DigestToken(rawToken), userID, ipAddress, expiresAt, nowISO,
	)
	if err != nil {
		return "", err
	}
	return rawToken, nil
}

func (a *AuthService) HasActiveRefreshSession(rawRefreshToken string) bool {
	token := strings.TrimSpace(rawRefreshToken)
	if token == "" {
		return false
	}
	tokenHash := db.DigestToken(token)
	nowISO := time.Now().UTC().Format(time.RFC3339Nano)
	row := a.Store.GetMap(
		`SELECT 1 AS ok
		 FROM sessions s
		 INNER JOIN users u ON u.id = s.user_id
		 WHERE s.token_hash = ? AND s.expires_at > ? AND u.status = 'Active'
		 LIMIT 1`,
		tokenHash, nowISO,
	)
	return row != nil
}

func (a *AuthService) GetAuthStatus(rawRefreshToken string) models.AuthStatusPayload {
	envPasscodeConfigured := len(a.GetEnvPasscode()) > 0
	claimedRow := a.Store.GetMap("SELECT COUNT(*) AS cnt FROM users WHERE password_hash IS NOT NULL")
	claimedCount := 0
	if claimedRow != nil {
		claimedCount = db.RowInt(claimedRow, "cnt")
	}

	defaultEmail := "admin@nexuspanel.io"
	if row := a.Store.GetMap("SELECT email FROM users WHERE role = 'Super Administrator' ORDER BY rowid ASC LIMIT 1"); row != nil {
		if e := db.RowStr(row, "email"); e != "" {
			defaultEmail = e
		}
	}

	return models.AuthStatusPayload{
		SetupRequired:         !envPasscodeConfigured && claimedCount == 0,
		EnvPasscodeConfigured: envPasscodeConfigured,
		DefaultEmail:          defaultEmail,
		HasRefreshSession:     a.HasActiveRefreshSession(rawRefreshToken),
	}
}

func (a *AuthService) AuthenticateBearerToken(rawToken string) *models.UserAccount {
	token := strings.TrimSpace(rawToken)
	if token == "" {
		return nil
	}
	payload := a.VerifyAccessJWT(token)
	if payload == nil {
		return nil
	}
	numericID := a.ParseNumericID(payload.Sub)
	if numericID <= 0 {
		return nil
	}
	row := a.Store.GetMap("SELECT * FROM users WHERE id = ? AND status = 'Active' LIMIT 1", numericID)
	if row == nil {
		return nil
	}
	u := db.MapUserRow(row)
	return &u
}

func (a *AuthService) SetupInitialAdmin(email, password, ipAddress string) AuthResult {
	cleanEmail := strings.ToLower(strings.TrimSpace(email))
	if ipAddress == "" {
		ipAddress = "127.0.0.1"
	}
	if cleanEmail == "" || !emailSimpleRe.MatchString(cleanEmail) {
		return AuthResult{Error: "Enter a valid administrator email address."}
	}
	if len(password) < 8 {
		return AuthResult{Error: "Administrator password must be at least 8 characters."}
	}
	if len(a.GetEnvPasscode()) > 0 {
		return AuthResult{Error: "Initial setup is disabled when NEXUS_ADMIN_PASSCODE is configured."}
	}

	passwordHash, err := db.HashSecret(password)
	if err != nil {
		return AuthResult{Error: "Failed to hash administrator password."}
	}

	var userID int64
	err = a.Store.InTransaction(func(tx *sql.Tx) error {
		var claimedCnt int
		if err := tx.QueryRow("SELECT COUNT(*) FROM users WHERE password_hash IS NOT NULL").Scan(&claimedCnt); err != nil {
			return err
		}
		if claimedCnt > 0 {
			return errors.New("Initial administrator password is already configured. Please sign in.")
		}

		var id int64
		err := tx.QueryRow("SELECT id FROM users WHERE LOWER(email) = LOWER(?) AND status = 'Active' LIMIT 1", cleanEmail).Scan(&id)
		if err != nil {
			err = tx.QueryRow("SELECT id FROM users WHERE role = 'Super Administrator' AND status = 'Active' ORDER BY rowid ASC LIMIT 1").Scan(&id)
			if err != nil || id <= 0 {
				return errors.New("No active administrator account found to configure.")
			}
			if _, err := tx.Exec("UPDATE users SET email = ? WHERE id = ?", cleanEmail, id); err != nil {
				return err
			}
		}

		nowISO := time.Now().UTC().Format(time.RFC3339Nano)
		if _, err := tx.Exec("UPDATE users SET password_hash = ?, last_login_at = ? WHERE id = ?", passwordHash, nowISO, id); err != nil {
			return err
		}
		userID = id
		return nil
	})
	if err != nil {
		return AuthResult{Error: err.Error()}
	}

	updatedRow := a.Store.GetMap("SELECT * FROM users WHERE id = ?", userID)
	if updatedRow == nil {
		return AuthResult{Error: "Failed to reload administrator."}
	}
	user := db.MapUserRow(updatedRow)
	accessToken, err := a.SignAccessJWT(user)
	if err != nil {
		return AuthResult{Error: "Failed to sign access token."}
	}
	refreshToken, err := a.issueRefreshSession(user.ID, ipAddress)
	if err != nil {
		return AuthResult{Error: "Failed to create refresh session."}
	}
	a.AppendAudit(&user, "AUTH_INITIAL_SETUP", user.Email, "Configured initial administrator credentials ("+user.Role+")", "info", ipAddress)
	return AuthResult{User: &user, AccessToken: accessToken, RefreshToken: refreshToken}
}

func (a *AuthService) LoginUser(email, password, twoFactorCode, ipAddress string) AuthResult {
	cleanEmail := strings.TrimSpace(email)
	if ipAddress == "" {
		ipAddress = "127.0.0.1"
	}
	if cleanEmail == "" || password == "" {
		return AuthResult{Error: "Email and password are required."}
	}
	envPasscode := a.GetEnvPasscode()
	if a.GetAuthStatus("").SetupRequired {
		return AuthResult{Error: "Initial administrator setup is required before signing in."}
	}

	row := a.Store.GetMap("SELECT * FROM users WHERE LOWER(email) = LOWER(?) LIMIT 1", cleanEmail)
	if row == nil || db.RowStr(row, "status") != "Active" {
		return AuthResult{Error: "Invalid email or password."}
	}

	storedHash := db.RowStr(row, "password_hash")
	credentialValid := false
	if envPasscode != "" {
		credentialValid = db.TimingSafeStringMatch(password, envPasscode)
		if !credentialValid && storedHash != "" {
			credentialValid = db.VerifySecret(password, storedHash)
		}
	} else if storedHash != "" {
		credentialValid = db.VerifySecret(password, storedHash)
	}

	if !credentialValid {
		return AuthResult{Error: "Invalid email or password."}
	}

	user := db.MapUserRow(row)
	if twoFactorCode != "" {
		code := strings.TrimSpace(twoFactorCode)
		if user.TwoFactorEnabled && code != "" && len(code) < 6 {
			return AuthResult{Error: "Enter a valid 6-digit 2FA verification code."}
		}
	}

	nowISO := time.Now().UTC().Format(time.RFC3339Nano)
	_, _, _ = a.Store.ExecSQL("UPDATE users SET last_login_at = ? WHERE id = ?", nowISO, user.ID)
	user.LastLoginAt = nowISO

	accessToken, err := a.SignAccessJWT(user)
	if err != nil {
		return AuthResult{Error: "Failed to issue access token."}
	}
	refreshToken, err := a.issueRefreshSession(user.ID, ipAddress)
	if err != nil {
		return AuthResult{Error: "Failed to issue refresh session."}
	}
	a.AppendAudit(&user, "AUTH_LOGIN", user.Email, "Authenticated session ("+user.Role+")", "info", ipAddress)
	return AuthResult{User: &user, AccessToken: accessToken, RefreshToken: refreshToken}
}

func (a *AuthService) RefreshAccessSession(rawRefreshToken, ipAddress string) AuthResult {
	token := strings.TrimSpace(rawRefreshToken)
	if token == "" {
		return AuthResult{Error: "Refresh session missing."}
	}
	if ipAddress == "" {
		ipAddress = "127.0.0.1"
	}

	tokenHash := db.DigestToken(token)
	nowISO := time.Now().UTC().Format(time.RFC3339Nano)
	_, _, _ = a.Store.ExecSQL("DELETE FROM sessions WHERE expires_at <= ?", nowISO)

	row := a.Store.GetMap(
		`SELECT u.*
		 FROM sessions s
		 INNER JOIN users u ON u.id = s.user_id
		 WHERE s.token_hash = ? AND s.expires_at > ? AND u.status = 'Active'
		 LIMIT 1`,
		tokenHash, nowISO,
	)
	if row == nil {
		return AuthResult{Error: "Refresh session expired or invalid."}
	}

	_, _, _ = a.Store.ExecSQL("DELETE FROM sessions WHERE token_hash = ?", tokenHash)
	user := db.MapUserRow(row)
	accessToken, err := a.SignAccessJWT(user)
	if err != nil {
		return AuthResult{Error: "Failed to sign access token."}
	}
	refreshToken, err := a.issueRefreshSession(user.ID, ipAddress)
	if err != nil {
		return AuthResult{Error: "Failed to rotate refresh session."}
	}
	return AuthResult{User: &user, AccessToken: accessToken, RefreshToken: refreshToken}
}

func (a *AuthService) LogoutSession(rawRefreshToken string, actor *models.UserAccount, ipAddress string) {
	resolvedActor := actor
	token := strings.TrimSpace(rawRefreshToken)
	if token != "" {
		tokenHash := db.DigestToken(token)
		if resolvedActor == nil {
			row := a.Store.GetMap(
				`SELECT u.*
				 FROM sessions s
				 INNER JOIN users u ON u.id = s.user_id
				 WHERE s.token_hash = ?
				 LIMIT 1`,
				tokenHash,
			)
			if row != nil {
				u := db.MapUserRow(row)
				resolvedActor = &u
			}
		}
		_, _, _ = a.Store.ExecSQL("DELETE FROM sessions WHERE token_hash = ?", tokenHash)
	}
	if resolvedActor != nil {
		a.AppendAudit(resolvedActor, "AUTH_LOGOUT", resolvedActor.Email, "Signed out of NEXUS Panel session", "info", ipAddress)
	}
}

func (a *AuthService) Toggle2FA(actor models.UserAccount, enabled bool, ipAddress string) *models.UserAccount {
	flag := 0
	if enabled {
		flag = 1
	}
	_, _, _ = a.Store.ExecSQL("UPDATE users SET two_factor_enabled = ? WHERE id = ?", flag, actor.ID)
	row := a.Store.GetMap("SELECT * FROM users WHERE id = ?", actor.ID)
	if row == nil {
		return nil
	}
	updated := db.MapUserRow(row)
	verb := "Disabled"
	if enabled {
		verb = "Enabled"
	}
	a.AppendAudit(&updated, "SECURITY_2FA_UPDATE", updated.Email, verb+" Two-Factor Authentication", "info", ipAddress)
	return &updated
}
