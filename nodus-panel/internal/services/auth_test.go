package services

import (
	"path/filepath"
	"strings"
	"testing"

	"nodus-panel-go/internal/db"
	"nodus-panel-go/internal/models"
)

func TestScryptAndTokenDigests(t *testing.T) {
	hash, err := db.HashSecret("CorrectHorseBatteryStaple!")
	if err != nil {
		t.Fatalf("HashSecret failed: %v", err)
	}
	parts := strings.Split(hash, ":")
	if len(parts) != 2 || len(parts[0]) != 32 || len(parts[1]) != 128 {
		t.Fatalf("unexpected scrypt format: %q", hash)
	}
	if !db.VerifySecret("CorrectHorseBatteryStaple!", hash) {
		t.Fatalf("VerifySecret failed for valid secret")
	}
	if db.VerifySecret("WrongPassword", hash) {
		t.Fatalf("VerifySecret accepted wrong secret")
	}
	if db.DigestToken("nxp_test") != db.DigestToken("nxp_test") {
		t.Fatalf("DigestToken should be deterministic")
	}
}

func TestAuthFlowSetupLoginRefreshAndJWT(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("NEXUS_DB_PATH", filepath.Join(tmpDir, "test-nexus.sqlite"))
	t.Setenv("NEXUS_JWT_SECRET", "unit-test-secret-0123456789abcdef")

	store, err := db.Open()
	if err != nil {
		t.Fatalf("db.Open failed: %v", err)
	}
	defer db.Close()

	authSvc := NewAuthService(store)
	status := authSvc.GetAuthStatus("")
	if !status.SetupRequired {
		t.Fatalf("expected setupRequired=true on fresh database")
	}

	setupRes := authSvc.SetupInitialAdmin("ops@example.com", "StrongPass123!", "127.0.0.1")
	if setupRes.Error != "" || setupRes.User == nil || setupRes.AccessToken == "" || setupRes.RefreshToken == "" {
		t.Fatalf("SetupInitialAdmin failed: %+v", setupRes)
	}

	verifiedUser := authSvc.AuthenticateBearerToken(setupRes.AccessToken)
	if verifiedUser == nil || verifiedUser.Email != "ops@example.com" {
		t.Fatalf("AuthenticateBearerToken failed: %+v", verifiedUser)
	}

	jwtClaims := authSvc.VerifyAccessJWT(setupRes.AccessToken)
	if jwtClaims == nil || jwtClaims.Role != "Super Administrator" {
		t.Fatalf("VerifyAccessJWT unexpected claims: %+v", jwtClaims)
	}

	loginRes := authSvc.LoginUser("ops@example.com", "StrongPass123!", "", "127.0.0.1")
	if loginRes.Error != "" || loginRes.AccessToken == "" {
		t.Fatalf("LoginUser failed: %+v", loginRes)
	}

	refreshRes := authSvc.RefreshAccessSession(loginRes.RefreshToken, "127.0.0.1")
	if refreshRes.Error != "" || refreshRes.RefreshToken == "" || refreshRes.RefreshToken == loginRes.RefreshToken {
		t.Fatalf("expected rotated refresh token, got err=%q", refreshRes.Error)
	}

	// Old rotated refresh token must now be invalid.
	replayRes := authSvc.RefreshAccessSession(loginRes.RefreshToken, "127.0.0.1")
	if replayRes.Error == "" {
		t.Fatalf("expected replayed refresh token to fail")
	}

	// Ensure JWT rejects tampered signatures.
	tampered := setupRes.AccessToken[:len(setupRes.AccessToken)-2] + "aa"
	if claims := authSvc.VerifyAccessJWT(tampered); claims != nil {
		t.Fatalf("expected tampered JWT to be rejected")
	}
	_ = models.UserAccount{}
}
