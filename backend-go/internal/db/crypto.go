package db

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strings"

	"golang.org/x/crypto/scrypt"
)

const (
	scryptN      = 16384
	scryptR      = 8
	scryptP      = 1
	scryptKeyLen = 64
	scryptSaltB  = 16
)

// HashSecret hashes a password or DB secret with scrypt (N=16384, r=8, p=1, keyLen=64)
// formatted identically to Node's server/db.ts: "<saltHex>:<derivedHex>".
func HashSecret(secret string) (string, error) {
	salt := make([]byte, scryptSaltB)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	derived, err := scrypt.Key([]byte(secret), salt, scryptN, scryptR, scryptP, scryptKeyLen)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s:%s", hex.EncodeToString(salt), hex.EncodeToString(derived)), nil
}

// VerifySecret verifies a plaintext secret against a stored "<saltHex>:<derivedHex>" scrypt hash.
func VerifySecret(secret, storedHash string) bool {
	if storedHash == "" || !strings.Contains(storedHash, ":") {
		return false
	}
	parts := strings.SplitN(storedHash, ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return false
	}
	salt, err := hex.DecodeString(parts[0])
	if err != nil {
		return false
	}
	expected, err := hex.DecodeString(parts[1])
	if err != nil {
		return false
	}
	actual, err := scrypt.Key([]byte(secret), salt, scryptN, scryptR, scryptP, scryptKeyLen)
	if err != nil || len(actual) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

// TimingSafeStringMatch hashes both inputs with SHA-256 and compares in constant time.
func TimingSafeStringMatch(input, expected string) bool {
	a := sha256.Sum256([]byte(input))
	b := sha256.Sum256([]byte(expected))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// DigestToken computes the lowercase SHA-256 hex digest of a raw session or API token.
func DigestToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

// RandomHex generates n random bytes encoded as lowercase hex.
func RandomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
