package config

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

// LoadDotEnv reads a .env file from the current working directory (or parent if run from nodus-panel)
// without overriding variables already set in the process environment.
func LoadDotEnv() {
	candidates := []string{
		".env",
		filepath.Join("..", ".env"),
	}
	for _, p := range candidates {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			line = strings.TrimPrefix(line, "export ")
			idx := strings.IndexByte(line, '=')
			if idx <= 0 {
				continue
			}
			key := strings.TrimSpace(line[:idx])
			val := strings.TrimSpace(line[idx+1:])
			if key == "" {
				continue
			}
			if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
				val = val[1 : len(val)-1]
			}
			if _, exists := os.LookupEnv(key); !exists {
				_ = os.Setenv(key, val)
			}
		}
		_ = f.Close()
		break
	}
}

func GetPort() string {
	p := strings.TrimSpace(os.Getenv("PORT"))
	nginxPort := strings.TrimSpace(os.Getenv("NGINX_PORT"))
	defaultAppPort := strings.TrimSpace(os.Getenv("DEFAULT_APP_PORT"))
	// In reverse-proxy runtimes (e.g. Cloud Run / AI Studio) where nginx owns NGINX_PORT == PORT,
	// bind DEFAULT_APP_PORT (3000) unless overridden explicitly via --port.
	if p != "" && nginxPort != "" && p == nginxPort && defaultAppPort != "" {
		return defaultAppPort
	}
	if p == "" {
		if defaultAppPort != "" {
			return defaultAppPort
		}
		return "3000"
	}
	return p
}

func GetHost() string {
	h := strings.TrimSpace(os.Getenv("HOST"))
	if h == "" {
		return "0.0.0.0"
	}
	return h
}

func GetAdminPasscode() string {
	return strings.TrimSpace(os.Getenv("NEXUS_ADMIN_PASSCODE"))
}

func GetJwtSecretEnv() string {
	return strings.TrimSpace(os.Getenv("NEXUS_JWT_SECRET"))
}

func GetGeminiApiKey() string {
	return strings.TrimSpace(os.Getenv("GEMINI_API_KEY"))
}
