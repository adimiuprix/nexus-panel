package linux

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type SslProvisionResult struct {
	SyncedToOs    bool
	CertPath      string
	KeyPath       string
	Issuer        string
	KeyType       string
	ValidFrom     string
	ValidUntil    string
	DaysRemaining int
	Note          string
}

var (
	certSlugStripRe   = regexp.MustCompile(`[^a-zA-Z0-9._-]`)
	certbotDomainRe   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$`)
	sanEntryStripRe   = regexp.MustCompile(`[^a-z0-9.*_-]`)
	opensslCNRe       = regexp.MustCompile(`(?i)CN\s*=\s*([^,/]+)`)
	opensslORe        = regexp.MustCompile(`(?i)O\s*=\s*([^,/]+)`)
	phpMajorMinorRe   = regexp.MustCompile(`^\d+\.\d+$`)
	cleanNginxDomRe   = regexp.MustCompile(`[^a-zA-Z0-9._-]`)
)

func SanitizeCertSlug(domain string) string {
	s := strings.ToLower(strings.TrimSpace(domain))
	s = strings.TrimPrefix(s, "*.")
	return certSlugStripRe.ReplaceAllString(s, "")
}

func resolveSslCertDir(certSlug string) string {
	cwd, _ := os.Getwd()
	candidates := []string{
		filepath.Join("/etc/nginx/ssl", certSlug),
		filepath.Join("/etc/letsencrypt/live", certSlug),
		filepath.Join(cwd, "db", "ssl", certSlug),
	}
	for _, dir := range candidates {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			continue
		}
		probe := filepath.Join(dir, ".writecheck")
		if err := os.WriteFile(probe, []byte("ok"), 0o644); err == nil {
			_ = os.Remove(probe)
			return dir
		}
	}
	return filepath.Join("/etc/nginx/ssl", certSlug)
}

func ReadCertificateMetadataOnOs(certPath string) (issuer, validFrom, validUntil string, daysRemaining int, ok bool) {
	if _, err := os.Stat(certPath); err != nil || FindBinary("openssl") == "" {
		return "", "", "", 0, false
	}
	res := RunSafeCommand("openssl", []string{"x509", "-in", certPath, "-noout", "-startdate", "-enddate", "-issuer"}, nil)
	if !res.Success || res.Stdout == "" {
		return "", "", "", 0, false
	}

	now := time.Now().UTC()
	validFrom = now.Format("2006-01-02")
	validUntil = now.Add(90 * 24 * time.Hour).Format("2006-01-02")
	daysRemaining = 90

	for _, line := range strings.Split(res.Stdout, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "notBefore="):
			raw := strings.TrimSpace(strings.TrimPrefix(line, "notBefore="))
			if t, err := parseOpenSSLDate(raw); err == nil {
				validFrom = t.UTC().Format("2006-01-02")
			}
		case strings.HasPrefix(line, "notAfter="):
			raw := strings.TrimSpace(strings.TrimPrefix(line, "notAfter="))
			if t, err := parseOpenSSLDate(raw); err == nil {
				validUntil = t.UTC().Format("2006-01-02")
				days := int(math.Ceil(time.Until(t).Hours() / 24.0))
				if days < 0 {
					days = 0
				}
				daysRemaining = days
			}
		case strings.HasPrefix(line, "issuer="):
			rawIssuer := strings.TrimSpace(strings.TrimPrefix(line, "issuer="))
			cnMatch := opensslCNRe.FindStringSubmatch(rawIssuer)
			oMatch := opensslORe.FindStringSubmatch(rawIssuer)
			if len(oMatch) >= 2 && strings.Contains(strings.ToLower(oMatch[1]), "let's encrypt") {
				if len(cnMatch) >= 2 {
					issuer = fmt.Sprintf("Let's Encrypt (%s)", strings.TrimSpace(cnMatch[1]))
				} else {
					issuer = "Let's Encrypt"
				}
			} else if len(cnMatch) >= 2 {
				issuer = strings.TrimSpace(cnMatch[1])
			}
		}
	}
	return issuer, validFrom, validUntil, daysRemaining, true
}

func parseOpenSSLDate(raw string) (time.Time, error) {
	for _, layout := range []string{
		"Jan _2 15:04:05 2006 MST",
		"Jan 2 15:04:05 2006 MST",
		time.RFC1123,
	} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized date: %s", raw)
}

func SyncCertbotLiveFilesToNginxSsl(certSlug string) (synced bool, certPath, keyPath string) {
	certDir := resolveSslCertDir(certSlug)
	certPath = filepath.Join(certDir, "fullchain.pem")
	keyPath = filepath.Join(certDir, "privkey.key")
	liveCert := filepath.Join("/etc/letsencrypt/live", certSlug, "fullchain.pem")
	liveKey := filepath.Join("/etc/letsencrypt/live", certSlug, "privkey.pem")

	if _, err := os.Stat(liveCert); err != nil {
		return false, certPath, keyPath
	}
	if _, err := os.Stat(liveKey); err != nil {
		return false, certPath, keyPath
	}
	if err := os.MkdirAll(certDir, 0o755); err != nil {
		return false, certPath, keyPath
	}
	_ = os.Remove(certPath)
	_ = os.Remove(keyPath)
	if err1, err2 := os.Symlink(liveCert, certPath), os.Symlink(liveKey, keyPath); err1 == nil && err2 == nil {
		return true, certPath, keyPath
	}
	_ = os.Remove(certPath)
	_ = os.Remove(keyPath)
	bCert, err1 := os.ReadFile(liveCert)
	bKey, err2 := os.ReadFile(liveKey)
	if err1 != nil || err2 != nil {
		return false, certPath, keyPath
	}
	if os.WriteFile(certPath, bCert, 0o644) != nil || os.WriteFile(keyPath, bKey, 0o600) != nil {
		return false, certPath, keyPath
	}
	return true, certPath, keyPath
}

func ProvisionSslCertificateOnOs(domain, keyType string, aliases []string, webroot string) SslProvisionResult {
	certSlug := SanitizeCertSlug(domain)
	now := time.Now().UTC()
	validFrom := now.Format("2006-01-02")
	validUntil := now.Add(90 * 24 * time.Hour).Format("2006-01-02")

	slugDirName := certSlug
	if slugDirName == "" {
		slugDirName = "localhost"
	}
	certDir := resolveSslCertDir(slugDirName)
	certPath := filepath.Join(certDir, "fullchain.pem")
	keyPath := filepath.Join(certDir, "privkey.key")

	if certSlug == "" || !strings.HasPrefix(certPath, certDir+"/") {
		return SslProvisionResult{
			SyncedToOs:    false,
			CertPath:      fmt.Sprintf("/etc/nginx/ssl/%s/fullchain.pem", certSlug),
			KeyPath:       fmt.Sprintf("/etc/nginx/ssl/%s/privkey.key", certSlug),
			Issuer:        "Let's Encrypt E6",
			KeyType:       keyType,
			ValidFrom:     validFrom,
			ValidUntil:    validUntil,
			DaysRemaining: 90,
			Note:          "Invalid domain identifier for SSL certificate.",
		}
	}

	isLocalOrWildcard := strings.HasPrefix(strings.TrimSpace(domain), "*.") ||
		certSlug == "localhost" ||
		strings.HasSuffix(certSlug, ".local") ||
		strings.HasSuffix(certSlug, ".test") ||
		strings.HasSuffix(certSlug, ".internal")

	rsaBits := "2048"
	if strings.Contains(keyType, "4096") {
		rsaBits = "4096"
	}

	seenDom := make(map[string]bool)
	var domainArgs []string
	for _, raw := range append([]string{certSlug}, aliases...) {
		d := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "*.")
		if certbotDomainRe.MatchString(d) && !strings.HasSuffix(d, ".local") && !seenDom[d] {
			seenDom[d] = true
			domainArgs = append(domainArgs, "-d", d)
		}
	}

	certbotFailureNote := ""
	if FindBinary("certbot") != "" && !isLocalOrWildcard && len(domainArgs) > 0 {
		keyArgs := []string{"--key-type", "ecdsa", "--elliptic-curve", "secp256r1"}
		if strings.Contains(keyType, "RSA") {
			keyArgs = []string{"--key-type", "rsa", "--rsa-key-size", rsaBits}
		}
		baseArgs := []string{"certonly", "--non-interactive", "--agree-tos", "--register-unsafely-without-email", "--cert-name", certSlug}
		baseArgs = append(baseArgs, domainArgs...)
		baseArgs = append(baseArgs, keyArgs...)

		attempts := [][]string{append([]string{"--nginx"}, baseArgs...)}
		cleanWebroot := strings.TrimSpace(webroot)
		if strings.HasPrefix(cleanWebroot, "/") {
			if _, err := os.Stat(cleanWebroot); err == nil {
				attempts = append(attempts, append([]string{"--webroot", "-w", cleanWebroot}, baseArgs...))
			} else {
				attempts = append(attempts, append([]string{"--standalone"}, baseArgs...))
			}
		} else {
			attempts = append(attempts, append([]string{"--standalone"}, baseArgs...))
		}

		for _, args := range attempts {
			res := RunSafeCommand("certbot", args, &ExecOptions{Timeout: 60 * time.Second})
			synced, sCert, sKey := SyncCertbotLiveFilesToNginxSsl(certSlug)
			if res.Success && synced {
				issuer, vf, vu, dr, metaOk := ReadCertificateMetadataOnOs(sCert)
				if !metaOk || issuer == "" {
					issuer = "Let's Encrypt E6"
				}
				if !metaOk {
					vf, vu, dr = validFrom, validUntil, 90
				}
				return SslProvisionResult{
					SyncedToOs:    true,
					CertPath:      sCert,
					KeyPath:       sKey,
					Issuer:        issuer,
					KeyType:       keyType,
					ValidFrom:     vf,
					ValidUntil:    vu,
					DaysRemaining: dr,
					Note:          fmt.Sprintf("Issued ACME certificate via certbot (%s)", sCert),
				}
			}
			if res.Stderr != "" {
				firstLine := strings.Split(res.Stderr, "\n")[0]
				if len(firstLine) > 140 {
					firstLine = firstLine[:140]
				}
				certbotFailureNote = firstLine
			}
		}
	}

	if FindBinary("openssl") != "" {
		seenSan := make(map[string]bool)
		var sans []string
		for _, raw := range append([]string{certSlug, "*." + certSlug}, aliases...) {
			d := sanEntryStripRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(raw)), "")
			if d != "" && !seenSan[d] {
				seenSan[d] = true
				sans = append(sans, "DNS:"+d)
			}
		}
		sanExt := "subjectAltName=" + strings.Join(sans, ",")

		ok := false
		if strings.Contains(keyType, "RSA") {
			res := RunSafeCommand("openssl", []string{
				"req", "-x509", "-nodes", "-newkey", "rsa:" + rsaBits,
				"-keyout", keyPath, "-out", certPath, "-days", "90",
				"-subj", "/CN=" + certSlug, "-addext", sanExt,
			}, nil)
			ok = res.Success
		} else {
			keyRes := RunSafeCommand("openssl", []string{"ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", keyPath}, nil)
			if keyRes.Success {
				certRes := RunSafeCommand("openssl", []string{
					"req", "-new", "-x509", "-key", keyPath, "-out", certPath, "-days", "90",
					"-subj", "/CN=" + certSlug, "-addext", sanExt,
				}, nil)
				ok = certRes.Success
			}
		}

		if ok {
			if _, err1 := os.Stat(certPath); err1 == nil {
				if _, err2 := os.Stat(keyPath); err2 == nil {
					_ = os.Chmod(keyPath, 0o600)
					_ = os.Chmod(certPath, 0o644)
					_, vf, vu, dr, metaOk := ReadCertificateMetadataOnOs(certPath)
					if !metaOk {
						vf, vu, dr = validFrom, validUntil, 90
					}
					reason := ""
					if certbotFailureNote != "" {
						reason = fmt.Sprintf(" (certbot fallback: %s)", certbotFailureNote)
					}
					return SslProvisionResult{
						SyncedToOs:    true,
						CertPath:      certPath,
						KeyPath:       keyPath,
						Issuer:        "NEXUS Local CA (OpenSSL)",
						KeyType:       keyType,
						ValidFrom:     vf,
						ValidUntil:    vu,
						DaysRemaining: dr,
						Note:          fmt.Sprintf("Generated X.509 SSL certificate at %s%s", certPath, reason),
					}
				}
			}
		}
	}

	return SslProvisionResult{
		SyncedToOs:    false,
		CertPath:      certPath,
		KeyPath:       keyPath,
		Issuer:        "Let's Encrypt E6",
		KeyType:       keyType,
		ValidFrom:     validFrom,
		ValidUntil:    validUntil,
		DaysRemaining: 90,
		Note:          "OpenSSL/Certbot unavailable; saved SSL metadata in panel DB.",
	}
}

func RemoveSslCertificateOnOs(domain string) bool {
	certSlug := SanitizeCertSlug(domain)
	if certSlug == "" {
		return false
	}
	if FindBinary("certbot") != "" {
		RunSafeCommand("certbot", []string{"delete", "--cert-name", certSlug, "--non-interactive"}, nil)
	}
	cwd, _ := os.Getwd()
	removed := false
	for _, base := range []string{"/etc/letsencrypt/live", "/etc/nginx/ssl", filepath.Join(cwd, "db", "ssl")} {
		targetDir := filepath.Clean(filepath.Join(base, certSlug))
		if strings.HasPrefix(targetDir, base+"/") {
			if _, err := os.Stat(targetDir); err == nil {
				if os.RemoveAll(targetDir) == nil {
					removed = true
				}
			}
		}
	}
	return removed
}

func ResolvePhpFpmSocketPath(phpVersion string) string {
	cleanVer := strings.TrimSpace(phpVersion)
	if !phpMajorMinorRe.MatchString(cleanVer) {
		cleanVer = "8.4"
	}
	candidates := []string{
		fmt.Sprintf("/run/php/php%s-fpm.sock", cleanVer),
		fmt.Sprintf("/var/run/php/php%s-fpm.sock", cleanVer),
	}
	for _, s := range candidates {
		if _, err := os.Stat(s); err == nil {
			return s
		}
	}
	return candidates[0]
}

func cleanNginxDomainSlug(domain string) string {
	d := strings.Replace(domain, "*.", "_wildcard_.", 1)
	return cleanNginxDomRe.ReplaceAllString(d, "")
}

func SyncNginxVhostOnOs(domain, vhostConfig string, enabled bool) (synced bool, note string) {
	cleanDomain := cleanNginxDomainSlug(domain)
	if cleanDomain == "" {
		return false, "Skipped Nginx vhost sync: invalid domain identifier."
	}
	availDir := "/etc/nginx/sites-available"
	enabledDir := "/etc/nginx/sites-enabled"
	availPath := filepath.Clean(filepath.Join(availDir, cleanDomain))
	enabledPath := filepath.Clean(filepath.Join(enabledDir, cleanDomain))
	legacyAvail := filepath.Clean(filepath.Join(availDir, cleanDomain+".conf"))
	legacyEnabled := filepath.Clean(filepath.Join(enabledDir, cleanDomain+".conf"))

	if !strings.HasPrefix(availPath, availDir+"/") || !strings.HasPrefix(enabledPath, enabledDir+"/") {
		return false, "Rejected unsafe Nginx config path."
	}
	if _, err := os.Stat("/etc/nginx"); err != nil {
		return false, "/etc/nginx directory not present; saved vhost in panel DB."
	}
	_ = os.MkdirAll("/var/log/nginx", 0o755)
	if err := os.MkdirAll(availDir, 0o755); err != nil {
		return false, fmt.Sprintf("OS Nginx write skipped (%v); saved in panel DB.", err)
	}
	if err := os.MkdirAll(enabledDir, 0o755); err != nil {
		return false, fmt.Sprintf("OS Nginx write skipped (%v); saved in panel DB.", err)
	}
	if err := os.WriteFile(availPath, []byte(vhostConfig), 0o644); err != nil {
		return false, fmt.Sprintf("OS Nginx write skipped (%v); saved in panel DB.", err)
	}
	for _, stale := range []string{legacyEnabled, legacyAvail} {
		if strings.HasPrefix(stale, "/etc/nginx/") {
			_ = os.Remove(stale)
		}
	}
	if enabled {
		_ = os.Remove(enabledPath)
		if err := os.Symlink(availPath, enabledPath); err != nil {
			return false, fmt.Sprintf("OS Nginx symlink skipped (%v); saved in panel DB.", err)
		}
	} else {
		_ = os.Remove(enabledPath)
	}

	testRes := RunSafeCommand("nginx", []string{"-t"}, nil)
	if testRes.Available && !testRes.Success {
		warn := testRes.Stderr
		if warn == "" {
			warn = testRes.Stdout
		}
		return true, fmt.Sprintf("Wrote %s, nginx -t warning: %s", availPath, warn)
	}

	if IsSystemdAvailable() {
		RunSafeCommand("systemctl", []string{"reload", "nginx"}, nil)
	} else {
		RunSafeCommand("nginx", []string{"-s", "reload"}, nil)
	}
	stateLabel := "disabled"
	if enabled {
		stateLabel = "enabled"
	}
	return true, fmt.Sprintf("Synced %s (%s) and reloaded Nginx.", availPath, stateLabel)
}

func RemoveNginxVhostOnOs(domain string) (removed bool, note string) {
	cleanDomain := cleanNginxDomainSlug(domain)
	if cleanDomain == "" {
		return false, "Invalid domain identifier."
	}
	availDir := "/etc/nginx/sites-available"
	enabledDir := "/etc/nginx/sites-enabled"
	var paths []string
	for _, name := range []string{cleanDomain, cleanDomain + ".conf"} {
		p1 := filepath.Clean(filepath.Join(enabledDir, name))
		p2 := filepath.Clean(filepath.Join(availDir, name))
		if !strings.HasPrefix(p1, enabledDir+"/") || !strings.HasPrefix(p2, availDir+"/") {
			return false, "Invalid Nginx path."
		}
		paths = append(paths, p1, p2)
	}
	touched := false
	for _, p := range paths {
		if _, err := os.Lstat(p); err == nil {
			if os.Remove(p) == nil {
				touched = true
			}
		}
	}
	if touched {
		if IsSystemdAvailable() {
			RunSafeCommand("systemctl", []string{"reload", "nginx"}, nil)
		} else {
			RunSafeCommand("nginx", []string{"-s", "reload"}, nil)
		}
		return true, fmt.Sprintf("Removed %s from Nginx.", cleanDomain)
	}
	return false, "No OS vhost file found."
}
