package linux

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"nexus-panel-go/internal/models"
)

const (
	nexusServiceMarker = "# Managed by NEXUS Service Manager"
	systemdUnitDir     = "/etc/systemd/system"
	sysvInitDir        = "/etc/init.d"
)

var validServiceCategories = map[string]bool{
	"Web": true, "Database": true, "Cache": true,
	"Container": true, "Security": true, "System": true,
}

var reservedSystemServices = map[string]bool{
	"rc": true, "rcs": true, "functions": true, "halt": true, "reboot": true,
	"single": true, "killprocs": true, "udev": true, "systemd-udevd": true,
	"networking": true, "ssh": true, "sshd": true, "openssh": true,
	"nginx": true, "cron": true, "crond": true, "mysql": true, "mysqld": true,
	"mariadb": true, "mariadbd": true, "postgres": true, "postgresql": true,
	"redis": true, "redis-server": true, "fail2ban": true, "ufw": true,
	"docker": true, "containerd": true, "dbus": true, "uuidd": true,
	"procps": true, "hwclock.sh": true, "x11-common": true,
}

var ignoredInitScripts = map[string]bool{
	"readme": true, "rc": true, "rcs": true, "functions": true, "skeleton": true,
	"halt": true, "reboot": true, "single": true, "killprocs": true,
	"sendsigs": true, "umountfs": true, "umountnfs.sh": true, "umountroot": true,
}

var noisyOneshotPrefixes = []string{
	"apt-daily", "dpkg-db-backup", "e2scrub", "fstrim",
	"motd-news", "pam_namespace", "systemd-fsck", "systemd-tmpfiles",
}

var (
	psRowRe           = regexp.MustCompile(`^(\d+)\s+([0-9.]+)\s+(\d+)\s+(\S+)\s+(\S+)(?:\s+(.*))?$`)
	systemctlUnitRe   = regexp.MustCompile(`^(\S+\.service)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(.*))?$`)
	systemctlFileRe   = regexp.MustCompile(`^(\S+\.service)\s+(\S+)`)
	serviceStatusAllR = regexp.MustCompile(`^\[\s*([+\-?])\s*\]\s+(\S+)$`)
	svcNameValidRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)
	svcQueryValidRe   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)
	execBadCharsRe    = regexp.MustCompile("[\r\n\x00;|&`$><]")
	execBinTokenRe    = regexp.MustCompile(`^[a-zA-Z0-9._/@:+-]+$`)
	linuxUserRe       = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	rcBootLinkRe      = regexp.MustCompile(`^S\d+`)
)

type LiveProcessSample struct {
	PID        int
	CPUPercent float64
	MemoryMB   float64
	Etime      string
	Comm       string
	Args       string
}

type parsedSystemdUnitRow struct {
	name        string
	load        string
	active      string
	sub         string
	description string
}

type parsedUnitFileDetails struct {
	displayName      string
	description      string
	execStart        string
	workingDirectory string
	runAsUser        string
	category         string
	custom           bool
}

type ValidatedNewServiceSpec struct {
	Name             string
	DisplayName      string
	Description      string
	ExecStart        string
	ExecTokens       []string
	WorkingDirectory string
	RunAsUser        string
	Category         string
	AutoStart        bool
	EnabledOnBoot    bool
}

func isDirReadWriteDeletable(dir string) bool {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false
	}
	probe := filepath.Join(dir, fmt.Sprintf(".nexus-rw-probe-%d", os.Getpid()))
	if err := os.WriteFile(probe, []byte("nexus-ok"), 0o644); err != nil {
		return false
	}
	data, err := os.ReadFile(probe)
	_ = os.Remove(probe)
	return err == nil && string(data) == "nexus-ok"
}

func resolveServiceRuntimeDir(systemDir, localSubdir, fallbackSystemDir string) string {
	if isDirReadWriteDeletable(systemDir) {
		return systemDir
	}
	if fallbackSystemDir != "" && isDirReadWriteDeletable(fallbackSystemDir) {
		return fallbackSystemDir
	}
	cwd, _ := os.Getwd()
	localDir := filepath.Join(cwd, "db", localSubdir)
	_ = os.MkdirAll(localDir, 0o755)
	return localDir
}

func InferServiceCategory(name, description string) string {
	hay := strings.ToLower(name + " " + description)
	for _, kw := range []string{"nginx", "apache", "httpd", "caddy", "php", "fpm", "haproxy", "traefik", "gunicorn", "uvicorn", "node", "puma"} {
		if strings.Contains(hay, kw) {
			return "Web"
		}
	}
	for _, kw := range []string{"mysql", "mariadb", "postgres", "postgresql", "mongod", "mongodb", "clickhouse", "sqlite"} {
		if strings.Contains(hay, kw) {
			return "Database"
		}
	}
	for _, kw := range []string{"redis", "valkey", "memcached", "varnish"} {
		if strings.Contains(hay, kw) {
			return "Cache"
		}
	}
	for _, kw := range []string{"docker", "containerd", "podman", "kubelet", "lxc"} {
		if strings.Contains(hay, kw) {
			return "Container"
		}
	}
	for _, kw := range []string{"ufw", "fail2ban", "ssh", "sshd", "openssh", "firewall", "certbot", "clamav", "iptables", "nftables"} {
		if strings.Contains(hay, kw) {
			return "Security"
		}
	}
	return "System"
}

func FormatServiceDisplayName(name, description string) string {
	desc := strings.TrimSpace(description)
	if desc != "" {
		if len(desc) > 72 {
			return desc[:72]
		}
		return desc
	}
	clean := strings.TrimSuffix(name, ".service")
	special := map[string]string{
		"nginx": "Nginx HTTP Server", "ssh": "OpenSSH Daemon", "sshd": "OpenSSH Daemon",
		"postgresql": "PostgreSQL Server", "mariadb": "MariaDB Server", "mysql": "MySQL Server",
		"redis-server": "Redis In-Memory Store", "fail2ban": "Fail2ban Intrusion Prevention",
		"ufw": "Uncomplicated Firewall", "cron": "Cron Task Scheduler",
		"docker": "Docker Engine", "uuidd": "UUID Generation Daemon",
	}
	if v, ok := special[strings.ToLower(clean)]; ok {
		return v
	}
	parts := strings.FieldsFunc(clean, func(r rune) bool { return r == '-' || r == '_' || r == '.' })
	for i, p := range parts {
		if len(p) > 0 {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, " ")
}

func formatProcessEtime(etime string) string {
	trimmed := strings.TrimSpace(etime)
	if trimmed == "" {
		return "0m"
	}
	days := 0
	rest := trimmed
	if idx := strings.IndexByte(rest, '-'); idx >= 0 {
		days, _ = strconv.Atoi(rest[:idx])
		rest = rest[idx+1:]
	}
	parts := strings.Split(rest, ":")
	nums := make([]int, len(parts))
	for i, p := range parts {
		nums[i], _ = strconv.Atoi(p)
	}
	if len(nums) == 3 {
		hours, mins := nums[0], nums[1]
		if days > 0 {
			return fmt.Sprintf("%dd %dh", days, hours)
		}
		if hours > 0 {
			return fmt.Sprintf("%dh %dm", hours, mins)
		}
		return fmt.Sprintf("%dm", mins)
	}
	if len(nums) == 2 {
		mins, secs := nums[0], nums[1]
		if days > 0 {
			return fmt.Sprintf("%dd", days)
		}
		if mins > 0 {
			return fmt.Sprintf("%dm %ds", mins, secs)
		}
		return fmt.Sprintf("%ds", secs)
	}
	return trimmed
}

func formatTimestampUptime(ts string) string {
	clean := strings.TrimSpace(ts)
	if clean == "" || clean == "n/a" || clean == "0" {
		return "0m"
	}
	layouts := []string{
		"Mon 2006-01-02 15:04:05 MST",
		"Mon 2006-01-02 15:04:05 -0700",
		time.RFC3339,
		time.RFC1123,
	}
	var started time.Time
	var parsed bool
	for _, l := range layouts {
		if t, err := time.Parse(l, clean); err == nil {
			started = t
			parsed = true
			break
		}
	}
	if !parsed {
		return "Active"
	}
	diffSec := int64(time.Since(started).Seconds())
	if diffSec < 0 {
		diffSec = 0
	}
	days := diffSec / 86400
	hours := (diffSec % 86400) / 3600
	mins := (diffSec % 3600) / 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh", days, hours)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, mins)
	}
	if mins > 0 {
		return fmt.Sprintf("%dm", mins)
	}
	return fmt.Sprintf("%ds", diffSec)
}

func ParsePsProcessTableOutput(psStdout string) []LiveProcessSample {
	var samples []LiveProcessSample
	for _, rawLine := range strings.Split(psStdout, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		m := psRowRe.FindStringSubmatch(line)
		if len(m) < 6 {
			continue
		}
		pid, _ := strconv.Atoi(m[1])
		cpu, _ := strconv.ParseFloat(m[2], 64)
		rssKb, _ := strconv.Atoi(m[3])
		args := m[5]
		if len(m) >= 7 && strings.TrimSpace(m[6]) != "" {
			args = strings.TrimSpace(m[6])
		}
		samples = append(samples, LiveProcessSample{
			PID:        pid,
			CPUPercent: math.Round(cpu*10) / 10,
			MemoryMB:   math.Round((float64(rssKb)/1024.0)*10) / 10,
			Etime:      m[4],
			Comm:       m[5],
			Args:       args,
		})
	}
	return samples
}

func parseSystemctlListUnitsOutput(stdout string) []parsedSystemdUnitRow {
	var rows []parsedSystemdUnitRow
	for _, rawLine := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rawLine), "●"))
		if line == "" {
			continue
		}
		m := systemctlUnitRe.FindStringSubmatch(line)
		if len(m) < 5 || strings.Contains(m[1], "@") {
			continue
		}
		desc := ""
		if len(m) >= 6 {
			desc = strings.TrimSpace(m[5])
		}
		rows = append(rows, parsedSystemdUnitRow{
			name:        strings.TrimSuffix(m[1], ".service"),
			load:        m[2],
			active:      m[3],
			sub:         m[4],
			description: desc,
		})
	}
	return rows
}

func parseSystemctlUnitFilesOutput(stdout string) map[string]string {
	states := make(map[string]string)
	for _, rawLine := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		m := systemctlFileRe.FindStringSubmatch(line)
		if len(m) < 3 || strings.Contains(m[1], "@") {
			continue
		}
		states[strings.TrimSuffix(m[1], ".service")] = strings.ToLower(m[2])
	}
	return states
}

func parseSystemctlShowOutput(stdout string) map[string]map[string]string {
	out := make(map[string]map[string]string)
	blocks := strings.Split(stdout, "\n\n")
	for _, block := range blocks {
		props := make(map[string]string)
		for _, line := range strings.Split(block, "\n") {
			line = strings.TrimRight(line, "\r")
			idx := strings.IndexByte(line, '=')
			if idx <= 0 {
				continue
			}
			props[strings.TrimSpace(line[:idx])] = strings.TrimSpace(line[idx+1:])
		}
		if id, ok := props["Id"]; ok && id != "" {
			out[strings.TrimSuffix(id, ".service")] = props
		}
	}
	return out
}

func parseServiceStatusAllOutput(output string) map[string]string {
	out := make(map[string]string)
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		m := serviceStatusAllR.FindStringSubmatch(line)
		if len(m) < 3 || !f2bSafeNameRe.MatchString(m[2]) {
			continue
		}
		state := "unknown"
		if m[1] == "+" {
			state = "active"
		} else if m[1] == "-" {
			state = "inactive"
		}
		out[m[2]] = state
	}
	return out
}

func parseSystemdUnitFileContent(unitName, content string) parsedUnitFileDetails {
	d := parsedUnitFileDetails{
		custom: strings.Contains(content, nexusServiceMarker),
	}
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		switch {
		case strings.HasPrefix(line, "# NEXUS-DisplayName:"):
			d.displayName = strings.TrimSpace(strings.TrimPrefix(line, "# NEXUS-DisplayName:"))
		case strings.HasPrefix(line, "# NEXUS-Category:"):
			cat := strings.TrimSpace(strings.TrimPrefix(line, "# NEXUS-Category:"))
			if validServiceCategories[cat] {
				d.category = cat
			}
		case strings.HasPrefix(line, "Description="):
			d.description = strings.TrimSpace(strings.TrimPrefix(line, "Description="))
		case strings.HasPrefix(line, "ExecStart="):
			d.execStart = strings.TrimSpace(strings.TrimPrefix(line, "ExecStart="))
		case strings.HasPrefix(line, "WorkingDirectory="):
			d.workingDirectory = strings.TrimSpace(strings.TrimPrefix(line, "WorkingDirectory="))
		case strings.HasPrefix(line, "User="):
			d.runAsUser = strings.TrimSpace(strings.TrimPrefix(line, "User="))
		}
	}
	if d.displayName == "" && d.description != "" {
		d.displayName = d.description
	} else if d.displayName == "" {
		d.displayName = FormatServiceDisplayName(unitName, "")
	}
	return d
}

func readCustomUnitMetadataMap() map[string]parsedUnitFileDetails {
	res := make(map[string]parsedUnitFileDetails)
	for _, dir := range []string{systemdUnitDir, "/lib/systemd/system"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasSuffix(name, ".service") || strings.Contains(name, "@") {
				continue
			}
			unitName := strings.TrimSuffix(name, ".service")
			fullPath := filepath.Join(dir, name)
			info, err := os.Lstat(fullPath)
			if err != nil {
				continue
			}
			if (info.Mode() & os.ModeSymlink) != 0 {
				if target, err := os.Readlink(fullPath); err == nil && target == "/dev/null" {
					continue
				}
			}
			data, err := os.ReadFile(fullPath)
			if err != nil {
				continue
			}
			parsed := parseSystemdUnitFileContent(unitName, string(data))
			if dir == systemdUnitDir {
				res[unitName] = parsed
			} else if _, exists := res[unitName]; !exists {
				res[unitName] = parsed
			}
		}
	}
	return res
}

func isCustomServiceFile(name string) bool {
	for _, cand := range []string{filepath.Join(systemdUnitDir, name+".service"), filepath.Join(sysvInitDir, name)} {
		if data, err := os.ReadFile(cand); err == nil {
			if strings.Contains(string(data), nexusServiceMarker) {
				return true
			}
		}
	}
	return false
}

func readPidFileNumber(pidPath string) int {
	data, err := os.ReadFile(pidPath)
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return 0
	}
	if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err != nil {
		return 0
	}
	return pid
}

func matchProcessesForService(name string, procs []LiveProcessSample, execStart string, mainPID int, custom bool) []LiveProcessSample {
	if mainPID > 0 {
		var matched []LiveProcessSample
		for _, p := range procs {
			if p.PID == mainPID {
				matched = append(matched, p)
			}
		}
		if len(matched) > 0 {
			return matched
		}
	}

	runDir := resolveServiceRuntimeDir("/run/nexus-services", "service-run", "")
	if nexusPID := readPidFileNumber(filepath.Join(runDir, name+".pid")); nexusPID > 0 {
		var matched []LiveProcessSample
		for _, p := range procs {
			if p.PID == nexusPID {
				matched = append(matched, p)
			}
		}
		if len(matched) > 0 {
			return matched
		}
	}

	varPid := readPidFileNumber("/run/" + name + ".pid")
	if varPid == 0 {
		varPid = readPidFileNumber("/var/run/" + name + ".pid")
	}
	if varPid > 0 {
		var matched []LiveProcessSample
		for _, p := range procs {
			if p.PID == varPid {
				matched = append(matched, p)
			}
		}
		if len(matched) > 0 {
			return matched
		}
	}

	if custom {
		return nil
	}

	clean := strings.ToLower(name)
	aliases := map[string]bool{clean: true}
	switch clean {
	case "ssh", "openssh":
		aliases["sshd"] = true
	case "cron", "crond":
		aliases["cron"] = true
	case "postgresql":
		aliases["postgres"] = true
	case "mariadb":
		aliases["mariadbd"] = true
	case "mysql":
		aliases["mysqld"] = true
	case "fail2ban":
		aliases["fail2ban-server"] = true
	case "docker":
		aliases["dockerd"] = true
	}
	if execStart != "" {
		toks := TokenizeShellLikeLine(execStart)
		if len(toks) > 0 {
			aliases[strings.ToLower(filepath.Base(toks[0]))] = true
		}
	}

	var matched []LiveProcessSample
	for _, p := range procs {
		if aliases[strings.ToLower(p.Comm)] {
			matched = append(matched, p)
		}
	}
	return matched
}

func readServiceLogTail(filePath string, limit int) []string {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return []string{}
	}
	var lines []string
	for _, l := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimRight(l, "\r \t")
		if trimmed != "" {
			lines = append(lines, trimmed)
		}
	}
	if len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	for i, j := 0, len(lines)-1; i < j; i, j = i+1, j-1 {
		lines[i], lines[j] = lines[j], lines[i]
	}
	return lines
}

func checkSysvBootEnabled(name string) bool {
	for _, level := range []string{"2", "3", "4", "5"} {
		entries, err := os.ReadDir("/etc/rc" + level + ".d")
		if err != nil {
			continue
		}
		for _, entry := range entries {
			n := entry.Name()
			if loc := rcBootLinkRe.FindStringIndex(n); loc != nil && n[loc[1]:] == name {
				return true
			}
		}
	}
	return false
}

func getSysvServiceLogs(name string) []string {
	logDir := resolveServiceRuntimeDir("/var/log/nexus-services", "service-logs", "/var/lib/nexus-services/logs")
	if logs := readServiceLogTail(filepath.Join(logDir, name+".log"), 25); len(logs) > 0 {
		return logs
	}
	switch name {
	case "nginx":
		if logs := readServiceLogTail("/var/log/nginx/error.log", 20); len(logs) > 0 {
			return logs
		}
	case "fail2ban":
		if logs := readServiceLogTail("/var/log/fail2ban.log", 20); len(logs) > 0 {
			return logs
		}
	case "cron":
		var out []string
		for _, l := range readServiceLogTail("/var/log/syslog", 20) {
			if strings.Contains(l, "CRON") {
				out = append(out, l)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return []string{}
}

func isNoisyOneshot(name string) bool {
	for _, p := range noisyOneshotPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func ReadLiveServicesOnOs() (initSystem string, services []models.SystemService) {
	psRes := RunSafeCommand("ps", []string{"-eo", "pid,pcpu,rss,etime,comm,args", "--no-headers"}, nil)
	var procs []LiveProcessSample
	if psRes.Success {
		procs = ParsePsProcessTableOutput(psRes.Stdout)
	}
	unitMetaMap := readCustomUnitMetadataMap()

	if IsSystemdAvailable() {
		unitsRes := RunSafeCommand("systemctl", []string{"list-units", "--type=service", "--all", "--no-pager", "--no-legend", "--plain"}, nil)
		filesRes := RunSafeCommand("systemctl", []string{"list-unit-files", "--type=service", "--no-pager", "--no-legend"}, nil)
		parsedUnits := parseSystemctlListUnitsOutput(unitsRes.Stdout)
		unitFileStates := parseSystemctlUnitFilesOutput(filesRes.Stdout)

		unitMap := make(map[string]parsedSystemdUnitRow)
		for _, u := range parsedUnits {
			unitMap[u.name] = u
		}
		for name, state := range unitFileStates {
			if state == "masked" {
				continue
			}
			if _, exists := unitMap[name]; !exists {
				meta, hasMeta := unitMetaMap[name]
				if (hasMeta && meta.custom) || !isNoisyOneshot(name) {
					desc := ""
					if hasMeta {
						desc = meta.description
					}
					unitMap[name] = parsedSystemdUnitRow{
						name: name, load: "loaded", active: "inactive", sub: "dead", description: desc,
					}
				}
			}
		}

		var candidateNames []string
		for name, row := range unitMap {
			meta, hasMeta := unitMetaMap[name]
			if (hasMeta && meta.custom) || row.active == "active" || row.active == "failed" || !isNoisyOneshot(name) {
				candidateNames = append(candidateNames, name)
			}
		}
		sort.Strings(candidateNames)

		var showNames []string
		for i := 0; i < len(candidateNames) && i < 60; i++ {
			showNames = append(showNames, candidateNames[i]+".service")
		}
		showMap := make(map[string]map[string]string)
		if len(showNames) > 0 {
			args := append([]string{"show"}, showNames...)
			args = append(args, "--property=Id,Description,ActiveState,SubState,UnitFileState,MainPID,MemoryCurrent,ExecMainStartTimestamp")
			showRes := RunSafeCommand("systemctl", args, nil)
			if showRes.Success && showRes.Stdout != "" {
				showMap = parseSystemctlShowOutput(showRes.Stdout)
			}
		}

		services = make([]models.SystemService, 0, len(candidateNames))
		for _, name := range candidateNames {
			row := unitMap[name]
			show := showMap[name]
			meta, hasMeta := unitMetaMap[name]

			activeRaw := strings.ToLower(row.active)
			if s := strings.ToLower(show["ActiveState"]); s != "" {
				activeRaw = s
			}
			status := "inactive"
			if activeRaw == "active" {
				status = "active"
			} else if activeRaw == "failed" {
				status = "failed"
			}

			fileState := strings.ToLower(unitFileStates[name])
			if s := strings.ToLower(show["UnitFileState"]); s != "" {
				fileState = s
			}
			enabledOnBoot := fileState == "enabled" || fileState == "enabled-runtime" || fileState == "static"

			mainPID, _ := strconv.Atoi(show["MainPID"])
			var matchedProcs []LiveProcessSample
			if status == "active" {
				matchedProcs = matchProcessesForService(name, procs, meta.execStart, mainPID, hasMeta && meta.custom)
			}

			var memSum, cpuSum float64
			for _, p := range matchedProcs {
				memSum += p.MemoryMB
				cpuSum += p.CPUPercent
			}
			memoryMb := math.Round(memSum*10) / 10
			if memoryMb == 0 && show["MemoryCurrent"] != "" {
				if bytes, err := strconv.ParseUint(show["MemoryCurrent"], 10, 64); err == nil && bytes > 0 && bytes < 1_000_000_000_000_000 {
					memoryMb = math.Round((float64(bytes)/(1024*1024))*10) / 10
				}
			}
			cpuPct := math.Round(cpuSum*10) / 10

			uptime := "Stopped"
			if status == "active" {
				if ts := show["ExecMainStartTimestamp"]; ts != "" && ts != "n/a" {
					uptime = formatTimestampUptime(ts)
				} else if len(matchedProcs) > 0 {
					uptime = formatProcessEtime(matchedProcs[0].Etime)
				} else {
					uptime = "Active"
				}
			} else if status == "failed" {
				uptime = "Failed"
			}

			desc := show["Description"]
			if desc == "" && hasMeta {
				desc = meta.description
			}
			if desc == "" {
				desc = row.description
			}
			displayName := meta.displayName
			if displayName == "" {
				displayName = FormatServiceDisplayName(name, desc)
			}
			cat := meta.category
			if cat == "" {
				cat = InferServiceCategory(name, desc)
			}
			var pidPtr *int
			if mainPID > 0 {
				pidPtr = &mainPID
			} else if len(matchedProcs) > 0 {
				p := matchedProcs[0].PID
				pidPtr = &p
			}

			recentLogs := []string{}
			services = append(services, models.SystemService{
				Name:             name,
				DisplayName:      displayName,
				Category:         cat,
				Status:           status,
				EnabledOnBoot:    enabledOnBoot,
				MemoryMB:         memoryMb,
				CPUPercent:       cpuPct,
				Uptime:           uptime,
				RecentLogs:       recentLogs,
				Description:      desc,
				ExecStart:        meta.execStart,
				WorkingDirectory: meta.workingDirectory,
				RunAsUser:        meta.runAsUser,
				PID:              pidPtr,
				Custom:           hasMeta && meta.custom,
				InitSystem:       "systemd",
			})
		}

		for i := 0; i < len(services) && i < 20; i++ {
			jRes := RunSafeCommand("journalctl", []string{"-u", services[i].Name, "-n", "15", "--no-pager"}, nil)
			if jRes.Success && jRes.Stdout != "" {
				var lines []string
				for _, l := range strings.Split(jRes.Stdout, "\n") {
					if strings.TrimSpace(l) != "" {
						lines = append(lines, l)
					}
				}
				for a, b := 0, len(lines)-1; a < b; a, b = a+1, b-1 {
					lines[a], lines[b] = lines[b], lines[a]
				}
				services[i].RecentLogs = lines
			}
		}

		sortServices(services)
		return "systemd", services
	}

	// Non-systemd Linux host (SysVinit)
	statusRes := RunSafeCommand("service", []string{"--status-all"}, nil)
	combined := strings.TrimSpace(statusRes.Stdout + "\n" + statusRes.Stderr)
	stateMap := parseServiceStatusAllOutput(combined)

	discovered := make(map[string]bool)
	for k := range stateMap {
		discovered[k] = true
	}
	if entries, err := os.ReadDir(sysvInitDir); err == nil {
		for _, e := range entries {
			n := e.Name()
			if strings.HasPrefix(n, ".") || strings.Contains(n, ".dpkg-") || ignoredInitScripts[strings.ToLower(n)] || !f2bSafeNameRe.MatchString(n) {
				continue
			}
			if info, err := os.Stat(filepath.Join(sysvInitDir, n)); err == nil && !info.IsDir() {
				discovered[n] = true
			}
		}
	}
	if entries, err := os.ReadDir(systemdUnitDir); err == nil {
		for _, e := range entries {
			n := e.Name()
			if !strings.HasSuffix(n, ".service") || strings.Contains(n, "@") {
				continue
			}
			if info, err := os.Lstat(filepath.Join(systemdUnitDir, n)); err == nil && info.Mode().IsRegular() {
				discovered[strings.TrimSuffix(n, ".service")] = true
			}
		}
	}

	services = make([]models.SystemService, 0, len(discovered))
	for name := range discovered {
		meta := unitMetaMap[name]
		custom := meta.custom || isCustomServiceFile(name)
		matched := matchProcessesForService(name, procs, meta.execStart, 0, custom)
		osState := stateMap[name]
		if osState == "" {
			osState = "unknown"
		}

		status := "inactive"
		if custom {
			if len(matched) > 0 {
				status = "active"
			} else if _, err := os.Stat(filepath.Join(sysvInitDir, name)); err == nil {
				stRes := RunSafeCommand("service", []string{name, "status"}, nil)
				if stRes.Success {
					status = "active"
				}
			}
		} else if osState == "active" || len(matched) > 0 {
			status = "active"
		}

		var memoryMb, cpuPct float64
		uptime := "Stopped"
		if status == "active" {
			var memSum, cpuSum float64
			for _, p := range matched {
				memSum += p.MemoryMB
				cpuSum += p.CPUPercent
			}
			memoryMb = math.Round(memSum*10) / 10
			cpuPct = math.Round(cpuSum*10) / 10
			if len(matched) > 0 {
				uptime = formatProcessEtime(matched[0].Etime)
			} else {
				uptime = "Active"
			}
		}

		logs := getSysvServiceLogs(name)
		if len(logs) == 0 {
			if _, err := os.Stat(filepath.Join(sysvInitDir, name)); err == nil {
				logs = append(logs, fmt.Sprintf("Init unit /etc/init.d/%s · status: %s", name, status))
			}
		}

		displayName := meta.displayName
		if displayName == "" {
			displayName = FormatServiceDisplayName(name, meta.description)
		}
		cat := meta.category
		if cat == "" {
			cat = InferServiceCategory(name, meta.description)
		}
		var pidPtr *int
		if len(matched) > 0 {
			p := matched[0].PID
			pidPtr = &p
		}

		services = append(services, models.SystemService{
			Name:             name,
			DisplayName:      displayName,
			Category:         cat,
			Status:           status,
			EnabledOnBoot:    checkSysvBootEnabled(name),
			MemoryMB:         memoryMb,
			CPUPercent:       cpuPct,
			Uptime:           uptime,
			RecentLogs:       logs,
			Description:      meta.description,
			ExecStart:        meta.execStart,
			WorkingDirectory: meta.workingDirectory,
			RunAsUser:        meta.runAsUser,
			PID:              pidPtr,
			Custom:           custom,
			InitSystem:       "sysvinit",
		})
	}

	sortServices(services)
	return "sysvinit", services
}

func sortServices(services []models.SystemService) {
	sort.Slice(services, func(i, j int) bool {
		if services[i].Custom != services[j].Custom {
			return services[i].Custom
		}
		aActive := services[i].Status == "active"
		bActive := services[j].Status == "active"
		if aActive != bActive {
			return aActive
		}
		return services[i].Name < services[j].Name
	})
}

func ReadSingleLiveServiceOnOs(name string) *models.SystemService {
	cleanName := strings.TrimSuffix(strings.TrimSpace(name), ".service")
	if !svcQueryValidRe.MatchString(cleanName) {
		return nil
	}
	_, services := ReadLiveServicesOnOs()
	for i := range services {
		if services[i].Name == cleanName {
			return &services[i]
		}
	}
	return nil
}

func ControlLinuxServiceOnOs(name, action string) (ok bool, svc *models.SystemService, note, errMsg string) {
	cleanName := strings.TrimSuffix(strings.TrimSpace(name), ".service")
	if !svcQueryValidRe.MatchString(cleanName) || strings.Contains(cleanName, "..") {
		return false, nil, "", "Invalid service name identifier."
	}
	current := ReadSingleLiveServiceOnOs(cleanName)
	if current == nil {
		return false, nil, "", fmt.Sprintf(`Service "%s" was not found on this Linux host.`, cleanName)
	}

	systemd := IsSystemdAvailable()
	if action == "toggle-boot" {
		nextEnabled := !current.EnabledOnBoot
		if systemd {
			verb := "disable"
			if nextEnabled {
				verb = "enable"
			}
			res := RunSafeCommand("systemctl", []string{verb, cleanName}, nil)
			if !res.Success {
				msg := res.Stderr
				if msg == "" {
					msg = res.Stdout
				}
				if msg == "" {
					msg = fmt.Sprintf("systemctl %s %s failed (code %d).", verb, cleanName, res.Code)
				}
				return false, nil, "", msg
			}
			updated := ReadSingleLiveServiceOnOs(cleanName)
			if updated == nil {
				cp := *current
				cp.EnabledOnBoot = nextEnabled
				updated = &cp
			}
			return true, updated, fmt.Sprintf("systemctl %s %s", verb, cleanName), ""
		}

		initPath := filepath.Join(sysvInitDir, cleanName)
		if _, err := os.Stat(initPath); err != nil {
			return false, nil, "", fmt.Sprintf("SysV init script /etc/init.d/%s not found for boot policy update.", cleanName)
		}
		verb := "disable"
		if nextEnabled {
			verb = "enable"
		}
		res := RunSafeCommand("update-rc.d", []string{cleanName, verb}, nil)
		if !res.Success && nextEnabled {
			RunSafeCommand("update-rc.d", []string{cleanName, "defaults"}, nil)
			res = RunSafeCommand("update-rc.d", []string{cleanName, "enable"}, nil)
		}
		if !res.Success {
			msg := res.Stderr
			if msg == "" {
				msg = res.Stdout
			}
			return false, nil, "", msg
		}
		updated := ReadSingleLiveServiceOnOs(cleanName)
		if updated == nil {
			cp := *current
			cp.EnabledOnBoot = nextEnabled
			updated = &cp
		}
		return true, updated, fmt.Sprintf("update-rc.d %s %s", cleanName, verb), ""
	}

	if systemd {
		res := RunSafeCommand("systemctl", []string{action, cleanName}, &ExecOptions{Timeout: 20 * time.Second})
		if !res.Success {
			msg := res.Stderr
			if msg == "" {
				msg = res.Stdout
			}
			if msg == "" {
				msg = fmt.Sprintf("systemctl %s %s failed (code %d).", action, cleanName, res.Code)
			}
			return false, nil, "", msg
		}
		updated := ReadSingleLiveServiceOnOs(cleanName)
		if updated == nil {
			updated = current
		}
		return true, updated, fmt.Sprintf("systemctl %s %s", action, cleanName), ""
	}

	if cleanName == "nginx" && action == "reload" {
		testRes := RunSafeCommand("nginx", []string{"-t"}, nil)
		if testRes.Available && !testRes.Success {
			msg := testRes.Stderr
			if msg == "" {
				msg = testRes.Stdout
			}
			if msg == "" {
				msg = "nginx -t failed."
			}
			return false, nil, "", msg
		}
		reloadRes := RunSafeCommand("nginx", []string{"-s", "reload"}, nil)
		if reloadRes.Success {
			updated := ReadSingleLiveServiceOnOs(cleanName)
			if updated == nil {
				updated = current
			}
			return true, updated, "nginx -t && nginx -s reload", ""
		}
	}

	initPath := filepath.Join(sysvInitDir, cleanName)
	if _, err := os.Stat(initPath); err != nil {
		return false, nil, "", fmt.Sprintf(`Cannot %s "%s" without systemd PID 1 or /etc/init.d/%s.`, action, cleanName, cleanName)
	}
	res := RunSafeCommand("service", []string{cleanName, action}, &ExecOptions{Timeout: 20 * time.Second})
	if !res.Success {
		msg := res.Stderr
		if msg == "" {
			msg = res.Stdout
		}
		if msg == "" {
			msg = fmt.Sprintf("service %s %s failed (code %d).", cleanName, action, res.Code)
		}
		return false, nil, "", msg
	}
	if action == "start" || action == "restart" {
		time.Sleep(150 * time.Millisecond)
	}
	if isCustomServiceFile(cleanName) {
		logDir := resolveServiceRuntimeDir("/var/log/nexus-services", "service-logs", "/var/lib/nexus-services/logs")
		logPath := filepath.Join(logDir, cleanName+".log")
		if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
			_, _ = fmt.Fprintf(f, "%s [nexus] Executed service %s %s\n", time.Now().UTC().Format(time.RFC3339), cleanName, action)
			_ = f.Close()
		}
	}
	updated := ReadSingleLiveServiceOnOs(cleanName)
	if updated == nil {
		updated = current
	}
	return true, updated, fmt.Sprintf("service %s %s", cleanName, action), ""
}

func ValidateNewServiceInput(raw models.CreateServicePayload) (bool, *ValidatedNewServiceSpec, string) {
	cleanName := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw.Name)), ".service")
	if !svcNameValidRe.MatchString(cleanName) || strings.Contains(cleanName, "..") {
		return false, nil, "Service name must be 2-63 characters using lowercase letters, numbers, dots, underscores, or hyphens."
	}
	if reservedSystemServices[cleanName] {
		return false, nil, fmt.Sprintf(`Service name "%s" is reserved by core Linux OS packages.`, cleanName)
	}
	rawExec := strings.TrimSpace(raw.ExecStart)
	if rawExec == "" || len(rawExec) > 500 {
		return false, nil, "ExecStart command is required (max 500 characters)."
	}
	if execBadCharsRe.MatchString(rawExec) {
		return false, nil, "ExecStart cannot contain shell chaining, subshells, or redirection characters (;, |, &, `, $, >, <)."
	}
	tokens := TokenizeShellLikeLine(rawExec)
	if len(tokens) == 0 {
		return false, nil, "ExecStart must include an executable binary path."
	}
	if !execBinTokenRe.MatchString(tokens[0]) {
		return false, nil, "Executable binary token contains invalid characters."
	}
	workDir := strings.TrimSpace(raw.WorkingDirectory)
	if workDir != "" {
		if execBadCharsRe.MatchString(workDir) || strings.Contains(workDir, "..") {
			return false, nil, "Working directory contains unsafe characters or path traversal."
		}
		if !strings.HasPrefix(workDir, "/") {
			return false, nil, "Working directory must be an absolute Linux path (e.g. /www/wwwroot/app)."
		}
		workDir = filepath.Clean(workDir)
	} else {
		workDir = "/tmp"
	}

	runUser := strings.TrimSpace(raw.RunAsUser)
	if runUser == "" {
		runUser = "root"
	}
	if !linuxUserRe.MatchString(runUser) {
		return false, nil, "Invalid Linux system user name."
	}

	cat := raw.Category
	if !validServiceCategories[cat] {
		cat = InferServiceCategory(cleanName, raw.Description)
	}
	cleanDesc := strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ", "\x00", " ").Replace(raw.Description))
	if len(cleanDesc) > 140 {
		cleanDesc = cleanDesc[:140]
	}
	cleanDisplay := strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ", "\x00", " ").Replace(raw.DisplayName))
	if len(cleanDisplay) > 72 {
		cleanDisplay = cleanDisplay[:72]
	}
	if cleanDisplay == "" {
		cleanDisplay = FormatServiceDisplayName(cleanName, cleanDesc)
	}
	if cleanDesc == "" {
		cleanDesc = fmt.Sprintf("Custom Linux service %s", cleanName)
	}

	return true, &ValidatedNewServiceSpec{
		Name:             cleanName,
		DisplayName:      cleanDisplay,
		Description:      cleanDesc,
		ExecStart:        rawExec,
		ExecTokens:       tokens,
		WorkingDirectory: workDir,
		RunAsUser:        runUser,
		Category:         cat,
		AutoStart:        raw.AutoStart,
		EnabledOnBoot:    raw.EnabledOnBoot,
	}, ""
}

func shellSingleQuote(v string) string {
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}

func generateSystemdUnitContent(spec *ValidatedNewServiceSpec, resolvedExecStart, logFilePath string) string {
	return strings.Join([]string{
		nexusServiceMarker,
		"# NEXUS-DisplayName: " + spec.DisplayName,
		"# NEXUS-Category: " + spec.Category,
		"[Unit]",
		"Description=" + spec.Description,
		"After=network.target",
		"",
		"[Service]",
		"Type=simple",
		"User=" + spec.RunAsUser,
		"WorkingDirectory=" + spec.WorkingDirectory,
		"ExecStart=" + resolvedExecStart,
		"Restart=on-failure",
		"RestartSec=5",
		"StandardOutput=append:" + logFilePath,
		"StandardError=append:" + logFilePath,
		"",
		"[Install]",
		"WantedBy=multi-user.target",
		"",
	}, "\n")
}

func generateSysvInitScriptContent(spec *ValidatedNewServiceSpec, resolvedBinary string, execArgs []string, pidFilePath, logFilePath string) string {
	var quotedArgs []string
	for _, a := range execArgs {
		quotedArgs = append(quotedArgs, shellSingleQuote(a))
	}
	startSuffix := ""
	if len(quotedArgs) > 0 {
		startSuffix = " -- " + strings.Join(quotedArgs, " ")
	}
	descClean := strings.NewReplacer("\r", " ", "\n", " ").Replace(spec.Description)
	return fmt.Sprintf(`#!/bin/sh
### BEGIN INIT INFO
# Provides:          %s
# Required-Start:    $remote_fs $syslog
# Required-Stop:     $remote_fs $syslog
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: %s
### END INIT INFO
%s

NAME=%s
DAEMON=%s
WORKDIR=%s
RUN_USER=%s
PIDFILE=%s
LOGFILE=%s

mkdir -p "$(dirname "$PIDFILE")" "$(dirname "$LOGFILE")"
touch "$LOGFILE"
chown "$RUN_USER" "$LOGFILE" 2>/dev/null || true

case "$1" in
  start)
    if start-stop-daemon --status --pidfile "$PIDFILE" --exec "$DAEMON" >/dev/null 2>&1; then
      echo "$NAME is already running."
      exit 0
    fi
    start-stop-daemon --start --background --make-pidfile \
      --pidfile "$PIDFILE" \
      --chdir "$WORKDIR" \
      --chuid "$RUN_USER" \
      --output "$LOGFILE" \
      --exec "$DAEMON"%s
    ;;
  stop)
    start-stop-daemon --stop --retry=TERM/5/KILL/2 --pidfile "$PIDFILE" --remove-pidfile --oknodo
    ;;
  restart)
    "$0" stop
    "$0" start
    ;;
  reload|force-reload)
    start-stop-daemon --stop --signal HUP --pidfile "$PIDFILE" --oknodo
    ;;
  status)
    start-stop-daemon --status --pidfile "$PIDFILE" --exec "$DAEMON"
    ;;
  *)
    echo "Usage: /etc/init.d/$NAME {start|stop|restart|reload|status}" >&2
    exit 3
    ;;
esac
exit $?
`, spec.Name, descClean, nexusServiceMarker, shellSingleQuote(spec.Name), shellSingleQuote(resolvedBinary), shellSingleQuote(spec.WorkingDirectory), shellSingleQuote(spec.RunAsUser), shellSingleQuote(pidFilePath), shellSingleQuote(logFilePath), startSuffix)
}

func CreateLinuxServiceOnOs(payload models.CreateServicePayload) (ok bool, svc *models.SystemService, note, errMsg string) {
	valid, spec, errStr := ValidateNewServiceInput(payload)
	if !valid || spec == nil {
		return false, nil, "", errStr
	}

	rawBin := spec.ExecTokens[0]
	resolvedBin := ""
	if strings.HasPrefix(rawBin, "/") {
		norm := filepath.Clean(rawBin)
		if info, err := os.Stat(norm); err == nil && !info.IsDir() && (info.Mode()&0o111) != 0 {
			resolvedBin = norm
		} else {
			return false, nil, "", fmt.Sprintf(`Executable binary "%s" was not found or is not executable on this host.`, norm)
		}
	} else {
		resolvedBin = FindBinary(rawBin)
		if resolvedBin == "" {
			return false, nil, "", fmt.Sprintf(`Executable "%s" was not found in PATH on this Linux host.`, rawBin)
		}
	}

	if info, err := os.Stat(spec.WorkingDirectory); err != nil {
		return false, nil, "", fmt.Sprintf(`Working directory "%s" does not exist on this Linux host.`, spec.WorkingDirectory)
	} else if !info.IsDir() {
		return false, nil, "", fmt.Sprintf(`Working directory "%s" is not a directory.`, spec.WorkingDirectory)
	}

	if !SystemUserExists(spec.RunAsUser) {
		return false, nil, "", fmt.Sprintf(`Linux user "%s" does not exist in /etc/passwd.`, spec.RunAsUser)
	}

	unitPath := filepath.Clean(filepath.Join(systemdUnitDir, spec.Name+".service"))
	initPath := filepath.Clean(filepath.Join(sysvInitDir, spec.Name))
	if !strings.HasPrefix(unitPath, systemdUnitDir+"/") || !strings.HasPrefix(initPath, sysvInitDir+"/") {
		return false, nil, "", "Rejected unsafe service unit path."
	}
	if _, err := os.Stat(unitPath); err == nil {
		return false, nil, "", fmt.Sprintf(`Service "%s" already exists on this Linux host.`, spec.Name)
	}
	if _, err := os.Stat(initPath); err == nil {
		return false, nil, "", fmt.Sprintf(`Service "%s" already exists on this Linux host.`, spec.Name)
	}

	logDir := resolveServiceRuntimeDir("/var/log/nexus-services", "service-logs", "/var/lib/nexus-services/logs")
	runDir := resolveServiceRuntimeDir("/run/nexus-services", "service-run", "")
	logFilePath := filepath.Join(logDir, spec.Name+".log")
	pidFilePath := filepath.Join(runDir, spec.Name+".pid")

	execArgs := spec.ExecTokens[1:]
	resolvedLine := strings.Join(append([]string{resolvedBin}, execArgs...), " ")
	unitContent := generateSystemdUnitContent(spec, resolvedLine, logFilePath)
	initContent := generateSysvInitScriptContent(spec, resolvedBin, execArgs, pidFilePath, logFilePath)

	_ = os.MkdirAll(systemdUnitDir, 0o755)
	if err := os.WriteFile(unitPath, []byte(unitContent), 0o644); err != nil {
		return false, nil, "", "Failed to write service unit files: " + err.Error()
	}
	_ = os.MkdirAll(sysvInitDir, 0o755)
	if err := os.WriteFile(initPath, []byte(initContent), 0o755); err != nil {
		_ = os.Remove(unitPath)
		return false, nil, "", "Failed to write service unit files: " + err.Error()
	}
	_ = os.Chmod(initPath, 0o755)

	if f, err := os.OpenFile(logFilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
		_, _ = fmt.Fprintf(f, "%s [nexus] Created service unit %s (ExecStart=%s)\n", time.Now().UTC().Format(time.RFC3339), spec.Name, resolvedLine)
		_ = f.Close()
	}

	if IsSystemdAvailable() {
		RunSafeCommand("systemctl", []string{"daemon-reload"}, nil)
		if spec.EnabledOnBoot {
			RunSafeCommand("systemctl", []string{"enable", spec.Name}, nil)
		}
		if spec.AutoStart {
			stRes := RunSafeCommand("systemctl", []string{"start", spec.Name}, &ExecOptions{Timeout: 20 * time.Second})
			if !stRes.Success {
				msg := stRes.Stderr
				if msg == "" {
					msg = stRes.Stdout
				}
				return false, nil, "", fmt.Sprintf("Created unit %s, but start failed: %s", unitPath, msg)
			}
		}
	} else {
		RunSafeCommand("update-rc.d", []string{spec.Name, "defaults"}, nil)
		if !spec.EnabledOnBoot {
			RunSafeCommand("update-rc.d", []string{spec.Name, "disable"}, nil)
		}
		if spec.AutoStart {
			stRes := RunSafeCommand("service", []string{spec.Name, "start"}, &ExecOptions{Timeout: 20 * time.Second})
			if !stRes.Success {
				msg := stRes.Stderr
				if msg == "" {
					msg = stRes.Stdout
				}
				return false, nil, "", fmt.Sprintf("Created init script %s, but start failed: %s", initPath, msg)
			}
			time.Sleep(150 * time.Millisecond)
			if f, err := os.OpenFile(logFilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
				_, _ = fmt.Fprintf(f, "%s [nexus] Started custom service %s (ExecStart=%s)\n", time.Now().UTC().Format(time.RFC3339), spec.Name, resolvedLine)
				_ = f.Close()
			}
		}
	}

	service := ReadSingleLiveServiceOnOs(spec.Name)
	if service == nil {
		return false, nil, "", fmt.Sprintf("Service unit was written to %s, but could not be read back from OS.", unitPath)
	}
	suffix := ""
	if spec.AutoStart {
		suffix = " (started)"
	}
	return true, service, fmt.Sprintf("Created %s and %s%s.", unitPath, initPath, suffix), ""
}

func DeleteCustomLinuxServiceOnOs(name string) (ok bool, note, errMsg string) {
	cleanName := strings.TrimSuffix(strings.TrimSpace(name), ".service")
	if !svcNameValidRe.MatchString(cleanName) || strings.Contains(cleanName, "..") || reservedSystemServices[cleanName] {
		return false, "", "Cannot delete protected or invalid system service."
	}
	if !isCustomServiceFile(cleanName) {
		return false, "", fmt.Sprintf(`Service "%s" is an OS-managed package service and cannot be deleted from NEXUS.`, cleanName)
	}

	unitPath := filepath.Clean(filepath.Join(systemdUnitDir, cleanName+".service"))
	initPath := filepath.Clean(filepath.Join(sysvInitDir, cleanName))
	logDir := resolveServiceRuntimeDir("/var/log/nexus-services", "service-logs", "/var/lib/nexus-services/logs")
	runDir := resolveServiceRuntimeDir("/run/nexus-services", "service-run", "")
	logPath := filepath.Join(logDir, cleanName+".log")
	pidPath := filepath.Join(runDir, cleanName+".pid")

	if !strings.HasPrefix(unitPath, systemdUnitDir+"/") || !strings.HasPrefix(initPath, sysvInitDir+"/") {
		return false, "", "Rejected unsafe service deletion path."
	}

	if IsSystemdAvailable() {
		RunSafeCommand("systemctl", []string{"stop", cleanName}, nil)
		RunSafeCommand("systemctl", []string{"disable", cleanName}, nil)
	} else {
		if _, err := os.Stat(initPath); err == nil {
			RunSafeCommand("service", []string{cleanName, "stop"}, nil)
		}
		RunSafeCommand("update-rc.d", []string{"-f", cleanName, "remove"}, nil)
	}

	for _, target := range []string{unitPath, initPath, pidPath, logPath} {
		_ = os.Remove(target)
	}
	if IsSystemdAvailable() {
		RunSafeCommand("systemctl", []string{"daemon-reload"}, nil)
	}
	return true, fmt.Sprintf("Stopped and removed custom service %s (%s, %s).", cleanName, unitPath, initPath), ""
}
