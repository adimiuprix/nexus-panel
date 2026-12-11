package linux

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"nexus-panel-go/internal/models"
	"nexus-panel-go/internal/rules"
)

const (
	nexusCrondFile = "/etc/cron.d/nexus-panel"
	cronDDir       = "/etc/cron.d"
)

var (
	cronSpoolDirs    = []string{"/var/spool/cron/crontabs", "/var/spool/cron"}
	periodicCronDirs = []struct {
		dir           string
		expression    string
		humanSchedule string
	}{
		{"/etc/cron.hourly", "0 * * * *", "Hourly (cron.hourly)"},
		{"/etc/cron.daily", "0 0 * * *", "Daily (cron.daily)"},
		{"/etc/cron.weekly", "0 0 * * 0", "Weekly (cron.weekly)"},
		{"/etc/cron.monthly", "0 0 1 * *", "Monthly (cron.monthly)"},
	}
	cronMacroMap = map[string]string{
		"@yearly":   "0 0 1 1 *",
		"@annually": "0 0 1 1 *",
		"@monthly":  "0 0 1 * *",
		"@weekly":   "0 0 * * 0",
		"@daily":    "0 0 * * *",
		"@midnight": "0 0 * * *",
		"@hourly":   "0 * * * *",
	}

	nexusMetaLineRe    = regexp.MustCompile(`(?i)^#\s*nexus-id:\s*([^|]+)\|\s*nexus-name:\s*([^|]+)(?:\|\s*nexus-state:\s*(active|paused))?`)
	pausedNexusLineRe  = regexp.MustCompile(`(?i)^#\s*\[NEXUS_PAUSED\]\s+(.+)$`)
	envVarAssignRe     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\s*=`)
	macroLineRe        = regexp.MustCompile(`(?i)^(@(?:yearly|annually|monthly|weekly|daily|midnight|hourly|reboot))\s+(.+)$`)
	fiveFieldLineRe    = regexp.MustCompile(`^(\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+(.+)$`)
	cronUserFieldRe    = regexp.MustCompile(`(?i)^([a-z_][a-z0-9_.-]{0,31})\s+(.+)$`)
	cronUserNameSafeRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	multiSpaceRe       = regexp.MustCompile(`\s+`)
)

func NormalizeCronMacro(expr string) string {
	trimmed := strings.Join(multiSpaceRe.Split(strings.TrimSpace(expr), -1), " ")
	if repl, ok := cronMacroMap[strings.ToLower(trimmed)]; ok {
		return repl
	}
	return trimmed
}

func matchCronFieldToken(token string, value, minVal, maxVal int, allowSevenZero bool) bool {
	for _, rawPart := range strings.Split(token, ",") {
		part := strings.TrimSpace(rawPart)
		if part == "" {
			continue
		}
		pieces := strings.SplitN(part, "/", 2)
		rangePart := pieces[0]
		step := 1
		if len(pieces) == 2 {
			s, err := strconv.Atoi(pieces[1])
			if err != nil || s <= 0 {
				continue
			}
			step = s
		}
		if rangePart == "*" {
			if (value-minVal)%step == 0 {
				return true
			}
			continue
		}
		if strings.Contains(rangePart, "-") {
			bounds := strings.SplitN(rangePart, "-", 2)
			start, err1 := strconv.Atoi(bounds[0])
			end, err2 := strconv.Atoi(bounds[1])
			if err1 != nil || err2 != nil {
				continue
			}
			if allowSevenZero && start == 7 {
				start = 0
			}
			if allowSevenZero && end == 7 {
				end = 0
			}
			if start <= end && value >= start && value <= end && (value-start)%step == 0 {
				return true
			}
			continue
		}
		exact, err := strconv.Atoi(rangePart)
		if err != nil {
			continue
		}
		if allowSevenZero && exact == 7 {
			exact = 0
		}
		if exact >= minVal && exact <= maxVal && value == exact {
			return true
		}
	}
	return false
}

func ComputeNextCronRunISO(expr string, from time.Time) string {
	normalized := NormalizeCronMacro(expr)
	if strings.ToLower(normalized) == "@reboot" {
		return "On next boot"
	}
	fields := strings.Split(normalized, " ")
	if len(fields) != 5 {
		return from.Add(time.Minute).UTC().Format(time.RFC3339)
	}
	cursor := from.UTC().Truncate(time.Minute).Add(time.Minute)
	maxIter := 60 * 24 * 31
	for i := 0; i < maxIter; i++ {
		if matchCronFieldToken(fields[0], cursor.Minute(), 0, 59, false) &&
			matchCronFieldToken(fields[1], cursor.Hour(), 0, 23, false) &&
			matchCronFieldToken(fields[2], cursor.Day(), 1, 31, false) &&
			matchCronFieldToken(fields[3], int(cursor.Month()), 1, 12, false) &&
			matchCronFieldToken(fields[4], int(cursor.Weekday()), 0, 6, true) {
			return cursor.Format(time.RFC3339)
		}
		cursor = cursor.Add(time.Minute)
	}
	return from.Add(24 * time.Hour).UTC().Format(time.RFC3339)
}

func describeCronSchedule(expr string) string {
	trimmed := strings.Join(multiSpaceRe.Split(strings.TrimSpace(expr), -1), " ")
	if strings.ToLower(trimmed) == "@reboot" {
		return "At system startup (@reboot)"
	}
	expanded := NormalizeCronMacro(trimmed)
	if valid, desc, _ := rules.ParseCronExpression(expanded); valid && desc != "" {
		return desc
	}
	return fmt.Sprintf("Schedule (%s)", trimmed)
}

type parsedNexusMeta struct {
	id    string
	name  string
	state string
}

func deriveCronJobName(command, fallbackComment string) string {
	if strings.TrimSpace(fallbackComment) != "" {
		c := strings.TrimSpace(fallbackComment)
		if len(c) > 80 {
			return c[:80]
		}
		return c
	}
	normalized := strings.TrimSpace(command)
	afterOr := normalized
	if idx := strings.Index(normalized, "||"); idx >= 0 {
		afterOr = normalized[idx+2:]
	} else if idx := strings.Index(normalized, "&&"); idx >= 0 {
		afterOr = normalized[idx+2:]
	}
	var cleanTokens []string
	for _, t := range strings.Fields(afterOr) {
		if t == "" || envVarAssignRe.MatchString(t) || t == "test" || t == "[" || t == "]" || t == "||" || t == "&&" || t == ";" {
			continue
		}
		cleanTokens = append(cleanTokens, t)
	}
	firstBin := "cron-task"
	if len(cleanTokens) > 0 {
		firstBin = filepath.Base(cleanTokens[0])
	}
	if len(cleanTokens) > 1 && !strings.HasPrefix(cleanTokens[1], "-") {
		second := filepath.Base(cleanTokens[1])
		if len(second) <= 24 {
			return firstBin + " " + second
		}
	}
	return firstBin
}

type CronParseOptions struct {
	Source       string
	HasUserField bool
	DefaultUser  string
	ReadOnly     bool
	NexusManaged bool
}

func ParseSystemCronFileContent(content string, opts CronParseOptions) []models.CronJob {
	jobs := make([]models.CronJob, 0)
	var pendingMeta *parsedNexusMeta
	pendingComment := ""
	now := time.Now().UTC()

	for idx, line := range strings.Split(content, "\n") {
		rawLine := strings.TrimSpace(line)
		if rawLine == "" {
			pendingComment = ""
			pendingMeta = nil
			continue
		}
		if m := nexusMetaLineRe.FindStringSubmatch(rawLine); len(m) >= 3 {
			st := "active"
			if len(m) >= 4 && strings.ToLower(m[3]) == "paused" {
				st = "paused"
			}
			pendingMeta = &parsedNexusMeta{id: strings.TrimSpace(m[1]), name: strings.TrimSpace(m[2]), state: st}
			continue
		}

		isPaused := false
		effective := rawLine
		if strings.HasPrefix(rawLine, "#") {
			if pm := pausedNexusLineRe.FindStringSubmatch(rawLine); len(pm) >= 2 {
				isPaused = true
				effective = strings.TrimSpace(pm[1])
			} else {
				cleanComment := strings.TrimSpace(strings.TrimLeft(rawLine, "# "))
				lower := strings.ToLower(cleanComment)
				if cleanComment != "" &&
					!strings.HasPrefix(lower, "begin nexus") &&
					!strings.HasPrefix(lower, "end nexus") &&
					!strings.HasPrefix(lower, "managed by nexus") &&
					!strings.HasPrefix(cleanComment, "/") {
					pendingComment = cleanComment
				}
				continue
			}
		}

		if envVarAssignRe.MatchString(effective) {
			pendingComment = ""
			pendingMeta = nil
			continue
		}

		var expression, remainder string
		if strings.HasPrefix(effective, "@") {
			m := macroLineRe.FindStringSubmatch(effective)
			if len(m) < 3 {
				pendingComment = ""
				pendingMeta = nil
				continue
			}
			expression = strings.ToLower(m[1])
			remainder = strings.TrimSpace(m[2])
		} else {
			m := fiveFieldLineRe.FindStringSubmatch(effective)
			if len(m) < 3 {
				pendingComment = ""
				pendingMeta = nil
				continue
			}
			expression = strings.Join(multiSpaceRe.Split(m[1], -1), " ")
			remainder = strings.TrimSpace(m[2])
		}

		user := opts.DefaultUser
		if user == "" {
			user = "root"
		}
		command := remainder
		if opts.HasUserField {
			um := cronUserFieldRe.FindStringSubmatch(remainder)
			if len(um) < 3 {
				pendingComment = ""
				pendingMeta = nil
				continue
			}
			user = um[1]
			command = strings.TrimSpace(um[2])
		}
		if command == "" {
			pendingComment = ""
			pendingMeta = nil
			continue
		}

		enabled := !(isPaused || (pendingMeta != nil && pendingMeta.state == "paused"))
		stableID := "os:" + base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("%s:%d", opts.Source, idx+1)))
		if pendingMeta != nil && pendingMeta.id != "" {
			stableID = "nexus:" + pendingMeta.id
		}
		jobName := ""
		if pendingMeta != nil && pendingMeta.name != "" {
			jobName = pendingMeta.name
		} else {
			jobName = deriveCronJobName(command, pendingComment)
		}

		lastRun := "Paused"
		nextRun := "Paused"
		if enabled {
			lastRun = "OS Scheduled"
			nextRun = ComputeNextCronRunISO(expression, now)
		}

		jobs = append(jobs, models.CronJob{
			ID:            stableID,
			Name:          jobName,
			Expression:    expression,
			HumanSchedule: describeCronSchedule(expression),
			Command:       command,
			User:          user,
			Enabled:       enabled,
			LastRunAt:     lastRun,
			LastExitCode:  0,
			NextRunAt:     nextRun,
			Source:        opts.Source,
			ReadOnly:      opts.ReadOnly,
			Custom:        opts.NexusManaged || (pendingMeta != nil && pendingMeta.id != ""),
		})
		pendingComment = ""
		pendingMeta = nil
	}
	return jobs
}

func ReadLiveCronJobsOnOs() (jobs []models.CronJob, installed, running bool) {
	installed = FindBinary("cron") != "" || FindBinary("crond") != "" || FindBinary("crontab") != ""
	psRes := RunSafeCommand("ps", []string{"-eo", "comm="}, nil)
	if psRes.Success {
		for _, line := range strings.Split(psRes.Stdout, "\n") {
			c := strings.ToLower(strings.TrimSpace(line))
			if c == "cron" || c == "crond" {
				running = true
				break
			}
		}
	}

	collected := make([]models.CronJob, 0)

	// 1. /etc/cron.d/*
	if entries, err := os.ReadDir(cronDDir); err == nil {
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, e := range entries {
			name := e.Name()
			if name == "" || strings.HasPrefix(name, ".") || strings.Contains(name, ".dpkg-") {
				continue
			}
			full := filepath.Join(cronDDir, name)
			info, err := os.Stat(full)
			if err != nil || info.IsDir() {
				continue
			}
			data, err := os.ReadFile(full)
			if err != nil {
				continue
			}
			isNexus := name == "nexus-panel"
			collected = append(collected, ParseSystemCronFileContent(string(data), CronParseOptions{
				Source: full, HasUserField: true, ReadOnly: !isNexus, NexusManaged: isNexus,
			})...)
		}
	}

	// 2. /etc/crontab
	if data, err := os.ReadFile("/etc/crontab"); err == nil {
		collected = append(collected, ParseSystemCronFileContent(string(data), CronParseOptions{
			Source: "/etc/crontab", HasUserField: true, ReadOnly: true,
		})...)
	}

	// 3. Spool crontabs
	seenUsers := make(map[string]bool)
	for _, spoolDir := range cronSpoolDirs {
		entries, err := os.ReadDir(spoolDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			user := e.Name()
			if user == "" || strings.HasPrefix(user, ".") {
				continue
			}
			full := filepath.Join(spoolDir, user)
			info, err := os.Stat(full)
			if err != nil || info.IsDir() {
				continue
			}
			data, err := os.ReadFile(full)
			if err != nil {
				continue
			}
			seenUsers[user] = true
			collected = append(collected, ParseSystemCronFileContent(string(data), CronParseOptions{
				Source: full, HasUserField: false, DefaultUser: user, ReadOnly: true,
			})...)
		}
	}

	if FindBinary("crontab") != "" {
		idRes := RunSafeCommand("id", []string{"-un"}, nil)
		curUser := "root"
		if idRes.Success && strings.TrimSpace(idRes.Stdout) != "" {
			curUser = strings.TrimSpace(idRes.Stdout)
		}
		if !seenUsers[curUser] {
			listRes := RunSafeCommand("crontab", []string{"-l"}, nil)
			if listRes.Success && strings.TrimSpace(listRes.Stdout) != "" {
				collected = append(collected, ParseSystemCronFileContent(listRes.Stdout, CronParseOptions{
					Source: "crontab:" + curUser, HasUserField: false, DefaultUser: curUser, ReadOnly: true,
				})...)
			}
		}
	}

	// 4. Periodic dirs
	now := time.Now().UTC()
	for _, p := range periodicCronDirs {
		entries, err := os.ReadDir(p.dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			n := e.Name()
			if n == "" || strings.HasPrefix(n, ".") || strings.Contains(n, ".dpkg-") {
				continue
			}
			full := filepath.Join(p.dir, n)
			if info, err := os.Stat(full); err != nil || info.IsDir() {
				continue
			}
			collected = append(collected, models.CronJob{
				ID:            "periodic:" + base64.RawURLEncoding.EncodeToString([]byte(full)),
				Name:          fmt.Sprintf("%s (%s)", n, filepath.Base(p.dir)),
				Expression:    p.expression,
				HumanSchedule: p.humanSchedule,
				Command:       full,
				User:          "root",
				Enabled:       true,
				LastRunAt:     "System Periodic",
				LastExitCode:  0,
				NextRunAt:     ComputeNextCronRunISO(p.expression, now),
				Source:        full,
				ReadOnly:      true,
				Custom:        false,
			})
		}
	}

	sort.Slice(collected, func(i, j int) bool {
		if collected[i].Custom != collected[j].Custom {
			return collected[i].Custom
		}
		if collected[i].Enabled != collected[j].Enabled {
			return collected[i].Enabled
		}
		return collected[i].Name < collected[j].Name
	})

	return collected, installed, running
}

func serializeNexusCronFile(entries []models.CronJob) string {
	lines := []string{
		"# Managed by NEXUS Panel - OS Cron Scheduler (/etc/cron.d/nexus-panel)",
		"SHELL=/bin/sh",
		"PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin",
		"",
	}
	for _, job := range entries {
		metaID := strings.TrimPrefix(job.ID, "nexus:")
		cleanName := strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ", "|", " ").Replace(job.Name))
		state := "paused"
		if job.Enabled {
			state = "active"
		}
		lines = append(lines, fmt.Sprintf("# nexus-id: %s | nexus-name: %s | nexus-state: %s", metaID, cleanName, state))
		cronLine := fmt.Sprintf("%s %s %s", job.Expression, job.User, job.Command)
		if !job.Enabled {
			cronLine = "# [NEXUS_PAUSED] " + cronLine
		}
		lines = append(lines, cronLine, "")
	}
	return strings.Join(lines, "\n")
}

func writeNexusCrondFile(entries []models.CronJob) error {
	resolved := filepath.Clean(filepath.Join(cronDDir, "nexus-panel"))
	if resolved != nexusCrondFile {
		return fmt.Errorf("unsafe cron.d target path rejected")
	}
	if len(entries) == 0 {
		if _, err := os.Stat(nexusCrondFile); err == nil {
			return os.Remove(nexusCrondFile)
		}
		return nil
	}
	if err := os.MkdirAll(cronDDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(nexusCrondFile, []byte(serializeNexusCronFile(entries)), 0o644); err != nil {
		return err
	}
	_ = os.Chmod(nexusCrondFile, 0o644)
	return nil
}

func readNexusManagedCronJobs() []models.CronJob {
	data, err := os.ReadFile(nexusCrondFile)
	if err != nil {
		return []models.CronJob{}
	}
	return ParseSystemCronFileContent(string(data), CronParseOptions{
		Source: nexusCrondFile, HasUserField: true, ReadOnly: false, NexusManaged: true,
	})
}

func CreateCronJobOnOs(name, expression, command, user string) (ok bool, job *models.CronJob, note, errMsg string) {
	cleanName := strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ", "\x00", " ", "|", " ").Replace(name))
	if cleanName == "" || len(cleanName) > 80 {
		return false, nil, "", "Cron job name must be 1–80 characters."
	}
	normExpr := NormalizeCronMacro(expression)
	valid, _, errStr := rules.ParseCronExpression(normExpr)
	if !valid {
		return false, nil, "", errStr
	}
	cleanCmd := strings.TrimSpace(command)
	if cleanCmd == "" || len(cleanCmd) > 500 || strings.ContainsAny(cleanCmd, "\r\n\x00") {
		return false, nil, "", "Cron command must be a valid single-line command (max 500 characters)."
	}
	cleanUser := strings.TrimSpace(user)
	if cleanUser == "" {
		cleanUser = "root"
	}
	if !cronUserNameSafeRe.MatchString(cleanUser) {
		return false, nil, "", "Invalid Linux username for cron execution."
	}
	if !SystemUserExists(cleanUser) {
		return false, nil, "", fmt.Sprintf(`Linux user "%s" does not exist in /etc/passwd.`, cleanUser)
	}

	b := make([]byte, 4)
	_, _ = rand.Read(b)
	rawID := "cron_" + hex.EncodeToString(b)
	newJob := models.CronJob{
		ID:            "nexus:" + rawID,
		Name:          cleanName,
		Expression:    normExpr,
		HumanSchedule: describeCronSchedule(normExpr),
		Command:       cleanCmd,
		User:          cleanUser,
		Enabled:       true,
		LastRunAt:     "OS Scheduled",
		LastExitCode:  0,
		NextRunAt:     ComputeNextCronRunISO(normExpr, time.Now().UTC()),
		Source:        nexusCrondFile,
		ReadOnly:      false,
		Custom:        true,
	}

	existing := readNexusManagedCronJobs()
	updated := append([]models.CronJob{newJob}, existing...)
	if err := writeNexusCrondFile(updated); err != nil {
		return false, nil, "", fmt.Sprintf("Failed to write %s: %v", nexusCrondFile, err)
	}
	return true, &newJob, fmt.Sprintf("Registered schedule in %s (%s %s)", nexusCrondFile, normExpr, cleanUser), ""
}

func ToggleCronJobOnOs(id string) (ok bool, job *models.CronJob, note, errMsg string, notFound bool) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return false, nil, "", "Cron job ID is required.", true
	}
	if strings.HasPrefix(cleanID, "nexus:") {
		existing := readNexusManagedCronJobs()
		idx := -1
		for i := range existing {
			if existing[i].ID == cleanID {
				idx = i
				break
			}
		}
		if idx == -1 {
			return false, nil, "", "Cron job not found.", true
		}
		target := existing[idx]
		nextEnabled := !target.Enabled
		target.Enabled = nextEnabled
		if nextEnabled {
			target.LastRunAt = "OS Scheduled"
			target.NextRunAt = ComputeNextCronRunISO(target.Expression, time.Now().UTC())
		} else {
			target.LastRunAt = "Paused"
			target.NextRunAt = "Paused"
		}
		existing[idx] = target
		if err := writeNexusCrondFile(existing); err != nil {
			return false, nil, "", err.Error(), false
		}
		verb := "Paused"
		if nextEnabled {
			verb = "Enabled"
		}
		return true, &target, fmt.Sprintf("%s schedule in %s", verb, nexusCrondFile), "", false
	}

	liveJobs, _, _ := ReadLiveCronJobsOnOs()
	for _, j := range liveJobs {
		if j.ID == cleanID {
			src := j.Source
			if src == "" {
				src = "system"
			}
			return false, nil, "", fmt.Sprintf("OS-managed cron entry (%s) is read-only from the panel.", src), false
		}
	}
	return false, nil, "", "Cron job not found.", true
}

func DeleteCronJobOnOs(id string) (ok bool, removed *models.CronJob, note, errMsg string, notFound bool) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return false, nil, "", "Cron job ID is required.", true
	}
	if strings.HasPrefix(cleanID, "nexus:") {
		existing := readNexusManagedCronJobs()
		var remaining []models.CronJob
		var rem *models.CronJob
		for i := range existing {
			if existing[i].ID == cleanID {
				cp := existing[i]
				rem = &cp
			} else {
				remaining = append(remaining, existing[i])
			}
		}
		if rem == nil {
			return false, nil, "", "Cron job not found.", true
		}
		if err := writeNexusCrondFile(remaining); err != nil {
			return false, nil, "", err.Error(), false
		}
		return true, rem, fmt.Sprintf("Removed schedule from %s", nexusCrondFile), "", false
	}

	liveJobs, _, _ := ReadLiveCronJobsOnOs()
	for _, j := range liveJobs {
		if j.ID == cleanID {
			src := j.Source
			if src == "" {
				src = "system"
			}
			return false, nil, "", fmt.Sprintf("OS-managed cron entry (%s) cannot be deleted from NEXUS.", src), false
		}
	}
	return false, nil, "", "Cron job not found.", true
}
