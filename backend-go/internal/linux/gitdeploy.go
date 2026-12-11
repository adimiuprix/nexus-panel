package linux

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"nexus-panel-go/internal/models"
)

type ParsedCommandStep struct {
	Binary  string
	Args    []string
	Display string
}

var (
	allowedTargetBasePrefixes = []string{"/www/", "/var/www/", "/opt/apps/", "/srv/", "/home/", "/tmp/"}
	forbiddenTargetPaths      = []string{
		"/app", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64",
		"/proc", "/sys", "/dev", "/root", "/boot", "/var/log", "/var/lib", "/run",
	}
	allowedFileRepoPrefixes = []string{"/www/", "/srv/", "/opt/", "/tmp/"}

	allowedDeployBinaries = map[string]bool{
		"git": true, "npm": true, "npx": true, "pnpm": true, "yarn": true, "bun": true,
		"node": true, "tsx": true, "php": true, "composer": true, "python": true, "python3": true,
		"pip": true, "pip3": true, "go": true, "cargo": true, "make": true, "systemctl": true,
		"service": true, "nginx": true, "pm2": true, "supervisorctl": true, "mkdir": true,
		"cp": true, "mv": true, "ln": true, "chmod": true, "touch": true, "echo": true,
		"true": true, "test": true, "ls": true, "cat": true, "uvicorn": true, "gunicorn": true,
		"hugo": true, "jekyll": true, "rm": true, "rsync": true,
	}

	blockedProtectedEnvKeys = map[string]bool{
		"PATH": true, "LD_PRELOAD": true, "LD_LIBRARY_PATH": true,
		"IFS": true, "BASH_ENV": true, "ENV": true, "SHELL": true,
	}

	slugCleanRe        = regexp.MustCompile(`[^a-z0-9._-]+`)
	slugTrimEdgeRe     = regexp.MustCompile(`^-+|-+$`)
	httpsRepoRe        = regexp.MustCompile(`^https://[a-zA-Z0-9.-]+(:[0-9]+)?/.+$`)
	sshRepoRe          = regexp.MustCompile(`^ssh://[a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+(:[0-9]+)?/.+$`)
	gitScpRepoRe       = regexp.MustCompile(`^git@[a-zA-Z0-9._-]+:[a-zA-Z0-9._/@~+-]+$`)
	repoDisallowedChRe = regexp.MustCompile("[" + `\s;|&` + "`" + `$<>()\r\n\x00'"]`)
	gitBranchCharsRe   = regexp.MustCompile(`^[a-zA-Z0-9._/-]+$`)
	workspaceRelBinRe  = regexp.MustCompile(`^\./[a-zA-Z0-9._/-]+$`)
	envKeyValidRe      = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,127}$`)
	dotEnvNeedsQuoteRe = regexp.MustCompile("[" + `\s#"'` + "`" + `$=\\]`)
)

func SlugifyAppName(appName string) string {
	cleaned := strings.ToLower(strings.TrimSpace(appName))
	cleaned = slugCleanRe.ReplaceAllString(cleaned, "-")
	cleaned = slugTrimEdgeRe.ReplaceAllString(cleaned, "")
	if cleaned == "" {
		return "app"
	}
	return cleaned
}

func IsPathInsideForbiddenDir(resolvedPath string) bool {
	if resolvedPath == "/" {
		return true
	}
	for _, prefix := range forbiddenTargetPaths {
		if resolvedPath == prefix || strings.HasPrefix(resolvedPath, prefix+"/") {
			return true
		}
	}
	return false
}

func ValidateDeploymentTargetPath(rawPath, appNameOrSlug string) (valid bool, resolvedPath, errMsg string) {
	slug := SlugifyAppName(appNameOrSlug)
	candidate := strings.TrimSpace(rawPath)
	if candidate == "" {
		candidate = "/www/deployments/" + slug
	}

	if strings.ContainsAny(candidate, "\x00\r\n") {
		return false, "", "Target deployment directory contains invalid control characters."
	}
	if !strings.HasPrefix(candidate, "/") {
		return false, "", "Target deployment directory must be an absolute Linux path (e.g. /www/deployments/my-app)."
	}
	for _, seg := range strings.Split(candidate, "/") {
		if seg == ".." {
			return false, "", "Target deployment directory must not contain path traversal (..)."
		}
	}

	resolved := path.Clean(candidate)
	if IsPathInsideForbiddenDir(resolved) {
		return false, "", fmt.Sprintf(`Target directory "%s" is a protected system path.`, resolved)
	}

	inAllowed := false
	for _, base := range allowedTargetBasePrefixes {
		if strings.HasPrefix(resolved, base) && len(resolved) > len(base) {
			inAllowed = true
			break
		}
	}
	if !inAllowed {
		return false, "", "Target directory must be inside /www/, /var/www/, /opt/apps/, /srv/, /home/, or /tmp/."
	}
	return true, resolved, ""
}

func IsSafeNonWebsitePurgePath(targetPath string) bool {
	resolved := path.Clean(targetPath)
	if IsPathInsideForbiddenDir(resolved) {
		return false
	}
	return strings.HasPrefix(resolved, "/www/deployments/") && len(resolved) > len("/www/deployments/")
}

func ValidateDeploymentRepoUrl(rawRepo string) (valid bool, repository, errMsg string) {
	repo := strings.TrimSpace(rawRepo)
	if repo == "" {
		return false, "", "Git repository URL is required."
	}
	if strings.HasPrefix(repo, "-") || repoDisallowedChRe.MatchString(repo) {
		return false, "", "Git repository URL contains disallowed characters."
	}

	if httpsRepoRe.MatchString(repo) || sshRepoRe.MatchString(repo) || gitScpRepoRe.MatchString(repo) {
		return true, repo, ""
	}
	if strings.HasPrefix(repo, "file:///") {
		filePart := strings.TrimPrefix(repo, "file://")
		for _, seg := range strings.Split(filePart, "/") {
			if seg == ".." {
				return false, "", "Local file:// repository path must not contain .. traversal."
			}
		}
		resolved := path.Clean(filePart)
		if IsPathInsideForbiddenDir(resolved) {
			return false, "", "Local file:// repository cannot point inside protected system paths."
		}
		allowedFile := false
		for _, prefix := range allowedFileRepoPrefixes {
			if strings.HasPrefix(resolved, prefix) && len(resolved) > len(prefix) {
				allowedFile = true
				break
			}
		}
		if !allowedFile {
			return false, "", "Local file:// repository path must reside inside /www/, /srv/, /opt/, or /tmp/."
		}
		return true, "file://" + resolved, ""
	}

	return false, "", "Enter a valid Git repository URL (https://..., ssh://..., git@host:repo, or file:///...)."
}

func ValidateGitBranchOrRef(rawRef string) bool {
	ref := strings.TrimSpace(rawRef)
	if ref == "" || len(ref) > 120 {
		return false
	}
	if strings.HasPrefix(ref, "-") || strings.HasPrefix(ref, ".") || strings.HasPrefix(ref, "/") {
		return false
	}
	if strings.Contains(ref, "..") || strings.Contains(ref, "//") || strings.Contains(ref, "@{") {
		return false
	}
	return gitBranchCharsRe.MatchString(ref)
}

func splitAndAndSegments(input string) (ok bool, segments []string, errMsg string) {
	var current strings.Builder
	var quote byte
	escaped := false

	for i := 0; i < len(input); i++ {
		ch := input[i]
		var next byte
		if i+1 < len(input) {
			next = input[i+1]
		}

		if ch == '\x00' || ch == '\r' || ch == '\n' {
			return false, nil, "Multiline or control characters are not allowed in deployment commands."
		}
		if escaped {
			current.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && quote != '\'' {
			current.WriteByte(ch)
			escaped = true
			continue
		}
		if quote != 0 {
			if quote == '"' && (ch == '`' || (ch == '$' && next == '(')) {
				return false, nil, "Subshell execution ($(...) or backticks) is forbidden."
			}
			if ch == quote {
				quote = 0
			}
			current.WriteByte(ch)
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			current.WriteByte(ch)
			continue
		}
		if ch == '`' || (ch == '$' && next == '(') {
			return false, nil, "Subshell execution ($(...) or backticks) is forbidden."
		}
		if ch == '|' || ch == ';' || ch == '>' || ch == '<' || ch == '(' || ch == ')' {
			return false, nil, fmt.Sprintf(`Shell metacharacter "%c" is not allowed; chain allowed commands with && only.`, ch)
		}
		if ch == '&' {
			if next == '&' {
				seg := strings.TrimSpace(current.String())
				if seg == "" {
					return false, nil, "Empty command segment around && operator."
				}
				segments = append(segments, seg)
				current.Reset()
				i++
				continue
			}
			return false, nil, "Background & operator is not allowed; use && to chain steps."
		}
		current.WriteByte(ch)
	}

	if escaped {
		return false, nil, "Trailing escape character in command."
	}
	if quote != 0 {
		return false, nil, fmt.Sprintf("Unclosed %c quote in command.", quote)
	}

	tail := strings.TrimSpace(current.String())
	if tail == "" && len(segments) > 0 {
		return false, nil, "Trailing && with no following command."
	}
	if tail != "" {
		segments = append(segments, tail)
	}
	return true, segments, ""
}

func tokenizeCommandSegment(segment string) (ok bool, tokens []string, errMsg string) {
	var current strings.Builder
	hasToken := false
	var quote byte
	escaped := false

	for i := 0; i < len(segment); i++ {
		ch := segment[i]

		if escaped {
			current.WriteByte(ch)
			escaped = false
			hasToken = true
			continue
		}
		if ch == '\\' && quote != '\'' {
			escaped = true
			hasToken = true
			continue
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
			} else {
				current.WriteByte(ch)
			}
			hasToken = true
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			hasToken = true
			continue
		}
		if unicode.IsSpace(rune(ch)) {
			if hasToken {
				tokens = append(tokens, current.String())
				current.Reset()
				hasToken = false
			}
			continue
		}
		current.WriteByte(ch)
		hasToken = true
	}

	if hasToken {
		tokens = append(tokens, current.String())
	}
	if len(tokens) == 0 {
		return false, nil, "Empty command segment."
	}
	return true, tokens, ""
}

func ParseDeploymentCommandChain(rawCommand string) (valid bool, steps []ParsedCommandStep, errMsg string) {
	trimmed := strings.TrimSpace(rawCommand)
	if trimmed == "" {
		return true, []ParsedCommandStep{}, ""
	}

	ok, segments, splitErr := splitAndAndSegments(trimmed)
	if !ok {
		return false, nil, splitErr
	}

	steps = make([]ParsedCommandStep, 0, len(segments))
	for _, seg := range segments {
		tokOk, tokens, tokErr := tokenizeCommandSegment(seg)
		if !tokOk || len(tokens) == 0 {
			if tokErr == "" {
				tokErr = "Invalid command segment."
			}
			return false, nil, tokErr
		}

		binary := tokens[0]
		args := tokens[1:]
		isWorkspaceRel := workspaceRelBinRe.MatchString(binary) && !strings.Contains(binary, "..")
		if !isWorkspaceRel && !allowedDeployBinaries[binary] {
			return false, nil, fmt.Sprintf(`Executable "%s" is not in the deployment allowlist.`, binary)
		}

		if binary == "rm" {
			var pathArgs []string
			for _, a := range args {
				if !strings.HasPrefix(a, "-") {
					pathArgs = append(pathArgs, a)
				}
			}
			if len(pathArgs) == 0 {
				return false, nil, "rm command requires explicit relative workspace paths."
			}
			for _, target := range pathArgs {
				hasParentSeg := false
				for _, s := range strings.Split(target, "/") {
					if s == ".." {
						hasParentSeg = true
						break
					}
				}
				if target == "" || target == "." || target == ".." ||
					strings.HasPrefix(target, "/") || strings.HasPrefix(target, "~") || hasParentSeg {
					return false, nil, fmt.Sprintf(`Unsafe rm target "%s": only relative subdirectories/files inside workspace are allowed.`, target)
				}
			}
		}

		if binary == "chmod" {
			for _, arg := range args {
				if arg == "/" || IsPathInsideForbiddenDir(arg) {
					return false, nil, fmt.Sprintf(`Unsafe chmod target "%s".`, arg)
				}
			}
		}

		steps = append(steps, ParsedCommandStep{
			Binary:  binary,
			Args:    args,
			Display: seg,
		})
	}

	return true, steps, ""
}

func ValidateDeploymentEnvVars(input []models.DeploymentEnvVar) (valid bool, normalized []models.DeploymentEnvVar, errMsg string) {
	if len(input) == 0 {
		return true, []models.DeploymentEnvVar{}, ""
	}

	order := make([]string, 0, len(input))
	seen := make(map[string]models.DeploymentEnvVar, len(input))
	for _, item := range input {
		rawKey := strings.TrimSpace(item.Key)
		if !envKeyValidRe.MatchString(rawKey) {
			return false, nil, fmt.Sprintf(`Invalid env key "%s". Keys must match /^[A-Z_][A-Z0-9_]*$/ (uppercase letters, digits, underscores).`, rawKey)
		}
		cleanVal := strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(item.Value)
		if len(cleanVal) > 8192 {
			cleanVal = cleanVal[:8192]
		}
		if _, exists := seen[rawKey]; !exists {
			order = append(order, rawKey)
		}
		seen[rawKey] = models.DeploymentEnvVar{
			Key:    rawKey,
			Value:  cleanVal,
			Masked: item.Masked,
		}
	}

	out := make([]models.DeploymentEnvVar, 0, len(order))
	for _, k := range order {
		out = append(out, seen[k])
	}
	return true, out, ""
}

func SerializeDotEnvFile(envVars []models.DeploymentEnvVar) string {
	if len(envVars) == 0 {
		return ""
	}
	lines := []string{"# Managed by NEXUS Git Deployment"}
	for _, ev := range envVars {
		cleanVal := strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(ev.Value)
		if cleanVal == "" || dotEnvNeedsQuoteRe.MatchString(cleanVal) {
			escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(cleanVal)
			lines = append(lines, fmt.Sprintf(`%s="%s"`, ev.Key, escaped))
		} else {
			lines = append(lines, fmt.Sprintf("%s=%s", ev.Key, cleanVal))
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

func ParseGitLogCommitsOutput(stdout string) []models.DeploymentCommit {
	if strings.TrimSpace(stdout) == "" {
		return []models.DeploymentCommit{}
	}
	commits := make([]models.DeploymentCommit, 0)
	for _, line := range strings.Split(stdout, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		parts := strings.Split(trimmed, "\x1f")
		if len(parts) < 5 {
			continue
		}
		commits = append(commits, models.DeploymentCommit{
			Hash:         strings.TrimSpace(parts[0]),
			ShortHash:    strings.TrimSpace(parts[1]),
			Message:      strings.TrimSpace(parts[2]),
			Author:       strings.TrimSpace(parts[3]),
			RelativeDate: strings.TrimSpace(parts[4]),
		})
	}
	return commits
}

func SyncDeploymentDotEnvOnOs(targetPath string, envVars []models.DeploymentEnvVar) (ok bool, envPath, errMsg string) {
	envPath = path.Join(targetPath, ".env")
	if err := os.MkdirAll(targetPath, 0o755); err != nil {
		return false, envPath, err.Error()
	}
	content := SerializeDotEnvFile(envVars)
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		return false, envPath, err.Error()
	}
	_ = os.Chmod(envPath, 0o600)
	return true, envPath, ""
}

func ReadGitHeadInfoOnOs(targetPath string) (ok bool, commitHash, fullHash, commitMessage string) {
	shortRes := RunSafeCommand("git", []string{"rev-parse", "--short", "HEAD"}, &ExecOptions{Cwd: targetPath, Timeout: 10 * time.Second})
	fullRes := RunSafeCommand("git", []string{"rev-parse", "HEAD"}, &ExecOptions{Cwd: targetPath, Timeout: 10 * time.Second})
	msgRes := RunSafeCommand("git", []string{"log", "-1", "--pretty=%s"}, &ExecOptions{Cwd: targetPath, Timeout: 10 * time.Second})

	hash := strings.TrimSpace(shortRes.Stdout)
	return shortRes.Success && hash != "", hash, strings.TrimSpace(fullRes.Stdout), strings.TrimSpace(msgRes.Stdout)
}

func ReadGitCommitsOnOs(targetPath string, limit int) (ok bool, commits []models.DeploymentCommit, errMsg string) {
	if _, err := os.Stat(path.Join(targetPath, ".git")); err != nil {
		return false, []models.DeploymentCommit{}, "Git repository has not been cloned into target directory yet."
	}
	safeLimit := limit
	if safeLimit < 1 {
		safeLimit = 1
	} else if safeLimit > 30 {
		safeLimit = 30
	}
	res := RunSafeCommand(
		"git",
		[]string{"log", "-n", strconv.Itoa(safeLimit), "--pretty=format:%H%x1f%h%x1f%s%x1f%an%x1f%cr"},
		&ExecOptions{Cwd: targetPath, Timeout: 10 * time.Second},
	)
	if !res.Success {
		errText := res.Stderr
		if errText == "" {
			errText = fmt.Sprintf("git log failed with exit code %d", res.Code)
		}
		return false, []models.DeploymentCommit{}, errText
	}
	return true, ParseGitLogCommitsOutput(res.Stdout), ""
}

func BuildPipelineCommandExtraEnv(envVars []models.DeploymentEnvVar) map[string]string {
	extra := make(map[string]string, len(envVars))
	for _, ev := range envVars {
		if blockedProtectedEnvKeys[ev.Key] {
			continue
		}
		extra[ev.Key] = ev.Value
	}
	return extra
}

func runLocalWorkspaceBinary(localBin, resolvedCwd string, args []string, extraEnv map[string]string, timeout time.Duration) (success bool, code int, stdout, stderr string) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, localBin, args...)
	cmd.Dir = resolvedCwd
	cmd.Env = BuildSanitizedEnv(extraEnv)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	err := cmd.Run()
	code = 0
	success = err == nil
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else if ctx.Err() == context.DeadlineExceeded {
			code = 124
			if errBuf.Len() == 0 {
				errBuf.WriteString("Command timed out")
			}
		} else {
			code = 1
			if errBuf.Len() == 0 {
				errBuf.WriteString(err.Error())
			}
		}
	}
	return success, code, strings.TrimSpace(outBuf.String()), strings.TrimSpace(errBuf.String())
}

func RunParsedCommandChainOnOs(
	steps []ParsedCommandStep,
	cwd string,
	envVars []models.DeploymentEnvVar,
	onLine func(string),
	timeout time.Duration,
) (ok bool, errMsg string) {
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	extraEnv := BuildPipelineCommandExtraEnv(envVars)
	resolvedCwd := path.Clean(cwd)

	for _, step := range steps {
		ts := time.Now().UTC().Format("15:04:05")
		if onLine != nil {
			onLine(fmt.Sprintf("[%s] $ %s", ts, step.Display))
		}

		var success bool
		var code int
		var stdout, stderr string

		if strings.HasPrefix(step.Binary, "./") {
			localBin := path.Clean(path.Join(resolvedCwd, step.Binary))
			_, statErr := os.Stat(localBin)
			if !strings.HasPrefix(localBin, resolvedCwd+"/") || statErr != nil {
				msg := fmt.Sprintf(`Workspace executable "%s" not found inside %s.`, step.Binary, resolvedCwd)
				if onLine != nil {
					onLine(fmt.Sprintf("[%s] ERROR: %s", ts, msg))
				}
				return false, msg
			}
			success, code, stdout, stderr = runLocalWorkspaceBinary(localBin, resolvedCwd, step.Args, extraEnv, timeout)
		} else {
			res := RunSafeCommand(step.Binary, step.Args, &ExecOptions{
				Cwd:     resolvedCwd,
				Env:     extraEnv,
				Timeout: timeout,
			})
			success = res.Success
			code = res.Code
			stdout = res.Stdout
			stderr = res.Stderr
		}

		if stdout != "" && onLine != nil {
			for _, line := range strings.Split(stdout, "\n") {
				if strings.TrimSpace(line) != "" {
					onLine("  " + line)
				}
			}
		}
		if stderr != "" && onLine != nil {
			for _, line := range strings.Split(stderr, "\n") {
				if strings.TrimSpace(line) != "" {
					onLine("  [stderr] " + line)
				}
			}
		}

		if !success {
			firstErrLine := ""
			if stderr != "" {
				firstErrLine = ": " + strings.SplitN(stderr, "\n", 2)[0]
			}
			errText := fmt.Sprintf(`Command "%s" exited with code %d%s`, step.Display, code, firstErrLine)
			if onLine != nil {
				onLine(fmt.Sprintf("[%s] FAILED: %s", time.Now().UTC().Format("15:04:05"), errText))
			}
			return false, errText
		}
	}

	return true, ""
}
