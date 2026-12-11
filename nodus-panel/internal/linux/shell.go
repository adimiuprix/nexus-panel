package linux

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var validBinaryRe = regexp.MustCompile(`^[a-zA-Z0-9._+-]+$`)

type SafeExecResult struct {
	Available  bool
	Executed   bool
	Success    bool
	Code       int
	Stdout     string
	Stderr     string
	BinaryPath string
}

type ExecOptions struct {
	Cwd     string
	Input   string
	Timeout time.Duration
	Env     map[string]string
}

func BuildSanitizedEnv(extra map[string]string) []string {
	safePath := os.Getenv("PATH")
	if safePath == "" {
		safePath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	} else if !strings.Contains(safePath, "/usr/sbin") {
		safePath += ":/usr/sbin:/sbin"
	}

	home := os.Getenv("HOME")
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil && h != "" {
			home = h
		} else {
			home = "/root"
		}
	}
	lang := os.Getenv("LANG")
	if lang == "" {
		lang = "C.UTF-8"
	}

	merged := map[string]string{
		"PATH":            safePath,
		"HOME":            home,
		"LANG":            lang,
		"LC_ALL":          "C.UTF-8",
		"DEBIAN_FRONTEND": "noninteractive",
	}
	for k, v := range extra {
		merged[k] = v
	}

	env := make([]string, 0, len(merged))
	for k, v := range merged {
		env = append(env, k+"="+v)
	}
	return env
}

func FindBinary(binary string) string {
	if !validBinaryRe.MatchString(binary) {
		return ""
	}
	if p, err := exec.LookPath(binary); err == nil && p != "" {
		return p
	}
	for _, dir := range []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		candidate := filepath.Join(dir, binary)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() && (info.Mode()&0o111) != 0 {
			return candidate
		}
	}
	return ""
}

func IsSystemdAvailable() bool {
	_, err := os.Stat("/run/systemd/system")
	return err == nil
}

func SystemUserExists(username string) bool {
	data, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return username == "root"
	}
	prefix := username + ":"
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

// RunSafeCommand executes an explicit binary + args (never via sh -c) with sanitized environment and timeout.
func RunSafeCommand(binary string, args []string, opts *ExecOptions) SafeExecResult {
	var binPath string
	if strings.HasPrefix(binary, "/") {
		if info, err := os.Stat(binary); err == nil && !info.IsDir() && (info.Mode()&0o111) != 0 {
			binPath = binary
		}
	} else {
		binPath = FindBinary(binary)
	}

	if binPath == "" {
		return SafeExecResult{
			Available: false,
			Executed:  false,
			Success:   false,
			Code:      127,
			Stderr:    fmt.Sprintf(`Executable "%s" is not installed on this host.`, binary),
		}
	}

	timeout := 15 * time.Second
	if opts != nil && opts.Timeout > 0 {
		timeout = opts.Timeout
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, args...)
	if opts != nil {
		if opts.Cwd != "" {
			cmd.Dir = opts.Cwd
		}
		if opts.Input != "" {
			cmd.Stdin = strings.NewReader(opts.Input)
		}
		cmd.Env = BuildSanitizedEnv(opts.Env)
	} else {
		cmd.Env = BuildSanitizedEnv(nil)
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	err := cmd.Run()
	exitCode := 0
	success := err == nil
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else if ctx.Err() == context.DeadlineExceeded {
			exitCode = 124
			if stderrBuf.Len() == 0 {
				stderrBuf.WriteString("Command timed out")
			}
		} else {
			exitCode = 1
			if stderrBuf.Len() == 0 {
				stderrBuf.WriteString(err.Error())
			}
		}
	}

	return SafeExecResult{
		Available:  true,
		Executed:   true,
		Success:    success,
		Code:       exitCode,
		Stdout:     strings.TrimSpace(stdoutBuf.String()),
		Stderr:     strings.TrimSpace(stderrBuf.String()),
		BinaryPath: binPath,
	}
}
