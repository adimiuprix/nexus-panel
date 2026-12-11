package services

import (
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"nodus-panel-go/internal/db"
	"nodus-panel-go/internal/linux"
	"nodus-panel-go/internal/models"

	"github.com/creack/pty"
)

const (
	maxSessionsPerUser = 8
	maxReplayBytes     = 64 * 1024
	idleSessionTTL     = 30 * time.Minute
)

var allowedShellCandidates = []string{"/bin/bash", "/usr/bin/bash", "/bin/sh", "/usr/bin/sh"}

type internalPtySession struct {
	mu             sync.Mutex
	id             string
	ownerUserID    int64
	title          string
	shell          string
	initialCwd     string
	pid            *int
	cols           int
	rows           int
	status         string // "running" | "exited"
	exitCode       *int
	createdAt      time.Time
	lastActivityAt time.Time
	cmd            *exec.Cmd
	ptmx           *os.File
	replay         []byte
	subs           map[uint64]chan models.TerminalSessionStreamEvent
	nextSubID      uint64
}

type TerminalService struct {
	BaseService
	mu       sync.Mutex
	sessions map[string]*internalPtySession
	stopCh   chan struct{}
}

func NewTerminalService(store *db.Store) *TerminalService {
	t := &TerminalService{
		BaseService: BaseService{Store: store},
		sessions:    make(map[string]*internalPtySession),
		stopCh:      make(chan struct{}),
	}
	go t.reaperLoop()
	return t
}

func (t *TerminalService) reaperLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-t.stopCh:
			return
		case <-ticker.C:
			t.reapIdleSessions()
		}
	}
}

func clampCols(cols int) int {
	if cols <= 0 {
		return 120
	}
	if cols < 20 {
		return 20
	}
	if cols > 300 {
		return 300
	}
	return cols
}

func clampRows(rows int) int {
	if rows <= 0 {
		return 32
	}
	if rows < 8 {
		return 8
	}
	if rows > 120 {
		return 120
	}
	return rows
}

func currentHostUsername() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	if envU := strings.TrimSpace(os.Getenv("USER")); envU != "" {
		return envU
	}
	return "root"
}

func (t *TerminalService) resolveDefaultShell() string {
	for _, candidate := range allowedShellCandidates {
		info, err := os.Stat(candidate)
		if err != nil || info.IsDir() || (info.Mode()&0o111) == 0 {
			continue
		}
		if real, err := os.Readlink(candidate); err == nil {
			_ = real
		}
		return candidate
	}
	return "/bin/sh"
}

func (t *TerminalService) GetDefaultCwd() string {
	home, _ := os.UserHomeDir()
	cwd, _ := os.Getwd()
	for _, dir := range []string{"/www", "/root", home, cwd} {
		if dir == "" {
			continue
		}
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return dir
		}
	}
	return "/"
}

func (t *TerminalService) resolveSafeCwd(requested string) (cwd, errMsg string) {
	trimmed := strings.TrimSpace(requested)
	if trimmed == "" {
		return t.GetDefaultCwd(), ""
	}
	if !strings.HasPrefix(trimmed, "/") {
		return "", "Working directory must be an absolute Linux path."
	}
	resolved := path.Clean(trimmed)
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Sprintf("Directory does not exist on host: %s", resolved)
	}
	if !info.IsDir() {
		return "", fmt.Sprintf("Path is not a directory: %s", resolved)
	}
	return resolved, ""
}

func readLiveProcessCwdLocked(s *internalPtySession) string {
	if s.status != "running" || s.pid == nil || *s.pid <= 0 {
		return s.initialCwd
	}
	if link, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", *s.pid)); err == nil && link != "" {
		return link
	}
	return s.initialCwd
}

func (s *internalPtySession) toSummary() models.TerminalSessionSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	var pidCopy *int
	if s.pid != nil {
		v := *s.pid
		pidCopy = &v
	}
	var codeCopy *int
	if s.exitCode != nil {
		v := *s.exitCode
		codeCopy = &v
	}
	return models.TerminalSessionSummary{
		ID:             s.id,
		Title:          s.title,
		Shell:          s.shell,
		PID:            pidCopy,
		Cwd:            readLiveProcessCwdLocked(s),
		Cols:           s.cols,
		Rows:           s.rows,
		Status:         s.status,
		ExitCode:       codeCopy,
		CreatedAt:      s.createdAt.UTC().Format(time.RFC3339Nano),
		LastActivityAt: s.lastActivityAt.UTC().Format(time.RFC3339Nano),
	}
}

func (s *internalPtySession) appendReplayLocked(chunk []byte) {
	s.replay = append(s.replay, chunk...)
	if len(s.replay) > maxReplayBytes {
		s.replay = append([]byte(nil), s.replay[len(s.replay)-maxReplayBytes:]...)
	}
}

func (s *internalPtySession) emitEvent(evt models.TerminalSessionStreamEvent) {
	s.mu.Lock()
	chans := make([]chan models.TerminalSessionStreamEvent, 0, len(s.subs))
	for _, ch := range s.subs {
		chans = append(chans, ch)
	}
	s.mu.Unlock()

	for _, ch := range chans {
		select {
		case ch <- evt:
		default:
		}
	}
}

func terminateSessionInternal(s *internalPtySession) {
	s.mu.Lock()
	ptmx := s.ptmx
	cmd := s.cmd
	status := s.status
	s.mu.Unlock()

	if ptmx != nil {
		_ = ptmx.Close()
	}
	if status == "running" && cmd != nil && cmd.Process != nil {
		pid := cmd.Process.Pid
		if pid > 0 {
			_ = syscall.Kill(-pid, syscall.SIGTERM)
		}
		_ = cmd.Process.Signal(syscall.SIGTERM)
	}
}

func (t *TerminalService) reapIdleSessions() {
	now := time.Now()
	var expired []*internalPtySession

	t.mu.Lock()
	for id, s := range t.sessions {
		s.mu.Lock()
		idle := now.Sub(s.lastActivityAt) > idleSessionTTL
		s.mu.Unlock()
		if idle {
			expired = append(expired, s)
			delete(t.sessions, id)
		}
	}
	t.mu.Unlock()

	for _, s := range expired {
		terminateSessionInternal(s)
	}
}

func (t *TerminalService) ListSessions(actor *models.UserAccount) map[string]any {
	t.mu.Lock()
	var owned []*internalPtySession
	for _, s := range t.sessions {
		if s.ownerUserID == actor.ID {
			owned = append(owned, s)
		}
	}
	t.mu.Unlock()

	summaries := make([]models.TerminalSessionSummary, 0, len(owned))
	for _, s := range owned {
		summaries = append(summaries, s.toSummary())
	}
	sort.Slice(summaries, func(i, j int) bool {
		return summaries[i].CreatedAt < summaries[j].CreatedAt
	})

	return map[string]any{
		"sessions":   summaries,
		"defaultCwd": t.GetDefaultCwd(),
		"hostUser":   currentHostUsername(),
	}
}

func (t *TerminalService) CreateSession(
	actor *models.UserAccount,
	cwd, title string,
	cols, rows int,
	ipAddress string,
) (summary *models.TerminalSessionSummary, errMsg string) {
	t.mu.Lock()
	runningCount := 0
	existingCount := 0
	for _, s := range t.sessions {
		if s.ownerUserID == actor.ID {
			existingCount++
			s.mu.Lock()
			if s.status == "running" {
				runningCount++
			}
			s.mu.Unlock()
		}
	}
	t.mu.Unlock()

	if runningCount >= maxSessionsPerUser {
		return nil, fmt.Sprintf("Maximum %d concurrent terminal sessions reached. Close an existing tab first.", maxSessionsPerUser)
	}

	resolvedCwd, cwdErr := t.resolveSafeCwd(cwd)
	if cwdErr != "" || resolvedCwd == "" {
		if cwdErr == "" {
			cwdErr = "Invalid working directory."
		}
		return nil, cwdErr
	}

	shellPath := t.resolveDefaultShell()
	cleanCols := clampCols(cols)
	cleanRows := clampRows(rows)
	randHex, err := db.RandomHex(6)
	if err != nil {
		return nil, "Failed to generate terminal session ID."
	}
	sessionID := "pty_" + randHex

	cleanTitle := strings.TrimSpace(title)
	if len(cleanTitle) > 40 {
		cleanTitle = cleanTitle[:40]
	}
	if cleanTitle == "" {
		cleanTitle = fmt.Sprintf("Session #%d", existingCount+1)
	}

	hostUser := currentHostUsername()
	cmd := exec.Command(shellPath, "-i")
	cmd.Dir = resolvedCwd
	cmd.Env = linux.BuildSanitizedEnv(map[string]string{
		"TERM":      "xterm-256color",
		"COLORTERM": "truecolor",
		"SHELL":     shellPath,
		"USER":      hostUser,
		"LOGNAME":   hostUser,
		"PS1":       `\[\e[1;38;5;208m\]\u@\h\[\e[0m\]:\[\e[1;34m\]\w\[\e[0m\]\$ `,
	})

	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{
		Cols: uint16(cleanCols),
		Rows: uint16(cleanRows),
	})
	if err != nil {
		return nil, "Failed to allocate Linux PTY: " + err.Error()
	}

	now := time.Now()
	var pidPtr *int
	if cmd.Process != nil && cmd.Process.Pid > 0 {
		p := cmd.Process.Pid
		pidPtr = &p
	}

	session := &internalPtySession{
		id:             sessionID,
		ownerUserID:    actor.ID,
		title:          cleanTitle,
		shell:          shellPath,
		initialCwd:     resolvedCwd,
		pid:            pidPtr,
		cols:           cleanCols,
		rows:           cleanRows,
		status:         "running",
		createdAt:      now,
		lastActivityAt: now,
		cmd:            cmd,
		ptmx:           ptmx,
		subs:           make(map[uint64]chan models.TerminalSessionStreamEvent),
	}

	t.mu.Lock()
	t.sessions[sessionID] = session
	t.mu.Unlock()

	// Pump PTY stdout/stderr to subscribers & replay ring buffer, then wait for exit.
	go t.pumpSessionIO(session)

	host := linux.BuildLiveVpsHost()
	t.AppendAudit(
		actor,
		"TERMINAL_SESSION_START",
		host.Hostname,
		fmt.Sprintf("Opened live Linux PTY session %s (%s in %s)", cleanTitle, shellPath, resolvedCwd),
		"info",
		ipAddress,
	)

	s := session.toSummary()
	return &s, ""
}

func (t *TerminalService) pumpSessionIO(s *internalPtySession) {
	buf := make([]byte, 8192)
	for {
		n, err := s.ptmx.Read(buf)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			s.mu.Lock()
			s.lastActivityAt = time.Now()
			s.appendReplayLocked(chunk)
			s.mu.Unlock()

			s.emitEvent(models.TerminalSessionStreamEvent{
				Type:       "output",
				DataBase64: base64.StdEncoding.EncodeToString(chunk),
			})
		}
		if err != nil {
			if err != io.EOF {
				// Expected when ptmx closes or process exits on Linux.
			}
			break
		}
	}

	waitErr := s.cmd.Wait()
	code := 0
	if waitErr != nil {
		if exitErr, ok := waitErr.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			code = 1
		}
	}

	_ = s.ptmx.Close()

	s.mu.Lock()
	if s.status == "running" {
		s.status = "exited"
		s.exitCode = &code
	}
	s.mu.Unlock()

	codeCopy := code
	s.emitEvent(models.TerminalSessionStreamEvent{
		Type:   "exit",
		Code:   &codeCopy,
		Status: "exited",
	})
}

func (t *TerminalService) getOwnedSession(actorID int64, sessionID string) *internalPtySession {
	t.mu.Lock()
	s := t.sessions[sessionID]
	t.mu.Unlock()
	if s == nil || s.ownerUserID != actorID {
		return nil
	}
	return s
}

func (t *TerminalService) SubscribeSessionStream(
	actorID int64,
	sessionID string,
) (events <-chan models.TerminalSessionStreamEvent, replayBase64 string, summary *models.TerminalSessionSummary, unsubscribe func(), errMsg string) {
	s := t.getOwnedSession(actorID, sessionID)
	if s == nil {
		return nil, "", nil, nil, "Terminal session not found."
	}

	ch := make(chan models.TerminalSessionStreamEvent, 256)

	s.mu.Lock()
	s.nextSubID++
	subID := s.nextSubID
	s.subs[subID] = ch
	replayCopy := make([]byte, len(s.replay))
	copy(replayCopy, s.replay)
	s.mu.Unlock()

	sum := s.toSummary()
	unsub := func() {
		s.mu.Lock()
		delete(s.subs, subID)
		s.mu.Unlock()
	}

	return ch, base64.StdEncoding.EncodeToString(replayCopy), &sum, unsub, ""
}

func (t *TerminalService) WriteSessionInput(actorID int64, sessionID, data string) (ok bool, errMsg string) {
	s := t.getOwnedSession(actorID, sessionID)
	if s == nil {
		return false, "Terminal session not found."
	}
	if len(data) == 0 {
		return true, ""
	}
	if len(data) > 64*1024 {
		return false, "Input chunk exceeds 64 KB limit."
	}

	s.mu.Lock()
	if s.status != "running" || s.ptmx == nil {
		s.mu.Unlock()
		return false, "Terminal session has already exited."
	}
	s.lastActivityAt = time.Now()
	ptmx := s.ptmx
	s.mu.Unlock()

	if _, err := ptmx.Write([]byte(data)); err != nil {
		return false, "Failed to write to Linux PTY."
	}
	return true, ""
}

func (t *TerminalService) ResizeSession(actorID int64, sessionID string, cols, rows int) (ok bool, errMsg string) {
	s := t.getOwnedSession(actorID, sessionID)
	if s == nil {
		return false, "Terminal session not found."
	}

	nextCols := clampCols(cols)
	nextRows := clampRows(rows)

	s.mu.Lock()
	s.cols = nextCols
	s.rows = nextRows
	s.lastActivityAt = time.Now()
	running := s.status == "running" && s.ptmx != nil
	ptmx := s.ptmx
	s.mu.Unlock()

	if running {
		_ = pty.Setsize(ptmx, &pty.Winsize{
			Cols: uint16(nextCols),
			Rows: uint16(nextRows),
		})
	}
	return true, ""
}

func (t *TerminalService) SendSessionSignal(actorID int64, sessionID, sigName string) (ok bool, errMsg string) {
	s := t.getOwnedSession(actorID, sessionID)
	if s == nil {
		return false, "Terminal session not found."
	}

	cleanSig := strings.ToUpper(strings.TrimSpace(sigName))
	var sig syscall.Signal
	switch cleanSig {
	case "SIGINT":
		sig = syscall.SIGINT
	case "SIGTERM":
		sig = syscall.SIGTERM
	case "SIGHUP":
		sig = syscall.SIGHUP
	default:
		return false, "Unsupported signal."
	}

	s.mu.Lock()
	if s.status != "running" || s.cmd == nil || s.cmd.Process == nil {
		s.mu.Unlock()
		return false, "Terminal session has exited."
	}
	s.lastActivityAt = time.Now()
	proc := s.cmd.Process
	s.mu.Unlock()

	if err := syscall.Kill(-proc.Pid, sig); err != nil {
		_ = proc.Signal(sig)
	}
	return true, ""
}

func (t *TerminalService) CloseSession(actor *models.UserAccount, sessionID, ipAddress string) (ok bool, errMsg string) {
	t.mu.Lock()
	s := t.sessions[sessionID]
	if s == nil || s.ownerUserID != actor.ID {
		t.mu.Unlock()
		return false, "Terminal session not found."
	}
	delete(t.sessions, sessionID)
	t.mu.Unlock()

	terminateSessionInternal(s)

	host := linux.BuildLiveVpsHost()
	t.AppendAudit(
		actor,
		"TERMINAL_SESSION_CLOSE",
		host.Hostname,
		fmt.Sprintf("Closed Linux PTY session %s (%s)", s.title, s.shell),
		"info",
		ipAddress,
	)
	return true, ""
}

func (t *TerminalService) CloseAllSessions() {
	select {
	case <-t.stopCh:
	default:
		close(t.stopCh)
	}

	t.mu.Lock()
	all := make([]*internalPtySession, 0, len(t.sessions))
	for _, s := range t.sessions {
		all = append(all, s)
	}
	t.sessions = make(map[string]*internalPtySession)
	t.mu.Unlock()

	for _, s := range all {
		terminateSessionInternal(s)
	}
}

func (t *TerminalService) ExecTerminalCommand(actor *models.UserAccount, command, ipAddress string) (output string, exitCode int, errMsg string) {
	cmdStr := strings.TrimSpace(command)
	if cmdStr == "" {
		return "", 1, "Empty command."
	}

	shellPath := t.resolveDefaultShell()
	cwd := t.GetDefaultCwd()
	res := linux.RunSafeCommand(shellPath, []string{"-c", cmdStr}, &linux.ExecOptions{
		Cwd:     cwd,
		Timeout: 15 * time.Second,
	})

	var parts []string
	if res.Stdout != "" {
		parts = append(parts, res.Stdout)
	}
	if res.Stderr != "" {
		parts = append(parts, res.Stderr)
	}
	combined := strings.TrimSpace(strings.Join(parts, "\n"))
	if combined == "" && !res.Success {
		combined = fmt.Sprintf("Command exited with code %d", res.Code)
	}

	host := linux.BuildLiveVpsHost()
	t.AppendAudit(actor, "TERMINAL_EXEC", host.Hostname, "Executed Linux command: "+cmdStr, "info", ipAddress)
	return combined, res.Code, ""
}
