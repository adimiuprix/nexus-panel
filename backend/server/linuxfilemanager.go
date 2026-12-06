package server

// Port of server/linuxFileManager.ts

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"nexus-panel/backend/nexusrules"
	"nexus-panel/backend/types"
)

const TrashDir = "/.trash"
const trashMetaPath = "/.trash/.nexus-trash-meta.json"
const maxEditableBytes = 2 * 1024 * 1024
const maxTreeChildren = 200
const maxSearchResults = 250

var skipWalkDirs = map[string]bool{"/proc": true, "/sys": true, "/dev": true, "/run": true}

var protectedSystemPaths = map[string]bool{
	"/": true, "/bin": true, "/boot": true, "/dev": true, "/etc": true, "/home": true,
	"/lib": true, "/lib32": true, "/lib64": true, "/libx32": true, "/media": true,
	"/mnt": true, "/opt": true, "/proc": true, "/root": true, "/run": true,
	"/sbin": true, "/srv": true, "/sys": true, "/tmp": true, "/usr": true,
	"/var": true, "/app": true, "/app/applet": true, "/app/applet/db": true,
	TrashDir: true,
}

func fileOwner(fi os.FileInfo) string {
	uid, gid := fileOwnerInfo(fi)
	return fmt.Sprintf("%d:%d", uid, gid)
}

func formatFileTimestamp(t time.Time) string {
	return t.UTC().Format("2006-01-02 15:04")
}

func formatOctalPerms(mode os.FileMode) string {
	// Project POSIX-style permission bits.
	perm := mode.Perm()
	return fmt.Sprintf("0%o", perm)
}

func isArchiveName(name string) bool {
	lower := strings.ToLower(name)
	for _, ext := range []string{".zip", ".tar.gz", ".tgz", ".tar", ".gz", ".bz2", ".xz"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func isProtectedPath(targetPath string) bool {
	normalized := nexusrules.NormalizePosixPath(targetPath)
	if protectedSystemPaths[normalized] {
		return true
	}
	if strings.HasPrefix(normalized, "/app/applet/db/") ||
		strings.HasSuffix(normalized, ".sqlite") ||
		strings.HasSuffix(normalized, ".sqlite3") {
		return true
	}
	return false
}

func ValidateLinuxPath(requestedPath string) nexusrules.FilePathResult {
	check := nexusrules.ValidateFilePath("/", requestedPath)
	if !check.Valid {
		return check
	}
	return check
}

func readTrashMeta() map[string]string {
	out := map[string]string{}
	data, err := os.ReadFile(trashMetaPath)
	if err != nil {
		return out
	}
	parsed := map[string]map[string]string{}
	if json.Unmarshal(data, &parsed) == nil {
		for k, v := range parsed {
			if dir, ok := v["originalDir"]; ok {
				out[k] = dir
			}
		}
	}
	return out
}

func writeTrashMeta(meta map[string]string) {
	_ = os.MkdirAll(TrashDir, 0o755)
	full := map[string]map[string]string{}
	for k, v := range meta {
		full[k] = map[string]string{"originalDir": v}
	}
	data, _ := json.MarshalIndent(full, "", "  ")
	_ = os.WriteFile(trashMetaPath, data, 0o644)
}

func statToFileEntry(fullPath, name string, trashMeta map[string]string) *types.FileEntry {
	fi, err := os.Stat(fullPath)
	if err != nil {
		// Try lstat for broken symlinks.
		if lfi, lerr := os.Lstat(fullPath); lerr == nil {
			entry := types.FileEntry{
				Name:        name,
				Path:        fullPath,
				Type:        "file",
				SizeBytes:   0,
				Permissions: formatOctalPerms(lfi.Mode()),
				Owner:       fileOwner(lfi),
				ModifiedAt:  formatFileTimestamp(lfi.ModTime()),
			}
			if d, ok := trashMeta[name]; ok {
				entry.OriginalDir = &d
			}
			return &entry
		}
		return nil
	}
	entryType := "file"
	if fi.IsDir() {
		entryType = "dir"
	} else if isArchiveName(name) {
		entryType = "archive"
	}
	entry := types.FileEntry{
		Name:        name,
		Path:        fullPath,
		Type:        entryType,
		SizeBytes:   fi.Size(),
		Permissions: formatOctalPerms(fi.Mode()),
		Owner:       fileOwner(fi),
		ModifiedAt:  formatFileTimestamp(fi.ModTime()),
	}
	if d, ok := trashMeta[name]; ok {
		entry.OriginalDir = &d
	}
	return &entry
}

func ListLinuxDirectory(dirPath string) []types.FileEntry {
	normalized := nexusrules.NormalizePosixPath(dirPath)
	var trashMeta map[string]string
	if normalized == TrashDir {
		trashMeta = readTrashMeta()
	}
	dirents, err := os.ReadDir(normalized)
	if err != nil {
		return []types.FileEntry{}
	}
	results := []types.FileEntry{}
	for _, dirent := range dirents {
		if normalized == TrashDir && dirent.Name() == ".nexus-trash-meta.json" {
			continue
		}
		fullPath := nexusrules.JoinPosixPath(normalized, dirent.Name())
		if !nexusrules.ValidateFilePath("/", fullPath).Valid {
			continue
		}
		if entry := statToFileEntry(fullPath, dirent.Name(), trashMeta); entry != nil {
			results = append(results, *entry)
		}
	}
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Type == "dir" && results[j].Type != "dir" {
			return true
		}
		if results[i].Type != "dir" && results[j].Type == "dir" {
			return false
		}
		return results[i].Name < results[j].Name
	})
	return results
}

func ListLinuxFiles(requestedDir string) map[string]any {
	check := ValidateLinuxPath(strings.TrimSpace(requestedDir))
	if check.Valid && strings.TrimSpace(requestedDir) == "" {
		check = nexusrules.ValidateFilePath("/", "/var/www")
	}
	if !check.Valid {
		return map[string]any{"error": check.Error}
	}
	dir := check.NormalizedPath
	if dir == "" {
		dir = "/var/www"
	}
	if dir == TrashDir {
		_ = os.MkdirAll(TrashDir, 0o755)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return map[string]any{"error": fmt.Sprintf("Cannot open directory %q.", dir)}
	}
	if !fi.IsDir() {
		return map[string]any{"error": fmt.Sprintf("%q is not a directory.", dir)}
	}
	return map[string]any{"path": dir, "entries": ListLinuxDirectory(dir)}
}

func readSubdirectories(dirPath string) []map[string]string {
	normalized := nexusrules.NormalizePosixPath(dirPath)
	if normalized != "/" && skipWalkDirs[normalized] {
		return []map[string]string{}
	}
	dirents, err := os.ReadDir(normalized)
	if err != nil {
		return []map[string]string{}
	}
	children := []map[string]string{}
	for _, dirent := range dirents {
		if normalized == TrashDir && dirent.Name() == ".nexus-trash-meta.json" {
			continue
		}
		fullPath := nexusrules.JoinPosixPath(normalized, dirent.Name())
		if !nexusrules.ValidateFilePath("/", fullPath).Valid {
			continue
		}
		if skipWalkDirs[fullPath] {
			continue
		}
		isDir := dirent.IsDir()
		if !isDir && dirent.Type()&os.ModeSymlink != 0 {
			if fi, err := os.Stat(fullPath); err == nil {
				isDir = fi.IsDir()
			} else {
				isDir = false
			}
		}
		if isDir {
			children = append(children, map[string]string{"name": dirent.Name(), "path": fullPath})
		}
	}
	sort.SliceStable(children, func(i, j int) bool {
		return children[i]["name"] < children[j]["name"]
	})
	if len(children) > maxTreeChildren {
		children = children[:maxTreeChildren]
	}
	return children
}

func GetLinuxFileTree(focusDir string, extraPaths []string) map[string][]map[string]string {
	if focusDir == "" {
		focusDir = "/var/www"
	}
	tree := map[string][]map[string]string{}
	toPopulate := map[string]bool{"/": true}

	addWithAncestors := func(rawPath string) {
		check := ValidateLinuxPath(rawPath)
		if !check.Valid {
			return
		}
		acc := ""
		for _, part := range strings.Split(check.NormalizedPath, "/") {
			if part == "" {
				continue
			}
			acc += "/" + part
			toPopulate[acc] = true
		}
	}

	addWithAncestors("/var/www")
	addWithAncestors(focusDir)
	for _, extra := range extraPaths {
		addWithAncestors(extra)
	}

	peekChildren := map[string]bool{}
	for dirPath := range toPopulate {
		subs := readSubdirectories(dirPath)
		tree[dirPath] = subs
		for _, sub := range subs {
			peekChildren[sub["path"]] = true
		}
	}
	for childPath := range peekChildren {
		if _, ok := tree[childPath]; !ok {
			tree[childPath] = readSubdirectories(childPath)
		}
	}
	return tree
}

func SearchLinuxFiles(query, scope, dirPath string) []types.FileEntry {
	q := strings.ToLower(strings.TrimSpace(query))
	reqDir := dirPath
	if reqDir == "" {
		reqDir = "/var/www"
	}
	check := ValidateLinuxPath(reqDir)
	if !check.Valid {
		return []types.FileEntry{}
	}
	currentDir := check.NormalizedPath
	if currentDir == "" {
		currentDir = "/var/www"
	}

	if q == "" {
		return ListLinuxDirectory(currentDir)
	}
	if scope == "current" {
		filtered := []types.FileEntry{}
		for _, entry := range ListLinuxDirectory(currentDir) {
			if strings.Contains(strings.ToLower(entry.Name), q) || strings.Contains(strings.ToLower(entry.Path), q) {
				filtered = append(filtered, entry)
			}
		}
		return filtered
	}

	type queueItem struct {
		dir   string
		depth int
	}
	var queue []queueItem
	if currentDir == "/" {
		roots := []string{"/var/www", "/etc/nginx", "/srv", "/home", "/tmp", "/app/applet"}
		for _, r := range roots {
			if _, err := os.Stat(r); err == nil {
				queue = append(queue, queueItem{r, 0})
			}
		}
	} else {
		queue = []queueItem{{currentDir, 0}}
	}

	results := []types.FileEntry{}
	visited := map[string]bool{}
	for len(queue) > 0 && len(results) < maxSearchResults {
		next := queue[0]
		queue = queue[1:]
		if visited[next.dir] || skipWalkDirs[next.dir] {
			continue
		}
		visited[next.dir] = true
		items := ListLinuxDirectory(next.dir)
		for _, item := range items {
			if strings.Contains(strings.ToLower(item.Name), q) || strings.Contains(strings.ToLower(item.Path), q) {
				results = append(results, item)
				if len(results) >= maxSearchResults {
					break
				}
			}
			if item.Type == "dir" && next.depth < 4 && item.Name != "node_modules" && item.Name != ".git" && !skipWalkDirs[item.Path] {
				queue = append(queue, queueItem{item.Path, next.depth + 1})
			}
		}
	}
	return results
}

func ReadLinuxFileContent(requestedPath string) map[string]any {
	check := ValidateLinuxPath(requestedPath)
	if !check.Valid {
		return map[string]any{"error": check.Error}
	}
	targetPath := check.NormalizedPath
	fi, err := os.Stat(targetPath)
	if err != nil {
		return map[string]any{"error": "Unable to read file."}
	}
	if fi.IsDir() {
		return map[string]any{"error": "Cannot open a directory in the file editor."}
	}
	if fi.Size() > maxEditableBytes {
		return map[string]any{"error": fmt.Sprintf("File exceeds the %d MB editor limit. Use Download instead.", maxEditableBytes/(1024*1024))}
	}
	buf, err := os.ReadFile(targetPath)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	probeLen := len(buf)
	if probeLen > 8192 {
		probeLen = 8192
	}
	for i := 0; i < probeLen; i++ {
		if buf[i] == 0 {
			return map[string]any{"error": "Binary files cannot be edited as text. Use Download instead."}
		}
	}
	entry := statToFileEntry(targetPath, path.Base(targetPath), nil)
	if entry == nil {
		return map[string]any{"error": "Unable to stat file."}
	}
	content := string(buf)
	entry.Content = &content
	return map[string]any{"entry": *entry, "content": content}
}

func GetLinuxFileForDownload(requestedPath string) map[string]any {
	check := ValidateLinuxPath(requestedPath)
	if !check.Valid {
		return map[string]any{"error": check.Error}
	}
	fi, err := os.Stat(check.NormalizedPath)
	if err != nil {
		return map[string]any{"error": "File not found."}
	}
	if fi.IsDir() {
		return map[string]any{"error": "Compress the folder into an archive before downloading."}
	}
	return map[string]any{
		"filePath": check.NormalizedPath,
		"fileName": path.Base(check.NormalizedPath),
	}
}

/* --- ZIP builder --- */

func buildZipArchiveBuffer(baseDir string, relNames []string) ([]byte, error) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)

	var walk func(diskPath, zipRel string) error
	walk = func(diskPath, zipRel string) error {
		lfi, err := os.Lstat(diskPath)
		if err != nil {
			return err
		}
		if lfi.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		if lfi.IsDir() {
			name := zipRel + "/"
			if _, err := w.Create(name); err != nil {
				return err
			}
			children, err := os.ReadDir(diskPath)
			if err != nil {
				return err
			}
			for _, child := range children {
				if err := walk(path.Join(diskPath, child.Name()), path.Join(zipRel, child.Name())); err != nil {
					return err
				}
			}
			return nil
		}
		data, err := os.ReadFile(diskPath)
		if err != nil {
			return err
		}
		f, err := w.Create(zipRel)
		if err != nil {
			return err
		}
		_, err = f.Write(data)
		return err
	}

	for _, name := range relNames {
		full := nexusrules.JoinPosixPath(baseDir, name)
		if _, err := os.Stat(full); err == nil {
			if err := walk(full, name); err != nil {
				return nil, err
			}
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func buildTarGzArchive(baseDir, archivePath string, relNames []string) error {
	f, err := os.Create(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gzw := gzip.NewWriter(f)
	defer gzw.Close()
	tw := tar.NewWriter(gzw)
	defer tw.Close()

	var walk func(diskPath, rel string) error
	walk = func(diskPath, rel string) error {
		fi, err := os.Lstat(diskPath)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		hdr, err := tar.FileInfoHeader(fi, "")
		if err != nil {
			return err
		}
		hdr.Name = rel
		if fi.IsDir() {
			hdr.Name = rel + "/"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if fi.IsDir() {
			children, err := os.ReadDir(diskPath)
			if err != nil {
				return err
			}
			for _, child := range children {
				if err := walk(path.Join(diskPath, child.Name()), path.Join(rel, child.Name())); err != nil {
					return err
				}
			}
			return nil
		}
		data, err := os.ReadFile(diskPath)
		if err != nil {
			return err
		}
		_, err = tw.Write(data)
		return err
	}

	for _, name := range relNames {
		full := nexusrules.JoinPosixPath(baseDir, name)
		if _, err := os.Stat(full); err == nil {
			if err := walk(full, "./"+name); err != nil {
				return err
			}
		}
	}
	return nil
}

func assertCleanEntryName(rawName string) (string, bool) {
	clean := strings.TrimSpace(rawName)
	if clean == "" || clean == "." || clean == ".." || strings.Contains(clean, "/") || strings.ContainsRune(clean, 0) {
		return "", false
	}
	return clean, true
}

func ValidateArchiveMemberPaths(memberPaths []string, destDir string) (bool, string) {
	normalizedDest := nexusrules.NormalizePosixPath(destDir)
	for _, rawMember := range memberPaths {
		member := strings.TrimSpace(rawMember)
		if member == "" {
			continue
		}
		if strings.ContainsRune(member, 0) || strings.HasPrefix(member, "/") || containsDotDotSegment(member) {
			return false, fmt.Sprintf("Unsafe archive entry path %q blocked by extraction security check.", member)
		}
		resolved := path.Clean(path.Join(normalizedDest, member))
		if resolved != normalizedDest && !strings.HasPrefix(resolved, normalizedDest+"/") {
			return false, fmt.Sprintf("Archive entry %q escapes destination directory.", member)
		}
	}
	return true, ""
}

func containsDotDotSegment(member string) bool {
	for _, seg := range strings.Split(member, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func moveEntryCrossDeviceSafe(srcPath, destPath string) error {
	if err := os.Rename(srcPath, destPath); err != nil {
		if err := copyPathRecursive(srcPath, destPath); err != nil {
			return err
		}
		return removeAllForce(srcPath)
	}
	return nil
}

func copyPathRecursive(src, dst string) error {
	fi, err := os.Stat(src)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return err
		}
		children, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, child := range children {
			if err := copyPathRecursive(path.Join(src, child.Name()), path.Join(dst, child.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o644)
}

func removeAllForce(p string) error {
	return os.RemoveAll(p)
}

/* --- Mutation --- */

type LinuxMutationAudit struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
	Details  string `json:"details"`
	Severity string `json:"severity"`
}

type FileMutationRequest struct {
	Action      string  `json:"action"`
	DirPath     *string `json:"dirPath"`
	Name        *string `json:"name"`
	Names       []string `json:"names"`
	NewName     *string `json:"newName"`
	TargetDir   *string `json:"targetDir"`
	Type        *string `json:"type"`
	Content     *string `json:"content"`
	Permissions *string `json:"permissions"`
	Files       []struct {
		Name         string  `json:"name"`
		SizeBytes    *int64  `json:"sizeBytes"`
		Content      *string `json:"content"`
		ContentBase64 *string `json:"contentBase64"`
	} `json:"files"`
	Format      *string `json:"format"`
	ArchiveName *string `json:"archiveName"`
	Permanent   bool    `json:"permanent"`
}

type MutateResult struct {
	Entries []types.FileEntry
	Audits  []LinuxMutationAudit
	Error   string
}

func MutateLinuxFiles(payload FileMutationRequest) MutateResult {
	dir := "/var/www"
	if payload.DirPath != nil && strings.TrimSpace(*payload.DirPath) != "" {
		dir = strings.TrimSpace(*payload.DirPath)
	}
	check := ValidateLinuxPath(dir)
	if !check.Valid {
		return MutateResult{Error: check.Error}
	}
	baseDir := check.NormalizedPath
	audits := []LinuxMutationAudit{}

	switch payload.Action {
	case "create":
		name := ""
		if payload.Name != nil {
			name = *payload.Name
		}
		cleanName, ok := assertCleanEntryName(name)
		if !ok {
			return MutateResult{Error: "Invalid file or directory name."}
		}
		fullPath := nexusrules.JoinPosixPath(baseDir, cleanName)
		if isProtectedPath(fullPath) {
			return MutateResult{Error: fmt.Sprintf("Path %q is protected.", fullPath)}
		}
		if _, err := os.Stat(fullPath); err == nil {
			return MutateResult{Error: fmt.Sprintf("%q already exists in this directory.", cleanName)}
		}
		entryType := "file"
		if payload.Type != nil {
			entryType = *payload.Type
		}
		if entryType == "dir" {
			if err := os.Mkdir(fullPath, 0o755); err != nil {
				return MutateResult{Error: err.Error()}
			}
			audits = append(audits, LinuxMutationAudit{"FILE_CREATE", fullPath, "Created directory (0755)", "info"})
		} else {
			content := ""
			if payload.Content != nil {
				content = *payload.Content
			}
			if err := os.WriteFile(fullPath, []byte(content), 0o644); err != nil {
				return MutateResult{Error: err.Error()}
			}
			audits = append(audits, LinuxMutationAudit{"FILE_CREATE", fullPath, "Created file (0644)", "info"})
		}
		return MutateResult{Entries: ListLinuxDirectory(baseDir), Audits: audits}

	case "upload":
		if len(payload.Files) == 0 {
			return MutateResult{Error: "Select at least one file to upload."}
		}
		for _, rawFile := range payload.Files {
			cleanName, ok := assertCleanEntryName(rawFile.Name)
			if !ok {
				return MutateResult{Error: fmt.Sprintf("Invalid uploaded filename %q.", rawFile.Name)}
			}
			fullPath := nexusrules.JoinPosixPath(baseDir, cleanName)
			if isProtectedPath(fullPath) {
				return MutateResult{Error: fmt.Sprintf("Path %q is protected.", fullPath)}
			}
			var data []byte
			if rawFile.ContentBase64 != nil && *rawFile.ContentBase64 != "" {
				decoded, err := base64Decode(*rawFile.ContentBase64)
				if err != nil {
					return MutateResult{Error: "Invalid base64 payload."}
				}
				data = decoded
			} else {
				content := ""
				if rawFile.Content != nil {
					content = *rawFile.Content
				}
				data = []byte(content)
			}
			if err := os.WriteFile(fullPath, data, 0o644); err != nil {
				return MutateResult{Error: err.Error()}
			}
			audits = append(audits, LinuxMutationAudit{"FILE_UPLOAD", fullPath, fmt.Sprintf("Uploaded %s (%d bytes)", cleanName, len(data)), "info"})
		}
		return MutateResult{Entries: ListLinuxDirectory(baseDir), Audits: audits}

	case "save":
		name := ""
		if payload.Name != nil {
			name = *payload.Name
		}
		cleanName, ok := assertCleanEntryName(name)
		if !ok {
			return MutateResult{Error: "Invalid file name."}
		}
		fullPath := nexusrules.JoinPosixPath(baseDir, cleanName)
		if isProtectedPath(fullPath) {
			return MutateResult{Error: fmt.Sprintf("Path %q is protected.", fullPath)}
		}
		fi, err := os.Stat(fullPath)
		if err != nil {
			return MutateResult{Error: "File not found."}
		}
		if fi.IsDir() {
			return MutateResult{Error: "Cannot save text content to a directory."}
		}
		content := ""
		if payload.Content != nil {
			content = *payload.Content
		}
		if err := os.WriteFile(fullPath, []byte(content), 0o644); err != nil {
			return MutateResult{Error: err.Error()}
		}
		audits = append(audits, LinuxMutationAudit{"FILE_EDIT", fullPath, fmt.Sprintf("Saved file contents (%d bytes)", len(content)), "info"})
		return MutateResult{Entries: ListLinuxDirectory(baseDir), Audits: audits}

	case "rename":
		oldName := ""
		newName := ""
		if payload.Name != nil {
			oldName = *payload.Name
		}
		if payload.NewName != nil {
			newName = *payload.NewName
		}
		oldClean, ok1 := assertCleanEntryName(oldName)
		newClean, ok2 := assertCleanEntryName(newName)
		if !ok1 || !ok2 {
			return MutateResult{Error: "Invalid name."}
		}
		oldPath := nexusrules.JoinPosixPath(baseDir, oldClean)
		newPath := nexusrules.JoinPosixPath(baseDir, newClean)
		if isProtectedPath(oldPath) || isProtectedPath(newPath) {
			return MutateResult{Error: "Cannot rename protected system directory or database file."}
		}
		if _, err := os.Stat(oldPath); err != nil {
			return MutateResult{Error: "Entry not found."}
		}
		if oldClean != newClean {
			if _, err := os.Stat(newPath); err == nil {
				return MutateResult{Error: fmt.Sprintf("%q already exists in this directory.", newClean)}
			}
		}
		if err := os.Rename(oldPath, newPath); err != nil {
			return MutateResult{Error: err.Error()}
		}
		audits = append(audits, LinuxMutationAudit{"FILE_RENAME", oldPath, "Renamed to "+newPath, "info"})
		return MutateResult{Entries: ListLinuxDirectory(baseDir), Audits: audits}

	case "copy", "move":
		selected := selectedNames(payload)
		if len(selected) == 0 {
			return MutateResult{Error: "Select at least one item."}
		}
		targetDir := ""
		if payload.TargetDir != nil {
			targetDir = *payload.TargetDir
		}
		destCheck := ValidateLinuxPath(targetDir)
		if !destCheck.Valid {
			return MutateResult{Error: destCheck.Error}
		}
		destPath := destCheck.NormalizedPath
		_ = os.MkdirAll(destPath, 0o755)
		for _, item := range selected {
			cleanItem, ok := assertCleanEntryName(item)
			if !ok {
				continue
			}
			srcPath := nexusrules.JoinPosixPath(baseDir, cleanItem)
			if !ValidateLinuxPath(srcPath).Valid {
				return MutateResult{Error: fmt.Sprintf("Restricted entry %q cannot be %s.", srcPath, payload.Action+"d")}
			}
			if _, err := os.Stat(srcPath); err != nil {
				continue
			}
			if payload.Action == "move" && isProtectedPath(srcPath) {
				return MutateResult{Error: fmt.Sprintf("Protected system path %q cannot be moved.", srcPath)}
			}
			nextEntryPath := nexusrules.JoinPosixPath(destPath, cleanItem)
			if !ValidateLinuxPath(nextEntryPath).Valid || isProtectedPath(nextEntryPath) {
				return MutateResult{Error: fmt.Sprintf("Destination %q is restricted.", nextEntryPath)}
			}
			if fi, err := os.Stat(srcPath); err == nil && fi.IsDir() && (destPath == srcPath || strings.HasPrefix(destPath, srcPath+"/")) {
				return MutateResult{Error: fmt.Sprintf("Cannot %s folder %q into itself or a subdirectory.", payload.Action, cleanItem)}
			}
			if srcPath == nextEntryPath {
				continue
			}
			if payload.Action == "copy" {
				if err := copyPathRecursive(srcPath, nextEntryPath); err != nil {
					return MutateResult{Error: err.Error()}
				}
			} else {
				if err := moveEntryCrossDeviceSafe(srcPath, nextEntryPath); err != nil {
					return MutateResult{Error: err.Error()}
				}
			}
			verb := "Copied"
			actionCode := "FILE_COPY"
			if payload.Action == "move" {
				verb = "Moved"
				actionCode = "FILE_MOVE"
			}
			audits = append(audits, LinuxMutationAudit{actionCode, srcPath, fmt.Sprintf("%s to %s", verb, nextEntryPath), "info"})
		}
		return MutateResult{Entries: ListLinuxDirectory(baseDir), Audits: audits}

	case "chmod":
		selected := selectedNames(payload)
		perms := ""
		if payload.Permissions != nil {
			perms = *payload.Permissions
		}
		if !regexpOctalPerms.MatchString(perms) {
			return MutateResult{Error: "Permissions must be valid octal mode (e.g., 0644 or 0755)."}
		}
		modeStr := perms
		for len(modeStr) < 4 {
			modeStr = "0" + modeStr
		}
		var modeInt uint64
		_, _ = fmt.Sscanf(modeStr, "%o", &modeInt)
		updated := 0
		for _, item := range selected {
			cleanItem, ok := assertCleanEntryName(item)
			if !ok {
				continue
			}
			targetPath := nexusrules.JoinPosixPath(baseDir, cleanItem)
			if isProtectedPath(targetPath) {
				return MutateResult{Error: fmt.Sprintf("Protected system path %q cannot be modified.", targetPath)}
			}
			if _, err := os.Stat(targetPath); err != nil {
				continue
			}
			if err := os.Chmod(targetPath, os.FileMode(modeInt)); err != nil {
				return MutateResult{Error: err.Error()}
			}
			audits = append(audits, LinuxMutationAudit{"FILE_CHMOD", targetPath, "Changed permissions to " + modeStr, "info"})
			updated++
		}
		if updated == 0 {
			return MutateResult{Error: "Entry not found."}
		}
		return MutateResult{Entries: ListLinuxDirectory(baseDir), Audits: audits}

	case "compress":
		selected := selectedNames(payload)
		if len(selected) == 0 {
			return MutateResult{Error: "Select at least one item to compress."}
		}
		ext := ".tar.gz"
		if payload.Format != nil && *payload.Format == "zip" {
			ext = ".zip"
		}
		rawArchive := ""
		if payload.ArchiveName != nil {
			rawArchive = strings.TrimSpace(*payload.ArchiveName)
		}
		if rawArchive == "" {
			if len(selected) == 1 {
				rawArchive = selected[0]
			} else {
				rawArchive = "archive"
			}
		}
		baseArchive := archiveNameRe.ReplaceAllString(rawArchive, "")
		if baseArchive == "" {
			baseArchive = "archive"
		}
		finalName, ok := assertCleanEntryName(baseArchive + ext)
		if !ok {
			return MutateResult{Error: "Invalid archive name."}
		}
		fullArchivePath := nexusrules.JoinPosixPath(baseDir, finalName)
		if isProtectedPath(fullArchivePath) {
			return MutateResult{Error: fmt.Sprintf("Path %q is protected.", fullArchivePath)}
		}
		for _, item := range selected {
			srcPath := nexusrules.JoinPosixPath(baseDir, item)
			if !ValidateLinuxPath(srcPath).Valid {
				return MutateResult{Error: fmt.Sprintf("Restricted entry %q cannot be archived.", srcPath)}
			}
			if _, err := os.Stat(srcPath); err != nil {
				return MutateResult{Error: fmt.Sprintf("Source entry %q does not exist.", item)}
			}
		}
		if ext == ".zip" {
			zipBuf, err := buildZipArchiveBuffer(baseDir, selected)
			if err != nil {
				return MutateResult{Error: err.Error()}
			}
			if err := os.WriteFile(fullArchivePath, zipBuf, 0o644); err != nil {
				return MutateResult{Error: err.Error()}
			}
		} else {
			if err := buildTarGzArchive(baseDir, fullArchivePath, selected); err != nil {
				return MutateResult{Error: err.Error()}
			}
		}
		audits = append(audits, LinuxMutationAudit{"FILE_COMPRESS", fullArchivePath, fmt.Sprintf("Compressed %s into %s", strings.Join(selected, ", "), finalName), "info"})
		return MutateResult{Entries: ListLinuxDirectory(baseDir), Audits: audits}

	case "extract":
		name := ""
		if payload.Name != nil {
			name = *payload.Name
		}
		cleanArchive, ok := assertCleanEntryName(name)
		if !ok {
			return MutateResult{Error: "Invalid archive name."}
		}
		archivePath := nexusrules.JoinPosixPath(baseDir, cleanArchive)
		if _, err := os.Stat(archivePath); err != nil {
			return MutateResult{Error: "Archive not found."}
		}
		targetDir := baseDir
		if payload.TargetDir != nil && *payload.TargetDir != "" {
			destCheck := ValidateLinuxPath(*payload.TargetDir)
			if !destCheck.Valid {
				return MutateResult{Error: destCheck.Error}
			}
			targetDir = destCheck.NormalizedPath
		}
		_ = os.MkdirAll(targetDir, 0o755)

		lower := strings.ToLower(cleanArchive)
		switch {
		case strings.HasSuffix(lower, ".zip"):
			if err := extractZip(archivePath, targetDir); err != nil {
				return MutateResult{Error: err.Error()}
			}
		case strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar"):
			if err := extractTar(archivePath, targetDir); err != nil {
				return MutateResult{Error: err.Error()}
			}
		default:
			return MutateResult{Error: "Unsupported archive format. Supported formats: .zip, .tar.gz, .tgz, .tar."}
		}
		audits = append(audits, LinuxMutationAudit{"FILE_EXTRACT", archivePath, "Extracted archive into " + targetDir, "info"})
		return MutateResult{Entries: ListLinuxDirectory(baseDir), Audits: audits}

	case "delete":
		selected := selectedNames(payload)
		if len(selected) == 0 {
			return MutateResult{Error: "Select at least one item to delete."}
		}
		skipTrash := payload.Permanent || baseDir == TrashDir
		var trashMeta map[string]string
		if !skipTrash {
			trashMeta = readTrashMeta()
		}
		for _, item := range selected {
			cleanItem, ok := assertCleanEntryName(item)
			if !ok {
				continue
			}
			if baseDir == TrashDir && cleanItem == ".nexus-trash-meta.json" {
				continue
			}
			targetPath := nexusrules.JoinPosixPath(baseDir, cleanItem)
			if isProtectedPath(targetPath) {
				return MutateResult{Error: fmt.Sprintf("Protected system path %q cannot be deleted.", targetPath)}
			}
			if _, err := os.Stat(targetPath); err != nil {
				continue
			}
			if !skipTrash {
				_ = os.MkdirAll(TrashDir, 0o755)
				trashPath := nexusrules.JoinPosixPath(TrashDir, cleanItem)
				if _, err := os.Stat(trashPath); err == nil {
					_ = os.RemoveAll(trashPath)
				}
				if err := moveEntryCrossDeviceSafe(targetPath, trashPath); err != nil {
					return MutateResult{Error: err.Error()}
				}
				if trashMeta != nil {
					trashMeta[cleanItem] = baseDir
				}
				audits = append(audits, LinuxMutationAudit{"FILE_TRASH", targetPath, "Moved entry to " + TrashDir, "warning"})
			} else {
				if err := os.RemoveAll(targetPath); err != nil {
					return MutateResult{Error: err.Error()}
				}
				if baseDir == TrashDir {
					meta := readTrashMeta()
					delete(meta, cleanItem)
					writeTrashMeta(meta)
				}
				audits = append(audits, LinuxMutationAudit{"FILE_DELETE_PERMANENT", targetPath, "Permanently deleted filesystem entry", "high-risk"})
			}
		}
		if trashMeta != nil {
			writeTrashMeta(trashMeta)
		}
		return MutateResult{Entries: ListLinuxDirectory(baseDir), Audits: audits}

	case "restore":
		selected := selectedNames(payload)
		trashMeta := readTrashMeta()
		for _, item := range selected {
			cleanItem, ok := assertCleanEntryName(item)
			if !ok || cleanItem == ".nexus-trash-meta.json" {
				continue
			}
			trashPath := nexusrules.JoinPosixPath(TrashDir, cleanItem)
			if _, err := os.Stat(trashPath); err != nil {
				continue
			}
			restoreDir := trashMeta[cleanItem]
			if restoreDir == "" {
				restoreDir = "/var/www"
			}
			restoreCheck := ValidateLinuxPath(restoreDir)
			if !restoreCheck.Valid {
				continue
			}
			_ = os.MkdirAll(restoreCheck.NormalizedPath, 0o755)
			restoredPath := nexusrules.JoinPosixPath(restoreCheck.NormalizedPath, cleanItem)
			if _, err := os.Stat(restoredPath); err == nil {
				return MutateResult{Error: fmt.Sprintf("Cannot restore %q: destination %q already exists.", cleanItem, restoredPath)}
			}
			if err := moveEntryCrossDeviceSafe(trashPath, restoredPath); err != nil {
				return MutateResult{Error: err.Error()}
			}
			delete(trashMeta, cleanItem)
			audits = append(audits, LinuxMutationAudit{"FILE_RESTORE", restoredPath, "Restored from " + TrashDir + " to " + restoreCheck.NormalizedPath, "info"})
		}
		writeTrashMeta(trashMeta)
		return MutateResult{Entries: ListLinuxDirectory(baseDir), Audits: audits}

	case "empty-trash":
		if _, err := os.Stat(TrashDir); err == nil {
			children, _ := os.ReadDir(TrashDir)
			for _, item := range children {
				_ = os.RemoveAll(nexusrules.JoinPosixPath(TrashDir, item.Name()))
			}
		}
		writeTrashMeta(map[string]string{})
		audits = append(audits, LinuxMutationAudit{"FILE_EMPTY_TRASH", TrashDir, "Emptied Trash permanently", "high-risk"})
		return MutateResult{Entries: ListLinuxDirectory(baseDir), Audits: audits}
	}

	return MutateResult{Error: "Unsupported file manager action."}
}

var regexpOctalPerms = regexpMustCompile(`^0?[0-7]{3}$`)
var archiveNameRe = regexpMustCompile(`(?i)\.(tar\.gz|tgz|zip)$`)

func regexpMustCompile(expr string) *regexp.Regexp {
	re, _ := regexp.Compile(expr)
	return re
}

func base64Decode(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

type StarterFile struct {
	Name    string
	Content string
}

func selectedNames(payload FileMutationRequest) []string {
	if len(payload.Names) > 0 {
		out := []string{}
		for _, n := range payload.Names {
			if c, ok := assertCleanEntryName(n); ok {
				out = append(out, c)
			}
		}
		return out
	}
	if payload.Name != nil {
		if c, ok := assertCleanEntryName(*payload.Name); ok {
			return []string{c}
		}
	}
	return nil
}

func ScaffoldWebsiteRootOnLinux(rootDir string, starterFiles []StarterFile) {
	check := ValidateLinuxPath(rootDir)
	if !check.Valid || isProtectedPath(check.NormalizedPath) {
		return
	}
	_ = os.MkdirAll(check.NormalizedPath, 0o755)
	for _, file := range starterFiles {
		filePath := nexusrules.JoinPosixPath(check.NormalizedPath, file.Name)
		if _, err := os.Stat(filePath); err != nil {
			_ = os.WriteFile(filePath, []byte(file.Content), 0o644)
		}
	}
}

func extractZip(archivePath, destDir string) error {
	r, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer r.Close()

	var members []string
	for _, f := range r.File {
		members = append(members, f.Name)
	}
	if ok, errMsg := ValidateArchiveMemberPaths(members, destDir); !ok {
		return fmt.Errorf("%s", errMsg)
	}
	for _, f := range r.File {
		if f.FileInfo().Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("Archive contains symbolic links which are blocked during extraction.")
		}
		target := path.Join(destDir, f.Name)
		if f.FileInfo().IsDir() {
			_ = os.MkdirAll(target, 0o755)
			continue
		}
		if err := os.MkdirAll(path.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.Create(target)
		if err != nil {
			rc.Close()
			return err
		}
		_, err = io.Copy(out, rc)
		rc.Close()
		out.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func extractTar(archivePath, destDir string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()

	var tr *tar.Reader
	if strings.HasSuffix(strings.ToLower(archivePath), ".tar") {
		tr = tar.NewReader(f)
	} else {
		gzr, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer gzr.Close()
		tr = tar.NewReader(gzr)
	}

	var members []string
	type entry struct {
		hdr  *tar.Header
		file io.Reader
	}
	// Two passes are not possible on a stream; validate while walking.
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		members = append(members, hdr.Name)
		if ok, errMsg := ValidateArchiveMemberPaths(members, destDir); !ok {
			return fmt.Errorf("%s", errMsg)
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			return fmt.Errorf("Archive contains symbolic links which are blocked during extraction.")
		}
		target := path.Join(destDir, strings.TrimPrefix(hdr.Name, "./"))
		switch hdr.Typeflag {
		case tar.TypeDir:
			_ = os.MkdirAll(target, 0o755)
		case tar.TypeReg:
			if err := os.MkdirAll(path.Dir(target), 0o755); err != nil {
				return err
			}
			out, err := os.Create(target)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, tr); err != nil {
				out.Close()
				return err
			}
			out.Close()
		}
	}
	_ = entry{}
	return nil
}
