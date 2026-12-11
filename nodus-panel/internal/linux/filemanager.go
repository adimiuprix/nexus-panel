package linux

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"nodus-panel-go/internal/models"
	"nodus-panel-go/internal/rules"
)

const (
	TrashDir         = "/.trash"
	trashMetaPath    = "/.trash/.nexus-trash-meta.json"
	maxEditableBytes = 2 * 1024 * 1024
	maxTreeChildren  = 200
	maxSearchResults = 250
)

var skipWalkDirs = map[string]bool{
	"/proc": true, "/sys": true, "/dev": true, "/run": true,
}

var protectedSystemPaths = map[string]bool{
	"/": true, "/bin": true, "/boot": true, "/dev": true, "/etc": true,
	"/home": true, "/lib": true, "/lib32": true, "/lib64": true, "/libx32": true,
	"/media": true, "/mnt": true, "/opt": true, "/proc": true, "/root": true,
	"/run": true, "/sbin": true, "/srv": true, "/sys": true, "/tmp": true,
	"/usr": true, "/var": true, "/app": true, "/app/applet": true, "/app/applet/db": true,
	TrashDir: true,
}

var octalPermsRe = regexp.MustCompile(`^0?[0-7]{3}$`)

type FileUploadItem struct {
	Name          string `json:"name"`
	SizeBytes     int64  `json:"sizeBytes"`
	Content       string `json:"content"`
	ContentBase64 string `json:"contentBase64"`
}

type FileMutationRequest struct {
	Action      string           `json:"action"`
	DirPath     string           `json:"dirPath"`
	Name        string           `json:"name"`
	Names       []string         `json:"names"`
	NewName     string           `json:"newName"`
	TargetDir   string           `json:"targetDir"`
	Type        string           `json:"type"`
	Content     string           `json:"content"`
	Permissions string           `json:"permissions"`
	Files       []FileUploadItem `json:"files"`
	Format      string           `json:"format"`
	ArchiveName string           `json:"archiveName"`
	Permanent   bool             `json:"permanent"`
}

type MutationAudit struct {
	Action   string
	Resource string
	Details  string
	Severity string
}

type TreeNode struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

type StarterFile struct {
	Name    string
	Content string
	Mode    os.FileMode
}

func formatFileTimestamp(t time.Time) string {
	return t.UTC().Format("2006-01-02 15:04")
}

func formatOctalPerms(mode os.FileMode) string {
	return fmt.Sprintf("0%03o", mode.Perm())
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
	norm := rules.NormalizePosixPath(targetPath)
	if protectedSystemPaths[norm] {
		return true
	}
	return strings.HasPrefix(norm, "/app/applet/nodus-panel/db/") || strings.HasPrefix(norm, "/app/applet/db/") || strings.HasSuffix(norm, ".sqlite") || strings.HasSuffix(norm, ".sqlite3")
}

func readTrashMeta() map[string]string {
	out := make(map[string]string)
	data, err := os.ReadFile(trashMetaPath)
	if err != nil {
		return out
	}
	var parsed map[string]struct {
		OriginalDir string `json:"originalDir"`
	}
	if json.Unmarshal(data, &parsed) == nil {
		for k, v := range parsed {
			if v.OriginalDir != "" {
				out[k] = v.OriginalDir
			}
		}
	}
	return out
}

func writeTrashMeta(meta map[string]string) {
	_ = os.MkdirAll(TrashDir, 0o755)
	type entry struct {
		OriginalDir string `json:"originalDir"`
	}
	full := make(map[string]entry, len(meta))
	for k, v := range meta {
		full[k] = entry{OriginalDir: v}
	}
	if b, err := json.MarshalIndent(full, "", "  "); err == nil {
		_ = os.WriteFile(trashMetaPath, b, 0o644)
	}
}

func statOwner(info os.FileInfo) string {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		return fmt.Sprintf("%d:%d", st.Uid, st.Gid)
	}
	return "0:0"
}

func statToFileEntry(fullPath, name string, trashMeta map[string]string) *models.FileEntry {
	info, err := os.Stat(fullPath)
	if err != nil {
		linfo, lerr := os.Lstat(fullPath)
		if lerr != nil {
			return nil
		}
		e := &models.FileEntry{
			Name:        name,
			Path:        fullPath,
			Type:        "file",
			SizeBytes:   0,
			Permissions: formatOctalPerms(linfo.Mode()),
			Owner:       statOwner(linfo),
			ModifiedAt:  formatFileTimestamp(linfo.ModTime()),
		}
		if orig, ok := trashMeta[name]; ok {
			e.OriginalDir = orig
		}
		return e
	}
	entryType := "file"
	if info.IsDir() {
		entryType = "dir"
	} else if isArchiveName(name) {
		entryType = "archive"
	}
	e := &models.FileEntry{
		Name:        name,
		Path:        fullPath,
		Type:        entryType,
		SizeBytes:   info.Size(),
		Permissions: formatOctalPerms(info.Mode()),
		Owner:       statOwner(info),
		ModifiedAt:  formatFileTimestamp(info.ModTime()),
	}
	if orig, ok := trashMeta[name]; ok {
		e.OriginalDir = orig
	}
	return e
}

func ListLinuxDirectory(dirPath string) []models.FileEntry {
	norm := rules.NormalizePosixPath(dirPath)
	var trashMeta map[string]string
	if norm == TrashDir {
		trashMeta = readTrashMeta()
	}
	dirents, err := os.ReadDir(norm)
	if err != nil {
		return []models.FileEntry{}
	}
	results := make([]models.FileEntry, 0, len(dirents))
	for _, d := range dirents {
		if norm == TrashDir && d.Name() == ".nexus-trash-meta.json" {
			continue
		}
		fullPath := rules.JoinPosixPath(norm, d.Name())
		if ok, _, _ := rules.ValidateFilePath("/", fullPath); !ok {
			continue
		}
		if entry := statToFileEntry(fullPath, d.Name(), trashMeta); entry != nil {
			results = append(results, *entry)
		}
	}
	sort.Slice(results, func(i, j int) bool {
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

func ListLinuxFiles(requestedDir string) (dir string, entries []models.FileEntry, errMsg string) {
	trimmed := strings.TrimSpace(requestedDir)
	if trimmed == "" {
		trimmed = "/var/www"
	}
	ok, norm, errStr := rules.ValidateFilePath("/", trimmed)
	if !ok {
		return "", nil, errStr
	}
	if norm == "" {
		norm = "/var/www"
	}
	if norm == TrashDir {
		_ = os.MkdirAll(TrashDir, 0o755)
	}
	info, err := os.Stat(norm)
	if err != nil {
		return "", nil, fmt.Sprintf(`Cannot open directory "%s".`, norm)
	}
	if !info.IsDir() {
		return "", nil, fmt.Sprintf(`"%s" is not a directory.`, norm)
	}
	return norm, ListLinuxDirectory(norm), ""
}

func readSubdirectories(dirPath string) []TreeNode {
	norm := rules.NormalizePosixPath(dirPath)
	if norm != "/" && skipWalkDirs[norm] {
		return []TreeNode{}
	}
	dirents, err := os.ReadDir(norm)
	if err != nil {
		return []TreeNode{}
	}
	children := make([]TreeNode, 0)
	for _, d := range dirents {
		if norm == TrashDir && d.Name() == ".nexus-trash-meta.json" {
			continue
		}
		full := rules.JoinPosixPath(norm, d.Name())
		if ok, _, _ := rules.ValidateFilePath("/", full); !ok || skipWalkDirs[full] {
			continue
		}
		isDir := d.IsDir()
		if !isDir && (d.Type()&os.ModeSymlink) != 0 {
			if st, err := os.Stat(full); err == nil && st.IsDir() {
				isDir = true
			}
		}
		if isDir {
			children = append(children, TreeNode{Name: d.Name(), Path: full})
		}
	}
	sort.Slice(children, func(i, j int) bool { return children[i].Name < children[j].Name })
	if len(children) > maxTreeChildren {
		children = children[:maxTreeChildren]
	}
	return children
}

func GetLinuxFileTree(focusDir string, extraPaths []string) map[string][]TreeNode {
	tree := make(map[string][]TreeNode)
	toPopulate := map[string]bool{"/": true}
	addAncestors := func(raw string) {
		ok, norm, _ := rules.ValidateFilePath("/", raw)
		if !ok {
			return
		}
		acc := ""
		for _, part := range strings.Split(norm, "/") {
			if part == "" {
				continue
			}
			acc += "/" + part
			toPopulate[acc] = true
		}
	}
	addAncestors("/var/www")
	if focusDir == "" {
		focusDir = "/var/www"
	}
	addAncestors(focusDir)
	for _, extra := range extraPaths {
		addAncestors(extra)
	}

	peek := make(map[string]bool)
	for dirPath := range toPopulate {
		subs := readSubdirectories(dirPath)
		tree[dirPath] = subs
		for _, sub := range subs {
			peek[sub.Path] = true
		}
	}
	for child := range peek {
		if _, exists := tree[child]; !exists {
			tree[child] = readSubdirectories(child)
		}
	}
	return tree
}

func SearchLinuxFiles(query, scope, dirPath string) []models.FileEntry {
	q := strings.ToLower(strings.TrimSpace(query))
	reqDir := dirPath
	if reqDir == "" {
		reqDir = "/var/www"
	}
	ok, currentDir, _ := rules.ValidateFilePath("/", reqDir)
	if !ok {
		return []models.FileEntry{}
	}
	if currentDir == "" {
		currentDir = "/var/www"
	}
	if q == "" {
		return ListLinuxDirectory(currentDir)
	}
	if scope == "current" {
		out := make([]models.FileEntry, 0)
		for _, entry := range ListLinuxDirectory(currentDir) {
			if strings.Contains(strings.ToLower(entry.Name), q) || strings.Contains(strings.ToLower(entry.Path), q) {
				out = append(out, entry)
			}
		}
		return out
	}

	type qItem struct {
		dir   string
		depth int
	}
	var queue []qItem
	if currentDir == "/" {
		for _, r := range []string{"/var/www", "/etc/nginx", "/srv", "/home", "/tmp", "/app/applet"} {
			if _, err := os.Stat(r); err == nil {
				queue = append(queue, qItem{dir: r, depth: 0})
			}
		}
	} else {
		queue = append(queue, qItem{dir: currentDir, depth: 0})
	}

	results := make([]models.FileEntry, 0)
	visited := make(map[string]bool)
	for len(queue) > 0 && len(results) < maxSearchResults {
		next := queue[0]
		queue = queue[1:]
		if visited[next.dir] || skipWalkDirs[next.dir] {
			continue
		}
		visited[next.dir] = true
		for _, item := range ListLinuxDirectory(next.dir) {
			if strings.Contains(strings.ToLower(item.Name), q) || strings.Contains(strings.ToLower(item.Path), q) {
				results = append(results, item)
				if len(results) >= maxSearchResults {
					break
				}
			}
			if item.Type == "dir" && next.depth < 4 && item.Name != "node_modules" && item.Name != ".git" && !skipWalkDirs[item.Path] {
				queue = append(queue, qItem{dir: item.Path, depth: next.depth + 1})
			}
		}
	}
	return results
}

func ReadLinuxFileContent(requestedPath string) (entry *models.FileEntry, content, errMsg string) {
	ok, targetPath, errStr := rules.ValidateFilePath("/", requestedPath)
	if !ok {
		return nil, "", errStr
	}
	info, err := os.Stat(targetPath)
	if err != nil {
		return nil, "", "Unable to read file."
	}
	if info.IsDir() {
		return nil, "", "Cannot open a directory in the file editor."
	}
	if info.Size() > maxEditableBytes {
		return nil, "", fmt.Sprintf("File exceeds the %d MB editor limit. Use Download instead.", maxEditableBytes/(1024*1024))
	}
	buf, err := os.ReadFile(targetPath)
	if err != nil {
		return nil, "", err.Error()
	}
	probeLen := len(buf)
	if probeLen > 8192 {
		probeLen = 8192
	}
	for i := 0; i < probeLen; i++ {
		if buf[i] == 0 {
			return nil, "", "Binary files cannot be edited as text. Use Download instead."
		}
	}
	e := statToFileEntry(targetPath, filepath.Base(targetPath), nil)
	if e == nil {
		return nil, "", "Unable to stat file."
	}
	contentStr := string(buf)
	e.Content = contentStr
	return e, contentStr, ""
}

func GetLinuxFileForDownload(requestedPath string) (filePath, fileName, errMsg string) {
	ok, targetPath, errStr := rules.ValidateFilePath("/", requestedPath)
	if !ok {
		return "", "", errStr
	}
	info, err := os.Stat(targetPath)
	if err != nil {
		return "", "", "File not found."
	}
	if info.IsDir() {
		return "", "", "Compress the folder into an archive before downloading."
	}
	return targetPath, filepath.Base(targetPath), ""
}

func assertCleanEntryName(raw string) (string, bool) {
	clean := strings.TrimSpace(raw)
	if clean == "" || clean == "." || clean == ".." || strings.Contains(clean, "/") || strings.ContainsRune(clean, 0) {
		return "", false
	}
	return clean, true
}

func selectedNames(payload FileMutationRequest) []string {
	if len(payload.Names) > 0 {
		out := make([]string, 0, len(payload.Names))
		for _, n := range payload.Names {
			if c, ok := assertCleanEntryName(n); ok {
				out = append(out, c)
			}
		}
		return out
	}
	if c, ok := assertCleanEntryName(payload.Name); ok {
		return []string{c}
	}
	return []string{}
}

func validateArchiveMemberPath(member, destDir string) (string, error) {
	m := strings.TrimSpace(member)
	if m == "" {
		return "", nil
	}
	if strings.ContainsRune(m, 0) || strings.HasPrefix(m, "/") {
		return "", fmt.Errorf(`Unsafe archive entry path "%s" blocked by extraction security check.`, member)
	}
	for _, seg := range strings.Split(filepath.ToSlash(m), "/") {
		if seg == ".." {
			return "", fmt.Errorf(`Unsafe archive entry path "%s" blocked by extraction security check.`, member)
		}
	}
	resolved := filepath.Clean(filepath.Join(destDir, m))
	if resolved != destDir && !strings.HasPrefix(resolved, destDir+"/") {
		return "", fmt.Errorf(`Archive entry "%s" escapes destination directory.`, member)
	}
	return resolved, nil
}

func copyPathRecursive(src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if info.IsDir() {
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := copyPathRecursive(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, info.Mode().Perm())
}

func moveEntryCrossDeviceSafe(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	if err := copyPathRecursive(src, dst); err != nil {
		return err
	}
	return os.RemoveAll(src)
}

func compressZip(destPath, baseDir string, items []string) error {
	f, err := os.Create(destPath)
	if err != nil {
		return err
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	defer zw.Close()

	for _, item := range items {
		full := rules.JoinPosixPath(baseDir, item)
		err := filepath.Walk(full, func(p string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(baseDir, p)
			if err != nil {
				return err
			}
			hdr, err := zip.FileInfoHeader(info)
			if err != nil {
				return err
			}
			hdr.Name = filepath.ToSlash(rel)
			if info.IsDir() {
				hdr.Name += "/"
			} else {
				hdr.Method = zip.Deflate
			}
			w, err := zw.CreateHeader(hdr)
			if err != nil {
				return err
			}
			if !info.IsDir() {
				src, err := os.Open(p)
				if err != nil {
					return err
				}
				_, err = io.Copy(w, src)
				_ = src.Close()
				return err
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func compressTarGz(destPath, baseDir string, items []string) error {
	f, err := os.Create(destPath)
	if err != nil {
		return err
	}
	defer f.Close()
	gw := gzip.NewWriter(f)
	defer gw.Close()
	tw := tar.NewWriter(gw)
	defer tw.Close()

	for _, item := range items {
		full := rules.JoinPosixPath(baseDir, item)
		err := filepath.Walk(full, func(p string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(baseDir, p)
			if err != nil {
				return err
			}
			hdr, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			hdr.Name = filepath.ToSlash(rel)
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if info.Mode().IsRegular() {
				src, err := os.Open(p)
				if err != nil {
					return err
				}
				_, err = io.Copy(tw, src)
				_ = src.Close()
				return err
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func extractZip(archivePath, targetDir string) error {
	r, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer r.Close()

	for _, f := range r.File {
		if (f.Mode() & os.ModeSymlink) != 0 {
			return fmt.Errorf("Archive contains symbolic links which are blocked during extraction.")
		}
		if _, err := validateArchiveMemberPath(f.Name, targetDir); err != nil {
			return err
		}
	}
	for _, f := range r.File {
		outPath, err := validateArchiveMemberPath(f.Name, targetDir)
		if err != nil || outPath == "" {
			continue
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(outPath, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		outFile, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			_ = rc.Close()
			return err
		}
		_, copyErr := io.Copy(outFile, rc)
		_ = outFile.Close()
		_ = rc.Close()
		if copyErr != nil {
			return copyErr
		}
	}
	return nil
}

func extractTar(archivePath, targetDir string, gzipped bool) error {
	// Pass 1: validate every member before writing any file (block symlinks, hardlinks, traversal)
	validatePass := func() error {
		f, err := os.Open(archivePath)
		if err != nil {
			return err
		}
		defer f.Close()
		var r io.Reader = f
		if gzipped {
			gr, err := gzip.NewReader(f)
			if err != nil {
				return err
			}
			defer gr.Close()
			r = gr
		}
		tr := tar.NewReader(r)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
				return fmt.Errorf("Archive contains symbolic links which are blocked during extraction.")
			}
			if _, err := validateArchiveMemberPath(hdr.Name, targetDir); err != nil {
				return err
			}
		}
	}
	if err := validatePass(); err != nil {
		return err
	}

	// Pass 2: extract validated entries
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = f
	if gzipped {
		gr, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer gr.Close()
		r = gr
	}
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		outPath, err := validateArchiveMemberPath(hdr.Name, targetDir)
		if err != nil || outPath == "" {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(outPath, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
				return err
			}
			out, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode)&0o777)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(out, tr)
			_ = out.Close()
			if copyErr != nil {
				return copyErr
			}
		}
	}
}

func MutateLinuxFiles(payload FileMutationRequest) (entries []models.FileEntry, audits []MutationAudit, errMsg string) {
	dir := strings.TrimSpace(payload.DirPath)
	if dir == "" {
		dir = "/var/www"
	}
	ok, baseDir, errStr := rules.ValidateFilePath("/", dir)
	if !ok {
		return []models.FileEntry{}, nil, errStr
	}

	switch payload.Action {
	case "create":
		cleanName, ok := assertCleanEntryName(payload.Name)
		if !ok {
			return []models.FileEntry{}, audits, "Invalid file or directory name."
		}
		fullPath := rules.JoinPosixPath(baseDir, cleanName)
		if isProtectedPath(fullPath) {
			return []models.FileEntry{}, audits, fmt.Sprintf(`Path "%s" is protected.`, fullPath)
		}
		if _, err := os.Stat(fullPath); err == nil {
			return []models.FileEntry{}, audits, fmt.Sprintf(`"%s" already exists in this directory.`, cleanName)
		}
		if payload.Type == "dir" {
			if err := os.Mkdir(fullPath, 0o755); err != nil {
				return []models.FileEntry{}, audits, err.Error()
			}
			audits = append(audits, MutationAudit{Action: "FILE_CREATE", Resource: fullPath, Details: "Created directory (0755)", Severity: "info"})
		} else {
			if err := os.WriteFile(fullPath, []byte(payload.Content), 0o644); err != nil {
				return []models.FileEntry{}, audits, err.Error()
			}
			audits = append(audits, MutationAudit{Action: "FILE_CREATE", Resource: fullPath, Details: "Created file (0644)", Severity: "info"})
		}
		return ListLinuxDirectory(baseDir), audits, ""

	case "upload":
		if len(payload.Files) == 0 {
			return []models.FileEntry{}, audits, "Select at least one file to upload."
		}
		for _, rf := range payload.Files {
			cleanName, ok := assertCleanEntryName(rf.Name)
			if !ok {
				return []models.FileEntry{}, audits, fmt.Sprintf(`Invalid uploaded filename "%s".`, rf.Name)
			}
			fullPath := rules.JoinPosixPath(baseDir, cleanName)
			if isProtectedPath(fullPath) {
				return []models.FileEntry{}, audits, fmt.Sprintf(`Path "%s" is protected.`, fullPath)
			}
			var data []byte
			if rf.ContentBase64 != "" {
				dec, err := base64.StdEncoding.DecodeString(rf.ContentBase64)
				if err != nil {
					return []models.FileEntry{}, audits, "Invalid base64 upload payload."
				}
				data = dec
			} else {
				data = []byte(rf.Content)
			}
			if err := os.WriteFile(fullPath, data, 0o644); err != nil {
				return []models.FileEntry{}, audits, err.Error()
			}
			audits = append(audits, MutationAudit{
				Action: "FILE_UPLOAD", Resource: fullPath,
				Details: fmt.Sprintf("Uploaded %s (%d bytes)", cleanName, len(data)), Severity: "info",
			})
		}
		return ListLinuxDirectory(baseDir), audits, ""

	case "save":
		cleanName, ok := assertCleanEntryName(payload.Name)
		if !ok {
			return []models.FileEntry{}, audits, "Invalid file name."
		}
		fullPath := rules.JoinPosixPath(baseDir, cleanName)
		if isProtectedPath(fullPath) {
			return []models.FileEntry{}, audits, fmt.Sprintf(`Path "%s" is protected.`, fullPath)
		}
		info, err := os.Stat(fullPath)
		if err != nil {
			return []models.FileEntry{}, audits, "File not found."
		}
		if info.IsDir() {
			return []models.FileEntry{}, audits, "Cannot save text content to a directory."
		}
		if err := os.WriteFile(fullPath, []byte(payload.Content), 0o644); err != nil {
			return []models.FileEntry{}, audits, err.Error()
		}
		audits = append(audits, MutationAudit{
			Action: "FILE_EDIT", Resource: fullPath,
			Details: fmt.Sprintf("Saved file contents (%d bytes)", len(payload.Content)), Severity: "info",
		})
		return ListLinuxDirectory(baseDir), audits, ""

	case "rename":
		oldClean, ok1 := assertCleanEntryName(payload.Name)
		newClean, ok2 := assertCleanEntryName(payload.NewName)
		if !ok1 || !ok2 {
			return []models.FileEntry{}, audits, "Invalid name."
		}
		oldPath := rules.JoinPosixPath(baseDir, oldClean)
		newPath := rules.JoinPosixPath(baseDir, newClean)
		if isProtectedPath(oldPath) || isProtectedPath(newPath) {
			return []models.FileEntry{}, audits, "Cannot rename protected system directory or database file."
		}
		if _, err := os.Stat(oldPath); err != nil {
			return []models.FileEntry{}, audits, "Entry not found."
		}
		if oldClean != newClean {
			if _, err := os.Stat(newPath); err == nil {
				return []models.FileEntry{}, audits, fmt.Sprintf(`"%s" already exists in this directory.`, newClean)
			}
		}
		if err := os.Rename(oldPath, newPath); err != nil {
			return []models.FileEntry{}, audits, err.Error()
		}
		audits = append(audits, MutationAudit{Action: "FILE_RENAME", Resource: oldPath, Details: "Renamed to " + newPath, Severity: "info"})
		return ListLinuxDirectory(baseDir), audits, ""

	case "copy", "move":
		selected := selectedNames(payload)
		if len(selected) == 0 {
			return []models.FileEntry{}, audits, "Select at least one item."
		}
		ok, destPath, errStr := rules.ValidateFilePath("/", payload.TargetDir)
		if !ok {
			return []models.FileEntry{}, audits, errStr
		}
		if err := os.MkdirAll(destPath, 0o755); err != nil {
			return []models.FileEntry{}, audits, err.Error()
		}
		for _, item := range selected {
			srcPath := rules.JoinPosixPath(baseDir, item)
			if ok, _, _ := rules.ValidateFilePath("/", srcPath); !ok {
				return []models.FileEntry{}, audits, fmt.Sprintf(`Restricted entry "%s" cannot be %sd.`, srcPath, payload.Action)
			}
			info, err := os.Stat(srcPath)
			if err != nil {
				continue
			}
			if payload.Action == "move" && isProtectedPath(srcPath) {
				return []models.FileEntry{}, audits, fmt.Sprintf(`Protected system path "%s" cannot be moved.`, srcPath)
			}
			nextPath := rules.JoinPosixPath(destPath, item)
			if ok, _, _ := rules.ValidateFilePath("/", nextPath); !ok || isProtectedPath(nextPath) {
				return []models.FileEntry{}, audits, fmt.Sprintf(`Destination "%s" is restricted.`, nextPath)
			}
			if info.IsDir() && (destPath == srcPath || strings.HasPrefix(destPath, srcPath+"/")) {
				return []models.FileEntry{}, audits, fmt.Sprintf(`Cannot %s folder "%s" into itself or a subdirectory.`, payload.Action, item)
			}
			if srcPath == nextPath {
				continue
			}
			if payload.Action == "copy" {
				if err := copyPathRecursive(srcPath, nextPath); err != nil {
					return []models.FileEntry{}, audits, err.Error()
				}
				audits = append(audits, MutationAudit{Action: "FILE_COPY", Resource: srcPath, Details: "Copied to " + nextPath, Severity: "info"})
			} else {
				if err := moveEntryCrossDeviceSafe(srcPath, nextPath); err != nil {
					return []models.FileEntry{}, audits, err.Error()
				}
				audits = append(audits, MutationAudit{Action: "FILE_MOVE", Resource: srcPath, Details: "Moved to " + nextPath, Severity: "info"})
			}
		}
		return ListLinuxDirectory(baseDir), audits, ""

	case "chmod":
		selected := selectedNames(payload)
		if !octalPermsRe.MatchString(payload.Permissions) {
			return []models.FileEntry{}, audits, "Permissions must be valid octal mode (e.g., 0644 or 0755)."
		}
		modeStr := payload.Permissions
		if len(modeStr) == 3 {
			modeStr = "0" + modeStr
		}
		modeVal, _ := strconv.ParseUint(modeStr, 8, 32)
		updated := 0
		for _, item := range selected {
			targetPath := rules.JoinPosixPath(baseDir, item)
			if isProtectedPath(targetPath) {
				return []models.FileEntry{}, audits, fmt.Sprintf(`Protected system path "%s" cannot be modified.`, targetPath)
			}
			if _, err := os.Stat(targetPath); err != nil {
				continue
			}
			if err := os.Chmod(targetPath, os.FileMode(modeVal)); err != nil {
				return []models.FileEntry{}, audits, err.Error()
			}
			audits = append(audits, MutationAudit{Action: "FILE_CHMOD", Resource: targetPath, Details: "Changed permissions to " + modeStr, Severity: "info"})
			updated++
		}
		if updated == 0 {
			return []models.FileEntry{}, audits, "Entry not found."
		}
		return ListLinuxDirectory(baseDir), audits, ""

	case "compress":
		selected := selectedNames(payload)
		if len(selected) == 0 {
			return []models.FileEntry{}, audits, "Select at least one item to compress."
		}
		ext := ".tar.gz"
		if payload.Format == "zip" {
			ext = ".zip"
		}
		rawArchive := strings.TrimSpace(payload.ArchiveName)
		if rawArchive == "" {
			if len(selected) == 1 {
				rawArchive = selected[0]
			} else {
				rawArchive = "archive"
			}
		}
		baseArchive := rawArchive
		for _, suffix := range []string{".tar.gz", ".tgz", ".zip"} {
			if strings.HasSuffix(strings.ToLower(baseArchive), suffix) {
				baseArchive = baseArchive[:len(baseArchive)-len(suffix)]
				break
			}
		}
		if baseArchive == "" {
			baseArchive = "archive"
		}
		finalName, ok := assertCleanEntryName(baseArchive + ext)
		if !ok {
			return []models.FileEntry{}, audits, "Invalid archive name."
		}
		fullArchivePath := rules.JoinPosixPath(baseDir, finalName)
		if isProtectedPath(fullArchivePath) {
			return []models.FileEntry{}, audits, fmt.Sprintf(`Path "%s" is protected.`, fullArchivePath)
		}
		for _, item := range selected {
			srcPath := rules.JoinPosixPath(baseDir, item)
			if ok, _, _ := rules.ValidateFilePath("/", srcPath); !ok {
				return []models.FileEntry{}, audits, fmt.Sprintf(`Restricted entry "%s" cannot be archived.`, srcPath)
			}
			if _, err := os.Stat(srcPath); err != nil {
				return []models.FileEntry{}, audits, fmt.Sprintf(`Source entry "%s" does not exist.`, item)
			}
		}
		var err error
		if ext == ".zip" {
			err = compressZip(fullArchivePath, baseDir, selected)
		} else {
			err = compressTarGz(fullArchivePath, baseDir, selected)
		}
		if err != nil {
			return []models.FileEntry{}, audits, err.Error()
		}
		audits = append(audits, MutationAudit{
			Action: "FILE_COMPRESS", Resource: fullArchivePath,
			Details: fmt.Sprintf("Compressed %s into %s", strings.Join(selected, ", "), finalName), Severity: "info",
		})
		return ListLinuxDirectory(baseDir), audits, ""

	case "extract":
		cleanArchive, ok := assertCleanEntryName(payload.Name)
		if !ok {
			return []models.FileEntry{}, audits, "Invalid archive name."
		}
		archivePath := rules.JoinPosixPath(baseDir, cleanArchive)
		if _, err := os.Stat(archivePath); err != nil {
			return []models.FileEntry{}, audits, "Archive not found."
		}
		targetDir := baseDir
		if strings.TrimSpace(payload.TargetDir) != "" {
			ok, dest, errStr := rules.ValidateFilePath("/", payload.TargetDir)
			if !ok {
				return []models.FileEntry{}, audits, errStr
			}
			targetDir = dest
		}
		if err := os.MkdirAll(targetDir, 0o755); err != nil {
			return []models.FileEntry{}, audits, err.Error()
		}
		lower := strings.ToLower(cleanArchive)
		var err error
		switch {
		case strings.HasSuffix(lower, ".zip"):
			err = extractZip(archivePath, targetDir)
		case strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz"):
			err = extractTar(archivePath, targetDir, true)
		case strings.HasSuffix(lower, ".tar"):
			err = extractTar(archivePath, targetDir, false)
		default:
			return []models.FileEntry{}, audits, "Unsupported archive format. Supported formats: .zip, .tar.gz, .tgz, .tar."
		}
		if err != nil {
			return []models.FileEntry{}, audits, err.Error()
		}
		audits = append(audits, MutationAudit{
			Action: "FILE_EXTRACT", Resource: archivePath,
			Details: "Extracted archive into " + targetDir, Severity: "info",
		})
		return ListLinuxDirectory(baseDir), audits, ""

	case "delete":
		selected := selectedNames(payload)
		if len(selected) == 0 {
			return []models.FileEntry{}, audits, "Select at least one item to delete."
		}
		skipTrash := payload.Permanent || baseDir == TrashDir
		var trashMeta map[string]string
		if !skipTrash {
			trashMeta = readTrashMeta()
		}
		for _, item := range selected {
			if baseDir == TrashDir && item == ".nexus-trash-meta.json" {
				continue
			}
			targetPath := rules.JoinPosixPath(baseDir, item)
			if isProtectedPath(targetPath) {
				return []models.FileEntry{}, audits, fmt.Sprintf(`Protected system path "%s" cannot be deleted.`, targetPath)
			}
			if _, err := os.Stat(targetPath); err != nil {
				continue
			}
			if !skipTrash {
				_ = os.MkdirAll(TrashDir, 0o755)
				trashPath := rules.JoinPosixPath(TrashDir, item)
				_ = os.RemoveAll(trashPath)
				if err := moveEntryCrossDeviceSafe(targetPath, trashPath); err != nil {
					return []models.FileEntry{}, audits, err.Error()
				}
				trashMeta[item] = baseDir
				audits = append(audits, MutationAudit{Action: "FILE_TRASH", Resource: targetPath, Details: "Moved entry to " + TrashDir, Severity: "warning"})
			} else {
				if err := os.RemoveAll(targetPath); err != nil {
					return []models.FileEntry{}, audits, err.Error()
				}
				if baseDir == TrashDir {
					meta := readTrashMeta()
					delete(meta, item)
					writeTrashMeta(meta)
				}
				audits = append(audits, MutationAudit{Action: "FILE_DELETE_PERMANENT", Resource: targetPath, Details: "Permanently deleted filesystem entry", Severity: "high-risk"})
			}
		}
		if trashMeta != nil {
			writeTrashMeta(trashMeta)
		}
		return ListLinuxDirectory(baseDir), audits, ""

	case "restore":
		selected := selectedNames(payload)
		trashMeta := readTrashMeta()
		for _, item := range selected {
			if item == ".nexus-trash-meta.json" {
				continue
			}
			trashPath := rules.JoinPosixPath(TrashDir, item)
			if _, err := os.Stat(trashPath); err != nil {
				continue
			}
			restoreDir := trashMeta[item]
			if restoreDir == "" {
				restoreDir = "/var/www"
			}
			ok, normRestore, _ := rules.ValidateFilePath("/", restoreDir)
			if !ok {
				continue
			}
			_ = os.MkdirAll(normRestore, 0o755)
			restoredPath := rules.JoinPosixPath(normRestore, item)
			if _, err := os.Stat(restoredPath); err == nil {
				return []models.FileEntry{}, audits, fmt.Sprintf(`Cannot restore "%s": destination "%s" already exists.`, item, restoredPath)
			}
			if err := moveEntryCrossDeviceSafe(trashPath, restoredPath); err != nil {
				return []models.FileEntry{}, audits, err.Error()
			}
			delete(trashMeta, item)
			audits = append(audits, MutationAudit{Action: "FILE_RESTORE", Resource: restoredPath, Details: fmt.Sprintf("Restored from %s to %s", TrashDir, normRestore), Severity: "info"})
		}
		writeTrashMeta(trashMeta)
		return ListLinuxDirectory(baseDir), audits, ""

	case "empty-trash":
		if entries, err := os.ReadDir(TrashDir); err == nil {
			for _, e := range entries {
				_ = os.RemoveAll(rules.JoinPosixPath(TrashDir, e.Name()))
			}
		}
		writeTrashMeta(map[string]string{})
		audits = append(audits, MutationAudit{Action: "FILE_EMPTY_TRASH", Resource: TrashDir, Details: "Emptied Trash permanently", Severity: "high-risk"})
		return ListLinuxDirectory(baseDir), audits, ""
	}

	return []models.FileEntry{}, audits, "Unsupported file manager action."
}

func ScaffoldWebsiteRootOnLinux(rootDir string, starterFiles []StarterFile) {
	ok, norm, _ := rules.ValidateFilePath("/", rootDir)
	if !ok || isProtectedPath(norm) {
		return
	}
	if err := os.MkdirAll(norm, 0o755); err != nil {
		return
	}
	for _, f := range starterFiles {
		filePath := rules.JoinPosixPath(norm, f.Name)
		if _, err := os.Stat(filePath); os.IsNotExist(err) {
			mode := f.Mode
			if mode == 0 {
				mode = 0o644
			}
			_ = os.WriteFile(filePath, []byte(f.Content), mode)
		}
	}
}
