package services

import (
	"nodus-panel-go/internal/db"
	"nodus-panel-go/internal/linux"
	"nodus-panel-go/internal/models"
)

type FileManagerService struct {
	BaseService
}

func NewFileManagerService(store *db.Store) *FileManagerService {
	return &FileManagerService{BaseService: BaseService{Store: store}}
}

func (f *FileManagerService) ListFiles(requestedDir string) (dir string, entries []models.FileEntry, errMsg string) {
	return linux.ListLinuxFiles(requestedDir)
}

func (f *FileManagerService) GetFileTree(focusDir string, expanded []string) map[string][]linux.TreeNode {
	return linux.GetLinuxFileTree(focusDir, expanded)
}

func (f *FileManagerService) SearchFiles(query, scope, dirPath string) []models.FileEntry {
	return linux.SearchLinuxFiles(query, scope, dirPath)
}

func (f *FileManagerService) ReadFileContent(filePath string) (entry *models.FileEntry, content, errMsg string) {
	return linux.ReadLinuxFileContent(filePath)
}

func (f *FileManagerService) GetFileDownload(filePath string) (resolvedPath, fileName, errMsg string) {
	return linux.GetLinuxFileForDownload(filePath)
}

func (f *FileManagerService) MutateFiles(
	actor *models.UserAccount,
	payload linux.FileMutationRequest,
	ipAddress string,
) (entries []models.FileEntry, errMsg string) {
	entries, audits, errStr := linux.MutateLinuxFiles(payload)
	for _, a := range audits {
		f.AppendAudit(actor, a.Action, a.Resource, a.Details, a.Severity, ipAddress)
	}
	if errStr != "" {
		return nil, errStr
	}
	return entries, ""
}
