package services

// Port of server/services/FileManagerService.ts

import (
	"nexus-panel/backend/server"
	"nexus-panel/backend/types"
)

type FileManagerService struct{ BaseService }

func (s *FileManagerService) ListFiles(requestedDir string) map[string]any {
	return server.ListLinuxFiles(requestedDir)
}

func (s *FileManagerService) GetFileTree(focusDir string, expandedPaths []string) map[string][]map[string]string {
	return server.GetLinuxFileTree(focusDir, expandedPaths)
}

func (s *FileManagerService) SearchFiles(query, scope, dirPath string) []types.FileEntry {
	return server.SearchLinuxFiles(query, scope, dirPath)
}

func (s *FileManagerService) ReadFileContent(filePath string) map[string]any {
	return server.ReadLinuxFileContent(filePath)
}

func (s *FileManagerService) GetFileDownload(filePath string) map[string]any {
	return server.GetLinuxFileForDownload(filePath)
}

func (s *FileManagerService) MutateFiles(actor types.UserAccount, payload server.FileMutationRequest, ipAddress string) map[string]any {
	result := server.MutateLinuxFiles(payload)
	for _, audit := range result.Audits {
		s.AppendAudit(&actor, audit.Action, audit.Resource, audit.Details, nil, audit.Severity, ipAddress)
	}
	if result.Error != "" {
		return map[string]any{"error": result.Error}
	}
	return map[string]any{"entries": result.Entries}
}

func (s *FileManagerService) ScaffoldWebsiteRoot(rootDir string, starterFiles []server.StarterFile) {
	server.ScaffoldWebsiteRootOnLinux(rootDir, starterFiles)
}
