import {
  getLinuxFileForDownload,
  getLinuxFileTree,
  listLinuxFiles,
  mutateLinuxFiles,
  readLinuxFileContent,
  scaffoldWebsiteRootOnLinux,
  searchLinuxFiles,
  type FileMutationRequest,
} from '../linuxFileManager';
import type { UserAccount } from '../types';
import { BaseService } from './BaseService';

export class FileManagerService extends BaseService {
  listFiles(requestedDir: string) {
    return listLinuxFiles(requestedDir);
  }

  getFileTree(focusDir: string, expandedPaths: string[]) {
    return getLinuxFileTree(focusDir, expandedPaths);
  }

  searchFiles(query: string, scope: string, dirPath: string) {
    return searchLinuxFiles(query, scope, dirPath);
  }

  readFileContent(filePath: string) {
    return readLinuxFileContent(filePath);
  }

  getFileDownload(filePath: string) {
    return getLinuxFileForDownload(filePath);
  }

  mutateFiles(actor: UserAccount, payload: FileMutationRequest, ipAddress: string) {
    const result = mutateLinuxFiles(payload);
    for (const audit of result.audits) {
      this.appendAudit(actor, audit.action, audit.resource, audit.details, audit.severity, ipAddress);
    }
    if (result.error) return { error: result.error };
    return { entries: result.entries };
  }

  scaffoldWebsiteRoot(rootDir: string, starterFiles: { name: string; content: string }[]) {
    scaffoldWebsiteRootOnLinux(rootDir, starterFiles);
  }
}
