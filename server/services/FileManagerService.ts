import type { FileEntry, UserAccount } from '../../src/types/nexus.ts';
import {
  getLinuxFileForDownload,
  getLinuxFileTree,
  listLinuxFiles,
  mutateLinuxFiles,
  readLinuxFileContent,
  scaffoldWebsiteRootOnLinux,
  searchLinuxFiles,
} from '../linuxFileManager.ts';
import { BaseService } from './BaseService.ts';

export interface FileMutationRequest {
  action: string;
  dirPath?: string;
  name?: string;
  names?: string[];
  newName?: string;
  targetDir?: string;
  type?: 'file' | 'dir';
  content?: string;
  permissions?: string;
  files?: { name: string; sizeBytes?: number; content?: string; contentBase64?: string }[];
  format?: 'zip' | 'tar.gz';
  archiveName?: string;
  permanent?: boolean;
}

export class FileManagerService extends BaseService {
  listFiles(requestedDir: string): {
    path?: string;
    entries?: FileEntry[];
    error?: string;
  } {
    return listLinuxFiles(requestedDir);
  }

  getFileTree(
    focusDir = '/var/www',
    expandedPaths: string[] = [],
  ): Record<string, { name: string; path: string }[]> {
    return getLinuxFileTree(focusDir, expandedPaths);
  }

  searchFiles(
    query: string,
    scope: 'all' | 'current',
    dirPath: string,
  ): FileEntry[] {
    return searchLinuxFiles(query, scope, dirPath);
  }

  readFileContent(filePath: string): {
    entry?: FileEntry;
    content?: string;
    error?: string;
  } {
    return readLinuxFileContent(filePath);
  }

  getFileDownload(filePath: string): {
    filePath?: string;
    fileName?: string;
    error?: string;
  } {
    return getLinuxFileForDownload(filePath);
  }

  mutateFiles(
    actor: UserAccount,
    payload: FileMutationRequest,
    ipAddress: string,
  ): { entries?: FileEntry[]; error?: string } {
    const result = mutateLinuxFiles(payload);
    for (const audit of result.audits ?? []) {
      this.appendAudit(
        actor,
        audit.action,
        audit.resource,
        audit.details,
        null,
        audit.severity,
        ipAddress,
      );
    }
    if (result.error) {
      return { error: result.error };
    }
    return { entries: result.entries ?? [] };
  }

  scaffoldWebsiteRoot(
    rootDir: string,
    starterFiles: { name: string; content: string }[],
  ): void {
    scaffoldWebsiteRootOnLinux(rootDir, starterFiles);
  }
}
