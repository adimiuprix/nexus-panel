import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type MouseEvent,
} from 'react';
import {
  downloadFileApi,
  getFileTreeApi,
  listFilesApi,
  mutateFilesApi,
  readFileApi,
  searchFilesApi,
  type FileMutationPayload,
} from '../../api/nexusApi';
import type { FileEntry } from '../../types/nexus';
import { formatBytes, getParentDirectory } from '../../utils/nexusRules';
import { FaIcon } from '../FaIcon';
import { DirectoryTree, type TreeDirNode } from '../file-manager/DirectoryTree';
import {
  CodeEditorModal,
  CompressModal,
  CreateEntryModal,
  DeleteFilesModal,
  ExtractModal,
  FileManagerSettingsModal,
  FmModalFrame,
  HtmlEditorModal,
  PermissionsModal,
  RenameModal,
  TransferModal,
  UploadModal,
} from '../file-manager/FileManagerModals';
import { ActionButton, BannerAlert, PanelCard } from '../ui';

interface FileManagerViewProps {
  serverName: string;
}

type SearchScope = 'all' | 'current';

interface ContextMenuState {
  x: number;
  y: number;
  entry: FileEntry;
}

function getMimeLabel(entry: FileEntry): string {
  if (entry.type === 'dir') return 'httpd/unix-directory';
  const lower = entry.name.toLowerCase();
  if (lower.endsWith('.php')) return 'text/x-php';
  if (lower.endsWith('.html') || lower.endsWith('.htm')) return 'text/html';
  if (lower.endsWith('.css')) return 'text/css';
  if (lower.endsWith('.js') || lower.endsWith('.mjs')) return 'application/javascript';
  if (lower.endsWith('.ts') || lower.endsWith('.tsx')) return 'text/typescript';
  if (lower.endsWith('.json')) return 'application/json';
  if (lower.endsWith('.tar.gz') || lower.endsWith('.tgz')) return 'application/x-gzip';
  if (lower.endsWith('.zip')) return 'application/zip';
  if (lower.endsWith('.conf') || lower.endsWith('.ini') || lower.endsWith('.cnf')) {
    return 'text/x-config';
  }
  if (lower.endsWith('.sh')) return 'text/x-shellscript';
  if (lower.endsWith('.sql')) return 'application/sql';
  if (lower.endsWith('.log')) return 'text/x-log';
  return 'text/plain';
}

function getAncestorPaths(dirPath: string): string[] {
  const parts = dirPath.split('/').filter(Boolean);
  const result = ['/'];
  let acc = '';
  for (const part of parts) {
    acc += `/${part}`;
    result.push(acc);
  }
  return result;
}

interface ToolbarBtnProps {
  icon: Parameters<typeof FaIcon>[0]['icon'];
  label: string;
  disabled?: boolean;
  tone?: 'default' | 'danger';
  onClick: () => void;
}

function ToolbarButton({
  icon,
  label,
  disabled = false,
  tone = 'default',
  onClick,
}: ToolbarBtnProps) {
  const toneClass =
    tone === 'danger'
      ? 'text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40'
      : 'text-stone-700 dark:text-[#D5D3CE] hover:bg-stone-100 dark:hover:bg-white/[0.06] hover:text-stone-950 dark:hover:text-white';

  return (
    <button
      type="button"
      disabled={disabled}
      onClick={onClick}
      className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
        disabled
          ? 'text-stone-400 dark:text-[#5B5A58] opacity-50 cursor-not-allowed'
          : `${toneClass} cursor-pointer`
      }`}
    >
      <FaIcon icon={icon} className="w-3.5 h-3.5 shrink-0" />
      <span>{label}</span>
    </button>
  );
}

export function FileManagerView({ serverName }: FileManagerViewProps) {
  const [currentPath, setCurrentPath] = useState('/var/www');
  const [treeJumpInput, setTreeJumpInput] = useState('/var/www');
  const [entries, setEntries] = useState<FileEntry[]>([]);
  const [dirTree, setDirTree] = useState<Record<string, TreeDirNode[]>>({});
  const [expandedPaths, setExpandedPaths] = useState<Set<string>>(
    () => new Set(['/', '/var', '/var/www']),
  );

  // Navigation history for Back / Forward
  const [history, setHistory] = useState<string[]>(['/var/www']);
  const [historyIndex, setHistoryIndex] = useState(0);

  // Selection & preferences
  const [selectedPaths, setSelectedPaths] = useState<Set<string>>(() => new Set());
  const [showHidden, setShowHidden] = useState(true);

  // Search state
  const [searchScope, setSearchScope] = useState<SearchScope>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [activeSearchTerm, setActiveSearchTerm] = useState<string | null>(null);
  const [searchResults, setSearchResults] = useState<FileEntry[]>([]);

  // Status state
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Context menu
  const [contextMenu, setContextMenu] = useState<ContextMenuState | null>(null);
  const contextMenuRef = useRef<HTMLDivElement | null>(null);

  // Modal states
  const [createType, setCreateType] = useState<'file' | 'dir' | null>(null);
  const [renameTarget, setRenameTarget] = useState<FileEntry | null>(null);
  const [transferMode, setTransferMode] = useState<'copy' | 'move' | null>(null);
  const [uploadOpen, setUploadOpen] = useState(false);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [emptyTrashOpen, setEmptyTrashOpen] = useState(false);
  const [permsOpen, setPermsOpen] = useState(false);
  const [compressOpen, setCompressOpen] = useState(false);
  const [extractTarget, setExtractTarget] = useState<FileEntry | null>(null);
  const [codeEditTarget, setCodeEditTarget] = useState<FileEntry | null>(null);
  const [htmlEditTarget, setHtmlEditTarget] = useState<FileEntry | null>(null);
  const [settingsOpen, setSettingsOpen] = useState(false);

  // Track which directory an edited file belongs to (supports editing from search results too)
  const [modalActionDir, setModalActionDir] = useState<string>('/var/www');

  const fetchTree = useCallback(
    async (targetPath = '/var/www', expandedList?: string[], merge = false) => {
      const res = await getFileTreeApi(
        targetPath,
        expandedList ?? Array.from(expandedPaths),
      );
      if (!res.error && res.tree) {
        if (merge) {
          setDirTree((prev) => ({ ...prev, ...res.tree }));
        } else {
          setDirTree(res.tree);
        }
      }
    },
    [expandedPaths],
  );

  const loadDirectory = useCallback(
    async (
      dirPath: string,
      options: { pushHistory?: boolean; clearSearch?: boolean } = {},
    ) => {
      const { pushHistory = true, clearSearch = true } = options;
      setLoading(true);
      setError(null);
      setContextMenu(null);
      const data = await listFilesApi(dirPath);
      if (data.error || !data.path) {
        setError(data.error || 'Failed to read directory.');
        setLoading(false);
        return;
      }
      const resolvedPath = data.path;
      setCurrentPath(resolvedPath);
      setTreeJumpInput(resolvedPath);
      setEntries(data.entries ?? []);
      setSelectedPaths(new Set());
      if (clearSearch) {
        setActiveSearchTerm(null);
        setSearchResults([]);
      }

      // Auto-expand ancestor folders in left tree and ensure their Linux children are loaded
      const nextExpanded = new Set(expandedPaths);
      for (const ancestor of getAncestorPaths(resolvedPath)) {
        nextExpanded.add(ancestor);
      }
      setExpandedPaths(nextExpanded);
      void fetchTree(resolvedPath, Array.from(nextExpanded), true);

      if (pushHistory) {
        setHistory((prev) => {
          const sliced = prev.slice(0, historyIndex + 1);
          if (sliced[sliced.length - 1] === resolvedPath) return sliced;
          const next = [...sliced, resolvedPath];
          setHistoryIndex(next.length - 1);
          return next;
        });
      }
      setLoading(false);
    },
    [expandedPaths, fetchTree, historyIndex],
  );

  useEffect(() => {
    void loadDirectory('/var/www', { pushHistory: false });
    void fetchTree('/var/www', ['/', '/var', '/var/www']);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Dismiss context menu on outside click / scroll / Escape
  useEffect(() => {
    if (!contextMenu) return;
    const handlePointerDown = (e: globalThis.MouseEvent) => {
      if (
        contextMenuRef.current &&
        !contextMenuRef.current.contains(e.target as Node)
      ) {
        setContextMenu(null);
      }
    };
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setContextMenu(null);
    };
    const handleScroll = () => setContextMenu(null);

    window.addEventListener('mousedown', handlePointerDown);
    window.addEventListener('keydown', handleKey);
    window.addEventListener('scroll', handleScroll, true);
    return () => {
      window.removeEventListener('mousedown', handlePointerDown);
      window.removeEventListener('keydown', handleKey);
      window.removeEventListener('scroll', handleScroll, true);
    };
  }, [contextMenu]);

  // Visible list (current directory or search results, filtered by showHidden)
  const displayedEntries = useMemo(() => {
    const raw = activeSearchTerm !== null ? searchResults : entries;
    const filtered = showHidden
      ? raw
      : raw.filter((item) => !item.name.startsWith('.'));
    return [...filtered].sort((a, b) => {
      if (a.type === 'dir' && b.type !== 'dir') return -1;
      if (a.type !== 'dir' && b.type === 'dir') return 1;
      return a.name.localeCompare(b.name);
    });
  }, [activeSearchTerm, searchResults, entries, showHidden]);

  const selectedEntries = useMemo(
    () => displayedEntries.filter((entry) => selectedPaths.has(entry.path)),
    [displayedEntries, selectedPaths],
  );

  const primarySelected = selectedEntries[0] ?? null;
  const singleSelected = selectedEntries.length === 1 ? selectedEntries[0] : null;
  const inTrash = currentPath === '/.trash' && activeSearchTerm === null;
  const parentPath = getParentDirectory(currentPath, '/');
  const segments = currentPath.split('/').filter(Boolean);

  const canGoBack = historyIndex > 0;
  const canGoForward = historyIndex < history.length - 1;

  const canCopyOrMove = selectedEntries.length >= 1;
  const canDownload = selectedEntries.some((e) => e.type !== 'dir');
  const canDelete = selectedEntries.length >= 1;
  const canRestore =
    selectedEntries.length >= 1 &&
    (inTrash || selectedEntries.every((e) => e.path.startsWith('/.trash/')));
  const canRename = singleSelected !== null;
  const canEdit = singleSelected !== null && singleSelected.type === 'file';
  const canPermissions = selectedEntries.length >= 1;
  const canCompress = selectedEntries.length >= 1;
  const canExtract = singleSelected !== null && singleSelected.type === 'archive';

  const allSelected =
    displayedEntries.length > 0 && selectedEntries.length === displayedEntries.length;

  const allExpanded = useMemo(() => {
    const keys = Object.keys(dirTree);
    return keys.length > 0 && keys.every((k) => expandedPaths.has(k));
  }, [dirTree, expandedPaths]);

  const handleToggleCollapseExpandAll = () => {
    if (allExpanded) {
      setExpandedPaths(new Set(['/']));
    } else {
      setExpandedPaths(new Set(['/', ...Object.keys(dirTree)]));
    }
  };

  const handleToggleTreeNode = (dirPath: string) => {
    const isCurrentlyExpanded = expandedPaths.has(dirPath);
    const next = new Set(expandedPaths);
    if (isCurrentlyExpanded) {
      next.delete(dirPath);
    } else {
      next.add(dirPath);
      void fetchTree(dirPath, Array.from(next), true);
    }
    setExpandedPaths(next);
  };

  const handleBack = () => {
    if (!canGoBack) return;
    const nextIdx = historyIndex - 1;
    setHistoryIndex(nextIdx);
    void loadDirectory(history[nextIdx], { pushHistory: false });
  };

  const handleForward = () => {
    if (!canGoForward) return;
    const nextIdx = historyIndex + 1;
    setHistoryIndex(nextIdx);
    void loadDirectory(history[nextIdx], { pushHistory: false });
  };

  const handleReload = async () => {
    await Promise.all([
      loadDirectory(currentPath, { pushHistory: false }),
      fetchTree(currentPath, Array.from(expandedPaths)),
    ]);
  };

  const handleTreeJumpSubmit = (e: FormEvent) => {
    e.preventDefault();
    void loadDirectory(treeJumpInput.trim() || '/');
  };

  const handleSearchSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const q = searchQuery.trim();
    if (!q) {
      setActiveSearchTerm(null);
      setSearchResults([]);
      return;
    }
    setError(null);
    setSelectedPaths(new Set());
    setActiveSearchTerm(q);
    const res = await searchFilesApi(q, searchScope, currentPath);
    if (res.error) {
      setError(res.error);
      setSearchResults([]);
    } else {
      setSearchResults(res.entries ?? []);
    }
  };

  const clearSearch = () => {
    setSearchQuery('');
    setActiveSearchTerm(null);
    setSearchResults([]);
    setSelectedPaths(new Set());
  };

  const postFileAction = async (
    payload: FileMutationPayload,
    successMessage?: string,
  ): Promise<boolean> => {
    setError(null);
    setNotice(null);
    const data = await mutateFilesApi(payload);
    if (data.error) {
      setError(data.error);
      return false;
    }
    if (activeSearchTerm !== null) {
      const searchRes = await searchFilesApi(activeSearchTerm, searchScope, currentPath);
      if (!searchRes.error) {
        setSearchResults(searchRes.entries ?? []);
      }
    }
    const [refreshData, treeRes] = await Promise.all([
      listFilesApi(currentPath),
      getFileTreeApi(currentPath, Array.from(expandedPaths)),
    ]);
    if (!refreshData.error) {
      setEntries(refreshData.entries ?? []);
    } else if (Array.isArray(data.entries)) {
      setEntries(data.entries);
    }
    if (!treeRes.error && treeRes.tree) {
      setDirTree(treeRes.tree);
    }
    setSelectedPaths(new Set());
    if (successMessage) setNotice(successMessage);
    return true;
  };

  const toggleRowSelection = (entry: FileEntry, additive: boolean) => {
    setSelectedPaths((prev) => {
      if (!additive) {
        return new Set([entry.path]);
      }
      const next = new Set(prev);
      if (next.has(entry.path)) next.delete(entry.path);
      else next.add(entry.path);
      return next;
    });
  };

  const openCodeEditorFor = async (entry: FileEntry) => {
    setError(null);
    const res = await readFileApi(entry.path);
    if (res.error) {
      setError(res.error);
      return;
    }
    setModalActionDir(getParentDirectory(entry.path, '/') ?? '/');
    setCodeEditTarget({
      ...(res.entry ?? entry),
      content: res.content ?? res.entry?.content ?? '',
    });
  };

  const openHtmlEditorFor = async (entry: FileEntry) => {
    setError(null);
    const res = await readFileApi(entry.path);
    if (res.error) {
      setError(res.error);
      return;
    }
    setModalActionDir(getParentDirectory(entry.path, '/') ?? '/');
    setHtmlEditTarget({
      ...(res.entry ?? entry),
      content: res.content ?? res.entry?.content ?? '',
    });
  };

  const openExtractFor = (entry: FileEntry) => {
    setModalActionDir(getParentDirectory(entry.path, '/') ?? '/');
    setExtractTarget(entry);
  };

  const handleRowDoubleClick = (entry: FileEntry) => {
    if (entry.type === 'dir') {
      void loadDirectory(entry.path);
    } else if (entry.type === 'archive') {
      openExtractFor(entry);
    } else {
      void openCodeEditorFor(entry);
    }
  };

  const openContextMenu = (
    e: MouseEvent<HTMLElement>,
    entry: FileEntry,
  ) => {
    e.preventDefault();
    e.stopPropagation();
    setSelectedPaths((prev) => (prev.has(entry.path) ? prev : new Set([entry.path])));

    const menuWidth = 220;
    const menuHeight = 360;
    const x =
      typeof window !== 'undefined'
        ? Math.min(e.clientX, window.innerWidth - menuWidth - 12)
        : e.clientX;
    const y =
      typeof window !== 'undefined'
        ? Math.min(e.clientY, window.innerHeight - menuHeight - 12)
        : e.clientY;
    setContextMenu({ x: Math.max(12, x), y: Math.max(12, y), entry });
  };

  const handleDownloadSelected = async (targets: FileEntry[]) => {
    setError(null);
    for (const item of targets) {
      if (item.type !== 'dir') {
        const res = await downloadFileApi(item.path, item.name);
        if (res.error) {
          setError(res.error);
          break;
        }
      }
    }
  };

  const openRenameFor = (entry: FileEntry) => {
    setModalActionDir(getParentDirectory(entry.path, '/') ?? '/');
    setRenameTarget(entry);
  };

  const handleRestoreEntries = async (targets: FileEntry[]) => {
    if (targets.length === 0) return;
    await postFileAction(
      {
        action: 'restore',
        dirPath: currentPath,
        names: targets.map((t) => t.name),
      },
      `Restored ${targets.length} item(s) from Trash.`,
    );
  };

  const resolveBatchDir = (targets: FileEntry[]) => {
    if (targets.length === 0) return currentPath;
    return getParentDirectory(targets[0].path, '/') ?? currentPath;
  };

  return (
    <div className="space-y-4">
      {/* cPanel Top Header: Brand/Path Context + Search + Settings */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2.5 flex-wrap">
            <h1 className="text-xl sm:text-2xl font-bold tracking-tight text-stone-900 dark:text-[#F3F1EE]">
              File Manager
            </h1>
            <span className="text-xs font-mono px-2 py-0.5 rounded-md bg-stone-100 dark:bg-white/[0.06] text-stone-600 dark:text-[#B8B6B2]">
              {serverName}
            </span>
          </div>
          <p className="text-xs text-stone-500 dark:text-[#8E8D8A] mt-1 truncate">
            Current Directory:{' '}
            <span className="font-mono font-semibold text-stone-800 dark:text-[#F3F1EE]">
              {currentPath}
            </span>
            {activeSearchTerm !== null && (
              <span className="ml-2 text-[#EA4C18] dark:text-[#FF6D3B] font-medium">
                (Search: &ldquo;{activeSearchTerm}&rdquo;)
              </span>
            )}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <form
            onSubmit={handleSearchSubmit}
            className="flex flex-wrap items-center gap-1.5"
          >
            <label htmlFor="fm-search-scope" className="text-xs font-medium text-stone-600 dark:text-[#B8B6B2]">
              Search
            </label>
            <select
              id="fm-search-scope"
              aria-label="Search scope"
              value={searchScope}
              onChange={(e) => setSearchScope(e.target.value as SearchScope)}
              className="px-2.5 py-1.5 text-xs rounded-lg border border-stone-200 dark:border-white/[0.1] bg-white dark:bg-[#151517] text-stone-800 dark:text-[#F3F1EE] focus:outline-none focus:ring-2 focus:ring-[#EA4C18]/30"
            >
              <option value="all">All Your Files</option>
              <option value="current">Current Directory</option>
            </select>
            <span className="text-xs text-stone-500 dark:text-[#8E8D8A]">for</span>
            <div className="relative">
              <input
                type="text"
                aria-label="Search files"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="nginx, index.php..."
                className="w-40 sm:w-48 pl-2.5 pr-7 py-1.5 text-xs rounded-lg border border-stone-200 dark:border-white/[0.1] bg-white dark:bg-[#151517] text-stone-900 dark:text-[#F3F1EE] placeholder:text-stone-400 dark:placeholder:text-[#6B6A68] focus:outline-none focus:ring-2 focus:ring-[#EA4C18]/30"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={clearSearch}
                  aria-label="Clear search"
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-stone-400 hover:text-stone-700 dark:hover:text-white cursor-pointer"
                >
                  <FaIcon icon="xmark" className="w-3 h-3" />
                </button>
              )}
            </div>
            <ActionButton type="submit" variant="secondary" size="xs">
              Go
            </ActionButton>
          </form>

          <ActionButton
            variant="secondary"
            size="xs"
            icon="gear"
            onClick={() => setSettingsOpen(true)}
          >
            Settings
          </ActionButton>
        </div>
      </div>

      {/* cPanel Primary Action Toolbar */}
      <PanelCard className="!p-2">
        <div className="flex flex-wrap items-center gap-0.5">
          <ToolbarButton
            icon="plus"
            label="File"
            disabled={activeSearchTerm !== null || inTrash}
            onClick={() => {
              setModalActionDir(currentPath);
              setCreateType('file');
            }}
          />
          <ToolbarButton
            icon="folder-plus"
            label="Folder"
            disabled={activeSearchTerm !== null || inTrash}
            onClick={() => {
              setModalActionDir(currentPath);
              setCreateType('dir');
            }}
          />

          <span className="h-4 w-px bg-stone-200 dark:bg-white/[0.08] mx-1 hidden sm:inline-block" />

          <ToolbarButton
            icon="copy"
            label="Copy"
            disabled={!canCopyOrMove}
            onClick={() => {
              setModalActionDir(resolveBatchDir(selectedEntries));
              setTransferMode('copy');
            }}
          />
          <ToolbarButton
            icon="arrows-up-down-left-right"
            label="Move"
            disabled={!canCopyOrMove}
            onClick={() => {
              setModalActionDir(resolveBatchDir(selectedEntries));
              setTransferMode('move');
            }}
          />
          <ToolbarButton
            icon="upload"
            label="Upload"
            disabled={activeSearchTerm !== null || inTrash}
            onClick={() => {
              setModalActionDir(currentPath);
              setUploadOpen(true);
            }}
          />
          <ToolbarButton
            icon="download"
            label="Download"
            disabled={!canDownload}
            onClick={() => void handleDownloadSelected(selectedEntries)}
          />

          <span className="h-4 w-px bg-stone-200 dark:bg-white/[0.08] mx-1 hidden sm:inline-block" />

          <ToolbarButton
            icon="trash"
            label="Delete"
            tone="danger"
            disabled={!canDelete}
            onClick={() => {
              setModalActionDir(resolveBatchDir(selectedEntries));
              setDeleteOpen(true);
            }}
          />
          <ToolbarButton
            icon="arrow-rotate-left"
            label="Restore"
            disabled={!canRestore}
            onClick={() => void handleRestoreEntries(selectedEntries)}
          />

          <span className="h-4 w-px bg-stone-200 dark:bg-white/[0.08] mx-1 hidden sm:inline-block" />

          <ToolbarButton
            icon="pen-to-square"
            label="Rename"
            disabled={!canRename}
            onClick={() => singleSelected && openRenameFor(singleSelected)}
          />
          <ToolbarButton
            icon="file-code"
            label="Edit"
            disabled={!canEdit}
            onClick={() => singleSelected && void openCodeEditorFor(singleSelected)}
          />
          <ToolbarButton
            icon="code"
            label="HTML Editor"
            disabled={!canEdit}
            onClick={() => singleSelected && void openHtmlEditorFor(singleSelected)}
          />
          <ToolbarButton
            icon="key"
            label="Permissions"
            disabled={!canPermissions}
            onClick={() => {
              setModalActionDir(resolveBatchDir(selectedEntries));
              setPermsOpen(true);
            }}
          />
          <ToolbarButton
            icon="compress"
            label="Compress"
            disabled={!canCompress}
            onClick={() => {
              setModalActionDir(resolveBatchDir(selectedEntries));
              setCompressOpen(true);
            }}
          />
          <ToolbarButton
            icon="expand"
            label="Extract"
            disabled={!canExtract}
            onClick={() => singleSelected && openExtractFor(singleSelected)}
          />
        </div>
      </PanelCard>

      {error && <BannerAlert tone="error">{error}</BannerAlert>}
      {notice && (
        <div className="px-3.5 py-2.5 rounded-xl border border-emerald-200 dark:border-emerald-500/30 bg-emerald-50 dark:bg-emerald-950/30 text-xs text-emerald-800 dark:text-emerald-300 flex items-center justify-between gap-2">
          <span className="inline-flex items-center gap-2">
            <FaIcon icon="circle-check" className="w-3.5 h-3.5 shrink-0" />
            <span>{notice}</span>
          </span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            aria-label="Dismiss message"
            className="text-emerald-600 dark:text-emerald-300 hover:opacity-75 cursor-pointer"
          >
            <FaIcon icon="xmark" className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Dual-Pane File Manager Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-[270px_1fr] gap-4 items-start">
        {/* LEFT PANE: Path Input + Collapse/Expand + Directory Tree */}
        <PanelCard className="!p-0 overflow-hidden">
          <form
            onSubmit={handleTreeJumpSubmit}
            className="p-2.5 border-b border-stone-200 dark:border-white/[0.08] flex items-center gap-1.5 bg-stone-50/70 dark:bg-[#1B1B1E]"
          >
            <button
              type="button"
              onClick={() => void loadDirectory('/')}
              title="Go to / (System Root)"
              aria-label="Go to filesystem root"
              className="w-8 h-8 rounded-lg border border-stone-200 dark:border-white/[0.1] bg-white dark:bg-[#151517] text-stone-600 dark:text-[#C5C3BE] hover:text-[#EA4C18] flex items-center justify-center shrink-0 cursor-pointer"
            >
              <FaIcon icon="house" className="w-3.5 h-3.5" />
            </button>
            <input
              type="text"
              aria-label="Directory path input"
              value={treeJumpInput}
              onChange={(e) => setTreeJumpInput(e.target.value)}
              placeholder="/"
              className="flex-1 min-w-0 px-2.5 py-1.5 text-xs font-mono rounded-lg border border-stone-200 dark:border-white/[0.1] bg-white dark:bg-[#0E0E10] text-stone-900 dark:text-[#F3F1EE] focus:outline-none focus:ring-2 focus:ring-[#EA4C18]/30"
            />
            <button
              type="submit"
              className="px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-stone-200 dark:border-white/[0.1] bg-white dark:bg-[#151517] text-stone-700 dark:text-[#F3F1EE] hover:bg-stone-100 dark:hover:bg-white/[0.06] shrink-0 cursor-pointer"
            >
              Go
            </button>
          </form>

          <div className="p-2 border-b border-stone-200 dark:border-white/[0.08]">
            <button
              type="button"
              onClick={handleToggleCollapseExpandAll}
              className="w-full py-1.5 px-3 text-xs font-medium rounded-lg border border-stone-200 dark:border-white/[0.08] bg-stone-50 dark:bg-[#1B1B1E] text-stone-700 dark:text-[#D5D3CE] hover:bg-stone-100 dark:hover:bg-white/[0.06] transition-colors cursor-pointer"
            >
              {allExpanded ? 'Collapse All' : 'Expand All'}
            </button>
          </div>

          <div className="p-2 max-h-[540px] overflow-y-auto">
            <DirectoryTree
              tree={dirTree}
              currentPath={currentPath}
              expandedPaths={expandedPaths}
              showHidden={showHidden}
              onToggleExpand={handleToggleTreeNode}
              onSelectPath={(path) => void loadDirectory(path)}
            />
          </div>
        </PanelCard>

        {/* RIGHT PANE: Secondary Nav + Breadcrumbs + File List */}
        <PanelCard className="!p-0 overflow-hidden">
          {/* Secondary Navigation Strip */}
          <div className="px-2.5 py-2 border-b border-stone-200 dark:border-white/[0.08] bg-stone-50/70 dark:bg-[#1B1B1E] flex flex-wrap items-center gap-0.5">
            <ToolbarButton
              icon="house"
              label="Home"
              onClick={() => void loadDirectory('/var/www')}
            />
            <ToolbarButton
              icon="arrow-up"
              label="Up One Level"
              disabled={parentPath === null}
              onClick={() => parentPath !== null && void loadDirectory(parentPath)}
            />
            <ToolbarButton
              icon="arrow-left"
              label="Back"
              disabled={!canGoBack}
              onClick={handleBack}
            />
            <ToolbarButton
              icon="arrow-right"
              label="Forward"
              disabled={!canGoForward}
              onClick={handleForward}
            />
            <ToolbarButton
              icon="rotate-right"
              label="Reload"
              onClick={() => void handleReload()}
            />

            <span className="h-4 w-px bg-stone-200 dark:bg-white/[0.08] mx-1 hidden sm:inline-block" />

            <ToolbarButton
              icon="square-check"
              label="Select All"
              disabled={displayedEntries.length === 0 || allSelected}
              onClick={() =>
                setSelectedPaths(new Set(displayedEntries.map((e) => e.path)))
              }
            />
            <ToolbarButton
              icon="square"
              label="Unselect All"
              disabled={selectedPaths.size === 0}
              onClick={() => setSelectedPaths(new Set())}
            />

            <span className="h-4 w-px bg-stone-200 dark:bg-white/[0.08] mx-1 hidden sm:inline-block" />

            <ToolbarButton
              icon="trash"
              label="View Trash"
              onClick={() => void loadDirectory('/.trash')}
            />
            {inTrash && (
              <ToolbarButton
                icon="xmark"
                label="Empty Trash"
                tone="danger"
                disabled={entries.length === 0}
                onClick={() => setEmptyTrashOpen(true)}
              />
            )}
          </div>

          {/* Preserved Current Directory Display & Clickable Breadcrumbs */}
          <div className="px-4 py-2.5 border-b border-stone-200 dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-2 bg-white dark:bg-[#151517]">
            <div className="flex flex-wrap items-center gap-1.5 text-xs font-mono min-w-0">
              <span className="font-sans text-[11px] font-medium uppercase tracking-wider text-stone-400 dark:text-[#6B6A68] mr-1">
                Path:
              </span>
              <button
                type="button"
                onClick={() => void loadDirectory('/')}
                aria-label="Filesystem root"
                className={`px-1.5 py-0.5 rounded transition-colors cursor-pointer ${
                  currentPath === '/'
                    ? 'bg-[#EA4C18]/15 text-[#EA4C18] dark:text-[#FF6D3B] font-semibold'
                    : 'text-[#EA4C18] dark:text-[#FF6D3B] hover:underline'
                }`}
              >
                /
              </button>

              {segments.map((seg, i) => {
                const target = '/' + segments.slice(0, i + 1).join('/');
                const isCurrent = target === currentPath;
                return (
                  <span key={target} className="inline-flex items-center gap-1.5">
                    {i > 0 && (
                      <span className="text-stone-400 dark:text-[#6B6A68]">/</span>
                    )}
                    <button
                      type="button"
                      onClick={() => void loadDirectory(target)}
                      className={`transition-colors cursor-pointer ${
                        isCurrent
                          ? 'font-semibold text-stone-900 dark:text-[#F3F1EE]'
                          : 'text-[#EA4C18] dark:text-[#FF6D3B] hover:underline'
                      }`}
                    >
                      {seg}
                    </button>
                  </span>
                );
              })}
            </div>

            <div className="flex items-center gap-2 text-xs text-stone-500 dark:text-[#8E8D8A] shrink-0">
              {selectedEntries.length > 0 && (
                <span className="font-mono tabular-nums text-[#EA4C18] dark:text-[#FF6D3B] font-medium">
                  {selectedEntries.length} selected
                </span>
              )}
              <span className="font-mono tabular-nums">
                {displayedEntries.length} item{displayedEntries.length === 1 ? '' : 's'}
              </span>
            </div>
          </div>

          {/* Search Active Banner */}
          {activeSearchTerm !== null && (
            <div className="px-4 py-2 border-b border-stone-200 dark:border-white/[0.08] bg-[#EA4C18]/8 flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="text-stone-700 dark:text-[#D5D3CE]">
                Showing <span className="font-semibold">{displayedEntries.length}</span>{' '}
                match(es) for{' '}
                <span className="font-mono font-semibold">&ldquo;{activeSearchTerm}&rdquo;</span>{' '}
                ({searchScope === 'all' ? 'All Files' : currentPath})
              </span>
              <button
                type="button"
                onClick={clearSearch}
                className="font-medium text-[#EA4C18] dark:text-[#FF6D3B] hover:underline cursor-pointer"
              >
                Return to directory
              </button>
            </div>
          )}

          {/* Desktop cPanel File Table */}
          <div className="hidden md:block overflow-x-auto min-h-[380px]">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-stone-200 dark:border-white/[0.08] bg-stone-50/50 dark:bg-[#18181B] text-[11px] font-semibold uppercase tracking-wider text-stone-500 dark:text-[#8E8D8A]">
                  <th className="w-9 py-2.5 pl-3 pr-1">
                    <input
                      type="checkbox"
                      aria-label="Select all entries"
                      checked={allSelected}
                      onChange={(e) => {
                        if (e.target.checked) {
                          setSelectedPaths(new Set(displayedEntries.map((item) => item.path)));
                        } else {
                          setSelectedPaths(new Set());
                        }
                      }}
                      className="w-3.5 h-3.5 accent-[#EA4C18] cursor-pointer"
                    />
                  </th>
                  <th className="py-2.5 px-3">Name</th>
                  <th className="py-2.5 px-3 text-right">Size</th>
                  <th className="py-2.5 px-3">Last Modified</th>
                  <th className="py-2.5 px-3">Type</th>
                  <th className="py-2.5 px-3 text-right">Permissions</th>
                  <th className="w-10 py-2.5 pr-3 text-right">
                    <span className="sr-only">Menu</span>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-stone-100 dark:divide-white/[0.05] text-xs">
                {loading ? (
                  <tr>
                    <td
                      colSpan={7}
                      className="py-16 text-center text-stone-500 dark:text-[#8E8D8A]"
                    >
                      Reading directory...
                    </td>
                  </tr>
                ) : displayedEntries.length === 0 ? (
                  <tr>
                    <td
                      colSpan={7}
                      className="py-16 text-center text-stone-500 dark:text-[#8E8D8A]"
                    >
                      {activeSearchTerm !== null
                        ? 'No files match your search query.'
                        : 'This directory is empty.'}
                    </td>
                  </tr>
                ) : (
                  displayedEntries.map((entry) => {
                    const isSelected = selectedPaths.has(entry.path);
                    return (
                      <tr
                        key={entry.path}
                        onClick={(e) =>
                          toggleRowSelection(entry, e.metaKey || e.ctrlKey)
                        }
                        onDoubleClick={() => handleRowDoubleClick(entry)}
                        onContextMenu={(e) => openContextMenu(e, entry)}
                        className={`transition-colors select-none cursor-pointer ${
                          isSelected
                            ? 'bg-[#EA4C18]/12 dark:bg-[#EA4C18]/18'
                            : 'hover:bg-stone-50 dark:hover:bg-white/[0.03]'
                        }`}
                      >
                        <td
                          className="py-2 pl-3 pr-1"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <input
                            type="checkbox"
                            aria-label={`Select ${entry.name}`}
                            checked={isSelected}
                            onChange={() => toggleRowSelection(entry, true)}
                            className="w-3.5 h-3.5 accent-[#EA4C18] cursor-pointer"
                          />
                        </td>
                        <td className="py-2 px-3">
                          <div className="flex items-center gap-2 min-w-0">
                            <FaIcon
                              icon={
                                entry.type === 'dir'
                                  ? 'folder'
                                  : entry.type === 'archive'
                                    ? 'box-archive'
                                    : 'file-lines'
                              }
                              className={`w-4 h-4 shrink-0 ${
                                entry.type === 'dir'
                                  ? 'text-amber-500'
                                  : entry.type === 'archive'
                                    ? 'text-[#EA4C18]'
                                    : 'text-stone-400 dark:text-[#8E8D8A]'
                              }`}
                            />
                            {entry.type === 'dir' ? (
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  void loadDirectory(entry.path);
                                }}
                                className="font-mono font-semibold text-stone-900 dark:text-[#F3F1EE] hover:text-[#EA4C18] dark:hover:text-[#FF6D3B] hover:underline truncate cursor-pointer text-left"
                              >
                                {entry.name}
                              </button>
                            ) : (
                              <span className="font-mono text-stone-800 dark:text-[#E5E3DE] truncate">
                                {entry.name}
                              </span>
                            )}
                            {activeSearchTerm !== null && (
                              <span className="font-mono text-[11px] text-stone-400 dark:text-[#6B6A68] truncate">
                                ({getParentDirectory(entry.path, '/')})
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="py-2 px-3 text-right font-mono tabular-nums text-stone-600 dark:text-[#B8B6B2]">
                          {entry.type === 'dir' ? '4 KB' : formatBytes(entry.sizeBytes)}
                        </td>
                        <td className="py-2 px-3 font-mono tabular-nums text-stone-500 dark:text-[#8E8D8A] whitespace-nowrap">
                          {entry.modifiedAt}
                        </td>
                        <td className="py-2 px-3 font-mono text-stone-500 dark:text-[#8E8D8A] whitespace-nowrap">
                          {getMimeLabel(entry)}
                        </td>
                        <td className="py-2 px-3 text-right font-mono tabular-nums text-stone-700 dark:text-[#D5D3CE]">
                          {entry.permissions}
                        </td>
                        <td
                          className="py-2 pr-3 text-right"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <button
                            type="button"
                            aria-label={`Actions for ${entry.name}`}
                            onClick={(e) => openContextMenu(e, entry)}
                            className="p-1 rounded-md text-stone-400 hover:text-stone-900 dark:hover:text-white hover:bg-stone-100 dark:hover:bg-white/[0.08] cursor-pointer"
                          >
                            <FaIcon icon="ellipsis-vertical" className="w-3.5 h-3.5" />
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {/* Mobile Card List */}
          <div className="md:hidden divide-y divide-stone-100 dark:divide-white/[0.06]">
            {loading ? (
              <div className="p-8 text-center text-xs text-stone-500 dark:text-[#8E8D8A]">
                Reading directory...
              </div>
            ) : displayedEntries.length === 0 ? (
              <div className="p-8 text-center text-xs text-stone-500 dark:text-[#8E8D8A]">
                {activeSearchTerm !== null
                  ? 'No files match your search query.'
                  : 'This directory is empty.'}
              </div>
            ) : (
              displayedEntries.map((entry) => {
                const isSelected = selectedPaths.has(entry.path);
                return (
                  <div
                    key={entry.path}
                    onClick={() => toggleRowSelection(entry, true)}
                    className={`p-3.5 space-y-2 transition-colors ${
                      isSelected ? 'bg-[#EA4C18]/10' : ''
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <input
                          type="checkbox"
                          aria-label={`Select ${entry.name}`}
                          checked={isSelected}
                          onChange={() => toggleRowSelection(entry, true)}
                          onClick={(e) => e.stopPropagation()}
                          className="w-4 h-4 accent-[#EA4C18] shrink-0"
                        />
                        <FaIcon
                          icon={
                            entry.type === 'dir'
                              ? 'folder'
                              : entry.type === 'archive'
                                ? 'box-archive'
                                : 'file-lines'
                          }
                          className={`w-4 h-4 shrink-0 ${
                            entry.type === 'dir'
                              ? 'text-amber-500'
                              : entry.type === 'archive'
                                ? 'text-[#EA4C18]'
                                : 'text-stone-400'
                          }`}
                        />
                        {entry.type === 'dir' ? (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              void loadDirectory(entry.path);
                            }}
                            className="font-mono text-sm font-semibold text-[#EA4C18] dark:text-[#FF6D3B] truncate text-left"
                          >
                            {entry.name}
                          </button>
                        ) : (
                          <span className="font-mono text-sm font-medium text-stone-900 dark:text-[#F3F1EE] truncate">
                            {entry.name}
                          </span>
                        )}
                      </div>

                      <button
                        type="button"
                        aria-label={`Actions for ${entry.name}`}
                        onClick={(e) => openContextMenu(e, entry)}
                        className="p-1.5 rounded-lg text-stone-500 hover:bg-stone-100 dark:hover:bg-white/[0.08] shrink-0"
                      >
                        <FaIcon icon="ellipsis-vertical" className="w-4 h-4" />
                      </button>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 pl-6 text-[11px] font-mono tabular-nums text-stone-500 dark:text-[#8E8D8A]">
                      <span>{entry.type === 'dir' ? '4 KB' : formatBytes(entry.sizeBytes)}</span>
                      <span aria-hidden="true">·</span>
                      <span>{entry.permissions}</span>
                      <span aria-hidden="true">·</span>
                      <span>{entry.modifiedAt}</span>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </PanelCard>
      </div>

      {/* Right-Click / Row Action Context Menu */}
      {contextMenu && (
        <div
          ref={contextMenuRef}
          style={{ left: `${contextMenu.x}px`, top: `${contextMenu.y}px` }}
          role="menu"
          className="fixed z-40 w-52 rounded-xl border border-stone-200 dark:border-white/[0.12] bg-white dark:bg-[#19191C] shadow-2xl py-1.5 text-xs"
        >
          {contextMenu.entry.type === 'dir' ? (
            <button
              type="button"
              onClick={() => {
                const target = contextMenu.entry.path;
                setContextMenu(null);
                void loadDirectory(target);
              }}
              className="w-full px-3 py-1.5 text-left flex items-center gap-2.5 text-stone-800 dark:text-[#F3F1EE] hover:bg-stone-100 dark:hover:bg-white/[0.06] cursor-pointer"
            >
              <FaIcon icon="folder-open" className="w-3.5 h-3.5 text-amber-500" />
              <span>Open</span>
            </button>
          ) : (
            <>
              {contextMenu.entry.type === 'file' && (
                <>
                  <button
                    type="button"
                    onClick={() => {
                      const target = contextMenu.entry;
                      setContextMenu(null);
                      void openCodeEditorFor(target);
                    }}
                    className="w-full px-3 py-1.5 text-left flex items-center gap-2.5 text-stone-800 dark:text-[#F3F1EE] hover:bg-stone-100 dark:hover:bg-white/[0.06] cursor-pointer"
                  >
                    <FaIcon icon="file-code" className="w-3.5 h-3.5 text-[#EA4C18]" />
                    <span>Edit</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      const target = contextMenu.entry;
                      setContextMenu(null);
                      void openHtmlEditorFor(target);
                    }}
                    className="w-full px-3 py-1.5 text-left flex items-center gap-2.5 text-stone-800 dark:text-[#F3F1EE] hover:bg-stone-100 dark:hover:bg-white/[0.06] cursor-pointer"
                  >
                    <FaIcon icon="code" className="w-3.5 h-3.5 text-stone-500" />
                    <span>HTML Editor</span>
                  </button>
                </>
              )}
              <button
                type="button"
                onClick={() => {
                  const target = contextMenu.entry;
                  setContextMenu(null);
                  void handleDownloadSelected([target]);
                }}
                className="w-full px-3 py-1.5 text-left flex items-center gap-2.5 text-stone-800 dark:text-[#F3F1EE] hover:bg-stone-100 dark:hover:bg-white/[0.06] cursor-pointer"
              >
                <FaIcon icon="download" className="w-3.5 h-3.5 text-stone-500" />
                <span>Download</span>
              </button>
            </>
          )}

          <div className="my-1 border-t border-stone-200 dark:border-white/[0.08]" />

          <button
            type="button"
            onClick={() => {
              const target = contextMenu.entry;
              setContextMenu(null);
              setModalActionDir(getParentDirectory(target.path, '/') ?? '/');
              setSelectedPaths(new Set([target.path]));
              setTransferMode('move');
            }}
            className="w-full px-3 py-1.5 text-left flex items-center gap-2.5 text-stone-800 dark:text-[#F3F1EE] hover:bg-stone-100 dark:hover:bg-white/[0.06] cursor-pointer"
          >
            <FaIcon icon="arrows-up-down-left-right" className="w-3.5 h-3.5 text-stone-500" />
            <span>Move</span>
          </button>
          <button
            type="button"
            onClick={() => {
              const target = contextMenu.entry;
              setContextMenu(null);
              setModalActionDir(getParentDirectory(target.path, '/') ?? '/');
              setSelectedPaths(new Set([target.path]));
              setTransferMode('copy');
            }}
            className="w-full px-3 py-1.5 text-left flex items-center gap-2.5 text-stone-800 dark:text-[#F3F1EE] hover:bg-stone-100 dark:hover:bg-white/[0.06] cursor-pointer"
          >
            <FaIcon icon="copy" className="w-3.5 h-3.5 text-stone-500" />
            <span>Copy</span>
          </button>
          <button
            type="button"
            onClick={() => {
              const target = contextMenu.entry;
              setContextMenu(null);
              openRenameFor(target);
            }}
            className="w-full px-3 py-1.5 text-left flex items-center gap-2.5 text-stone-800 dark:text-[#F3F1EE] hover:bg-stone-100 dark:hover:bg-white/[0.06] cursor-pointer"
          >
            <FaIcon icon="pen-to-square" className="w-3.5 h-3.5 text-stone-500" />
            <span>Rename</span>
          </button>
          <button
            type="button"
            onClick={() => {
              const target = contextMenu.entry;
              setContextMenu(null);
              setModalActionDir(getParentDirectory(target.path, '/') ?? '/');
              setSelectedPaths(new Set([target.path]));
              setPermsOpen(true);
            }}
            className="w-full px-3 py-1.5 text-left flex items-center gap-2.5 text-stone-800 dark:text-[#F3F1EE] hover:bg-stone-100 dark:hover:bg-white/[0.06] cursor-pointer"
          >
            <FaIcon icon="key" className="w-3.5 h-3.5 text-stone-500" />
            <span>Change Permissions</span>
          </button>
          <button
            type="button"
            onClick={() => {
              const target = contextMenu.entry;
              setContextMenu(null);
              setModalActionDir(getParentDirectory(target.path, '/') ?? '/');
              setSelectedPaths(new Set([target.path]));
              setCompressOpen(true);
            }}
            className="w-full px-3 py-1.5 text-left flex items-center gap-2.5 text-stone-800 dark:text-[#F3F1EE] hover:bg-stone-100 dark:hover:bg-white/[0.06] cursor-pointer"
          >
            <FaIcon icon="compress" className="w-3.5 h-3.5 text-stone-500" />
            <span>Compress</span>
          </button>
          {contextMenu.entry.type === 'archive' && (
            <button
              type="button"
              onClick={() => {
                const target = contextMenu.entry;
                setContextMenu(null);
                openExtractFor(target);
              }}
              className="w-full px-3 py-1.5 text-left flex items-center gap-2.5 text-stone-800 dark:text-[#F3F1EE] hover:bg-stone-100 dark:hover:bg-white/[0.06] cursor-pointer"
            >
              <FaIcon icon="expand" className="w-3.5 h-3.5 text-stone-500" />
              <span>Extract</span>
            </button>
          )}

          {contextMenu.entry.path.startsWith('/.trash/') && (
            <button
              type="button"
              onClick={() => {
                const target = contextMenu.entry;
                setContextMenu(null);
                void handleRestoreEntries([target]);
              }}
              className="w-full px-3 py-1.5 text-left flex items-center gap-2.5 text-emerald-700 dark:text-emerald-400 hover:bg-emerald-50 dark:hover:bg-emerald-950/40 cursor-pointer"
            >
              <FaIcon icon="arrow-rotate-left" className="w-3.5 h-3.5" />
              <span>Restore</span>
            </button>
          )}

          <div className="my-1 border-t border-stone-200 dark:border-white/[0.08]" />

          <button
            type="button"
            onClick={() => {
              const target = contextMenu.entry;
              setContextMenu(null);
              setModalActionDir(getParentDirectory(target.path, '/') ?? '/');
              setSelectedPaths(new Set([target.path]));
              setDeleteOpen(true);
            }}
            className="w-full px-3 py-1.5 text-left flex items-center gap-2.5 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 cursor-pointer"
          >
            <FaIcon icon="trash" className="w-3.5 h-3.5" />
            <span>Delete</span>
          </button>
        </div>
      )}

      {/* Modal Dialogs for Every File Manager Action */}
      <CreateEntryModal
        open={createType !== null}
        type={createType ?? 'file'}
        currentPath={modalActionDir}
        onClose={() => setCreateType(null)}
        onSubmit={async (name) => {
          const ok = await postFileAction(
            {
              action: 'create',
              dirPath: modalActionDir,
              name,
              type: createType ?? 'file',
              content:
                createType === 'file' ? '# Created via NEXUS File Manager\n' : undefined,
            },
            `Created ${createType === 'dir' ? 'folder' : 'file'} "${name}".`,
          );
          if (ok) setCreateType(null);
        }}
      />

      <RenameModal
        entry={renameTarget}
        onClose={() => setRenameTarget(null)}
        onSubmit={async (newName) => {
          if (!renameTarget) return;
          const ok = await postFileAction(
            {
              action: 'rename',
              dirPath: modalActionDir,
              name: renameTarget.name,
              newName,
            },
            `Renamed "${renameTarget.name}" to "${newName}".`,
          );
          if (ok) setRenameTarget(null);
        }}
      />

      <TransferModal
        mode={transferMode}
        selectedEntries={selectedEntries}
        currentPath={modalActionDir}
        onClose={() => setTransferMode(null)}
        onSubmit={async (targetDir) => {
          if (!transferMode) return;
          const ok = await postFileAction(
            {
              action: transferMode,
              dirPath: modalActionDir,
              names: selectedEntries.map((e) => e.name),
              targetDir,
            },
            `${transferMode === 'copy' ? 'Copied' : 'Moved'} ${selectedEntries.length} item(s) to ${targetDir}.`,
          );
          if (ok) setTransferMode(null);
        }}
      />

      <UploadModal
        open={uploadOpen}
        currentPath={modalActionDir}
        onClose={() => setUploadOpen(false)}
        onSubmit={async (files) => {
          const ok = await postFileAction(
            {
              action: 'upload',
              dirPath: modalActionDir,
              files,
            },
            `Uploaded ${files.length} file(s) to ${modalActionDir}.`,
          );
          if (ok) setUploadOpen(false);
        }}
      />

      <DeleteFilesModal
        open={deleteOpen}
        entries={selectedEntries}
        inTrash={inTrash || Boolean(primarySelected?.path.startsWith('/.trash/'))}
        onClose={() => setDeleteOpen(false)}
        onConfirm={async (permanent) => {
          const ok = await postFileAction(
            {
              action: 'delete',
              dirPath: modalActionDir,
              names: selectedEntries.map((e) => e.name),
              permanent,
            },
            permanent
              ? `Permanently deleted ${selectedEntries.length} item(s).`
              : `Moved ${selectedEntries.length} item(s) to Trash.`,
          );
          if (ok) setDeleteOpen(false);
        }}
      />

      <FmModalFrame
        open={emptyTrashOpen}
        title="Empty Trash"
        subtitle="Permanently remove all items inside /.trash"
        onClose={() => setEmptyTrashOpen(false)}
      >
        <div className="space-y-4">
          <p className="text-sm text-stone-700 dark:text-[#D5D3CE]">
            Are you sure you want to permanently erase all items in Trash? This action cannot be undone.
          </p>
          <div className="flex items-center justify-end gap-2 pt-2 border-t border-stone-200 dark:border-white/[0.08]">
            <ActionButton
              variant="secondary"
              size="sm"
              onClick={() => setEmptyTrashOpen(false)}
            >
              Cancel
            </ActionButton>
            <ActionButton
              variant="danger"
              size="sm"
              onClick={async () => {
                const ok = await postFileAction(
                  { action: 'empty-trash', dirPath: '/.trash' },
                  'Trash emptied permanently.',
                );
                if (ok) setEmptyTrashOpen(false);
              }}
            >
              Empty Trash
            </ActionButton>
          </div>
        </div>
      </FmModalFrame>

      <PermissionsModal
        open={permsOpen}
        entries={selectedEntries}
        onClose={() => setPermsOpen(false)}
        onSubmit={async (octal) => {
          const ok = await postFileAction(
            {
              action: 'chmod',
              dirPath: modalActionDir,
              names: selectedEntries.map((e) => e.name),
              permissions: octal,
            },
            `Updated permissions to ${octal}.`,
          );
          if (ok) setPermsOpen(false);
        }}
      />

      <CompressModal
        open={compressOpen}
        entries={selectedEntries}
        currentPath={modalActionDir}
        onClose={() => setCompressOpen(false)}
        onSubmit={async (archiveName, format) => {
          const ok = await postFileAction(
            {
              action: 'compress',
              dirPath: modalActionDir,
              names: selectedEntries.map((e) => e.name),
              archiveName,
              format,
            },
            `Created archive ${archiveName}.${format}.`,
          );
          if (ok) setCompressOpen(false);
        }}
      />

      <ExtractModal
        entry={extractTarget}
        currentPath={modalActionDir}
        onClose={() => setExtractTarget(null)}
        onSubmit={async (targetDir) => {
          if (!extractTarget) return;
          const ok = await postFileAction(
            {
              action: 'extract',
              dirPath: modalActionDir,
              name: extractTarget.name,
              targetDir,
            },
            `Extracted "${extractTarget.name}" into ${targetDir}.`,
          );
          if (ok) setExtractTarget(null);
        }}
      />

      <CodeEditorModal
        entry={codeEditTarget}
        onClose={() => setCodeEditTarget(null)}
        onSave={async (content, closeAfter) => {
          if (!codeEditTarget) return;
          const ok = await postFileAction(
            {
              action: 'save',
              dirPath: modalActionDir,
              name: codeEditTarget.name,
              content,
            },
            `Saved "${codeEditTarget.name}".`,
          );
          if (ok) {
            if (closeAfter) {
              setCodeEditTarget(null);
            } else {
              setCodeEditTarget((prev) =>
                prev ? { ...prev, content } : prev,
              );
            }
          }
        }}
      />

      <HtmlEditorModal
        entry={htmlEditTarget}
        onClose={() => setHtmlEditTarget(null)}
        onSave={async (content, closeAfter) => {
          if (!htmlEditTarget) return;
          const ok = await postFileAction(
            {
              action: 'save',
              dirPath: modalActionDir,
              name: htmlEditTarget.name,
              content,
            },
            `Saved "${htmlEditTarget.name}".`,
          );
          if (ok) {
            if (closeAfter) {
              setHtmlEditTarget(null);
            } else {
              setHtmlEditTarget((prev) =>
                prev ? { ...prev, content } : prev,
              );
            }
          }
        }}
      />

      <FileManagerSettingsModal
        open={settingsOpen}
        showHidden={showHidden}
        onToggleHidden={setShowHidden}
        onClose={() => setSettingsOpen(false)}
      />
    </div>
  );
}
