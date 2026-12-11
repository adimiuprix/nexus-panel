import { FaIcon } from '../FaIcon';

export interface TreeDirNode {
  name: string;
  path: string;
}

interface DirectoryTreeProps {
  tree: Record<string, TreeDirNode[]>;
  currentPath: string;
  expandedPaths: Set<string>;
  showHidden: boolean;
  onToggleExpand: (path: string) => void;
  onSelectPath: (path: string) => void;
}

export function DirectoryTree({
  tree,
  currentPath,
  expandedPaths,
  showHidden,
  onToggleExpand,
  onSelectPath,
}: DirectoryTreeProps) {
  const renderNode = (node: TreeDirNode, depth: number) => {
    const rawChildren = tree[node.path] ?? [];
    const children = showHidden
      ? rawChildren
      : rawChildren.filter((child) => !child.name.startsWith('.'));
    const isExpanded = expandedPaths.has(node.path);
    const isActive = currentPath === node.path;
    const hasChildren = children.length > 0;

    return (
      <div key={node.path}>
        <div
          style={{ paddingLeft: `${depth * 14 + 6}px` }}
          className={`flex items-center gap-1 pr-2 py-1 rounded-lg text-xs transition-colors ${
            isActive
              ? 'bg-[#EA4C18]/12 text-[#EA4C18] dark:text-[#FF6D3B] font-semibold'
              : 'text-stone-700 dark:text-[#C5C3BE] hover:bg-stone-100 dark:hover:bg-white/[0.05]'
          }`}
        >
          <button
            type="button"
            onClick={() => onToggleExpand(node.path)}
            aria-label={isExpanded ? `Collapse ${node.name}` : `Expand ${node.name}`}
            className={`w-4 h-4 flex items-center justify-center rounded shrink-0 cursor-pointer ${
              hasChildren
                ? 'text-stone-500 dark:text-[#8E8D8A] hover:text-stone-900 dark:hover:text-white'
                : 'opacity-0 pointer-events-none'
            }`}
          >
            <FaIcon
              icon={isExpanded ? 'chevron-down' : 'chevron-right'}
              className="w-2.5 h-2.5"
            />
          </button>

          <button
            type="button"
            onClick={() => onSelectPath(node.path)}
            className="flex items-center gap-1.5 min-w-0 flex-1 text-left py-0.5 cursor-pointer"
          >
            <FaIcon
              icon={isActive || isExpanded ? 'folder-open' : 'folder'}
              className={`w-3.5 h-3.5 shrink-0 ${
                isActive ? 'text-[#EA4C18]' : 'text-amber-500'
              }`}
            />
            <span className="font-mono truncate">{node.name}</span>
          </button>
        </div>

        {isExpanded && hasChildren && (
          <div>{children.map((child) => renderNode(child, depth + 1))}</div>
        )}
      </div>
    );
  };

  const rootChildrenRaw = tree['/'] ?? [];
  const rootChildren = showHidden
    ? rootChildrenRaw
    : rootChildrenRaw.filter((child) => !child.name.startsWith('.'));
  const rootExpanded = expandedPaths.has('/');
  const rootActive = currentPath === '/';

  return (
    <div className="space-y-0.5 select-none">
      <div
        className={`flex items-center gap-1 px-1.5 py-1 rounded-lg text-xs transition-colors ${
          rootActive
            ? 'bg-[#EA4C18]/12 text-[#EA4C18] dark:text-[#FF6D3B] font-semibold'
            : 'text-stone-800 dark:text-[#F3F1EE] hover:bg-stone-100 dark:hover:bg-white/[0.05]'
        }`}
      >
        <button
          type="button"
          onClick={() => onToggleExpand('/')}
          aria-label={rootExpanded ? 'Collapse root' : 'Expand root'}
          className="w-4 h-4 flex items-center justify-center rounded text-stone-500 dark:text-[#8E8D8A] hover:text-stone-900 dark:hover:text-white cursor-pointer shrink-0"
        >
          <FaIcon
            icon={rootExpanded ? 'chevron-down' : 'chevron-right'}
            className="w-2.5 h-2.5"
          />
        </button>
        <button
          type="button"
          onClick={() => onSelectPath('/')}
          className="flex items-center gap-1.5 min-w-0 flex-1 text-left py-0.5 cursor-pointer"
        >
          <FaIcon icon="house" className="w-3.5 h-3.5 text-[#EA4C18] shrink-0" />
          <span className="font-mono font-semibold truncate">/ (System Root)</span>
        </button>
      </div>

      {rootExpanded && (
        <div>{rootChildren.map((child) => renderNode(child, 1))}</div>
      )}
    </div>
  );
}
