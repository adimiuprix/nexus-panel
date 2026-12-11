import type { IconProp } from '@fortawesome/fontawesome-svg-core';
import { Link } from 'react-router';
import { getSectionPath } from '../routes/navConfig';
import type { NavSectionId } from '../types/nexus';
import { FaIcon } from './FaIcon';

export interface NavGroup {
  label: string;
  items: { id: NavSectionId; label: string; icon: IconProp; badgeCount?: number }[];
}

interface SidebarProps {
  groups: NavGroup[];
  activeId: NavSectionId;
  collapsed: boolean;
  mobileOpen: boolean;
  onSelect?: (id: NavSectionId) => void;
  onToggleCollapse: () => void;
  onCloseMobile: () => void;
  onOpenCommandPalette: () => void;
  onLogout?: () => void;
}

export function Sidebar({
  groups,
  activeId,
  collapsed,
  mobileOpen,
  onSelect,
  onToggleCollapse,
  onCloseMobile,
  onOpenCommandPalette,
  onLogout,
}: SidebarProps) {
  const renderSearchTrigger = (isMobileDrawer: boolean) => (
    <div className="px-3 pt-3">
      <button
        type="button"
        onClick={() => {
          if (isMobileDrawer) onCloseMobile();
          onOpenCommandPalette();
        }}
        aria-label="Open command search"
        title={collapsed && !isMobileDrawer ? 'Search (Ctrl+K)' : undefined}
        className={`w-full flex items-center ${
          collapsed && !isMobileDrawer ? 'justify-center px-2' : 'justify-between px-3'
        } py-2 rounded-xl border border-stone-200 dark:border-white/[0.08] bg-stone-50 dark:bg-[#151517] text-stone-500 dark:text-[#8E8D8A] hover:text-stone-900 dark:hover:text-[#F3F1EE] hover:border-stone-300 dark:hover:border-white/[0.16] transition-colors cursor-pointer`}
      >
        <span className="flex items-center gap-2.5 min-w-0">
          <FaIcon icon="magnifying-glass" className="w-3.5 h-3.5 shrink-0" />
          {(!collapsed || isMobileDrawer) && (
            <span className="text-xs font-medium truncate">Search</span>
          )}
        </span>
        {(!collapsed || isMobileDrawer) && (
          <kbd className="font-mono text-[10px] px-1.5 py-0.5 rounded-md bg-white dark:bg-[#1E1E22] border border-stone-200 dark:border-white/[0.08] text-stone-500 dark:text-[#8E8D8A]">
            ⌘ K
          </kbd>
        )}
      </button>
    </div>
  );

  const renderNavList = (isMobileDrawer: boolean) => (
    <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5" aria-label="Primary Navigation">
      {groups.map((group) => (
        <div key={group.label}>
          {(!collapsed || isMobileDrawer) && (
            <div className="px-3 mb-2 text-[11px] font-semibold uppercase tracking-[0.08em] text-stone-400 dark:text-[#6B6A67]">
              {group.label}
            </div>
          )}
          <div className="space-y-1">
            {group.items.map((item) => {
              const active = activeId === item.id;
              return (
                <Link
                  key={item.id}
                  to={getSectionPath(item.id)}
                  onClick={() => {
                    if (isMobileDrawer) onCloseMobile();
                  }}
                  title={collapsed && !isMobileDrawer ? item.label : undefined}
                  aria-current={active ? 'page' : undefined}
                  className={`w-full flex items-center ${
                    collapsed && !isMobileDrawer ? 'justify-center px-2' : 'justify-between px-3'
                  } gap-2.5 py-2 rounded-xl text-sm font-medium transition-colors cursor-pointer whitespace-nowrap ${
                    active
                      ? 'bg-[#EA4C18] text-white shadow-xs'
                      : 'text-stone-600 dark:text-[#9A9894] hover:bg-stone-100 dark:hover:bg-white/[0.05] hover:text-stone-900 dark:hover:text-[#F3F1EE]'
                  }`}
                >
                  <span className="flex items-center gap-2.5 min-w-0">
                    <FaIcon
                      icon={item.icon}
                      className={`w-4 h-4 shrink-0 ${
                        active ? 'text-white' : 'text-stone-400 dark:text-[#6B6A67]'
                      }`}
                    />
                    {(!collapsed || isMobileDrawer) && (
                      <span className="truncate">{item.label}</span>
                    )}
                  </span>
                  {(!collapsed || isMobileDrawer) && item.badgeCount !== undefined && item.badgeCount > 0 && (
                    <span
                      className={`font-mono tabular-nums min-w-[20px] h-5 px-1.5 rounded-full text-[11px] font-semibold inline-flex items-center justify-center ${
                        active
                          ? 'bg-white/20 text-white'
                          : 'bg-stone-900 text-white dark:bg-[#F3F1EE] dark:text-[#0C0C0D]'
                      }`}
                    >
                      {item.badgeCount}
                    </span>
                  )}
                </Link>
              );
            })}
          </div>
        </div>
      ))}
    </nav>
  );

  const renderBottomCard = (isMobileDrawer: boolean) => {
    if (collapsed && !isMobileDrawer) return null;
    return (
      <div className="p-3 border-t border-stone-200 dark:border-white/[0.08]">
        <div className="rounded-2xl border border-stone-200 dark:border-white/[0.08] bg-stone-50 dark:bg-[#151517] p-3.5">
          <div className="flex items-center gap-2 mb-1.5">
            <span className="w-6 h-6 rounded-lg bg-[#EA4C18]/15 text-[#EA4C18] flex items-center justify-center shrink-0">
              <FaIcon icon="heart-pulse" className="w-3.5 h-3.5" />
            </span>
            <span className="text-xs font-semibold text-stone-900 dark:text-[#F3F1EE]">
              VPS Health &amp; Tuning
            </span>
          </div>
          <p className="text-[11px] leading-relaxed text-stone-500 dark:text-[#8E8D8A] mb-3">
            Monitor CPU, RAM, Disk I/O, and run root-cause diagnostics on this VPS.
          </p>
          <Link
            to={getSectionPath('monitoring')}
            onClick={() => {
              if (isMobileDrawer) onCloseMobile();
            }}
            className="block text-center w-full py-1.5 px-3 rounded-full bg-[#EA4C18] hover:bg-[#D43F0E] text-white text-xs font-semibold transition-colors cursor-pointer"
          >
            Open VPS Monitor
          </Link>
        </div>
      </div>
    );
  };

  return (
    <>
      {/* Desktop Collapsible Sidebar */}
      <aside
        className={`hidden lg:flex flex-col shrink-0 border-r border-stone-200 dark:border-white/[0.08] bg-white dark:bg-[#0C0C0D] transition-[width] duration-200 ${
          collapsed ? 'w-[72px]' : 'w-[260px]'
        }`}
      >
        <div className="h-16 px-4 flex items-center justify-between border-b border-stone-200 dark:border-white/[0.08]">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded-xl bg-[#EA4C18] text-white flex items-center justify-center shrink-0 shadow-xs">
              <FaIcon icon="server" className="w-4 h-4" />
            </div>
            {!collapsed && (
              <span className="font-display font-bold text-lg tracking-tight text-stone-900 dark:text-[#F3F1EE] whitespace-nowrap">
                NEXUS
              </span>
            )}
          </div>
          <button
            type="button"
            onClick={onToggleCollapse}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="w-7 h-7 rounded-full border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#151517] text-stone-500 dark:text-[#8E8D8A] hover:text-stone-900 dark:hover:text-[#F3F1EE] flex items-center justify-center transition-colors cursor-pointer shrink-0"
          >
            <FaIcon icon={collapsed ? 'chevron-right' : 'chevron-left'} className="w-3 h-3" />
          </button>
        </div>

        {renderSearchTrigger(false)}
        {renderNavList(false)}
        {renderBottomCard(false)}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div className="fixed inset-0 bg-black/70 backdrop-blur-xs" onClick={onCloseMobile} />
          <aside className="relative z-10 w-72 max-w-[85vw] h-full flex flex-col bg-white dark:bg-[#0C0C0D] border-r border-stone-200 dark:border-white/[0.08] shadow-xl">
            <div className="h-16 px-4 flex items-center justify-between border-b border-stone-200 dark:border-white/[0.08]">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-xl bg-[#EA4C18] text-white flex items-center justify-center">
                  <FaIcon icon="server" className="w-4 h-4" />
                </div>
                <span className="font-display font-bold text-lg text-stone-900 dark:text-[#F3F1EE]">
                  NEXUS
                </span>
              </div>
              <button
                type="button"
                onClick={onCloseMobile}
                aria-label="Close navigation menu"
                className="p-2 rounded-full text-stone-500 hover:bg-stone-100 dark:hover:bg-white/[0.06] cursor-pointer"
              >
                <FaIcon icon="xmark" className="w-4 h-4" />
              </button>
            </div>
            {renderSearchTrigger(true)}
            {renderNavList(true)}
            {renderBottomCard(true)}
            {onLogout && (
              <div className="p-3 border-t border-stone-200 dark:border-white/[0.08]">
                <button
                  type="button"
                  onClick={() => {
                    onCloseMobile();
                    onLogout();
                  }}
                  className="w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-sm font-medium text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 cursor-pointer"
                >
                  <FaIcon icon="right-from-bracket" className="w-4 h-4" />
                  <span>Sign Out</span>
                </button>
              </div>
            )}
          </aside>
        </div>
      )}
    </>
  );
}
