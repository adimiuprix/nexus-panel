import type { NavSectionId, ServerNode, UserAccount } from '../types/nexus';
import adminAvatarUrl from '../assets/images/avatar_admin_operator_1796173647369.jpg';
import { FaIcon } from './FaIcon';

interface TopBarProps {
  sectionTitle: string;
  sectionGroup: string;
  sectionSlug?: string | null;
  onClearSlug?: () => void;
  server: ServerNode;
  onOpenMobileMenu: () => void;
  onOpenCommandPalette: () => void;
  canGoBack: boolean;
  canGoForward: boolean;
  onBack: () => void;
  onForward: () => void;
  theme: 'light' | 'dark';
  onToggleTheme: () => void;
  unreadAlerts: number;
  onNavigate: (id: NavSectionId) => void;
  currentUser: UserAccount;
  onLogout: () => void;
}

export function TopBar({
  sectionTitle,
  sectionGroup,
  sectionSlug,
  onClearSlug,
  server,
  onOpenMobileMenu,
  onOpenCommandPalette,
  canGoBack,
  canGoForward,
  onBack,
  onForward,
  theme,
  onToggleTheme,
  unreadAlerts,
  onNavigate,
  currentUser,
  onLogout,
}: TopBarProps) {
  return (
    <header className="h-16 shrink-0 border-b border-stone-200 dark:border-white/[0.08] bg-white dark:bg-[#0C0C0D] px-4 lg:px-6 flex items-center justify-between gap-3">
      {/* Left: Mobile Drawer Button + History Arrows + Breadcrumbs */}
      <div className="flex items-center gap-2 sm:gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="lg:hidden p-2 rounded-full border border-stone-200 dark:border-white/[0.1] text-stone-600 dark:text-[#F3F1EE] hover:bg-stone-100 dark:hover:bg-white/[0.06] cursor-pointer shrink-0"
        >
          <FaIcon icon="bars" className="w-4 h-4" />
        </button>

        <div className="hidden sm:flex items-center gap-1.5 shrink-0">
          <button
            type="button"
            onClick={onBack}
            disabled={!canGoBack}
            aria-label="Navigate back"
            className="w-8 h-8 rounded-full border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#151517] text-stone-600 dark:text-[#B8B6B2] hover:text-stone-900 dark:hover:text-[#F3F1EE] disabled:opacity-35 disabled:cursor-not-allowed flex items-center justify-center transition-colors cursor-pointer"
          >
            <FaIcon icon="arrow-left" className="w-3 h-3" />
          </button>
          <button
            type="button"
            onClick={onForward}
            disabled={!canGoForward}
            aria-label="Navigate forward"
            className="w-8 h-8 rounded-full border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#151517] text-stone-600 dark:text-[#B8B6B2] hover:text-stone-900 dark:hover:text-[#F3F1EE] disabled:opacity-35 disabled:cursor-not-allowed flex items-center justify-center transition-colors cursor-pointer"
          >
            <FaIcon icon="arrow-right" className="w-3 h-3" />
          </button>
        </div>

        <div className="flex items-center gap-2 text-sm min-w-0 pl-0.5">
          <span
            className={`${
              sectionSlug ? 'hidden 2xl:inline-flex' : 'hidden md:inline-flex'
            } items-center gap-2 text-stone-400 dark:text-[#6B6A67] whitespace-nowrap font-medium`}
          >
            <span>NEXUS</span>
            <FaIcon icon="chevron-right" className="w-2.5 h-2.5 text-stone-300 dark:text-[#4B4A48]" />
          </span>
          <span
            className={`${
              sectionSlug ? 'hidden xl:inline-flex' : 'hidden sm:inline-flex'
            } items-center gap-2 text-stone-500 dark:text-[#8E8D8A] whitespace-nowrap`}
          >
            <span>{sectionGroup}</span>
            <FaIcon icon="chevron-right" className="w-2.5 h-2.5 text-stone-300 dark:text-[#4B4A48]" />
          </span>
          {sectionSlug ? (
            <>
              <button
                type="button"
                onClick={onClearSlug}
                className="text-stone-500 dark:text-[#8E8D8A] hover:text-stone-900 dark:hover:text-[#F3F1EE] transition-colors whitespace-nowrap truncate cursor-pointer"
              >
                {sectionTitle}
              </button>
              <FaIcon icon="chevron-right" className="w-2.5 h-2.5 text-stone-300 dark:text-[#4B4A48] shrink-0" />
              <h1 className="font-display font-semibold text-stone-900 dark:text-[#F3F1EE] whitespace-nowrap shrink-0">
                {sectionSlug}
              </h1>
            </>
          ) : (
            <h1 className="font-display font-semibold text-stone-900 dark:text-[#F3F1EE] truncate">
              {sectionTitle}
            </h1>
          )}
        </div>
      </div>

      {/* Right: Single VPS Host Info Pill + Utility Buttons + Profile + Primary CTA */}
      <div className="flex items-center gap-2 shrink-0">
        <button
          type="button"
          onClick={() => onNavigate('monitoring')}
          title={`${server.hostname} · ${server.os}`}
          className="hidden sm:inline-flex items-center gap-2 px-3 py-1.5 text-xs font-medium rounded-full border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#151517] text-stone-800 dark:text-[#F3F1EE] hover:border-stone-300 dark:hover:border-white/[0.2] transition-colors cursor-pointer whitespace-nowrap"
        >
          <FaIcon icon="server" className="w-3 h-3 text-emerald-500" />
          <span className="font-mono">{server.publicIp}</span>
          <span className="hidden xl:inline text-stone-400 dark:text-[#6B6A67]">·</span>
          <span className="hidden xl:inline text-stone-500 dark:text-[#8E8D8A]">
            {server.os}
          </span>
        </button>

        <button
          type="button"
          onClick={onOpenCommandPalette}
          aria-label="Open command palette"
          title="Quick Jump (Ctrl+K)"
          className="w-8 h-8 rounded-full border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#151517] text-stone-600 dark:text-[#B8B6B2] hover:text-stone-900 dark:hover:text-[#F3F1EE] flex items-center justify-center transition-colors cursor-pointer lg:hidden"
        >
          <FaIcon icon="magnifying-glass" className="w-3.5 h-3.5" />
        </button>

        <button
          type="button"
          onClick={() => onNavigate('settings')}
          aria-label="Panel settings and access control"
          title="Settings & Access Control"
          className="hidden sm:flex w-8 h-8 rounded-full border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#151517] text-stone-600 dark:text-[#B8B6B2] hover:text-stone-900 dark:hover:text-[#F3F1EE] items-center justify-center transition-colors cursor-pointer"
        >
          <FaIcon icon="circle-question" className="w-3.5 h-3.5" />
        </button>

        <button
          type="button"
          onClick={() => onNavigate('notifications')}
          aria-label={`Notifications (${unreadAlerts} unacknowledged)`}
          title="Notifications"
          className="relative w-8 h-8 rounded-full border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#151517] text-stone-600 dark:text-[#B8B6B2] hover:text-stone-900 dark:hover:text-[#F3F1EE] flex items-center justify-center transition-colors cursor-pointer"
        >
          <FaIcon icon="bell" className="w-3.5 h-3.5" />
          {unreadAlerts > 0 && (
            <span className="absolute -top-1 -right-1 min-w-[16px] h-[16px] px-1 rounded-full bg-[#EA4C18] text-white text-[10px] font-mono font-semibold flex items-center justify-center">
              {unreadAlerts}
            </span>
          )}
        </button>

        <button
          type="button"
          onClick={onToggleTheme}
          aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          title={theme === 'dark' ? 'Light theme' : 'Dark theme'}
          className="w-8 h-8 rounded-full border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#151517] text-stone-600 dark:text-[#B8B6B2] hover:text-stone-900 dark:hover:text-[#F3F1EE] flex items-center justify-center transition-colors cursor-pointer"
        >
          <FaIcon icon={theme === 'dark' ? 'sun' : 'moon'} className="w-3.5 h-3.5" />
        </button>

        <div className="hidden sm:flex items-center gap-2 pl-2 border-l border-stone-200 dark:border-white/[0.08]">
          <img
            src={currentUser.avatarUrl || adminAvatarUrl}
            alt={currentUser.name}
            referrerPolicy="no-referrer"
            className="w-8 h-8 rounded-full object-cover border border-stone-200 dark:border-white/[0.12]"
          />
          <div className="hidden xl:block text-left leading-tight">
            <div className="text-xs font-semibold text-stone-900 dark:text-[#F3F1EE] whitespace-nowrap">
              {currentUser.name}
            </div>
            <div className="text-[11px] text-stone-500 dark:text-[#8E8D8A] whitespace-nowrap">
              {currentUser.role}
            </div>
          </div>
          <button
            type="button"
            onClick={onLogout}
            aria-label="Sign out"
            title="Sign out"
            className="w-8 h-8 rounded-full text-stone-500 dark:text-[#8E8D8A] hover:text-red-600 dark:hover:text-red-400 hover:bg-stone-100 dark:hover:bg-white/[0.06] flex items-center justify-center transition-colors cursor-pointer"
          >
            <FaIcon icon="right-from-bracket" className="w-3.5 h-3.5" />
          </button>
        </div>

        <button
          type="button"
          onClick={() => onNavigate('websites')}
          className="hidden md:inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full bg-[#EA4C18] hover:bg-[#D43F0E] text-white text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap shadow-xs"
        >
          <FaIcon icon="plus" className="w-3 h-3" />
          <span>Add Site</span>
        </button>
      </div>
    </header>
  );
}
