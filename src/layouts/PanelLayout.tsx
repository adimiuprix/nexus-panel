import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Navigate, Outlet, useLocation, useNavigate } from 'react-router';
import { CommandPalette, type CommandItem } from '../components/CommandPalette';
import { FaIcon } from '../components/FaIcon';
import { Sidebar } from '../components/Sidebar';
import { TopBar } from '../components/TopBar';
import { useNexus } from '../context/NexusContext';
import {
  EXTRA_SECTION_META,
  getNavGroups,
  getSavedPanelRoute,
  getSectionPath,
  savePanelRoute,
} from '../routes/navConfig';
import type { NavSectionId } from '../types/nexus';
import { parseRouteFromPath, resolvePhpBySlug } from '../utils/nexusRules';

let didInitialRouteRestore = false;

export function PanelLayout() {
  const {
    state,
    authLoading,
    stateLoading,
    selectedServer,
    theme,
    toggleTheme,
    unreadAlerts,
    toasts,
    fetchState,
    handleLogout,
  } = useNexus();

  const location = useLocation();
  const navigate = useNavigate();

  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [commandOpen, setCommandOpen] = useState(false);

  const maxHistoryIdxRef = useRef(0);
  const currentHistoryIdx =
    typeof window !== 'undefined' && typeof window.history.state?.idx === 'number'
      ? (window.history.state.idx as number)
      : 0;
  if (currentHistoryIdx > maxHistoryIdxRef.current) {
    maxHistoryIdxRef.current = currentHistoryIdx;
  }

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCommandOpen((prev) => !prev);
      } else if (e.key === 'Escape') {
        setCommandOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const parsedRoute = useMemo(
    () => parseRouteFromPath(location.pathname),
    [location.pathname],
  );
  const activeSection: NavSectionId = parsedRoute.section ?? 'dashboard';
  const selectedRuntimeSlug = parsedRoute.runtimeSlug;

  const currentUserId = state.currentUser?.id ?? null;

  useEffect(() => {
    if (currentUserId && (activeSection === 'audit-logs' || activeSection === 'dashboard')) {
      void fetchState();
    }
  }, [currentUserId, activeSection, fetchState]);

  const navGroups = useMemo(() => getNavGroups(unreadAlerts), [unreadAlerts]);

  const commandItems: CommandItem[] = useMemo(
    () =>
      navGroups.flatMap((g) =>
        g.items.map((item) => ({
          id: item.id,
          label: item.label,
          group: g.label,
        })),
      ),
    [navGroups],
  );

  const activeMeta = useMemo(() => {
    const found = commandItems.find((c) => c.id === activeSection);
    if (found) return found;
    const extra = EXTRA_SECTION_META[activeSection];
    if (extra) return { id: activeSection, ...extra };
    return { id: 'dashboard', label: 'Dashboard', group: 'Overview' };
  }, [commandItems, activeSection]);

  const activePhpSlugTarget = useMemo(() => {
    if (activeSection !== 'runtime' || !selectedRuntimeSlug) return null;
    return resolvePhpBySlug(state.phpVersions, selectedRuntimeSlug);
  }, [activeSection, selectedRuntimeSlug, state.phpVersions]);

  const handleNavigate = useCallback(
    (id: NavSectionId) => {
      navigate(getSectionPath(id));
    },
    [navigate],
  );

  const handleLogoutAndRedirect = useCallback(async () => {
    await handleLogout();
    navigate('/login', { replace: true });
  }, [handleLogout, navigate]);

  const savedPanelRoute = useMemo(() => getSavedPanelRoute(), []);
  const shouldRestoreFromRoot =
    !authLoading &&
    Boolean(state.currentUser) &&
    !didInitialRouteRestore &&
    location.pathname === '/' &&
    savedPanelRoute !== null &&
    savedPanelRoute !== '/';

  useEffect(() => {
    if (authLoading || !state.currentUser || shouldRestoreFromRoot) return;
    didInitialRouteRestore = true;
    if (location.pathname === '/' || parsedRoute.section !== null) {
      savePanelRoute(location.pathname);
    }
  }, [authLoading, state.currentUser, shouldRestoreFromRoot, location.pathname, parsedRoute.section]);

  if (authLoading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#F7F6F3] dark:bg-[#0C0C0D] text-xs text-stone-500 dark:text-[#8E8D8A]">
        Loading control plane...
      </div>
    );
  }

  if (!state.currentUser) {
    const returnTo =
      location.pathname !== '/' ? location.pathname : savedPanelRoute || '/';
    return <Navigate to="/login" state={{ from: returnTo }} replace />;
  }

  if (shouldRestoreFromRoot && savedPanelRoute) {
    return <Navigate to={savedPanelRoute} replace />;
  }

  if (state.servers.length === 0 && stateLoading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#F7F6F3] dark:bg-[#0C0C0D] text-xs text-stone-500 dark:text-[#8E8D8A]">
        Synchronizing SQLite cluster state...
      </div>
    );
  }

  const canGoBack = currentHistoryIdx > 0;
  const canGoForward = currentHistoryIdx < maxHistoryIdxRef.current;

  return (
    <div className="min-h-screen flex bg-[#F7F6F3] dark:bg-[#0C0C0D] text-stone-900 dark:text-[#F3F1EE]">
      <Sidebar
        groups={navGroups}
        activeId={activeSection}
        collapsed={sidebarCollapsed}
        mobileOpen={mobileMenuOpen}
        onSelect={handleNavigate}
        onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
        onCloseMobile={() => setMobileMenuOpen(false)}
        onOpenCommandPalette={() => setCommandOpen(true)}
        onLogout={handleLogoutAndRedirect}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        <TopBar
          sectionTitle={activeMeta.label}
          sectionGroup={activeMeta.group}
          sectionSlug={
            activePhpSlugTarget ? `PHP ${activePhpSlugTarget.version}` : null
          }
          onClearSlug={() => navigate('/runtime')}
          server={selectedServer}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          onOpenCommandPalette={() => setCommandOpen(true)}
          canGoBack={canGoBack}
          canGoForward={canGoForward}
          onBack={() => navigate(-1)}
          onForward={() => navigate(1)}
          theme={theme}
          onToggleTheme={toggleTheme}
          unreadAlerts={unreadAlerts}
          onNavigate={handleNavigate}
          currentUser={state.currentUser}
          onLogout={handleLogoutAndRedirect}
        />

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          <Outlet />
        </main>
      </div>

      <CommandPalette
        open={commandOpen}
        onClose={() => setCommandOpen(false)}
        navItems={commandItems}
        websites={state.websites}
        onNavigate={handleNavigate}
      />

      {toasts.length > 0 && (
        <div className="fixed bottom-4 right-4 z-50 space-y-2 max-w-sm">
          {toasts.map((t) => (
            <div
              key={t.id}
              role="status"
              className={`px-4 py-2.5 rounded-xl border text-xs font-medium shadow-lg flex items-center gap-2 ${
                t.tone === 'err'
                  ? 'bg-red-50 dark:bg-red-950 border-red-200 dark:border-red-900 text-red-800 dark:text-red-200'
                  : 'bg-white dark:bg-[#151517] border-stone-200 dark:border-white/[0.1] text-stone-800 dark:text-[#F3F1EE]'
              }`}
            >
              <FaIcon
                icon={t.tone === 'err' ? 'circle-exclamation' : 'circle-check'}
                className={`w-3.5 h-3.5 ${t.tone === 'err' ? 'text-red-600' : 'text-[#EA4C18]'}`}
              />
              <span>{t.text}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
