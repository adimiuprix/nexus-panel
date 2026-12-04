import type { NavGroup } from '../components/Sidebar';
import type { NavSectionId } from '../types/nexus';
import { parseRouteFromPath } from '../utils/nexusRules';

const LAST_PANEL_ROUTE_KEY = 'nexus-last-route';

export function getSectionPath(
  id: NavSectionId,
  runtimeSlug: string | null = null,
): string {
  if (id === 'runtime' && runtimeSlug) {
    return `/runtime/${runtimeSlug}`;
  }
  if (id === 'dashboard') {
    return '/dashboard';
  }
  return `/${id}`;
}

export function isRestorablePanelPath(pathname: string): boolean {
  if (!pathname || !pathname.startsWith('/') || pathname === '/login') {
    return false;
  }
  if (pathname === '/') return true;
  return parseRouteFromPath(pathname).section !== null;
}

export function getSavedPanelRoute(): string | null {
  if (typeof window === 'undefined') return null;
  try {
    const saved = window.sessionStorage.getItem(LAST_PANEL_ROUTE_KEY);
    if (!saved || !isRestorablePanelPath(saved)) return null;
    return saved;
  } catch {
    return null;
  }
}

export function savePanelRoute(pathname: string): void {
  if (typeof window === 'undefined' || !isRestorablePanelPath(pathname)) return;
  try {
    window.sessionStorage.setItem(LAST_PANEL_ROUTE_KEY, pathname);
  } catch {
    // Ignore storage quota or restricted iframe storage errors
  }
}

export function clearSavedPanelRoute(): void {
  if (typeof window === 'undefined') return;
  try {
    window.sessionStorage.removeItem(LAST_PANEL_ROUTE_KEY);
  } catch {
    // Ignore restricted storage errors
  }
}

export function getNavGroups(unreadAlerts: number): NavGroup[] {
  return [
    {
      label: 'Overview',
      items: [
        { id: 'dashboard', label: 'Dashboard', icon: 'gauge-high' },
        { id: 'notifications', label: 'Notifications', icon: 'bell', badgeCount: unreadAlerts },
      ],
    },
    {
      label: 'Web Hosting',
      items: [
        { id: 'websites', label: 'Websites', icon: 'globe' },
        { id: 'runtime', label: 'PHP Manager', icon: ['fab', 'php'] },
        { id: 'databases', label: 'Databases', icon: 'database' },
        { id: 'files', label: 'File Manager', icon: 'folder-open' },
      ],
    },
    {
      label: 'Security & SSL',
      items: [
        { id: 'ssl', label: 'SSL Certificates', icon: 'lock' },
        { id: 'firewall', label: 'Firewall & Fail2ban', icon: 'shield-halved' },
        { id: 'security-audit', label: 'Security Audit', icon: 'user-shield' },
      ],
    },
    {
      label: 'Deploy & System',
      items: [
        { id: 'deployments', label: 'Git Deployment', icon: ['fab', 'git-alt'] },
        { id: 'services', label: 'Service Manager', icon: 'sliders' },
        { id: 'cron', label: 'Cron Jobs', icon: 'clock' },
        { id: 'terminal', label: 'Terminal', icon: 'terminal' },
        { id: 'backups', label: 'Backups', icon: 'box-archive' },
        { id: 'monitoring', label: 'VPS Monitor', icon: 'heart-pulse' },
      ],
    },
    {
      label: 'Panel',
      items: [
        { id: 'settings', label: 'Settings & Users', icon: 'gear' },
        { id: 'audit-logs', label: 'Audit Logs', icon: 'file-lines' },
      ],
    },
  ];
}

export const EXTRA_SECTION_META: Partial<
  Record<NavSectionId, { label: string; group: string }>
> = {
  servers: { label: 'Servers', group: 'Infrastructure' },
  'server-groups': { label: 'Server Groups', group: 'Infrastructure' },
};
