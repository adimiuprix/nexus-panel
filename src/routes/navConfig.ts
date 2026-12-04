import type { NavGroup } from '../components/Sidebar';
import type { NavSectionId } from '../types/nexus';

export function getSectionPath(
  id: NavSectionId,
  runtimeSlug: string | null = null,
): string {
  if (id === 'runtime' && runtimeSlug) {
    return `/runtime/${runtimeSlug}`;
  }
  if (id === 'dashboard') {
    return '/';
  }
  return `/${id}`;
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
