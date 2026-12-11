import { useEffect, useState } from 'react';
import type { NavSectionId, Website } from '../types/nexus';
import { FaIcon } from './FaIcon';

export interface CommandItem {
  id: NavSectionId;
  label: string;
  group: string;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  navItems: CommandItem[];
  websites: Website[];
  onNavigate: (id: NavSectionId) => void;
}

export function CommandPalette({
  open,
  onClose,
  navItems,
  websites,
  onNavigate,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('');

  useEffect(() => {
    if (!open) setQuery('');
  }, [open]);

  if (!open) return null;

  const q = query.trim().toLowerCase();
  const matchedNav = navItems.filter(
    (item) => item.label.toLowerCase().includes(q) || item.group.toLowerCase().includes(q),
  );
  const matchedSites = websites.filter(
    (w) =>
      w.domain.toLowerCase().includes(q) ||
      w.webServer.toLowerCase().includes(q) ||
      w.documentRoot.toLowerCase().includes(q),
  );

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-[12vh] px-4 bg-black/70 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-label="Command Palette"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg rounded-2xl border border-stone-200 dark:border-white/[0.1] bg-white dark:bg-[#151517] shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 px-4 py-3 border-b border-stone-200 dark:border-white/[0.08]">
          <FaIcon icon="magnifying-glass" className="w-4 h-4 text-[#EA4C18]" />
          <input
            type="text"
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to domain, website tool, database, or setting..."
            className="flex-1 bg-transparent text-sm text-stone-900 dark:text-[#F3F1EE] placeholder:text-stone-400 dark:placeholder:text-[#6B6A67] focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close command palette"
            className="text-xs font-mono px-2 py-1 rounded-lg border border-stone-200 dark:border-white/[0.1] text-stone-500 dark:text-[#8E8D8A] hover:text-stone-900 dark:hover:text-[#F3F1EE] cursor-pointer"
          >
            ESC
          </button>
        </div>

        <div className="max-h-80 overflow-y-auto p-2 space-y-3">
          {matchedSites.length > 0 && (
            <div>
              <div className="px-2.5 py-1 text-[11px] uppercase tracking-[0.08em] font-semibold text-stone-400 dark:text-[#6B6A67]">
                Hosted Websites
              </div>
              {matchedSites.map((site) => (
                <button
                  key={site.id}
                  type="button"
                  onClick={() => {
                    onNavigate('websites');
                    onClose();
                  }}
                  className="w-full flex items-center justify-between px-3 py-2 rounded-xl text-left text-sm hover:bg-stone-100 dark:hover:bg-white/[0.05] transition-colors cursor-pointer"
                >
                  <span className="flex items-center gap-2.5 font-mono text-xs font-medium text-stone-800 dark:text-[#F3F1EE]">
                    <FaIcon icon="globe" className="w-3.5 h-3.5 text-[#EA4C18]" />
                    {site.domain}
                  </span>
                  <span className="font-mono tabular-nums text-xs text-stone-500 dark:text-[#8E8D8A]">
                    {site.webServer} · PHP {site.phpVersion}
                  </span>
                </button>
              ))}
            </div>
          )}

          <div>
            <div className="px-2.5 py-1 text-[11px] uppercase tracking-[0.08em] font-semibold text-stone-400 dark:text-[#6B6A67]">
              Panel Modules
            </div>
            {matchedNav.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onNavigate(item.id);
                  onClose();
                }}
                className="w-full flex items-center justify-between px-3 py-2 rounded-xl text-left text-sm hover:bg-stone-100 dark:hover:bg-white/[0.05] transition-colors cursor-pointer"
              >
                <span className="font-medium text-stone-800 dark:text-[#F3F1EE]">{item.label}</span>
                <span className="text-xs text-stone-500 dark:text-[#8E8D8A]">{item.group}</span>
              </button>
            ))}
            {matchedNav.length === 0 && matchedSites.length === 0 && (
              <p className="px-3 py-6 text-center text-sm text-stone-500 dark:text-[#8E8D8A]">
                No matching websites or panel modules found.
              </p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
