import type { ReactNode } from 'react';
import type { IconProp } from '@fortawesome/fontawesome-svg-core';
import { FaIcon } from '../FaIcon';

export type BannerTone = 'error' | 'success' | 'warning' | 'info';

export interface BannerAlertProps {
  tone: BannerTone;
  title?: ReactNode;
  children: ReactNode;
  className?: string;
}

const BANNER_STYLES: Record<BannerTone, string> = {
  error:
    'border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/40 text-red-700 dark:text-red-300',
  success:
    'border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-800 dark:text-emerald-300',
  warning:
    'border-amber-200 dark:border-amber-900/60 bg-amber-50 dark:bg-amber-950/40 text-amber-900 dark:text-amber-200',
  info:
    'border-[#EA4C18]/30 bg-[#EA4C18]/10 text-[#B8370C] dark:text-[#FF8C66]',
};

const BANNER_ICONS: Record<BannerTone, IconProp> = {
  error: 'circle-exclamation',
  success: 'circle-check',
  warning: 'triangle-exclamation',
  info: 'circle-check',
};

export function BannerAlert({
  tone,
  title,
  children,
  className = '',
}: BannerAlertProps) {
  const role = tone === 'error' || tone === 'warning' ? 'alert' : 'status';
  return (
    <div
      role={role}
      className={`rounded-2xl border p-3.5 text-xs ${BANNER_STYLES[tone]} ${className}`}
    >
      {title ? (
        <>
          <div className="font-semibold flex items-center gap-2">
            <FaIcon icon={BANNER_ICONS[tone]} className="w-3.5 h-3.5 shrink-0" />
            <span>{title}</span>
          </div>
          <div className="mt-1 leading-relaxed">{children}</div>
        </>
      ) : (
        <div className="flex items-start gap-2">
          <FaIcon icon={BANNER_ICONS[tone]} className="w-3.5 h-3.5 mt-0.5 shrink-0" />
          <div className="min-w-0 flex-1 leading-relaxed">{children}</div>
        </div>
      )}
    </div>
  );
}
