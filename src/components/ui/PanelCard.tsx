import type { ReactNode } from 'react';

export interface PanelCardHeaderProps {
  title: ReactNode;
  subtitle?: ReactNode;
  action?: ReactNode;
  className?: string;
}

export function PanelCardHeader({
  title,
  subtitle,
  action,
  className = '',
}: PanelCardHeaderProps) {
  return (
    <div className={`flex items-start justify-between gap-3 ${className}`}>
      <div className="min-w-0">
        <h3 className="text-sm font-semibold text-stone-900 dark:text-[#F3F1EE]">
          {title}
        </h3>
        {subtitle && (
          <p className="text-xs text-stone-500 dark:text-[#8E8D8A] mt-0.5">
            {subtitle}
          </p>
        )}
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
}

export interface PanelCardProps {
  children: ReactNode;
  title?: ReactNode;
  subtitle?: ReactNode;
  headerAction?: ReactNode;
  noPadding?: boolean;
  className?: string;
}

export function PanelCard({
  children,
  title,
  subtitle,
  headerAction,
  noPadding = false,
  className = '',
}: PanelCardProps) {
  return (
    <div
      className={`rounded-2xl border border-stone-200 dark:border-white/[0.08] bg-white dark:bg-[#151517] ${
        noPadding ? 'overflow-hidden' : 'p-5'
      } ${className}`}
    >
      {title && (
        <PanelCardHeader
          title={title}
          subtitle={subtitle}
          action={headerAction}
          className={
            noPadding
              ? 'px-5 py-4 border-b border-stone-200 dark:border-white/[0.08]'
              : 'mb-3.5'
          }
        />
      )}
      {children}
    </div>
  );
}
