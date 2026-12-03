import type { ReactNode } from 'react';

export interface PageHeaderProps {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  size?: 'lg' | 'md';
}

export function PageHeader({
  title,
  description,
  actions,
  size = 'md',
}: PageHeaderProps) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
      <div>
        <h2
          className={`${
            size === 'lg' ? 'text-2xl sm:text-[28px]' : 'text-xl sm:text-2xl'
          } font-bold tracking-tight text-stone-900 dark:text-[#F3F1EE]`}
        >
          {title}
        </h2>
        {description && (
          <p className="text-sm text-stone-500 dark:text-[#8E8D8A] mt-1">
            {description}
          </p>
        )}
      </div>
      {actions && (
        <div className="flex flex-wrap items-center gap-2.5 self-start sm:self-auto shrink-0">
          {actions}
        </div>
      )}
    </div>
  );
}
