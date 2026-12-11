import type { ReactNode } from 'react';

export interface SegmentedTabOption<T extends string> {
  value: T;
  label: ReactNode;
}

export interface SegmentedTabsProps<T extends string> {
  options: SegmentedTabOption<T>[];
  value: T;
  onChange: (value: T) => void;
  ariaLabel?: string;
  mono?: boolean;
  size?: 'xs' | 'sm';
  className?: string;
}

export function SegmentedTabs<T extends string>({
  options,
  value,
  onChange,
  ariaLabel,
  mono = false,
  size = 'sm',
  className = '',
}: SegmentedTabsProps<T>) {
  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className={`flex flex-wrap items-center gap-1 p-1 rounded-full bg-stone-100 dark:bg-[#1E1E22] border border-stone-200/80 dark:border-white/[0.07] w-fit ${className}`}
    >
      {options.map((opt) => {
        const selected = opt.value === value;
        return (
          <button
            key={opt.value}
            type="button"
            role="tab"
            aria-selected={selected}
            onClick={() => onChange(opt.value)}
            className={`${
              size === 'xs' ? 'px-2.5 py-1' : 'px-3.5 py-1.5'
            } text-xs font-medium rounded-full transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              mono ? 'font-mono' : ''
            } ${
              selected
                ? 'bg-[#EA4C18] text-white shadow-xs'
                : 'text-stone-600 dark:text-[#8E8D8A] hover:text-stone-900 dark:hover:text-[#F3F1EE]'
            }`}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}
