import type { ReactNode } from 'react';
import type { IconProp } from '@fortawesome/fontawesome-svg-core';
import { FaIcon } from '../FaIcon';

export type StatusTone = 'success' | 'warning' | 'danger' | 'neutral' | 'teal';

export interface StatusBadgeProps {
  tone?: StatusTone;
  label: ReactNode;
  icon?: IconProp;
  mono?: boolean;
  className?: string;
}

const TONE_CLASSES: Record<StatusTone, string> = {
  success: 'text-emerald-700 dark:text-emerald-400',
  warning: 'text-amber-700 dark:text-amber-400',
  danger: 'text-red-600 dark:text-red-400',
  neutral: 'text-stone-500 dark:text-[#8E8D8A]',
  teal: 'text-[#EA4C18] dark:text-[#FF6D3B]',
};

export function StatusBadge({
  tone = 'neutral',
  label,
  icon,
  mono = false,
  className = '',
}: StatusBadgeProps) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 text-xs font-medium ${
        mono ? 'font-mono' : ''
      } ${TONE_CLASSES[tone]} ${className}`}
    >
      {icon && <FaIcon icon={icon} className="w-3.5 h-3.5" />}
      {label}
    </span>
  );
}
