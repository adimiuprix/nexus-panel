import type { ButtonHTMLAttributes, ReactNode } from 'react';
import type { IconProp } from '@fortawesome/fontawesome-svg-core';
import { FaIcon } from '../FaIcon';

export type ActionButtonVariant =
  | 'primary'
  | 'secondary'
  | 'danger'
  | 'danger-outline'
  | 'warning'
  | 'success'
  | 'ghost';

export type ActionButtonSize = 'xs' | 'sm' | 'md';

export interface ActionButtonProps
  extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ActionButtonVariant;
  size?: ActionButtonSize;
  icon?: IconProp;
  iconSpin?: boolean;
  pill?: boolean;
  children: ReactNode;
}

const VARIANT_CLASSES: Record<ActionButtonVariant, string> = {
  primary:
    'bg-[#EA4C18] hover:bg-[#D43F0E] text-white border border-transparent shadow-xs',
  secondary:
    'border border-stone-200 dark:border-white/[0.1] bg-white dark:bg-[#1B1B1E] text-stone-700 dark:text-[#F3F1EE] hover:bg-stone-50 dark:hover:bg-[#252529]',
  danger:
    'bg-red-600 hover:bg-red-700 text-white border border-transparent',
  'danger-outline':
    'border border-red-200 dark:border-red-900/60 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30',
  warning:
    'bg-amber-600 hover:bg-amber-700 text-white border border-transparent',
  success:
    'bg-emerald-700 hover:bg-emerald-800 text-white border border-transparent',
  ghost:
    'text-stone-500 hover:text-stone-900 dark:text-[#8E8D8A] dark:hover:text-[#F3F1EE] hover:bg-stone-100 dark:hover:bg-white/[0.06] border border-transparent',
};

const SIZE_CLASSES: Record<ActionButtonSize, string> = {
  xs: 'px-3 py-1.5 text-xs',
  sm: 'px-3.5 py-2 text-xs',
  md: 'px-4 py-2 text-xs sm:text-sm',
};

export function ActionButton({
  variant = 'secondary',
  size = 'sm',
  icon,
  iconSpin = false,
  pill = false,
  type = 'button',
  className = '',
  children,
  ...props
}: ActionButtonProps) {
  const radius = pill ? 'rounded-full' : size === 'xs' ? 'rounded-lg' : 'rounded-xl';
  return (
    <button
      type={type}
      className={`font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 inline-flex items-center justify-center gap-1.5 disabled:opacity-50 disabled:cursor-not-allowed ${radius} ${VARIANT_CLASSES[variant]} ${SIZE_CLASSES[size]} ${className}`}
      {...props}
    >
      {icon && <FaIcon icon={icon} spin={iconSpin} className="w-3.5 h-3.5" />}
      {children}
    </button>
  );
}

export interface IconActionButtonProps
  extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'children'> {
  icon: IconProp;
  label: string;
  tone?: 'neutral' | 'danger' | 'warning';
}

const ICON_TONE_CLASSES: Record<NonNullable<IconActionButtonProps['tone']>, string> = {
  neutral:
    'text-stone-500 dark:text-[#8E8D8A] hover:text-stone-900 dark:hover:text-[#F3F1EE] hover:bg-stone-100 dark:hover:bg-white/[0.06]',
  danger:
    'text-stone-500 dark:text-[#8E8D8A] hover:text-red-600 dark:hover:text-red-400 hover:bg-stone-100 dark:hover:bg-white/[0.06]',
  warning:
    'text-stone-500 dark:text-[#8E8D8A] hover:text-amber-700 dark:hover:text-amber-400 hover:bg-stone-100 dark:hover:bg-white/[0.06]',
};

export function IconActionButton({
  icon,
  label,
  tone = 'neutral',
  type = 'button',
  className = '',
  title,
  ...props
}: IconActionButtonProps) {
  return (
    <button
      type={type}
      aria-label={label}
      title={title ?? label}
      className={`p-1.5 rounded-lg transition-colors cursor-pointer shrink-0 disabled:opacity-50 disabled:cursor-not-allowed ${ICON_TONE_CLASSES[tone]} ${className}`}
      {...props}
    >
      <FaIcon icon={icon} className="w-3.5 h-3.5" />
    </button>
  );
}
