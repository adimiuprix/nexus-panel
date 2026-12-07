import type { ReactNode } from 'react';
import type { IconProp } from '@fortawesome/fontawesome-svg-core';
import { FaIcon } from '../FaIcon';

export interface StatCardProps {
  label: ReactNode;
  subtitle?: ReactNode;
  value: ReactNode;
  subtext?: ReactNode;
  icon?: IconProp;
  iconClassName?: string;
  valueClassName?: string;
  monoValue?: boolean;
  variant?: 'default' | 'accent';
  trend?: { label: string; positive?: boolean };
  sparkline?: number[];
  footerLabel?: string;
  onFooterClick?: () => void;
}

export function StatCard({
  label,
  subtitle,
  value,
  subtext,
  icon,
  iconClassName = 'text-stone-400 dark:text-[#8E8D8A]',
  valueClassName = '',
  monoValue = true,
  variant = 'default',
  trend,
  sparkline,
  footerLabel,
  onFooterClick,
}: StatCardProps) {
  const isAccent = variant === 'accent';

  const sparkPoints =
    sparkline && sparkline.length > 1
      ? (() => {
          const min = Math.min(...sparkline);
          const max = Math.max(...sparkline, min + 1);
          const w = 88;
          const h = 28;
          const pts = sparkline.map((v, idx) => {
            const x = (idx / (sparkline.length - 1)) * w;
            const y = h - 3 - ((v - min) / (max - min)) * (h - 6);
            return `${x.toFixed(1)},${y.toFixed(1)}`;
          });
          const line = `M ${pts.join(' L ')}`;
          const area = `${line} L ${w},${h} L 0,${h} Z`;
          return { line, area, w, h };
        })()
      : null;

  return (
    <div
      className={`rounded-2xl border flex flex-col justify-between transition-colors ${
        isAccent
          ? 'kovra-hero-card border-[#FF7A47]/40 text-white'
          : 'border-stone-200 dark:border-white/[0.08] bg-white dark:bg-[#151517] text-stone-900 dark:text-[#F3F1EE]'
      }`}
    >
      <div className="p-5">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            {icon && (
              <div
                className={`w-10 h-10 rounded-xl flex items-center justify-center shrink-0 ${
                  isAccent
                    ? 'bg-white text-[#EA4C18]'
                    : 'bg-stone-100 dark:bg-[#1E1E22] border border-stone-200/80 dark:border-white/[0.07]'
                }`}
              >
                <FaIcon
                  icon={icon}
                  className={`w-4 h-4 ${isAccent ? 'text-[#EA4C18]' : iconClassName}`}
                />
              </div>
            )}
            <div className="min-w-0">
              <div
                className={`text-sm font-semibold truncate ${
                  isAccent ? 'text-white' : 'text-stone-900 dark:text-[#F3F1EE]'
                }`}
              >
                {label}
              </div>
              {subtitle && (
                <div
                  className={`text-xs truncate ${
                    isAccent ? 'text-white/80' : 'text-stone-500 dark:text-[#8E8D8A]'
                  }`}
                >
                  {subtitle}
                </div>
              )}
            </div>
          </div>
          {onFooterClick && (
            <button
              type="button"
              onClick={onFooterClick}
              aria-label={`Inspect ${typeof label === 'string' ? label : 'card'}`}
              className={`p-1 rounded-md cursor-pointer transition-colors ${
                isAccent
                  ? 'text-white/80 hover:text-white hover:bg-white/10'
                  : 'text-stone-400 hover:text-stone-700 dark:text-[#8E8D8A] dark:hover:text-[#F3F1EE]'
              }`}
            >
              <FaIcon icon="ellipsis-vertical" className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        <div className="mt-5 flex items-end justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <div
              className={`tabular-nums text-[28px] leading-none font-bold tracking-tight ${
                monoValue ? 'font-mono' : 'font-display'
              } ${valueClassName}`}
            >
              {value}
            </div>
            {trend && (
              <span
                className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-mono font-semibold ${
                  isAccent
                    ? 'bg-white text-[#EA4C18]'
                    : trend.positive !== false
                      ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400'
                      : 'bg-amber-500/15 text-amber-700 dark:text-amber-400'
                }`}
              >
                {trend.label}
              </span>
            )}
          </div>

          {sparkPoints && (
            <svg
              width={sparkPoints.w}
              height={sparkPoints.h}
              viewBox={`0 0 ${sparkPoints.w} ${sparkPoints.h}`}
              aria-hidden="true"
              className="shrink-0 overflow-visible"
            >
              <defs>
                <linearGradient id="kovra-mini-spark" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#EA4C18" stopOpacity="0.35" />
                  <stop offset="100%" stopColor="#EA4C18" stopOpacity="0.02" />
                </linearGradient>
              </defs>
              <path d={sparkPoints.area} fill="url(#kovra-mini-spark)" />
              <path
                d={sparkPoints.line}
                fill="none"
                stroke="#EA4C18"
                strokeWidth="1.75"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          )}
        </div>

        {subtext && (
          <div
            className={`mt-2.5 text-xs tabular-nums ${
              isAccent ? 'text-white/85' : 'text-stone-500 dark:text-[#8E8D8A]'
            }`}
          >
            {subtext}
          </div>
        )}
      </div>

      {footerLabel && onFooterClick && (
        <button
          type="button"
          onClick={onFooterClick}
          className={`w-full px-5 py-3 border-t flex items-center justify-between text-xs font-medium transition-colors cursor-pointer rounded-b-2xl ${
            isAccent
              ? 'border-white/20 text-white hover:bg-white/10'
              : 'border-stone-200 dark:border-white/[0.07] text-stone-600 dark:text-[#B8B6B2] hover:bg-stone-50 dark:hover:bg-white/[0.03]'
          }`}
        >
          <span>{footerLabel}</span>
          <FaIcon icon="chevron-right" className="w-3 h-3" />
        </button>
      )}
    </div>
  );
}
