import { useState } from 'react';
import type { MetricSample, TimeRange } from '../types/nexus';
import { PanelCard, SegmentedTabs } from './ui';

interface SeriesConfig {
  key: keyof Pick<MetricSample, 'cpu' | 'ram' | 'diskIo' | 'netIn' | 'netOut' | 'load'>;
  label: string;
  color: string;
  unit: string;
}

interface TelemetryChartProps {
  title: string;
  subtitle?: string;
  samples: MetricSample[];
  series: SeriesConfig[];
  range: TimeRange;
  onRangeChange: (range: TimeRange) => void;
  height?: number;
  maxY?: number;
}

export const TELEMETRY_RANGES: TimeRange[] = ['5m', '15m', '1h', '24h', '7d'];
const RANGES = TELEMETRY_RANGES;

export function TelemetryChart({
  title,
  subtitle,
  samples,
  series,
  range,
  onRangeChange,
  height = 220,
  maxY,
}: TelemetryChartProps) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [hiddenKeys, setHiddenKeys] = useState<Record<string, boolean>>({});

  const visibleSeries = series.filter((s) => !hiddenKeys[s.key]);
  const width = 760;
  const padLeft = 40;
  const padRight = 14;
  const padTop = 14;
  const padBottom = 26;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const effectiveMax =
    maxY ??
    Math.ceil(
      Math.max(
        10,
        ...samples.flatMap((pt) => visibleSeries.map((s) => Number(pt[s.key] ?? 0))),
      ) * 1.15,
    );

  const getX = (idx: number) =>
    samples.length <= 1 ? padLeft : padLeft + (idx / (samples.length - 1)) * plotW;

  const getY = (val: number) => {
    const clamped = Math.max(0, Math.min(effectiveMax, val));
    return padTop + plotH - (clamped / Math.max(1, effectiveMax)) * plotH;
  };

  const activeSample = hoverIdx !== null && samples[hoverIdx] ? samples[hoverIdx] : samples[samples.length - 1];
  const primarySeries = series[0];
  const primaryValue = activeSample && primarySeries ? Number(activeSample[primarySeries.key] ?? 0) : null;

  const yTicks = [0, 0.25, 0.5, 0.75, 1].map((t) => Math.round(effectiveMax * t));

  return (
    <PanelCard className="h-full flex flex-col justify-between">
      <div>
        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3 mb-4">
          <div className="min-w-0">
            <h3 className="text-sm font-semibold text-stone-900 dark:text-[#F3F1EE]">{title}</h3>
            {primaryValue !== null && primarySeries ? (
              <div className="mt-1 flex items-baseline gap-2.5 min-w-0">
                <span className="font-display text-2xl sm:text-[28px] leading-none font-bold tracking-tight text-stone-900 dark:text-[#F3F1EE] tabular-nums shrink-0">
                  {primaryValue.toFixed(1)}
                  {primarySeries.unit}
                </span>
                {subtitle && (
                  <span className="text-xs text-stone-500 dark:text-[#8E8D8A] truncate">
                    {subtitle}
                  </span>
                )}
              </div>
            ) : (
              subtitle && (
                <p className="text-xs text-stone-500 dark:text-[#8E8D8A] mt-0.5 truncate">{subtitle}</p>
              )
            )}
          </div>

          <SegmentedTabs
            options={RANGES.map((r) => ({ value: r, label: r }))}
            value={range}
            onChange={onRangeChange}
            size="xs"
            ariaLabel={`${title} time range`}
            className="self-start sm:self-auto shrink-0 !flex-nowrap"
          />
        </div>

        {/* Live readout & interactive legend */}
        <div className="flex flex-wrap items-center justify-between gap-3 mb-3 text-xs">
          <div className="flex flex-wrap items-center gap-4">
            {series.map((s) => {
              const isHidden = Boolean(hiddenKeys[s.key]);
              const latestVal = activeSample ? activeSample[s.key] : null;
              return (
                <button
                  key={s.key}
                  type="button"
                  onClick={() => setHiddenKeys((prev) => ({ ...prev, [s.key]: !prev[s.key] }))}
                  className={`inline-flex items-center gap-2 transition-opacity cursor-pointer ${
                    isHidden ? 'opacity-40 line-through' : 'opacity-100'
                  }`}
                >
                  <span className="w-2.5 h-2.5 rounded-full shrink-0" style={{ backgroundColor: s.color }} />
                  <span className="text-stone-600 dark:text-[#B8B6B2] font-medium">{s.label}</span>
                  <span className="font-mono tabular-nums font-semibold text-stone-900 dark:text-[#F3F1EE]">
                    {latestVal === null ? '—' : `${Number(latestVal).toFixed(1)}${s.unit}`}
                  </span>
                </button>
              );
            })}
          </div>
          {activeSample && (
            <span className="font-mono tabular-nums text-stone-500 dark:text-[#8E8D8A]">
              {hoverIdx !== null ? `Sample @ ${activeSample.label}` : `Latest @ ${activeSample.label}`}
            </span>
          )}
        </div>
      </div>

      <div className="relative w-full overflow-hidden">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="w-full h-auto select-none"
          role="img"
          aria-label={title}
          onMouseLeave={() => setHoverIdx(null)}
        >
          <defs>
            {series.map((s) => (
              <linearGradient key={s.key} id={`grad-${s.key}-${title.replace(/\W+/g, '')}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={s.color} stopOpacity="0.24" />
                <stop offset="100%" stopColor={s.color} stopOpacity="0.01" />
              </linearGradient>
            ))}
          </defs>

          {/* Y gridlines */}
          {yTicks.map((tick) => {
            const y = getY(tick);
            return (
              <g key={tick}>
                <line
                  x1={padLeft}
                  y1={y}
                  x2={width - padRight}
                  y2={y}
                  className="stroke-stone-200 dark:stroke-white/[0.07]"
                  strokeDasharray="3 3"
                  strokeWidth="1"
                />
                <text
                  x={padLeft - 8}
                  y={y + 4}
                  textAnchor="end"
                  className="fill-stone-400 dark:fill-[#6B6A67] text-[10px] font-mono tabular-nums"
                >
                  {tick}
                </text>
              </g>
            );
          })}

          {/* X-axis labels */}
          {samples.map((pt, idx) => {
            const step = Math.max(1, Math.floor(samples.length / 5));
            if (idx % step !== 0 && idx !== samples.length - 1) return null;
            return (
              <text
                key={`${pt.timestamp}-${idx}`}
                x={getX(idx)}
                y={height - 6}
                textAnchor="middle"
                className="fill-stone-400 dark:fill-[#6B6A67] text-[10px] font-mono tabular-nums"
              >
                {pt.label}
              </text>
            );
          })}

          {/* Area + Line per series */}
          {visibleSeries.map((s) => {
            if (samples.length === 0) return null;
            const points = samples.map((pt, i) => `${getX(i)},${getY(Number(pt[s.key] ?? 0))}`);
            const linePath = `M ${points.join(' L ')}`;
            const areaPath = `${linePath} L ${getX(samples.length - 1)},${padTop + plotH} L ${getX(0)},${padTop + plotH} Z`;
            return (
              <g key={s.key}>
                <path d={areaPath} fill={`url(#grad-${s.key}-${title.replace(/\W+/g, '')})`} />
                <path d={linePath} fill="none" stroke={s.color} strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
              </g>
            );
          })}

          {/* Hover vertical guideline & interactive columns */}
          {hoverIdx !== null && samples[hoverIdx] && (
            <g>
              <line
                x1={getX(hoverIdx)}
                y1={padTop}
                x2={getX(hoverIdx)}
                y2={padTop + plotH}
                className="stroke-stone-400 dark:stroke-[#6B6A67]"
                strokeWidth="1"
                strokeDasharray="2 2"
              />
              {visibleSeries.map((s) => (
                <circle
                  key={s.key}
                  cx={getX(hoverIdx)}
                  cy={getY(Number(samples[hoverIdx][s.key] ?? 0))}
                  r="4"
                  fill={s.color}
                  className="stroke-white dark:stroke-[#151517]"
                  strokeWidth="2"
                />
              ))}
            </g>
          )}

          {samples.map((_, idx) => {
            const sliceW = plotW / Math.max(1, samples.length);
            return (
              <rect
                key={idx}
                x={getX(idx) - sliceW / 2}
                y={padTop}
                width={sliceW}
                height={plotH}
                fill="transparent"
                onMouseEnter={() => setHoverIdx(idx)}
              />
            );
          })}
        </svg>
      </div>
    </PanelCard>
  );
}
