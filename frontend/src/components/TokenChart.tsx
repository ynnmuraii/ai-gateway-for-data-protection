import { useId, useRef, useState, type KeyboardEvent } from "react";
import { number } from "../ui";
import type { TokenSeriesPoint } from "../types";

const WIDTH = 720;
const HEIGHT = 240;
const PAD = { top: 16, right: 12, bottom: 34, left: 56 };

function niceMax(value: number) {
  if (value <= 0) return 1;
  const magnitude = 10 ** Math.floor(Math.log10(value));
  return Math.ceil(value / magnitude) * magnitude;
}

function axisLabel(key: string) {
  const parsed = new Date(key);
  if (Number.isNaN(parsed.getTime())) return key;
  return new Intl.DateTimeFormat("ru-RU", { dateStyle: "short" }).format(parsed);
}

/**
 * Stacked prompt/completion time series. Dependency-free SVG that paints with
 * currentColor and the series custom properties only.
 */
export function TokenChart({
  points,
  label = "Расход токенов по времени",
}: {
  points: TokenSeriesPoint[];
  label?: string;
}) {
  const titleId = useId();
  const groupRef = useRef<SVGGElement>(null);
  const [active, setActive] = useState<number | null>(null);
  const move = (event: KeyboardEvent<SVGGElement>) => {
    const step = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
    if (!step) return;
    event.preventDefault();
    const next = Math.min(points.length - 1, Math.max(0, (active ?? 0) + step));
    setActive(next);
    groupRef.current?.querySelectorAll<SVGGElement>(".token-chart-bar")[next]?.focus();
  };
  if (!points.length) return null;
  const max = niceMax(Math.max(...points.map((p) => p.total_tokens), 1));
  const plotWidth = WIDTH - PAD.left - PAD.right;
  const plotHeight = HEIGHT - PAD.top - PAD.bottom;
  const step = plotWidth / points.length;
  const barWidth = Math.max(2, Math.min(28, step - 6));
  const ticks = [0, max / 2, max];
  const current = active === null ? null : points[active];
  return (
    <figure className="token-chart">
      <svg
        viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
        role="img"
        aria-labelledby={titleId}
        preserveAspectRatio="xMidYMid meet"
      >
        <title id={titleId}>{label}</title>
        {ticks.map((tick) => {
          const y = PAD.top + plotHeight - (tick / max) * plotHeight;
          return (
            <g key={tick}>
              <line
                className="token-chart-grid"
                x1={PAD.left}
                x2={WIDTH - PAD.right}
                y1={y}
                y2={y}
              />
              <text className="token-chart-axis" x={PAD.left - 8} y={y + 4} textAnchor="end">
                {number(Math.round(tick))}
              </text>
            </g>
          );
        })}
        {points.map((point, index) => {
          const x = PAD.left + index * step + (step - barWidth) / 2;
          const promptHeight = (point.prompt_tokens / max) * plotHeight;
          const completionHeight = (point.completion_tokens / max) * plotHeight;
          const base = PAD.top + plotHeight;
          return (
            <g
              key={point.key}
              ref={index === 0 ? groupRef : undefined}
              className="token-chart-bar"
              tabIndex={0}
              role="group"
              aria-label={`${axisLabel(point.key)}: prompt ${number(point.prompt_tokens)}, completion ${number(point.completion_tokens)}`}
              onMouseEnter={() => setActive(index)}
              onMouseLeave={() => setActive(null)}
              onFocus={() => setActive(index)}
              onBlur={() => setActive(null)}
              onKeyDown={move}
            >
              <rect
                className="token-chart-prompt"
                x={x}
                y={base - promptHeight}
                width={barWidth}
                height={promptHeight}
              />
              <rect
                className="token-chart-completion"
                x={x}
                y={base - promptHeight - completionHeight}
                width={barWidth}
                height={completionHeight}
              />
            </g>
          );
        })}
        {points.map((point, index) => {
          const show = points.length <= 8 || index % Math.ceil(points.length / 8) === 0;
          if (!show) return null;
          return (
            <text
              key={`label-${point.key}`}
              className="token-chart-axis"
              x={PAD.left + index * step + step / 2}
              y={HEIGHT - 12}
              textAnchor="middle"
            >
              {axisLabel(point.key)}
            </text>
          );
        })}
      </svg>
      <figcaption className="token-chart-legend">
        <span className="token-chart-swatch prompt" /> Prompt
        <span className="token-chart-swatch completion" /> Completion
        {current && (
          <span className="token-chart-tooltip" role="status">
            {axisLabel(current.key)} · prompt {number(current.prompt_tokens)} · completion{" "}
            {number(current.completion_tokens)} · всего {number(current.total_tokens)}
          </span>
        )}
      </figcaption>
    </figure>
  );
}
