// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Chart.js kit of the viewer: defaults, scales, the bar-total plugin and the
// stacked bar chart, with colours from themeColors(). Only the controllers the
// overview uses are registered, so the bundle carries no other chart type.
// Every label is drawn on the canvas as text, and each chart has a table twin.
import type { ChartConfiguration, ChartType, Plugin } from 'chart.js';
import { BarController, BarElement, CategoryScale, Chart, LinearScale, Tooltip } from 'chart.js';

import type { ThemeColors } from './theme.ts';
import { themeColors } from './theme.ts';

let registered = false;

/** Total at the tip of each stacked horizontal bar. */
const barTotals: Plugin<'bar'> = {
  id: 'gerionBarTotals',
  afterDatasetsDraw(chart) {
    const visible = chart.data.datasets.map((_, index) => chart.getDatasetMeta(index)).filter((meta) => !meta.hidden);
    if (!visible.length) return;
    const { ctx } = chart;
    ctx.save();
    ctx.fillStyle = themeColors(chart.canvas.ownerDocument).text;
    ctx.font = '600 12px Inter, ui-sans-serif, system-ui, sans-serif';
    ctx.textBaseline = 'middle';
    (chart.data.labels ?? []).forEach((_, row) => {
      const total = chart.data.datasets.reduce((sum, dataset) => sum + (Number(dataset.data[row]) || 0), 0);
      const tip = Math.max(...visible.map((meta) => (meta.data[row] as unknown as { x: number }).x));
      ctx.fillText(String(total), tip + 8, (visible[0].data[row] as unknown as { y: number }).y);
    });
    ctx.restore();
  },
};

/** GerionCharts.applyDefaults: one font, muted ticks, grid colour, dark tooltip. */
export function applyDefaults(doc: Document): ThemeColors {
  if (!registered) {
    Chart.register(BarController, BarElement, CategoryScale, LinearScale, Tooltip);
    registered = true;
  }
  const c = themeColors(doc);
  const reduced = doc.defaultView?.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;
  Chart.defaults.font.family = 'Inter, ui-sans-serif, system-ui, sans-serif';
  Chart.defaults.font.size = 12;
  Chart.defaults.color = c.muted;
  Chart.defaults.borderColor = c.grid;
  Chart.defaults.responsive = true;
  Chart.defaults.maintainAspectRatio = false;
  // Change the duration only. Chart.js builds every property animation from the
  // keys of this object (type, fn, easing...); replacing it dropped `type:
  // 'color'`, so the first hover animated a colour string with no interpolator,
  // the shared animation loop threw and no chart drew again in any tab.
  (Chart.defaults.animation as { duration: number }).duration = reduced ? 0 : 250;
  Object.assign(Chart.defaults.plugins.tooltip, {
    backgroundColor: c.tooltipBg,
    titleColor: c.tooltipText,
    bodyColor: c.tooltipText,
    footerColor: c.tooltipText,
    titleFont: { weight: '500', size: 11 },
    bodyFont: { weight: '600', size: 12 },
    footerFont: { weight: '400', size: 11 },
    padding: 10,
    cornerRadius: 8,
    boxWidth: 10,
    boxHeight: 10,
    boxPadding: 6,
    displayColors: true,
  });
  return c;
}

/** Whether this document can draw on a canvas (the Node tests cannot). */
export function canDraw(canvas: HTMLCanvasElement): boolean {
  try {
    return typeof canvas.getContext === 'function' && canvas.getContext('2d') !== null;
  } catch {
    return false;
  }
}

const live = new Set<{ destroy(): void }>();

/** Destroy every chart; the app calls it before it replaces a view. */
export function destroyCharts(): void {
  for (const chart of live) chart.destroy();
  live.clear();
}

function create<T extends ChartType>(canvas: HTMLCanvasElement, config: ChartConfiguration<T>): Chart<T> | null {
  if (!canDraw(canvas)) return null;
  applyDefaults(canvas.ownerDocument);
  const chart = new Chart<T>(canvas, config);
  live.add(chart);
  return chart;
}

/** Resolve `var(--token)` colours for the canvas, which cannot read CSS variables. */
function resolveColor(doc: Document, color: string): string {
  const match = /^var\((--[\w-]+)\)$/.exec(color.trim());
  if (!match) return color;
  return doc.defaultView?.getComputedStyle?.(doc.documentElement)?.getPropertyValue(match[1]).trim() || color;
}

export interface Series {
  label: string;
  color: string;
  values: number[];
}

/**
 * Horizontal bars, one per category, stacked by verdict. `onSelect` gets the category.
 */
export function stackedBars(canvas: HTMLCanvasElement, categories: string[], series: Series[], onSelect?: (index: number) => void): Chart<'bar'> | null {
  if (!canDraw(canvas)) return null;
  const holder = canvas.parentElement;
  if (holder) holder.style.height = `${categories.length * 32 + 44}px`;
  return create(canvas, stackedBarsConfig(canvas.ownerDocument, categories, series, onSelect));
}

/**
 * The configuration of stackedBars().
 *
 * Animated properties are numbers or colours, which Chart.js interpolates. A
 * click hands the category to `onSelect` after Chart.js has finished with the
 * event, because `onSelect` replaces the view and destroys the chart.
 */
export function stackedBarsConfig(doc: Document, categories: string[], series: Series[], onSelect?: (index: number) => void): ChartConfiguration<'bar'> {
  const c = themeColors(doc);
  return {
    type: 'bar',
    data: {
      labels: categories,
      datasets: series.map((item) => ({
        label: item.label,
        data: item.values,
        backgroundColor: resolveColor(doc, item.color),
        borderColor: c.surface,
        // Separates the stacked segments; the start of the bar needs no border.
        borderWidth: 2,
        borderSkipped: 'start',
        borderRadius: 3,
        barThickness: 16,
      })),
    },
    options: {
      indexAxis: 'y',
      layout: { padding: { right: 36 } },
      scales: {
        x: { stacked: true, beginAtZero: true, grid: { display: true, color: c.grid }, border: { display: false }, ticks: { color: c.muted, precision: 0, maxTicksLimit: 6 } },
        y: { stacked: true, grid: { display: false }, border: { color: c.axis }, ticks: { color: c.text, font: { weight: 500 } } },
      },
      plugins: { tooltip: { filter: (item) => Number(item.raw) > 0 } },
      onHover: (event, elements) => {
        const target = event.native?.target as HTMLElement | undefined;
        if (target && onSelect) target.style.cursor = elements.length ? 'pointer' : 'default';
      },
      onClick: (_event, elements) => {
        if (!elements.length || !onSelect) return;
        const { index } = elements[0];
        setTimeout(() => onSelect(index), 0);
      },
    },
    plugins: [barTotals],
  };
}
