// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Light and dark themes through `data-theme` on <html>, as in the Gerion web
// and app. The default follows prefers-color-scheme; a choice made with the
// toggle is kept in localStorage (no cookies).

export type Theme = 'light' | 'dark';

export const THEME_KEY = 'gerion-cbom-viewer-theme';

export function storedTheme(storage: Pick<Storage, 'getItem'> | null): Theme | null {
  try {
    const value = storage?.getItem(THEME_KEY);
    return value === 'light' || value === 'dark' ? value : null;
  } catch {
    return null;
  }
}

export function preferredTheme(win: Pick<Window, 'matchMedia'>): Theme {
  return win.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

export function storeTheme(storage: Pick<Storage, 'setItem'> | null, theme: Theme): void {
  try {
    storage?.setItem(THEME_KEY, theme);
  } catch {
    // Sandboxed frames and some file:// contexts refuse storage; the toggle still works.
  }
}

export function currentTheme(doc: Document): Theme {
  return doc.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
}

export function applyTheme(doc: Document, theme: Theme): void {
  doc.documentElement.setAttribute('data-theme', theme);
  doc.documentElement.style?.setProperty('color-scheme', theme);
}

export interface ThemeColors {
  critical: string;
  high: string;
  medium: string;
  low: string;
  info: string;
  safe: string;
  series: string;
  resolved: string;
  neutral: string;
  brand: string;
  text: string;
  textSecondary: string;
  muted: string;
  grid: string;
  axis: string;
  surface: string;
  page: string;
  border: string;
  tooltipBg: string;
  tooltipText: string;
  /** Asset type → its categorical colour (viewer.css `--type-*`). */
  types: Record<string, string>;
}

/** WCAG relative luminance of `#rrggbb` (0 black … 1 white); other formats count as mid-grey. */
export function relativeLuminance(color: string): number {
  const match = /^#([0-9a-f]{6})$/i.exec(color.trim()) ?? /^#([0-9a-f]{3})$/i.exec(color.trim());
  if (!match) return 0.5;
  const hex = match[1].length === 3 ? [...match[1]].map((digit) => digit + digit).join('') : match[1];
  const [r, g, b] = (hex.match(/../g) ?? []).map((pair) => {
    const value = Number.parseInt(pair, 16) / 255;
    return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

/** `#rgba` and `#rrggbbaa` as `rgba()`: the minifier writes them, Cytoscape does not read them. */
export function rgbaColor(color: string): string {
  const match = /^#([0-9a-f]{4}|[0-9a-f]{8})$/i.exec(color);
  if (!match) return color;
  const hex = match[1].length === 4 ? [...match[1]].map((digit) => digit + digit).join('') : match[1];
  const [r, g, b, a] = (hex.match(/../g) ?? []).map((pair) => Number.parseInt(pair, 16));
  return `rgba(${r}, ${g}, ${b}, ${Math.round((a / 255) * 1000) / 1000})`;
}

/**
 * The theme's colours for charts and the graph. Canvases never hard-code a
 * colour: they read the theme's tokens.
 */
export function themeColors(doc: Document): ThemeColors {
  const style = doc.defaultView?.getComputedStyle?.(doc.documentElement);
  const token = (name: string, fallback: string) => rgbaColor(style?.getPropertyValue(name).trim() || fallback);
  return {
    critical: token('--color-severity-critical', '#B91C1C'),
    high: token('--color-severity-high', '#EA580C'),
    medium: token('--color-severity-medium', '#EAB308'),
    low: token('--color-severity-low', '#3B82F6'),
    info: token('--color-severity-info', '#6B7280'),
    safe: token('--color-gerion-savings', '#00B894'),
    series: token('--chart-series', '#0077BB'),
    resolved: token('--chart-resolved', '#00A383'),
    neutral: token('--chart-neutral', '#94A3B8'),
    brand: token('--color-gerion-blue', '#0088CC'),
    text: token('--color-text', '#1E1E1E'),
    textSecondary: token('--color-text-secondary', '#666666'),
    muted: token('--chart-muted', '#64748B'),
    grid: token('--chart-grid', '#EEF1F5'),
    axis: token('--chart-axis', '#CBD5E1'),
    surface: token('--color-card', '#FFFFFF'),
    page: token('--surface-page', '#f8fafc'),
    border: token('--color-border-secondary', '#CCCCCC'),
    tooltipBg: token('--chart-tooltip-bg', '#0f172a'),
    tooltipText: token('--chart-tooltip-text', '#F8FAFC'),
    types: {
      application: token('--type-application', '#0088CC'),
      library: token('--type-library', '#1E293B'),
      algorithm: token('--type-algorithm', '#5B21B6'),
      'related-crypto-material': token('--type-material', '#86198F'),
      certificate: token('--type-certificate', '#BE185D'),
      protocol: token('--type-protocol', '#4F46E5'),
      other: token('--type-other', '#64748B'),
    },
  };
}
