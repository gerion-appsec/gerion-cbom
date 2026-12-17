// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Shared parts of the views, built with el(): badges, cards, bars, legends,
// filters and pagination.
import type { Asset, Json } from '../cbom.ts';
import { isObject } from '../cbom.ts';
import type { Child } from '../dom.ts';
import { append, cssVars, el } from '../dom.ts';
import type { Role } from '../insights.ts';
import type { Verdict } from '../policy.ts';
import { verdictLabel, verdictRole } from '../policy.ts';
import { kindLabel } from '../table.ts';
import type { Urgency } from '../plan.ts';
import type { IconName } from './icons.ts';
import { icon, typeIconName } from './icons.ts';

/**
 * Verdict role → severity badge and colour token. Quantum-vulnerable
 * is `high`: red (`critical`) is kept for what is broken today (URGENCY_STYLE).
 */
const ROLE_STYLE: Record<Role, { badge: string; color: string }> = {
  vulnerable: { badge: 'badge-high', color: 'var(--color-severity-high)' },
  weak: { badge: 'badge-critical', color: 'var(--color-severity-critical)' },
  unknown: { badge: 'badge-info', color: 'var(--color-severity-info)' },
  safe: { badge: 'badge-safe', color: 'var(--color-gerion-savings)' },
  neutral: { badge: 'badge-state-muted', color: 'var(--chart-neutral)' },
};

/** Colour of a verdict in charts and the graph; assets the policy does not assess take the series hue. */
export function verdictColor(result: string | undefined): string {
  if (!result) return 'var(--chart-series)';
  return ROLE_STYLE[verdictRole(result)].color;
}

/** The two urgencies of the migration plan. */
export const URGENCY_STYLE: Record<Urgency, { label: string; action: string; badge: string; color: string }> = {
  broken: { label: 'broken today', action: 'Fix now', badge: 'badge-critical', color: 'var(--color-severity-critical)' },
  quantum: { label: 'quantum-vulnerable', action: 'Plan the migration', badge: 'badge-high', color: 'var(--color-severity-high)' },
};

export function urgencyBadge(doc: Document, urgency: Urgency): HTMLElement {
  const style = URGENCY_STYLE[urgency];
  return el(doc, 'span', { class: `badge ${style.badge} badge-sm` }, style.label);
}

export const formatNumber = (value: number): string => value.toLocaleString('en-US');

/** CSS class that sets `--type` to the asset type's colour (viewer.css). */
export function typeClass(kind: string): string {
  return `type-${['algorithm', 'related-crypto-material', 'certificate', 'protocol', 'library', 'application'].includes(kind) ? kind : 'other'}`;
}

/** The type's icon in the type's colour. */
export function typeIcon(doc: Document, kind: string, classes = 'h-3.5 w-3.5'): SVGSVGElement {
  return icon(doc, typeIconName(kind), `type-icon ${typeClass(kind)} ${classes}`);
}

/** Asset types are not statuses: their own icon and categorical colour, never a severity colour. */
export function kindChip(doc: Document, kind: string): HTMLElement {
  return el(doc, 'span', { class: `badge badge-sm type-chip ${typeClass(kind)}`, title: kind }, typeIcon(doc, kind, 'h-3 w-3'), kindLabel(kind));
}

/** Info tooltip next to a title: an "i" in a circle that explains the number. */
export function infoTip(doc: Document, subject: string, text: string, position = 'tooltip-bottom'): HTMLElement {
  return el(doc, 'span', { class: `tooltip ${position} before:max-w-72 before:text-left before:whitespace-normal`, 'data-tip': text },
    el(doc, 'span', { class: 'flex h-4 w-4 items-center justify-center rounded-full border border-current text-[10px] font-semibold text-muted cursor-help', role: 'img', tabindex: 0, 'aria-label': `About ${subject}: ${text}` }, 'i'));
}

/** Severity badge, keyed by verdict. */
export function verdictBadge(doc: Document, result: string | undefined, onClick?: () => void): HTMLElement {
  const classes = `badge ${ROLE_STYLE[verdictRole(result)].badge} badge-sm`;
  const label = verdictLabel(result);
  if (!onClick) return el(doc, 'span', { class: classes }, label);
  const button = el(doc, 'button', { type: 'button', class: `${classes} cursor-pointer`, title: `Show ${label} assets` }, label);
  button.addEventListener('click', onClick);
  return button;
}

export interface MetricCard {
  title: string;
  value: string;
  subtitle?: string;
  colorClass?: string;
  iconName?: IconName;
  tooltip?: string;
  onClick?: () => void;
}

/** Metric card. Clickable cards filter the asset table. */
export function metricCard(doc: Document, card: MetricCard): HTMLElement {
  const title = el(doc, 'div', { class: 'flex items-center gap-1.5 mb-1.5' }, el(doc, 'span', { class: 'text-xs font-medium text-muted' }, card.title));
  if (card.tooltip) title.appendChild(infoTip(doc, card.title, card.tooltip));
  const body: Child[] = [
    el(doc, 'div', { class: 'min-w-0 flex-1' },
      title,
      el(doc, 'div', { class: 'metric-value-xl' }, card.value),
      card.subtitle ? el(doc, 'div', { class: 'text-xs text-muted mt-1' }, card.subtitle) : null),
    card.iconName ? el(doc, 'div', { class: `kpi-chip ${card.colorClass ?? 'text-muted'}`, 'aria-hidden': 'true' }, icon(doc, card.iconName, 'w-5 h-5')) : null,
  ];
  const classes = 'glass-card p-5 flex items-start justify-between gap-3 text-left';
  if (!card.onClick) return el(doc, 'div', { class: classes }, ...body);
  const button = el(doc, 'button', { type: 'button', class: `${classes} w-full cursor-pointer hover:elevation-2` }, ...body);
  button.addEventListener('click', card.onClick);
  return button;
}

export interface Part {
  label: string;
  value: number;
  color: string;
  display?: string;
  onClick?: () => void;
}

/** Segmented bar. */
export function segmentedBar(doc: Document, parts: Part[], total: number, small = false, label?: string): HTMLElement {
  const description = `${label ? `${label}: ` : ''}${parts.map((part) => `${part.label} ${part.value}`).join(', ')}`;
  const bar = el(doc, 'div', { class: ['seg-bar', small ? 'seg-bar-sm' : '', total ? '' : 'is-empty'].filter(Boolean).join(' '), role: 'img', 'aria-label': description });
  for (const part of parts) {
    if (!part.value) continue;
    const span = el(doc, 'span', { title: `${part.label}: ${part.value}` });
    cssVars(span, { '--seg': part.color, flex: `${part.value} 1 0%` });
    bar.appendChild(span);
  }
  return bar;
}

function rowElement(doc: Document, onClick: (() => void) | undefined, classes: string, ...children: Child[]): HTMLElement {
  if (!onClick) return el(doc, 'div', { class: classes }, ...children);
  const button = el(doc, 'button', { type: 'button', class: `row-link ${classes} w-full text-left cursor-pointer` }, ...children);
  button.addEventListener('click', onClick);
  return button;
}

/** Breakdown: segmented bar and one row per part with count and share. */
export function breakdown(doc: Document, parts: Part[], total: number, label?: string): HTMLElement {
  const list = el(doc, 'ul', { class: 'mt-4 space-y-0.5' });
  for (const part of parts) {
    list.appendChild(
      el(doc, 'li', {}, rowElement(doc, part.onClick, 'flex items-center gap-2.5 py-1.5 text-sm',
        cssVars(el(doc, 'span', { class: 'swatch' }), { '--seg': part.color }),
        el(doc, 'span', { class: 'flex-1 min-w-0 truncate' }, part.label),
        el(doc, 'span', { class: 'figure font-semibold' }, part.display ?? formatNumber(part.value)),
        el(doc, 'span', { class: 'figure text-xs text-muted w-10 text-right' }, `${total ? Math.round((part.value / total) * 100) : 0}%`))),
    );
  }
  return el(doc, 'div', {}, segmentedBar(doc, parts, total, false, label), list);
}

export interface MeterRow {
  label: string;
  value: number;
  display?: string;
  color?: string;
  hint?: string;
  title?: string;
  onClick?: () => void;
}

/** Meter list: a ranking with bars on one baseline. */
export function meterList(doc: Document, rows: MeterRow[], emptyText = 'No data'): HTMLElement {
  if (!rows.length) return el(doc, 'p', { class: 'py-8 text-center text-sm text-muted' }, emptyText);
  const peak = Math.max(...rows.map((row) => row.value));
  const list = el(doc, 'ul', { class: 'space-y-1' });
  for (const row of rows) {
    const fill = el(doc, 'span', {});
    cssVars(fill, { width: `${peak ? Math.round((row.value / peak) * 1000) / 10 : 0}%`, ...(row.color ? { '--seg': row.color } : {}) });
    list.appendChild(
      el(doc, 'li', {}, rowElement(doc, row.onClick, 'grid grid-cols-[minmax(0,34%)_1fr_auto] items-center gap-3 py-1.5 text-sm',
        el(doc, 'span', { class: 'min-w-0' },
          el(doc, 'span', { class: 'block truncate font-medium', title: row.title ?? row.label }, row.label),
          row.hint ? el(doc, 'span', { class: 'block truncate text-xs text-muted' }, row.hint) : null),
        el(doc, 'span', { class: 'meter', 'aria-hidden': 'true' }, fill),
        el(doc, 'span', { class: 'figure font-semibold text-right min-w-8' }, row.display ?? formatNumber(row.value)))),
    );
  }
  return list;
}

/** Chart legend. */
export function chartLegend(doc: Document, items: [label: string, color: string, kind?: 'line' | 'box'][]): HTMLElement {
  const list = el(doc, 'ul', { class: 'flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted' });
  for (const [label, color, kind] of items) {
    list.appendChild(el(doc, 'li', { class: 'flex items-center gap-1.5' }, cssVars(el(doc, 'span', { class: kind === 'line' ? 'swatch-line' : 'swatch' }), { '--seg': color }), label));
  }
  return list;
}

/** Chart header. */
function chartHeader(doc: Document, title: string, subtitle?: string): HTMLElement {
  return el(doc, 'div', { class: 'min-w-0' }, el(doc, 'h3', { class: 'section-title' }, title), subtitle ? el(doc, 'p', { class: 'text-xs text-muted mt-0.5' }, subtitle) : null);
}

/** A card title row: chart header on the left, controls or legend on the right. */
export function cardHeader(doc: Document, title: string, subtitle: string | undefined, ...right: Child[]): HTMLElement {
  const header = el(doc, 'div', { class: 'flex flex-wrap justify-between items-start gap-3 mb-4' }, chartHeader(doc, title, subtitle));
  append(header, ...right);
  return header;
}

export interface ChartSlot {
  root: HTMLElement;
  canvas: HTMLCanvasElement;
  table: HTMLElement;
}

/** Chart canvas: the canvas and its table twin behind "View as table". */
export function chartCanvas(doc: Document, label: string, heightClass = 'h-56'): ChartSlot {
  const canvas = el(doc, 'canvas', { role: 'img', 'aria-label': label });
  const table = el(doc, 'div', { class: 'chart-table', hidden: true });
  const toggle = el(doc, 'button', { type: 'button', class: 'chart-table-toggle', 'aria-expanded': 'false' }, 'View as table');
  toggle.addEventListener('click', () => {
    const open = table.hasAttribute('hidden');
    if (open) table.removeAttribute('hidden');
    else table.setAttribute('hidden', '');
    toggle.setAttribute('aria-expanded', String(open));
    toggle.textContent = open ? 'Hide table' : 'View as table';
  });
  const root = el(doc, 'div', {}, el(doc, 'div', { class: `${heightClass} relative` }, canvas), el(doc, 'div', { class: 'mt-3' }, toggle, table));
  return { root, canvas, table };
}

/** The table twin itself (GerionCharts.renderTable in static/js/trend-chart.js). */
export function chartTable(doc: Document, head: string[], rows: (string | number)[][]): HTMLTableElement {
  return el(doc, 'table', {},
    el(doc, 'thead', {}, el(doc, 'tr', {}, ...head.map((text) => el(doc, 'th', { scope: 'col' }, text)))),
    el(doc, 'tbody', {}, ...rows.map((cells) => el(doc, 'tr', {}, ...cells.map((value) => el(doc, 'td', {}, typeof value === 'number' ? formatNumber(value) : value))))));
}

/** Period control: a segmented control with one pressed option. */
export function segmented<T extends string>(doc: Document, label: string, options: [T, string][], value: T, onChange: (value: T) => void): HTMLElement {
  const group = el(doc, 'div', { class: 'segmented shrink-0', role: 'group', 'aria-label': label });
  for (const [option, text] of options) {
    const button = el(doc, 'button', { type: 'button', 'aria-pressed': String(option === value) }, text);
    button.addEventListener('click', () => {
      for (const other of group.children) other.setAttribute('aria-pressed', String(other === button));
      onChange(option);
    });
    group.appendChild(button);
  }
  return group;
}

/** Filter select. */
export function filterSelect(doc: Document, label: string, options: [string, string][], selected: string, onChange: (value: string) => void, defaultValue = ''): HTMLLabelElement {
  const select = el(doc, 'select', { 'aria-label': label });
  for (const [value, text] of options) select.appendChild(el(doc, 'option', { value, selected: value === selected }, text));
  const field = el(doc, 'label', { class: selected !== defaultValue ? 'filter-field is-active' : 'filter-field' }, el(doc, 'span', { class: 'filter-label' }, label), select);
  select.addEventListener('change', () => {
    field.classList.toggle('is-active', select.value !== defaultValue);
    onChange(select.value);
  });
  return field;
}

/** Filter search. Filters as the user types. */
export function filterSearch(doc: Document, value: string, placeholder: string, label: string, onInput: (value: string) => void): HTMLLabelElement {
  const input = el(doc, 'input', { type: 'search', value, placeholder, 'aria-label': label });
  const field = el(doc, 'label', { class: value ? 'filter-field filter-search is-active' : 'filter-field filter-search' }, icon(doc, 'search', 'h-4 w-4'), input);
  input.addEventListener('input', () => {
    field.classList.toggle('is-active', input.value !== '');
    onInput(input.value);
  });
  return field;
}

/** Filter toggle, with an optional severity dot or type glyph. */
export function filterToggle(doc: Document, label: string, checked: boolean, onChange: (checked: boolean) => void, marker?: { dot?: string; kind?: string }): HTMLLabelElement {
  const input = el(doc, 'input', { type: 'checkbox', checked });
  input.addEventListener('change', () => onChange(input.checked));
  const check = icon(doc, 'check', 'filter-check');
  check.setAttribute('stroke-width', '3');
  return el(doc, 'label', { class: 'filter-toggle' },
    input,
    marker?.dot ? cssVars(el(doc, 'span', { class: 'filter-dot' }), { '--dot': marker.dot }) : null,
    marker?.kind ? typeIcon(doc, marker.kind, 'h-3.5 w-3.5') : null,
    label,
    check);
}

export interface PageState {
  page: number;
  perPage: number;
  total: number;
}

const PAGE_SIZES = [10, 25, 50, 100];

/** partials/pagination.html: « Page N », the range shown, and the page size. */
export function pagination(doc: Document, state: PageState, onPage: (page: number) => void, onPerPage: (perPage: number) => void): HTMLElement {
  const pages = Math.max(1, Math.ceil(state.total / state.perPage));
  const page = Math.min(Math.max(state.page, 1), pages);
  const from = state.total ? (page - 1) * state.perPage + 1 : 0;
  const to = Math.min(page * state.perPage, state.total);
  const step = (label: string, text: string, target: number, enabled: boolean) => {
    const button = el(doc, 'button', { type: 'button', class: `join-item btn btn-sm btn-outline border-base-300${enabled ? '' : ' btn-disabled'}`, 'aria-label': label, disabled: !enabled }, text);
    if (enabled) button.addEventListener('click', () => onPage(target));
    return button;
  };
  const size = el(doc, 'select', { class: 'select select-sm select-bordered', 'aria-label': 'Rows per page' });
  for (const value of PAGE_SIZES) size.appendChild(el(doc, 'option', { value: String(value), selected: value === state.perPage }, `${value} per page`));
  size.addEventListener('change', () => onPerPage(Number(size.value)));
  return el(doc, 'nav', { class: 'pagination flex flex-wrap items-center justify-between gap-3 py-4 px-4', 'aria-label': 'Pages' },
    el(doc, 'div', { class: 'flex items-center gap-3' },
      el(doc, 'div', { class: 'join' },
        step('Previous page', '«', page - 1, page > 1),
        el(doc, 'span', { class: 'join-item btn btn-sm btn-outline border-base-300 pointer-events-none font-bold', 'aria-current': 'page' }, `Page ${page} of ${pages}`),
        step('Next page', '»', page + 1, page < pages)),
      el(doc, 'span', { class: 'text-xs text-muted figure' }, `${formatNumber(from)}–${formatNumber(to)} of ${formatNumber(state.total)}`)),
    el(doc, 'div', { class: 'form-control' }, size));
}

/** partials/empty_state.html `empty_state`, with an icon instead of an emoji. */
export function emptyState(doc: Document, iconName: IconName, title: string, description: string, ...actions: Child[]): HTMLElement {
  return el(doc, 'div', { class: 'flex flex-col items-center justify-center py-12 text-center fade-in' },
    el(doc, 'div', { class: 'mb-4 opacity-30' }, icon(doc, iconName, 'h-12 w-12')),
    el(doc, 'h3', { class: 'text-lg font-semibold mb-1' }, title),
    description ? el(doc, 'p', { class: 'text-sm text-muted max-w-md mb-4' }, description) : null,
    actions.length ? el(doc, 'div', { class: 'flex flex-wrap justify-center gap-2' }, ...actions) : null);
}

/** The page header of every view: title, one-line subtitle, actions on the right. */
export function pageHeader(doc: Document, title: HTMLElement, subtitle: Child, ...actions: Child[]): HTMLElement {
  return el(doc, 'div', { class: 'flex flex-col md:flex-row justify-between items-start md:items-end gap-4 mb-6' },
    el(doc, 'div', { class: 'min-w-0' }, title, subtitle ? el(doc, 'div', { class: 'text-sm text-muted mt-1' }, subtitle) : null),
    actions.length ? el(doc, 'div', { class: 'flex flex-wrap gap-3 items-center' }, ...actions) : null);
}

function scalar(value: Json): string {
  return typeof value === 'string' ? value : JSON.stringify(value);
}

/** Flatten a JSON value into `path: value` rows for the detail panel. */
function flatten(value: Json | undefined, path: string, rows: [string, string][], depth = 0): void {
  if (value === undefined || value === null) return;
  if (isObject(value) && depth < 6) {
    for (const [key, item] of Object.entries(value)) flatten(item, path ? `${path}.${key}` : key, rows, depth + 1);
  } else if (Array.isArray(value) && value.every((item) => !isObject(item) && !Array.isArray(item))) {
    rows.push([path, value.map(scalar).join(', ')]);
  } else if (Array.isArray(value) && depth < 6) {
    value.forEach((item, position) => flatten(item, `${path}[${position}]`, rows, depth + 1));
  } else {
    rows.push([path, scalar(value)]);
  }
}

export function propertyRows(asset: Asset): [string, string][] {
  const rows: [string, string][] = [];
  const raw = asset.raw;
  for (const key of ['bom-ref', 'type', 'group', 'version', 'purl', 'description']) {
    if (raw[key] !== undefined) flatten(raw[key], key, rows);
  }
  flatten(raw.cryptoProperties, '', rows);
  const evidence = isObject(raw.evidence) ? raw.evidence : {};
  for (const [key, item] of Object.entries(evidence)) {
    if (key !== 'occurrences') flatten(item, `evidence.${key}`, rows);
  }
  if (Array.isArray(raw.properties)) {
    for (const property of raw.properties) {
      if (isObject(property) && typeof property.name === 'string') rows.push([property.name, scalar(property.value ?? '')]);
    }
  }
  return rows;
}

export function verdictText(verdict: Verdict | undefined): string {
  return verdict ? `${verdict.rule}: ${verdict.reason}` : 'The policy does not assess this asset type.';
}
