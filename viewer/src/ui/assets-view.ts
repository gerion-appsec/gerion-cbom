// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// The asset table. A filter bar card above a paginated table card; a row opens the
// shared detail dialog. Under each name, the row says where the asset sits:
// the algorithm a key belongs to, or the keys an algorithm carries.
import type { Asset } from '../cbom.ts';
import { clear, el } from '../dom.ts';
import { toCsv } from '../exporters.ts';
import { assetsReport } from '../report.ts';
import { verdictLabel } from '../policy.ts';
import type { Filters, Sort, SortKey, TableRow } from '../table.ts';
import { filterAndSort, kindLabel, migrationOptions, NO_FILTERS, options, tableRows } from '../table.ts';
import { filterSearch, filterSelect, formatNumber, kindChip, pageHeader, pagination, verdictBadge } from './components.ts';
import { icon } from './icons.ts';
import type { ViewContext } from './views.ts';

export interface AssetsState {
  filters: Filters;
  sort: Sort;
  page: number;
  perPage: number;
}

const COLUMNS: [SortKey, string][] = [
  ['name', 'Name'],
  ['type', 'Type'],
  ['primitive', 'Primitive'],
  ['library', 'Library'],
  ['verdict', 'Verdict'],
  ['occurrences', 'Uses'],
];

function names(assets: Asset[], limit = 2): string {
  const unique = [...new Set(assets.map((asset) => asset.name))];
  return unique.length > limit ? `${unique.slice(0, limit).join(', ')} and ${unique.length - limit} more` : unique.join(', ');
}

/** One muted line under the name: the asset's place in the hierarchy. */
function placeHint(item: TableRow): string {
  const { asset } = item;
  if (asset.kind === 'algorithm') {
    const keys = item.children.filter((child) => child.kind !== 'certificate').length;
    const certificates = item.children.length - keys;
    const parts = [keys ? `${keys} ${keys === 1 ? 'key' : 'keys'}` : '', certificates ? `${certificates} ${certificates === 1 ? 'certificate' : 'certificates'}` : ''].filter(Boolean);
    return parts.length ? `carries ${parts.join(' and ')}` : '';
  }
  if (asset.kind === 'related-crypto-material' || asset.kind === 'certificate') return item.parents.length ? `for ${names(item.parents)}` : 'no linked algorithm';
  return '';
}

export function renderAssets(context: ViewContext, state: AssetsState, rerender: () => void): HTMLElement {
  const { doc, open } = context;
  const all = tableRows(open.cbom, open.verdicts, open.plan);
  const count = el(doc, 'span', { class: 'text-xs text-muted figure count' });
  const tbody = el(doc, 'tbody', {});
  const pager = el(doc, 'div', {});
  let visible: TableRow[] = [];
  const rows = new Map<string, HTMLTableRowElement>();

  const assetRow = (item: TableRow): HTMLTableRowElement => {
    const { asset, row } = item;
    const hint = placeHint(item);
    const tr = el(doc, 'tr', { class: 'cursor-pointer hover:bg-base-200/30 transition-colors', tabindex: 0, 'aria-selected': 'false' },
      el(doc, 'td', { class: 'pl-6 py-3' },
        el(doc, 'div', { class: 'font-medium text-sm wrap-anywhere' }, row.name),
        hint ? el(doc, 'div', { class: 'text-xs text-muted wrap-anywhere place-hint' }, hint) : null,
        asset.oid ? el(doc, 'div', { class: 'text-xs text-muted font-mono wrap-anywhere' }, asset.oid) : null),
      el(doc, 'td', { class: 'py-3' }, kindChip(doc, asset.kind)),
      el(doc, 'td', { class: 'py-3 text-sm whitespace-nowrap' }, row.primitive),
      el(doc, 'td', { class: 'py-3 text-xs text-muted' }, el(doc, 'span', { class: 'block truncate max-w-[14rem]', title: row.library }, row.library)),
      el(doc, 'td', { class: 'py-3' }, verdictBadge(doc, item.verdict?.result)),
      el(doc, 'td', { class: 'py-3 pr-6 text-right figure font-semibold' }, formatNumber(row.occurrences)));
    const choose = () => context.select(asset.id, visible.map((entry) => entry.asset.id));
    tr.addEventListener('click', choose);
    tr.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        choose();
      }
    });
    rows.set(asset.id, tr);
    return tr;
  };
  const fillRows = () => {
    visible = filterAndSort(all, state.filters, state.sort);
    const pages = Math.max(1, Math.ceil(visible.length / state.perPage));
    state.page = Math.min(Math.max(state.page, 1), pages);
    clear(tbody);
    rows.clear();
    for (const item of visible.slice((state.page - 1) * state.perPage, state.page * state.perPage)) tbody.appendChild(assetRow(item));
    count.textContent = `${formatNumber(visible.length)} of ${formatNumber(all.length)} assets`;
    if (!visible.length) tbody.appendChild(el(doc, 'tr', {}, el(doc, 'td', { colspan: COLUMNS.length, class: 'py-10 text-center text-sm text-muted' }, 'No assets match these filters.')));
    clear(pager);
    if (visible.length > 10) {
      pager.appendChild(pagination(doc, { page: state.page, perPage: state.perPage, total: visible.length }, (page) => {
        state.page = page;
        fillRows();
      }, (perPage) => {
        state.perPage = perPage;
        state.page = 1;
        fillRows();
      }));
    }
  };
  context.onSelect((assetId) => {
    for (const [id, tr] of rows) tr.setAttribute('aria-selected', String(id === assetId));
  });

  const select = (key: Exclude<keyof Filters, 'search'>, label: string, values: [string, string][]) =>
    filterSelect(doc, label, [['', 'All'], ...values], state.filters[key], (value) => {
      state.filters[key] = value;
      state.page = 1;
      fillRows();
    });
  const plain = (values: string[], text: (value: string) => string = (value) => value): [string, string][] => values.map((value) => [value, text(value)]);
  const active = (Object.keys(NO_FILTERS) as (keyof Filters)[]).filter((key) => state.filters[key] !== '').length;
  const reset = el(doc, 'button', { type: 'button', class: 'filter-reset' }, `Clear ${active} filter${active === 1 ? '' : 's'}`);
  reset.addEventListener('click', () => {
    state.filters = { ...NO_FILTERS };
    state.page = 1;
    rerender();
  });
  const markdown = el(doc, 'button', { type: 'button', class: 'btn btn-sm btn-ghost gap-1.5' }, icon(doc, 'clipboard', 'h-4 w-4'), 'Copy Markdown');
  markdown.addEventListener('click', () => context.copy(assetsReport(open.title, visible.map((item) => item.row), all.length), `${visible.length} rows as Markdown`));
  const csv = el(doc, 'button', { type: 'button', class: 'btn btn-sm btn-ghost gap-1.5' }, icon(doc, 'clipboard', 'h-4 w-4'), 'Copy CSV');
  csv.addEventListener('click', () => context.copy(toCsv(visible.map((item) => item.row)), `${visible.length} rows as CSV`));

  const migration = migrationOptions(open.plan);
  const filters = el(doc, 'div', { class: 'filter-bar', role: 'search', 'aria-label': 'Filter assets' },
    filterSearch(doc, state.filters.search, 'Search name, path, OID…', 'Search assets', (value) => {
      state.filters.search = value;
      state.page = 1;
      fillRows();
    }),
    select('kind', 'Type', plain(options(all, (item) => [item.asset.kind]), kindLabel)),
    select('primitive', 'Primitive', plain(options(all, (item) => [item.row.primitive]))),
    select('library', 'Library', plain(options(all, (item) => item.row.library.split(', ')))),
    select('verdict', 'Verdict', plain(options(all, (item) => [item.verdict?.result ?? '']), verdictLabel)),
    migration.length ? select('migration', 'Migration', migration) : null,
    active ? reset : null,
    el(doc, 'div', { class: 'filter-end' }, count));

  const headRow = el(doc, 'tr', {});
  for (const [key, label] of COLUMNS) {
    const sorted = state.sort.key === key;
    const button = el(doc, 'button', { type: 'button', class: 'th-sort' }, label, el(doc, 'span', { class: 'sort-indicator', 'aria-hidden': 'true' }, sorted ? (state.sort.direction === 1 ? '▲' : '▼') : '↕'));
    button.addEventListener('click', () => {
      state.sort = { key, direction: sorted ? (state.sort.direction === 1 ? -1 : 1) : key === 'occurrences' ? -1 : 1 };
      state.page = 1;
      rerender();
    });
    const edge = key === 'name' ? 'pl-6' : key === 'occurrences' ? 'pr-6 text-right' : '';
    headRow.appendChild(el(doc, 'th', { scope: 'col', class: `sortable-header ${edge}`.trim(), 'aria-sort': sorted ? (state.sort.direction === 1 ? 'ascending' : 'descending') : null }, button));
  }
  fillRows();
  return el(doc, 'section', { 'aria-label': 'Assets' },
    pageHeader(doc, el(doc, 'h1', { class: 'text-3xl font-bold' }, 'Assets'), `Every cryptographic asset in ${open.title}. Keys and certificates name the algorithm they belong to; select a row for its verdict, what to do and every occurrence.`, markdown, csv),
    el(doc, 'div', { class: 'glass-card mb-4' }, filters),
    el(doc, 'div', { class: 'glass-card overflow-hidden min-w-0' },
      el(doc, 'div', { class: 'overflow-x-auto' }, el(doc, 'table', { class: 'table w-full' }, el(doc, 'thead', {}, headRow), tbody)),
      pager));
}
