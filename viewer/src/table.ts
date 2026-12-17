// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Filtering and sorting of the asset table, independent of the DOM.
import type { Asset, Cbom } from './cbom.ts';
import { providers } from './cbom.ts';
import type { AssetRow } from './exporters.ts';
import type { Plan, Urgency } from './plan.ts';
import { buildPlan } from './plan.ts';
import type { Verdict } from './policy.ts';
import { verdictLabel } from './policy.ts';

export interface Filters {
  search: string;
  kind: string;
  primitive: string;
  library: string;
  verdict: string;
  /** `urgency:broken`, `urgency:quantum` or `row:<plan row key>`; see migrationOptions(). */
  migration: string;
}

export type SortKey = keyof AssetRow;

export interface Sort {
  key: SortKey;
  direction: 1 | -1;
}

export interface TableRow {
  asset: Asset;
  row: AssetRow;
  verdict: Verdict | undefined;
  urgency: Urgency | null;
  /** Plan rows the asset belongs to, itself or through its algorithm. */
  planRows: string[];
  /** For a key or certificate: its algorithms. For an algorithm: its linked keys and certificates. */
  parents: Asset[];
  children: Asset[];
}

export const NO_FILTERS: Filters = { search: '', kind: '', primitive: '', library: '', verdict: '', migration: '' };

export const KIND_LABELS: Record<string, string> = {
  algorithm: 'algorithm',
  'related-crypto-material': 'material',
  protocol: 'protocol',
  certificate: 'certificate',
  library: 'library',
};

export function kindLabel(kind: string): string {
  return KIND_LABELS[kind] ?? kind;
}

export function tableRows(cbom: Cbom, verdicts: Map<string, Verdict> | null, plan: Plan = buildPlan(cbom, verdicts)): TableRow[] {
  const libraries = providers(cbom);
  return cbom.assets.map((asset) => {
    const verdict = verdicts?.get(asset.id);
    return {
      asset,
      verdict,
      urgency: plan.urgency.get(asset.id) ?? null,
      planRows: plan.rowsOf.get(asset.id) ?? [],
      parents: plan.links.algorithmsOf.get(asset.id) ?? [],
      children: plan.links.linkedTo.get(asset.id) ?? [],
      row: {
        name: asset.name,
        type: kindLabel(asset.kind),
        primitive: asset.primitive ?? '',
        library: [...new Set(libraries.get(asset.id) ?? [])].sort().join(', '),
        verdict: verdictLabel(verdict?.result),
        occurrences: asset.occurrences.length,
      },
    };
  });
}

function matches(item: TableRow, filters: Filters): boolean {
  const { asset, row } = item;
  if (filters.kind && asset.kind !== filters.kind) return false;
  if (filters.primitive && row.primitive !== filters.primitive) return false;
  if (filters.library && !row.library.split(', ').includes(filters.library)) return false;
  if (filters.verdict && (item.verdict?.result ?? '') !== filters.verdict) return false;
  if (filters.migration.startsWith('urgency:') && item.urgency !== filters.migration.slice(8)) return false;
  if (filters.migration.startsWith('row:') && !item.planRows.includes(filters.migration.slice(4))) return false;
  const needle = filters.search.trim().toLowerCase();
  if (!needle) return true;
  const haystack = [row.name, row.type, row.primitive, row.library, row.verdict, asset.bomRef ?? '', asset.oid ?? '']
    .join('\u0000')
    .toLowerCase();
  return haystack.includes(needle) || asset.occurrences.some((occurrence) => occurrence.location.toLowerCase().includes(needle));
}

export function filterAndSort(rows: TableRow[], filters: Filters, sort: Sort): TableRow[] {
  const compare = (a: TableRow, b: TableRow): number => {
    const [x, y] = [a.row[sort.key], b.row[sort.key]];
    const order = typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y));
    return order * sort.direction || a.row.name.localeCompare(b.row.name);
  };
  return rows.filter((item) => matches(item, filters)).sort(compare);
}

/** Distinct values for a filter select, most frequent first. */
export function options(rows: TableRow[], value: (item: TableRow) => string[]): string[] {
  const counts = new Map<string, number>();
  for (const item of rows) for (const option of value(item)) if (option) counts.set(option, (counts.get(option) ?? 0) + 1);
  return [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([option]) => option);
}

/** Options of the Migration filter: both urgencies, then each plan row. */
export function migrationOptions(plan: Plan): [string, string][] {
  const options: [string, string][] = [];
  if (plan.broken.length) options.push(['urgency:broken', 'Broken today (all)']);
  if (plan.quantum.length) options.push(['urgency:quantum', 'Quantum-vulnerable (all)']);
  for (const row of [...plan.broken, ...plan.quantum]) options.push([`row:${row.key}`, `${row.guidance.urgency === 'broken' ? 'Fix now' : 'Plan'}: ${row.title}`]);
  return options;
}
