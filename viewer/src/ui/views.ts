// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Shared view context and the compare view. The asset detail is in detail.ts.
import type { Cbom } from '../cbom.ts';
import { diffCboms } from '../diff.ts';
import type { DiffEntry } from '../diff.ts';
import { append, el, link } from '../dom.ts';
import { repositoryBase } from '../links.ts';
import type { Plan } from '../plan.ts';
import type { CnsaCategory, PolicyProfile, Verdict } from '../policy.ts';
import type { Filters } from '../table.ts';
import { cardHeader, emptyState, filterSelect, formatNumber, kindChip, metricCard, pageHeader, verdictBadge } from './components.ts';
import { icon } from './icons.ts';

export interface OpenCbom {
  key: number;
  title: string;
  cbom: Cbom;
  verdicts: Map<string, Verdict> | null;
  /** The migration plan and the hierarchy, computed when the CBOM opens or profile changes. */
  plan: Plan;
  policyError: string | null;
  profile: PolicyProfile;
  cnsaCategory: CnsaCategory;
}

export interface ViewContext {
  doc: Document;
  open: OpenCbom;
  /** Open an asset in the detail dialog; `sequence` is the list its previous/next buttons walk. */
  select(assetId: string, sequence?: string[]): void;
  /** Called when the dialog shows another asset, or null when it closes. */
  onSelect(listener: (assetId: string | null) => void): void;
  showAssets(filters: Partial<Filters>): void;
  copy(text: string, what: string): void;
  /** Switch the active policy profile (and optional CNSA 2.0 category) and re-evaluate. */
  setProfile(profile: PolicyProfile, cnsaCategory?: CnsaCategory): Promise<void>;
  /** Draw the current view again (controls that change its layout). */
  rerender(): void;
  /** Run once the view is in the document (canvases need their size). */
  afterMount(callback: () => void): void;
}

/** Application, repository, tool and spec version, as one muted line. */
export function subline(doc: Document, open: OpenCbom): HTMLElement {
  const { cbom } = open;
  const line = el(doc, 'p', { class: 'flex flex-wrap gap-x-4 gap-y-1' });
  if (cbom.application) {
    append(line, el(doc, 'span', {}, 'Application ', el(doc, 'strong', { class: 'font-semibold' }, cbom.application.name), cbom.application.version ? ` ${cbom.application.version}` : ''));
  }
  const base = repositoryBase(cbom.vcs);
  if (cbom.vcs) {
    const commit = cbom.vcs.commit ? ` @ ${cbom.vcs.commit.slice(0, 12)}` : '';
    append(line, el(doc, 'span', { class: 'inline-flex items-center gap-1' }, icon(doc, 'git-branch', 'h-3.5 w-3.5'), base ? link(doc, base, cbom.vcs.url) : cbom.vcs.url, commit));
  }
  if (cbom.tools.length) append(line, el(doc, 'span', {}, `Made by ${cbom.tools.join(', ')}`));
  append(line, el(doc, 'span', {}, `CycloneDX ${cbom.specVersion ?? '(version not stated)'}`));
  for (const anchor of line.querySelectorAll('a')) anchor.setAttribute('class', 'text-link');
  return line;
}

function diffList(context: ViewContext, docs: [OpenCbom, OpenCbom], title: string, subtitle: string, entries: DiffEntry[], side: 'before' | 'after'): HTMLElement {
  const { doc } = context;
  const card = el(doc, 'article', { class: 'glass-card p-6' }, cardHeader(doc, `${title} (${entries.length})`, subtitle));
  if (!entries.length) {
    card.appendChild(el(doc, 'p', { class: 'py-6 text-center text-sm text-muted' }, 'None.'));
    return card;
  }
  const source = side === 'before' ? docs[0] : docs[1];
  const list = el(doc, 'ul', { class: 'diff-list divide-y divide-base-200' });
  for (const entry of entries) {
    const count = entry[side].length > 1 ? ` ×${entry[side].length}` : '';
    const verdict = entry[side][0] ? source.verdicts?.get(entry[side][0].id) : undefined;
    const item = el(doc, 'li', { class: 'py-2.5' },
      el(doc, 'div', { class: 'flex flex-wrap items-center gap-2 text-sm' },
        el(doc, 'strong', { class: 'font-semibold' }, entry.name), count,
        kindChip(doc, entry.kind),
        verdict ? verdictBadge(doc, verdict.result) : null,
        entry.primitive ? el(doc, 'span', { class: 'text-xs text-muted' }, entry.primitive) : null));
    if (entry.changes.length) {
      const changes = el(doc, 'ul', { class: 'mt-1.5 space-y-0.5' });
      for (const change of entry.changes) changes.appendChild(el(doc, 'li', {}, el(doc, 'code', { class: 'font-mono text-xs text-muted break-words' }, change)));
      item.appendChild(changes);
    }
    list.appendChild(item);
  }
  card.appendChild(list);
  return card;
}

export function renderCompare(
  context: ViewContext,
  docs: OpenCbom[],
  pair: { before: number; after: number },
  onChange: (pair: { before: number; after: number }) => void,
): HTMLElement {
  const { doc } = context;
  const options: [string, string][] = docs.map((open, index) => [String(index), open.title]);
  const section = el(doc, 'section', { 'aria-label': 'Compare two CBOMs' },
    pageHeader(doc, el(doc, 'h1', { class: 'text-3xl font-bold' }, 'Compare two CBOMs'), 'Assets added, removed and changed between two scans, for example before and after a migration.'),
    el(doc, 'div', { class: 'glass-card mb-6' }, el(doc, 'div', { class: 'filter-bar compare-pick' },
      filterSelect(doc, 'Before', options, String(pair.before), (value) => onChange({ ...pair, before: Number(value) }), String(pair.before)),
      icon(doc, 'arrow-right', 'h-4 w-4 text-muted'),
      filterSelect(doc, 'After', options, String(pair.after), (value) => onChange({ ...pair, after: Number(value) }), String(pair.after)))));
  const before = docs[pair.before];
  const after = docs[pair.after];
  if (!before || !after || before === after) {
    section.appendChild(el(doc, 'div', { class: 'glass-card' }, emptyState(doc, 'compare', 'Choose two different CBOMs', 'Open a second CBOM, then pick it as Before or After.')));
    return section;
  }
  const diff = diffCboms(before.cbom, after.cbom);
  const vulnerable = (open: OpenCbom, entries: DiffEntry[], side: 'before' | 'after') =>
    entries.filter((entry) => entry[side].some((asset) => open.verdicts?.get(asset.id)?.result === 'quantum-vulnerable')).length;
  const newVulnerable = vulnerable(after, diff.added, 'after');
  const goneVulnerable = vulnerable(before, diff.removed, 'before');
  append(
    section,
    el(doc, 'div', { class: 'grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-6' },
      metricCard(doc, { title: 'Added', value: formatNumber(diff.added.length), subtitle: `${newVulnerable} quantum-vulnerable`, colorClass: newVulnerable ? 'text-critical' : 'text-primary', iconName: 'plus' }),
      metricCard(doc, { title: 'Removed', value: formatNumber(diff.removed.length), subtitle: `${goneVulnerable} quantum-vulnerable gone`, colorClass: goneVulnerable ? 'text-gerion-savings' : 'text-muted', iconName: 'check-circle' }),
      metricCard(doc, { title: 'Changed', value: formatNumber(diff.changed.length), subtitle: 'Properties or occurrence count', colorClass: 'text-primary', iconName: 'refresh' }),
      metricCard(doc, { title: 'Unchanged', value: formatNumber(diff.unchanged), subtitle: 'Matched by bom-ref, then by type, name and primitive', colorClass: 'text-muted', iconName: 'check' })),
    el(doc, 'p', { class: 'subline visually-hidden' }, `${diff.added.length} added · ${diff.removed.length} removed · ${diff.changed.length} changed · ${diff.unchanged} unchanged.`),
    el(doc, 'div', { class: 'grid grid-cols-1 xl:grid-cols-3 gap-6' },
      diffList(context, [before, after], 'Added', `In ${after.title} only`, diff.added, 'after'),
      diffList(context, [before, after], 'Removed', `In ${before.title} only`, diff.removed, 'before'),
      diffList(context, [before, after], 'Changed', 'Different properties or occurrences', diff.changed, 'after')),
  );
  return section;
}
