// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Overview: a decision dashboard that answers one question, "what do I have
// to migrate, where, and where do I start?". The algorithm is the unit: keys
// and certificates hang from it, libraries provide it, protocols use it.
//  1. The application and a compact status.
//  2. Inventory: how keys, certificates, protocols and libraries hang from the algorithms.
//  3. Four connected numbers.
//  4. Fix now (verdict `weak`), Post-quantum migration (`quantum-vulnerable`),
//     Already protected: one row per algorithm family.
//  5. Where it is (folders or files) and what to review by hand.
// Titles are short; what a panel means is in its info tip and in the Markdown
// report (report.ts).
import type { Asset } from '../cbom.ts';
import { stackedBars } from '../charts.ts';
import { append, cssVars, el } from '../dom.ts';
import type { Place, Plan, PlanRow, ProtectedRow } from '../plan.ts';
import { overviewReport } from '../report.ts';
import type { CnsaCategory } from '../policy.ts';
import { CNSA_CATEGORY_OPTIONS, DEFAULT_CNSA_CATEGORY, PROFILE_OPTIONS, verdictLabel } from '../policy.ts';
import { kindLabel } from '../table.ts';
import type { Part } from './components.ts';
import { chartCanvas, chartLegend, chartTable, emptyState, filterSelect, formatNumber, infoTip, kindChip, meterList, pageHeader, segmented, segmentedBar, typeIcon, URGENCY_STYLE } from './components.ts';
import { icon } from './icons.ts';
import type { ViewContext } from './views.ts';
import { subline } from './views.ts';

type Unit = 'folders' | 'files';
type Scope = 'source' | 'all';

/** The "Where it is" controls, kept per open CBOM across re-renders. */
const whereState = new Map<number, { unit: Unit; scope: Scope }>();
/** Open CBOMs whose "Already protected" list is expanded. */
const protectedExpanded = new Set<number>();
const PROTECTED_ROWS = 5;

/** A panel title with its explanation in an info tip. */
function titled(doc: Document, title: string, tip: string): HTMLElement {
  return el(doc, 'span', { class: 'inline-flex items-center gap-2' }, title, infoTip(doc, title, tip, 'tooltip-right'));
}

const NEED_COLORS = {
  broken: 'var(--color-severity-critical)',
  quantum: 'var(--color-severity-high)',
  review: 'var(--color-severity-info)',
  safe: 'var(--color-gerion-savings)',
  none: 'var(--chart-neutral)',
  unassessed: 'var(--chart-series)',
};

const plural = (count: number, one: string, many = `${one}s`) => `${formatNumber(count)} ${count === 1 ? one : many}`;

function uniqueNames(assets: Asset[], limit: number): string {
  const counts = new Map<string, number>();
  for (const asset of assets) counts.set(asset.name, (counts.get(asset.name) ?? 0) + 1);
  const labels = [...counts].map(([name, count]) => (count > 1 ? `${name} ×${count}` : name));
  return labels.length > limit ? `${labels.slice(0, limit).join(', ')} +${labels.length - limit}` : labels.join(', ');
}

/** "a/b/c/d/e" → "a/…/d/e": the start says the module, the end the package. */
export function shortPath(path: string, max = 28): string {
  const parts = path.split('/');
  const short = parts.length > 4 ? `${parts[0]}/…/${parts.slice(-2).join('/')}` : path;
  if (short.length <= max) return short;
  const tail = parts.slice(-2).join('/');
  return tail.length + 2 <= max ? `…/${tail}` : `…${path.slice(-(max - 1))}`;
}

/** What each algorithm needs, as the parts of one bar. */
function needParts(plan: Plan, assessed: boolean): Part[] {
  const parts: Part[] = [
    { label: 'broken today', value: plan.brokenAlgorithms.length, color: NEED_COLORS.broken },
    { label: 'quantum-vulnerable', value: plan.quantumAlgorithms.length, color: NEED_COLORS.quantum },
    { label: 'to review', value: plan.reviewAlgorithms.length, color: NEED_COLORS.review },
    { label: 'already post-quantum', value: plan.postQuantum.length, color: NEED_COLORS.safe },
    { label: 'no change needed', value: plan.noChange.length, color: NEED_COLORS.none },
  ];
  if (!assessed || plan.unassessed.length) parts.push({ label: 'not assessed', value: plan.unassessed.length, color: NEED_COLORS.unassessed });
  return parts;
}

interface Cell {
  title: string;
  value: number;
  color: string;
  lines: string[];
  tip: string;
  onClick: () => void;
}

/** One number of the summary strip: a button that lists its assets. */
function summaryCell(doc: Document, cell: Cell): HTMLElement {
  const button = el(doc, 'button', { type: 'button', class: 'summary-cell text-left w-full h-full p-5 pr-10 cursor-pointer' },
    el(doc, 'span', { class: 'flex items-center gap-1.5 mb-1.5 text-xs font-medium text-muted' }, cssVars(el(doc, 'span', { class: 'swatch' }), { '--seg': cell.color }), cell.title),
    el(doc, 'span', { class: 'block metric-value-xl' }, formatNumber(cell.value)),
    ...cell.lines.map((line) => el(doc, 'span', { class: 'block text-xs text-muted mt-1' }, line)));
  button.addEventListener('click', cell.onClick);
  return el(doc, 'div', { class: 'relative min-w-0' }, button, el(doc, 'span', { class: 'absolute top-5 right-4' }, infoTip(doc, cell.title, cell.tip, 'tooltip-left')));
}

function summaryStrip(context: ViewContext): HTMLElement {
  const { doc, open } = context;
  const { plan } = open;
  const assessed = open.verdicts !== null;
  const brokenUses = plan.broken.reduce((sum, row) => sum + row.uses, 0);
  const brokenFiles = new Set(plan.brokenAlgorithms.flatMap((asset) => asset.occurrences.map((occurrence) => occurrence.location))).size;
  const carries = [plan.quantumKeys.length ? plural(plan.quantumKeys.length, 'key') : '', plan.quantumCertificates.length ? plural(plan.quantumCertificates.length, 'certificate') : ''].filter(Boolean);
  const reviewLinked = plan.reviewLinked.length;
  const cells: Cell[] = [
    {
      title: 'Algorithms', value: plan.algorithms.length, color: 'var(--type-algorithm)',
      lines: [`${formatNumber(plan.postQuantum.length)} already post-quantum · ${formatNumber(plan.noChange.length)} need no change`],
      tip: 'Distinct algorithms the scan found. Keys and certificates belong to an algorithm, libraries provide it and protocols use it, so the algorithm is what you migrate.',
      onClick: () => context.showAssets({ kind: 'algorithm' }),
    },
    {
      title: 'Broken today', value: plan.brokenAlgorithms.length, color: NEED_COLORS.broken,
      lines: [assessed ? (plan.brokenAlgorithms.length ? `${plural(brokenUses, 'use')} in ${plural(brokenFiles, 'file')}` : 'None') : 'Policy not available'],
      tip: 'The policy’s weak verdict: classically weak, attackable today without a quantum computer (MD5, SHA-1, DES, triple DES, RC2, RC4, Blowfish, RSA, DSA or DH keys under 2048 bits, curves under 224 bits, non-cryptographic random).',
      onClick: () => context.showAssets({ migration: 'urgency:broken' }),
    },
    {
      title: 'Quantum-vulnerable', value: plan.quantumAlgorithms.length, color: NEED_COLORS.quantum,
      lines: assessed
        ? [...(plan.quantumAlgorithms.length ? [] : ['None']), ...(carries.length ? [`They carry ${carries.join(' and ')}`] : []), ...(plan.quantumLibraries.length ? [`Provided by ${plural(plan.quantumLibraries.length, 'library', 'libraries')}`] : [])]
        : ['Policy not available'],
      tip: 'Public-key algorithms that Shor’s algorithm breaks on a large quantum computer (the policy’s quantum-vulnerable verdict), not counting the ones already broken today. Their keys and certificates are replaced with them.',
      onClick: () => context.showAssets({ migration: 'urgency:quantum' }),
    },
    {
      title: 'To review', value: plan.reviewAlgorithms.length + reviewLinked, color: NEED_COLORS.review,
      lines: [[reviewLinked ? `${plural(reviewLinked, 'key or certificate', 'keys and certificates')} without an algorithm` : '', plan.reviewAlgorithms.length ? `${plural(plan.reviewAlgorithms.length, 'algorithm')} not classified` : ''].filter(Boolean).join(' · ') || 'Nothing left unclassified'],
      tip: 'Assets the policy could not judge (verdict unknown): keys and certificates the BOM does not link to an algorithm, and algorithms the policy does not recognise. Check them by hand.',
      onClick: () => context.showAssets({ verdict: 'unknown' }),
    },
  ];
  const parts = needParts(plan, assessed);
  const profileBar = el(doc, 'div', { class: 'border-b border-base-200 px-5 py-3 flex flex-wrap items-center justify-between gap-3 profile-bar' },
    el(doc, 'span', { class: 'text-xs font-medium text-muted' }, 'Policy profile'),
    el(doc, 'div', { class: 'flex flex-wrap items-center gap-2 profile-selector' },
      segmented(doc, 'Policy profile', PROFILE_OPTIONS, open.profile, (value) => void context.setProfile(value)),
      open.profile === 'cnsa-2.0'
        ? filterSelect(
          doc,
          'Category',
          CNSA_CATEGORY_OPTIONS,
          open.cnsaCategory,
          (value) => void context.setProfile('cnsa-2.0', value as CnsaCategory),
          DEFAULT_CNSA_CATEGORY,
        )
        : null));
  return el(doc, 'section', { class: 'glass-card mb-6 summary-strip', 'aria-label': 'Summary' },
    profileBar,
    el(doc, 'div', { class: 'grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 divide-y sm:divide-y-0 xl:divide-x divide-base-200' }, ...cells.map((cell) => summaryCell(doc, cell))),
    el(doc, 'div', { class: 'border-t border-base-200 px-5 py-4 hero-strip rounded-b-2xl' },
      el(doc, 'p', { class: 'text-xs font-medium text-muted mb-2' }, 'Algorithms by need'),
      segmentedBar(doc, parts, plan.algorithms.length, false, 'Algorithms by what they need'),
      el(doc, 'div', { class: 'mt-2' }, chartLegend(doc, parts.filter((part) => part.value).map((part) => [`${part.label} ${formatNumber(part.value)}`, part.color])))));
}

/** A card header: a short title with an info tip, and controls on the right. */
function panelHeader(doc: Document, title: string, tip: string, ...right: (HTMLElement | null)[]): HTMLElement {
  return el(doc, 'div', { class: 'flex flex-wrap justify-between items-center gap-3 mb-4' },
    el(doc, 'h2', { class: 'section-title' }, titled(doc, title, tip)),
    ...right.filter((item): item is HTMLElement => item !== null));
}

/** One migration table: a row per family with what replaces it, uses, files, keys and libraries. */
function planTable(context: ViewContext, rows: PlanRow[], label: string): HTMLElement {
  const { doc } = context;
  const head = el(doc, 'tr', {}, ...['#', 'Algorithm', 'Replace with', 'Uses', 'Files', 'Keys and certificates', 'Provided by'].map((text, index) =>
    el(doc, 'th', { scope: 'col', class: index === 0 ? 'pl-6 w-10' : index === 3 || index === 4 ? 'text-right' : index === 6 ? 'pr-6' : '' }, text)));
  const body = el(doc, 'tbody', {});
  rows.forEach((row, index) => {
    const linked = [...row.keys, ...row.certificates];
    const open = () => context.showAssets({ migration: `row:${row.key}` });
    const tr = el(doc, 'tr', { class: 'cursor-pointer hover:bg-base-200/30 transition-colors align-top', tabindex: 0, 'aria-label': `${row.title}: list its assets` },
      el(doc, 'td', { class: 'pl-6 py-3 figure text-muted' }, String(index + 1)),
      el(doc, 'td', { class: 'py-3 min-w-[12rem]' },
        el(doc, 'div', { class: 'flex items-center gap-1.5 font-semibold text-sm' }, typeIcon(doc, 'algorithm', 'h-4 w-4 shrink-0'), row.title),
        el(doc, 'div', { class: 'text-xs text-muted mt-0.5 wrap-anywhere' }, `${row.guidance.purpose} · ${uniqueNames(row.algorithms, 3)}`)),
      el(doc, 'td', { class: 'py-3 text-sm min-w-[14rem]' }, row.guidance.replacement),
      el(doc, 'td', { class: 'py-3 text-right' },
        el(doc, 'div', { class: 'figure font-semibold' }, formatNumber(row.uses)),
        row.testUses ? el(doc, 'div', { class: 'text-xs text-muted whitespace-nowrap' }, `${formatNumber(row.testUses)} in tests`) : null),
      el(doc, 'td', { class: 'py-3 text-right figure' }, formatNumber(row.files)),
      el(doc, 'td', { class: 'py-3 text-sm' }, linked.length
        ? el(doc, 'span', { class: 'flex flex-wrap items-center gap-x-2 gap-y-1', title: uniqueNames(linked, 12) },
          row.keys.length ? el(doc, 'span', { class: 'inline-flex items-center gap-1 whitespace-nowrap' }, typeIcon(doc, 'related-crypto-material', 'h-3.5 w-3.5'), plural(row.keys.length, 'key')) : null,
          row.certificates.length ? el(doc, 'span', { class: 'inline-flex items-center gap-1 whitespace-nowrap' }, typeIcon(doc, 'certificate', 'h-3.5 w-3.5'), plural(row.certificates.length, 'certificate')) : null)
        : el(doc, 'span', { class: 'text-muted' }, '—')),
      el(doc, 'td', { class: 'py-3 pr-6 text-xs' }, row.libraries.length
        ? el(doc, 'span', { class: 'inline-flex items-start gap-1', title: row.libraries.map((library) => library.name).join(', ') }, typeIcon(doc, 'library', 'h-3.5 w-3.5 mt-px shrink-0'), uniqueNames(row.libraries, 1))
        : el(doc, 'span', { class: 'text-muted' }, 'not stated')));
    tr.addEventListener('click', open);
    tr.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        open();
      }
    });
    body.appendChild(tr);
  });
  return el(doc, 'div', { class: 'overflow-x-auto' }, el(doc, 'table', { class: 'table w-full plan-table', 'aria-label': label }, el(doc, 'thead', {}, head), body));
}

function planCard(context: ViewContext, urgency: 'broken' | 'quantum', rows: PlanRow[]): HTMLElement {
  const { doc } = context;
  const style = URGENCY_STYLE[urgency];
  const title = urgency === 'broken' ? 'Fix now' : 'Post-quantum migration';
  const tip = urgency === 'broken'
    ? 'The policy’s weak verdict: classically weak algorithms, attackable today without a quantum computer (MD5, SHA-1, DES, RC4, short RSA keys, non-cryptographic random...). Ordered by uses; a row lists its assets.'
    : 'The policy’s quantum-vulnerable verdict: public-key algorithms Shor’s algorithm breaks. Ordered by uses × urgency; key establishment and encryption count double (harvest now, decrypt later). A row lists its algorithms and keys.';
  const card = el(doc, 'section', { class: `glass-card mb-6 overflow-hidden plan-card plan-${urgency}`, 'aria-label': title });
  cssVars(card, { '--dot': style.color });
  append(card,
    el(doc, 'div', { class: 'px-6 pt-5' }, panelHeader(doc, title, tip, el(doc, 'span', { class: `badge ${style.badge}` }, plural(rows.reduce((sum, row) => sum + row.algorithms.length, 0), 'algorithm')))),
    planTable(context, rows, title),
    el(doc, 'p', { class: 'px-6 py-3 text-xs text-muted border-t border-base-200 flex items-start gap-1.5' }, icon(doc, 'info', 'h-3.5 w-3.5 mt-px shrink-0'),
      `Replacements are guidance (${urgency === 'broken' ? 'NIST SP 800-131A' : 'NIST FIPS 203, 204, 205'}), not a policy verdict.`));
  return card;
}

/** Already protected: what needs no change, in the same rows, collapsed past five. */
function protectedCard(context: ViewContext, rows: ProtectedRow[]): HTMLElement {
  const { doc, open } = context;
  const expanded = protectedExpanded.has(open.key);
  const shown = expanded ? rows : rows.slice(0, PROTECTED_ROWS);
  const title = 'Already protected';
  const tip = 'Algorithms that need no change: NIST post-quantum algorithms (quantum-safe), and symmetric and hash algorithms the policy rates not applicable, whose strength a quantum computer only halves. A row lists its assets.';
  const head = el(doc, 'tr', {}, ...['Algorithm', 'Status', 'Uses', 'Files', 'Provided by'].map((text, index) =>
    el(doc, 'th', { scope: 'col', class: index === 0 ? 'pl-6' : index === 2 || index === 3 ? 'text-right' : index === 4 ? 'pr-6' : '' }, text)));
  const body = el(doc, 'tbody', {});
  for (const row of shown) {
    const list = () => context.showAssets({ verdict: row.status === 'post-quantum' ? 'quantum-safe' : 'na', search: row.algorithms.length === 1 ? row.algorithms[0].name : '', kind: 'algorithm' });
    const tr = el(doc, 'tr', { class: 'cursor-pointer hover:bg-base-200/30 transition-colors align-top', tabindex: 0, 'aria-label': `${row.title}: list its assets` },
      el(doc, 'td', { class: 'pl-6 py-3 min-w-[12rem]' },
        el(doc, 'div', { class: 'flex items-center gap-1.5 font-semibold text-sm' }, typeIcon(doc, 'algorithm', 'h-4 w-4 shrink-0'), row.title),
        el(doc, 'div', { class: 'text-xs text-muted mt-0.5 wrap-anywhere' }, uniqueNames(row.algorithms, 4))),
      el(doc, 'td', { class: 'py-3' }, el(doc, 'span', { class: `badge badge-sm ${row.status === 'post-quantum' ? 'badge-safe' : 'badge-state-muted'}` }, row.status === 'post-quantum' ? 'post-quantum' : 'no change needed')),
      el(doc, 'td', { class: 'py-3 text-right' },
        el(doc, 'div', { class: 'figure font-semibold' }, formatNumber(row.uses)),
        row.testUses ? el(doc, 'div', { class: 'text-xs text-muted whitespace-nowrap' }, `${formatNumber(row.testUses)} in tests`) : null),
      el(doc, 'td', { class: 'py-3 text-right figure' }, formatNumber(row.files)),
      el(doc, 'td', { class: 'py-3 pr-6 text-xs' }, row.libraries.length
        ? el(doc, 'span', { class: 'inline-flex items-start gap-1', title: row.libraries.map((library) => library.name).join(', ') }, typeIcon(doc, 'library', 'h-3.5 w-3.5 mt-px shrink-0'), uniqueNames(row.libraries, 1))
        : el(doc, 'span', { class: 'text-muted' }, 'not stated')));
    tr.addEventListener('click', list);
    tr.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        list();
      }
    });
    body.appendChild(tr);
  }
  const card = el(doc, 'section', { class: 'glass-card mb-6 overflow-hidden plan-card plan-protected', 'aria-label': title });
  cssVars(card, { '--dot': NEED_COLORS.safe });
  const algorithms = rows.reduce((sum, row) => sum + row.algorithms.length, 0);
  append(card,
    el(doc, 'div', { class: 'px-6 pt-5' }, panelHeader(doc, title, tip, el(doc, 'span', { class: 'badge badge-safe' }, plural(algorithms, 'algorithm')))),
    el(doc, 'div', { class: 'overflow-x-auto' }, el(doc, 'table', { class: 'table w-full plan-table', 'aria-label': title }, el(doc, 'thead', {}, head), body)));
  if (rows.length > PROTECTED_ROWS) {
    const toggle = el(doc, 'button', { type: 'button', class: 'text-link text-sm', 'aria-expanded': String(expanded) }, expanded ? 'Show fewer' : `Show all ${formatNumber(rows.length)} families`);
    toggle.addEventListener('click', () => {
      if (expanded) protectedExpanded.delete(open.key);
      else protectedExpanded.add(open.key);
      context.rerender();
    });
    card.appendChild(el(doc, 'div', { class: 'px-6 py-3 border-t border-base-200' }, toggle));
  }
  return card;
}

function whereCard(context: ViewContext): HTMLElement {
  const { doc, open } = context;
  const state = whereState.get(open.key) ?? { unit: 'folders', scope: 'source' };
  whereState.set(open.key, state);
  const source = state.unit === 'folders' ? open.plan.folders : open.plan.files;
  const hiddenTests = source.filter((place) => place.test).reduce((sum, place) => sum + place.broken + place.quantum, 0);
  const places = (state.scope === 'source' ? source.filter((place) => !place.test) : source).slice(0, 8);
  const unit = state.unit === 'folders' ? 'folder' : 'file';
  const slot = chartCanvas(doc, `Uses of broken and quantum-vulnerable algorithms and their keys, per ${unit}`, 'h-72');
  const controls = el(doc, 'div', { class: 'flex flex-wrap gap-2' },
    segmented(doc, 'Group by', [['folders', 'Folders'], ['files', 'Files']], state.unit, (value) => { state.unit = value; context.rerender(); }),
    segmented(doc, 'Code', [['source', 'Source'], ['all', 'With tests']], state.scope, (value) => { state.scope = value; context.rerender(); }));
  const card = el(doc, 'section', { class: 'glass-card p-6 min-w-0 where-card', 'aria-label': 'Where it is' },
    panelHeader(doc, 'Where it is', `Uses of the broken and quantum-vulnerable algorithms and of their keys, per ${unit}. Start where the bars are longest; a bar lists its assets. Test code is recognised by path.`, controls),
    chartLegend(doc, [[URGENCY_STYLE.broken.label, NEED_COLORS.broken], [URGENCY_STYLE.quantum.label, NEED_COLORS.quantum]]));
  if (!places.length) {
    card.appendChild(el(doc, 'p', { class: 'py-8 text-center text-sm text-muted' }, state.scope === 'source' && hiddenTests ? 'Only test code uses them: choose “With tests”.' : 'Nothing to migrate.'));
    return card;
  }
  card.appendChild(el(doc, 'div', { class: 'mt-3' }, slot.root));
  if (state.scope === 'source' && hiddenTests) card.appendChild(el(doc, 'p', { class: 'text-xs text-muted mt-2' }, `${plural(hiddenTests, 'use')} in test code not shown.`));
  slot.table.appendChild(chartTable(doc, [state.unit === 'folders' ? 'Folder' : 'File', 'Broken today', 'Quantum-vulnerable'], places.map((place) => [place.path, place.broken, place.quantum])));
  const select = (place: Place) => context.showAssets({ search: place.path });
  context.afterMount(() => {
    stackedBars(slot.canvas, places.map((place) => shortPath(place.path)), [
      { label: URGENCY_STYLE.broken.label, color: NEED_COLORS.broken, values: places.map((place) => place.broken) },
      { label: URGENCY_STYLE.quantum.label, color: NEED_COLORS.quantum, values: places.map((place) => place.quantum) },
    ], (index) => select(places[index]));
  });
  return card;
}

function reviewCard(context: ViewContext): HTMLElement {
  const { doc, open } = context;
  const assets = [...open.plan.reviewAlgorithms, ...open.plan.reviewLinked].sort((a, b) => b.occurrences.length - a.occurrences.length || a.name.localeCompare(b.name));
  const ids = assets.map((asset) => asset.id);
  const card = el(doc, 'section', { class: 'glass-card p-6 min-w-0', 'aria-label': 'To review by hand' },
    panelHeader(doc, 'To review by hand', 'The policy could not judge these (verdict unknown): keys and certificates the BOM does not link to an algorithm, and algorithms it does not recognise. Ordered by uses.'));
  card.appendChild(meterList(doc, assets.slice(0, 8).map((asset) => ({
    label: asset.name,
    value: asset.occurrences.length,
    color: NEED_COLORS.review,
    hint: `${kindLabel(asset.kind)} · ${(open.verdicts?.get(asset.id)?.reason ?? '').replace(/; review it$/, '')}`,
    onClick: () => context.select(asset.id, ids),
  })), 'Nothing to review.'));
  if (assets.length > 8) {
    const more = el(doc, 'button', { type: 'button', class: 'text-link text-sm mt-3' }, `List all ${formatNumber(assets.length)}`);
    more.addEventListener('click', () => context.showAssets({ verdict: 'unknown' }));
    card.appendChild(more);
  }
  return card;
}

/** Secondary: how the asset types hang together, one row per type. */
function inventory(context: ViewContext): HTMLElement {
  const { doc, open } = context;
  const { cbom, plan, verdicts } = open;
  const ofKind = (kind: string) => cbom.assets.filter((asset) => asset.kind === kind);
  const verdictParts = (assets: Asset[]): Part[] => {
    const counts = new Map<string, number>();
    for (const asset of assets) {
      const result = verdicts?.get(asset.id)?.result ?? '';
      counts.set(result, (counts.get(result) ?? 0) + 1);
    }
    const color = (result: string) => (result === 'weak' ? NEED_COLORS.broken : result === 'quantum-vulnerable' ? NEED_COLORS.quantum : result === 'unknown' ? NEED_COLORS.review : result === 'quantum-safe' ? NEED_COLORS.safe : result === 'na' ? NEED_COLORS.none : NEED_COLORS.unassessed);
    return [...counts].map(([result, value]) => ({ label: verdictLabel(result || undefined), value, color: color(result) }));
  };
  const linkedShare = (assets: Asset[]) => {
    const linked = assets.filter((asset) => plan.links.algorithmsOf.has(asset.id)).length;
    return `${formatNumber(linked)} linked to an algorithm · ${formatNumber(assets.length - linked)} not linked`;
  };
  const material = ofKind('related-crypto-material');
  const certificates = ofKind('certificate');
  const protocols = ofKind('protocol');
  const libraries = ofKind('library');
  const provided = libraries.reduce((sum, library) => sum + (plan.links.provides.get(library.id)?.length ?? 0), 0);
  const rows: [string, Asset[], string, Part[] | null][] = [
    ['algorithm', plan.algorithms, `${formatNumber(plan.brokenAlgorithms.length)} broken today · ${formatNumber(plan.quantumAlgorithms.length)} quantum-vulnerable`, needParts(plan, verdicts !== null)],
    ['related-crypto-material', material, linkedShare(material), verdictParts(material)],
    ['certificate', certificates, linkedShare(certificates), verdictParts(certificates)],
    ['protocol', protocols, `${formatNumber(protocols.filter((protocol) => plan.links.algorithmsOf.has(protocol.id)).length)} name their algorithms`, null],
    ['library', libraries, `provide ${plural(provided, 'algorithm or protocol', 'algorithms and protocols')}`, null],
  ];
  const list = el(doc, 'ul', { class: 'divide-y divide-base-200' });
  for (const [kind, assets, text, parts] of rows) {
    if (!assets.length) continue;
    const button = el(doc, 'button', { type: 'button', class: 'row-link w-full text-left grid grid-cols-1 md:grid-cols-[12rem_minmax(0,1fr)_minmax(0,16rem)] items-center gap-3 px-6 py-3 cursor-pointer' },
      el(doc, 'span', { class: 'flex items-center gap-2' }, kindChip(doc, kind), el(doc, 'span', { class: 'figure font-semibold' }, formatNumber(assets.length))),
      el(doc, 'span', { class: 'text-xs text-muted' }, text),
      parts ? segmentedBar(doc, parts, assets.length, true, `${kindLabel(kind)} by verdict`) : el(doc, 'span', { class: 'text-xs text-muted' }, 'not assessed'));
    button.addEventListener('click', () => context.showAssets({ kind }));
    list.appendChild(el(doc, 'li', {}, button));
  }
  return el(doc, 'section', { class: 'glass-card mb-6 overflow-hidden inventory', 'aria-label': 'Inventory' },
    el(doc, 'div', { class: 'px-6 pt-5' }, panelHeader(doc, 'Inventory', 'Every asset by type. The algorithm is the unit of migration: keys and certificates belong to an algorithm and take its verdict, libraries provide algorithms, protocols use them. A row lists that type.',
      el(doc, 'span', { class: 'text-xs text-muted figure' }, plural(cbom.assets.length, 'asset')))),
    list);
}

export function renderOverview(context: ViewContext): HTMLElement {
  const { doc, open } = context;
  const { plan } = open;
  const report = el(doc, 'button', { type: 'button', class: 'btn btn-sm btn-ghost gap-1.5' }, icon(doc, 'clipboard', 'h-4 w-4'), 'Copy Markdown report');
  report.addEventListener('click', () => context.copy(overviewReport(open), 'the overview as a Markdown report'));
  const page = el(doc, 'section', { 'aria-label': 'Overview' },
    pageHeader(doc, el(doc, 'h1', { id: 'headline', class: 'headline text-3xl font-bold flex flex-wrap items-center gap-x-3 gap-y-2' }, open.cbom.application?.name ?? open.title, status(context)), subline(doc, open), report));
  if (!open.verdicts) {
    page.appendChild(el(doc, 'div', { role: 'alert', class: 'alert alert-warning mb-6 text-sm' }, icon(doc, 'alert', 'h-5 w-5'), el(doc, 'span', {}, open.policyError ?? 'Policy verdicts are not available.')));
  }
  page.appendChild(inventory(context));
  page.appendChild(summaryStrip(context));
  if (plan.broken.length) page.appendChild(planCard(context, 'broken', plan.broken));
  if (plan.quantum.length) page.appendChild(planCard(context, 'quantum', plan.quantum));
  if (!plan.broken.length && !plan.quantum.length) {
    page.appendChild(el(doc, 'div', { class: 'glass-card mb-6' }, emptyState(doc, 'check-circle', 'Nothing to migrate', '')));
  }
  if (plan.protectedRows.length) page.appendChild(protectedCard(context, plan.protectedRows));
  if (plan.broken.length || plan.quantum.length) {
    page.appendChild(el(doc, 'div', { class: 'grid grid-cols-1 xl:grid-cols-2 gap-6' }, whereCard(context), reviewCard(context)));
  }
  return page;
}

/** Compact status beside the title: what needs work, as badges. */
function status(context: ViewContext): HTMLElement {
  const { doc, open } = context;
  const { plan } = open;
  const badge = (classes: string, text: string) => el(doc, 'span', { class: `badge ${classes} font-sans text-sm font-medium` }, text);
  const review = plan.reviewAlgorithms.length + plan.reviewLinked.length;
  return el(doc, 'span', { class: 'status-badges inline-flex flex-wrap gap-2 align-middle' },
    !open.verdicts ? badge('badge-state-muted', 'not assessed') : null,
    plan.brokenAlgorithms.length ? badge('badge-critical', `${formatNumber(plan.brokenAlgorithms.length)} broken today`) : null,
    plan.quantumAlgorithms.length ? badge('badge-high', `${formatNumber(plan.quantumAlgorithms.length)} quantum-vulnerable`) : null,
    review ? badge('badge-info', `${formatNumber(review)} to review`) : null,
    open.verdicts && !plan.brokenAlgorithms.length && !plan.quantumAlgorithms.length ? badge('badge-safe', 'nothing to migrate') : null);
}
