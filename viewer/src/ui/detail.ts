// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// The asset detail: a header with badges, title, previous/next
// and close; a main column with what is wrong and what to do; an aside with
// the facts, relations and raw data. Assets, Graph and Overview all open it.
import type { Asset, Relation } from '../cbom.ts';
import { append, cssVars, el, link } from '../dom.ts';
import { classicalLevel, quantumLevel } from '../insights.ts';
import { sourceLink } from '../links.ts';
import { guidanceFor } from '../plan.ts';
import type { Guidance } from '../plan.ts';
import { profileLabel } from '../policy.ts';
import { kindLabel } from '../table.ts';
import { formatNumber, kindChip, propertyRows, typeIcon, URGENCY_STYLE, urgencyBadge, verdictBadge, verdictColor, verdictText } from './components.ts';
import { icon } from './icons.ts';
import type { ViewContext } from './views.ts';

const OCCURRENCE_PAGE = 200;

const OUTGOING: Record<string, string> = {
  dependsOn: 'Depends on',
  provides: 'Provides',
  algorithmRef: 'Algorithm (algorithmRef)',
  relatedCryptographicAssets: 'Related cryptographic assets',
  signatureAlgorithmRef: 'Signature algorithm',
  subjectPublicKeyRef: 'Subject public key',
  cryptoRefArray: 'Cryptographic references',
  cipherSuite: 'Cipher suite algorithms',
};

const INCOMING: Record<string, string> = {
  dependsOn: 'Depended on by',
  provides: 'Provided by',
  algorithmRef: 'Algorithm of (algorithmRef)',
  relatedCryptographicAssets: 'Related to',
};

function section(doc: Document, title: string, ...children: (Node | null)[]): HTMLElement {
  return el(doc, 'section', {}, el(doc, 'h3', { class: 'section-title mb-3' }, title), ...children);
}

/** One linked asset: its name as a button that opens it, its type and verdict. */
function assetLine(context: ViewContext, asset: Asset): HTMLElement {
  const { doc, open } = context;
  const button = el(doc, 'button', { type: 'button', class: 'text-link text-left font-medium wrap-anywhere' }, asset.name);
  button.addEventListener('click', () => context.select(asset.id));
  const verdict = open.verdicts?.get(asset.id);
  const urgency = open.plan.urgency.get(asset.id);
  return el(doc, 'li', { class: 'flex flex-wrap items-center gap-2 text-sm' },
    typeIcon(doc, asset.kind, 'h-4 w-4 shrink-0'), button,
    verdict ? verdictBadge(doc, verdict.result) : null,
    urgency === 'broken' ? urgencyBadge(doc, 'broken') : null,
    asset.occurrences.length ? el(doc, 'span', { class: 'text-xs text-muted figure' }, `${formatNumber(asset.occurrences.length)} ${asset.occurrences.length === 1 ? 'use' : 'uses'}`) : null);
}

function assetList(context: ViewContext, title: string, assets: Asset[], empty?: string): HTMLElement | null {
  const { doc } = context;
  if (!assets.length && !empty) return null;
  const body = assets.length
    ? el(doc, 'ul', { class: 'space-y-1.5' }, ...assets.map((asset) => assetLine(context, asset)))
    : el(doc, 'p', { class: 'text-sm text-muted' }, empty ?? '');
  return el(doc, 'div', {}, el(doc, 'p', { class: 'text-xs font-medium text-muted mb-1.5' }, title), body);
}

/** Where the asset sits in the hierarchy: algorithm ↔ keys and certificates, library, protocols. */
function hierarchy(context: ViewContext, asset: Asset): HTMLElement | null {
  const { doc, open } = context;
  const links = open.plan.links;
  const parts: (HTMLElement | null)[] = [];
  if (asset.kind === 'algorithm') {
    const linked = links.linkedTo.get(asset.id) ?? [];
    parts.push(
      assetList(context, `Keys and certificates for this algorithm (${linked.length})`, linked, 'No key or certificate in the BOM links to this algorithm.'),
      assetList(context, 'Provided by', links.providers.get(asset.id) ?? [], 'No library in the BOM provides it.'),
      assetList(context, 'Used by protocols', links.protocolsOf.get(asset.id) ?? []),
    );
  } else if (asset.kind === 'related-crypto-material' || asset.kind === 'certificate') {
    parts.push(assetList(context, 'Algorithm', links.algorithmsOf.get(asset.id) ?? [], 'Not linked to an algorithm in the BOM, so the policy cannot judge it: review it by hand.'));
  } else if (asset.kind === 'library') {
    const provided = links.provides.get(asset.id) ?? [];
    parts.push(assetList(context, `Provides (${provided.length})`, provided, 'The BOM lists nothing this library provides.'));
  } else if (asset.kind === 'protocol') {
    parts.push(
      assetList(context, 'Uses algorithms', links.algorithmsOf.get(asset.id) ?? [], 'The BOM does not say which algorithms it negotiates.'),
      assetList(context, 'Provided by', links.providers.get(asset.id) ?? []),
    );
  }
  const present = parts.filter((part): part is HTMLElement => part !== null);
  if (!present.length) return null;
  return section(doc, 'Where it sits', el(doc, 'div', { class: 'space-y-4' }, ...present));
}

/** "What to do": the plan's guidance for the asset, or for the algorithm it hangs from. */
function whatToDo(context: ViewContext, asset: Asset): HTMLElement | null {
  const { doc, open } = context;
  const urgency = open.plan.urgency.get(asset.id);
  if (!urgency) return null;
  let guidance: Guidance | null = guidanceFor(asset, open.verdicts?.get(asset.id));
  let through: Asset | undefined;
  if (!guidance) {
    through = (open.plan.links.algorithmsOf.get(asset.id) ?? []).find((algorithm) => open.plan.urgency.get(algorithm.id) === urgency);
    guidance = through ? guidanceFor(through, open.verdicts?.get(through.id)) : null;
  }
  if (!guidance) return null;
  const box = el(doc, 'div', { class: 'todo-box rounded-xl border p-4 text-sm space-y-2' },
    el(doc, 'p', { class: 'flex flex-wrap items-center gap-2' }, urgencyBadge(doc, urgency), el(doc, 'strong', { class: 'font-semibold' }, URGENCY_STYLE[urgency].action)),
    through ? el(doc, 'p', {}, `Replace it together with its algorithm, ${through.name}.`) : null,
    el(doc, 'p', {}, el(doc, 'span', { class: 'text-muted' }, 'Replace with: '), el(doc, 'strong', { class: 'font-semibold' }, guidance.replacement)),
    el(doc, 'p', { class: 'text-muted' }, guidance.why),
    el(doc, 'p', { class: 'text-xs text-muted' }, 'Guidance from NIST FIPS 203/204/205 and SP 800-131A, not a policy verdict. Check protocol and interoperability constraints before you change it.'));
  return section(doc, 'What to do', box);
}

function relationGroups(context: ViewContext, asset: Asset): HTMLElement {
  const { doc, open } = context;
  const groups = new Map<string, string[]>();
  const add = (title: string, id: string) => groups.set(title, [...(groups.get(title) ?? []), id]);
  const refs = new Set([asset.id, asset.bomRef].filter(Boolean));
  open.cbom.relations.forEach((relation: Relation) => {
    if (refs.has(relation.from)) add(OUTGOING[relation.kind] ?? relation.kind, relation.to);
    if (refs.has(relation.to)) add(INCOMING[relation.kind] ?? `Referenced by (${relation.kind})`, relation.from);
  });
  const body = el(doc, 'div', { class: 'space-y-3 mt-3' });
  if (!groups.size) body.appendChild(el(doc, 'p', { class: 'text-sm text-muted' }, 'No relations.'));
  for (const [title, ids] of groups) {
    const list = el(doc, 'ul', { class: 'space-y-1' });
    for (const id of ids) {
      const target = open.cbom.byId.get(id);
      if (target) {
        const button = el(doc, 'button', { type: 'button', class: 'text-link text-left font-medium wrap-anywhere' }, target.name);
        button.addEventListener('click', () => context.select(target.id));
        list.appendChild(el(doc, 'li', { class: 'flex flex-wrap items-center gap-2 text-sm' }, button, kindChip(doc, target.kind)));
      } else if (id === open.cbom.application?.bomRef) {
        list.appendChild(el(doc, 'li', { class: 'text-sm' }, `${open.cbom.application.name} (application)`));
      } else {
        list.appendChild(el(doc, 'li', { class: 'text-sm' }, el(doc, 'code', { class: 'wrap-anywhere' }, id), ' ', el(doc, 'span', { class: 'text-muted' }, 'not in this BOM')));
      }
    }
    body.appendChild(el(doc, 'div', {}, el(doc, 'p', { class: 'text-xs font-medium text-muted mb-1' }, title), list));
  }
  return el(doc, 'details', { class: 'rounded-xl border border-base-200 bg-base-100' },
    el(doc, 'summary', { class: 'cursor-pointer px-3 py-2.5 text-xs font-medium text-muted' }, `All relations (${[...groups.values()].reduce((sum, ids) => sum + ids.length, 0)})`),
    el(doc, 'div', { class: 'border-t border-base-200 p-3' }, body));
}

function occurrenceList(context: ViewContext, asset: Asset): HTMLElement {
  const { doc, open } = context;
  if (!asset.occurrences.length) return section(doc, 'Occurrences', el(doc, 'p', { class: 'text-sm text-muted' }, 'No occurrences recorded.'));
  const list = el(doc, 'ol', { class: 'occurrence-list space-y-1.5 text-sm' });
  const show = (from: number, to: number) => {
    for (const occurrence of asset.occurrences.slice(from, to)) {
      const place = `${occurrence.location}${occurrence.line ? `:${occurrence.line}` : ''}`;
      const url = sourceLink(open.cbom.vcs, occurrence.location, occurrence.line);
      const evidence = [...new Set([occurrence.symbol, occurrence.context].filter(Boolean))].join(' · ');
      const code = el(doc, 'code', { class: 'font-mono text-xs' }, place);
      list.appendChild(el(doc, 'li', {}, url ? link(doc, url, code) : code, evidence ? el(doc, 'span', { class: 'text-muted text-xs' }, ` ${evidence}`) : null));
    }
    for (const anchor of list.querySelectorAll('a')) anchor.setAttribute('class', 'text-link');
  };
  show(0, OCCURRENCE_PAGE);
  const result = section(doc, `Occurrences (${formatNumber(asset.occurrences.length)})`, list);
  if (asset.occurrences.length > OCCURRENCE_PAGE) {
    const more = el(doc, 'button', { type: 'button', class: 'btn btn-sm btn-ghost mt-2' }, `Show all ${formatNumber(asset.occurrences.length)}`);
    more.addEventListener('click', () => {
      show(OCCURRENCE_PAGE, asset.occurrences.length);
      more.remove();
    });
    result.appendChild(more);
  }
  return result;
}

function facts(context: ViewContext, asset: Asset): HTMLElement {
  const { doc, open } = context;
  const library = (open.plan.links.providers.get(asset.id) ?? []).map((item) => item.name).join(', ');
  const classical = classicalLevel(asset);
  const quantum = quantumLevel(asset);
  const verdict = open.verdicts?.get(asset.id);
  const items: [string, string][] = [
    ['Type', kindLabel(asset.kind)],
    ['Primitive', asset.primitive ?? ''],
    ['Deadline', verdict?.deadline != null ? String(verdict.deadline) : ''],
    ['Classical strength', classical === null ? '' : `${classical} bits`],
    ['NIST quantum level', quantum === null ? '' : String(quantum)],
    ['Library', library],
    ['OID', asset.oid ?? ''],
    ['bom-ref', asset.bomRef ?? ''],
  ];
  const list = el(doc, 'dl', { class: 'space-y-3 text-sm' });
  for (const [label, value] of items.filter(([, value]) => value)) {
    list.appendChild(el(doc, 'div', { class: 'min-w-0' },
      el(doc, 'dt', { class: 'text-xs font-medium text-muted mb-0.5' }, label),
      el(doc, 'dd', { class: 'font-medium wrap-anywhere' }, value)));
  }
  return section(doc, 'Facts', list);
}

export interface DetailParts {
  badges: HTMLElement;
  title: string;
  body: HTMLElement;
}

/** The detail of one asset, split into the dialog's header parts and its body. */
export function renderAssetDetail(context: ViewContext, asset: Asset): DetailParts {
  const { doc, open } = context;
  const verdict = open.verdicts?.get(asset.id);
  const urgency = open.plan.urgency.get(asset.id);
  const badges = el(doc, 'div', { class: 'flex flex-wrap items-center gap-2 mb-2' },
    verdictBadge(doc, verdict?.result),
    urgency === 'broken' ? urgencyBadge(doc, 'broken') : null,
    verdict?.deadline != null ? el(doc, 'span', { class: 'badge badge-sm badge-high deadline-badge' }, `deadline ${verdict.deadline}`) : null,
    kindChip(doc, asset.kind));
  const verdictHeading = open.profile === 'default' ? 'Policy verdict' : `Policy verdict · ${profileLabel(open.profile)}`;
  const verdictBox = el(doc, 'div', { class: 'verdict-box rounded-xl border p-4 text-sm' },
    el(doc, 'p', { class: 'text-xs font-medium text-muted mb-1' }, verdictHeading),
    el(doc, 'p', { class: 'reason' }, verdictText(verdict)),
    verdict?.deadline != null ? el(doc, 'p', { class: 'deadline mt-2 font-medium' }, `Deadline: ${verdict.deadline}`) : null,
    verdict?.requirement ? el(doc, 'p', { class: 'requirement text-xs text-muted mt-1' }, verdict.requirement) : null);
  cssVars(verdictBox, { '--dot': verdictColor(verdict?.result) });

  const properties = el(doc, 'dl', { class: 'detail-props p-3' });
  for (const [key, value] of propertyRows(asset)) append(properties, el(doc, 'dt', {}, key), el(doc, 'dd', {}, value));
  const json = JSON.stringify(asset.raw, null, 2);
  const copy = el(doc, 'button', { type: 'button', class: 'btn btn-ghost btn-xs gap-1 text-muted shrink-0' }, icon(doc, 'clipboard', 'h-3 w-3'), 'Copy JSON');
  copy.addEventListener('click', () => context.copy(json, 'component JSON'));

  const main = el(doc, 'div', { class: 'p-6 flex flex-col gap-8 min-w-0' },
    section(doc, 'Policy verdict', verdictBox),
    whatToDo(context, asset),
    hierarchy(context, asset),
    occurrenceList(context, asset));
  const aside = el(doc, 'div', { class: 'p-6 border-t lg:border-t-0 lg:border-l border-base-200 bg-base-200/30 flex flex-col gap-6 min-w-0' },
    facts(context, asset),
    relationGroups(context, asset),
    el(doc, 'details', { class: 'rounded-xl border border-base-200 bg-base-100' },
      el(doc, 'summary', { class: 'cursor-pointer px-3 py-2.5 text-xs font-medium text-muted' }, 'Properties'),
      el(doc, 'div', { class: 'border-t border-base-200' }, properties)),
    el(doc, 'details', { class: 'rounded-xl border border-base-200 bg-base-100' },
      el(doc, 'summary', { class: 'cursor-pointer px-3 py-2.5 text-xs font-medium text-muted' }, 'Raw data'),
      el(doc, 'div', { class: 'border-t border-base-200 p-3' },
        el(doc, 'div', { class: 'flex justify-end mb-2' }, copy),
        el(doc, 'pre', { class: 'detail-json' }, json))));
  const body = el(doc, 'div', { class: 'grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_20rem] min-h-full' }, main, aside);
  return { badges, title: asset.name, body };
}
