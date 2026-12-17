// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// The hierarchy behind a CBOM, with the algorithm as the unit: keys, other
// material and certificates hang from the algorithm they are for; libraries
// provide algorithms and protocols; protocols use algorithms. Read from the
// BOM's relations only, so it works for any tool's CBOM. No DOM here.
import type { Asset, Cbom } from './cbom.ts';

/** Relations from material, a certificate or a protocol to what it uses. */
const USES = new Set(['dependsOn', 'algorithmRef', 'relatedCryptographicAssets', 'signatureAlgorithmRef', 'subjectPublicKeyRef', 'cipherSuite', 'cryptoRefArray']);

/** Types that hang from an algorithm. */
export const LINKED_KINDS = new Set(['related-crypto-material', 'certificate']);

export interface Links {
  /** Algorithm id → the keys, material and certificates linked to it. */
  linkedTo: Map<string, Asset[]>;
  /** Material, certificate or protocol id → the algorithms it uses. */
  algorithmsOf: Map<string, Asset[]>;
  /** Any asset id → the libraries that provide (or contain) it. */
  providers: Map<string, Asset[]>;
  /** Library id → the assets it provides. */
  provides: Map<string, Asset[]>;
  /** Algorithm id → the protocols that use it. */
  protocolsOf: Map<string, Asset[]>;
}

function push(map: Map<string, Asset[]>, key: string, asset: Asset): void {
  const list = map.get(key) ?? [];
  if (!list.includes(asset)) list.push(asset);
  map.set(key, list);
}

export function buildLinks(cbom: Cbom): Links {
  const links: Links = { linkedTo: new Map(), algorithmsOf: new Map(), providers: new Map(), provides: new Map(), protocolsOf: new Map() };
  const direct = new Map<string, Asset[]>();
  for (const relation of cbom.relations) {
    const from = cbom.byId.get(relation.from);
    const to = cbom.byId.get(relation.to);
    if (!from || !to || from === to) continue;
    if (relation.kind === 'provides' && from.kind === 'library') {
      push(links.providers, to.id, from);
      push(links.provides, from.id, to);
    } else if (USES.has(relation.kind) && from.kind !== 'library') {
      push(direct, from.id, to);
    }
  }
  for (const asset of cbom.assets) {
    const parent = asset.parent ? cbom.byId.get(asset.parent) : undefined;
    if (parent?.kind === 'library') {
      push(links.providers, asset.id, parent);
      push(links.provides, parent.id, asset);
    }
  }
  // A certificate may point at its key, and the key at the algorithm: follow one step.
  const algorithmsFor = (asset: Asset): Asset[] => {
    const found: Asset[] = [];
    for (const target of direct.get(asset.id) ?? []) {
      if (target.kind === 'algorithm') found.push(target);
      else if (LINKED_KINDS.has(target.kind)) found.push(...(direct.get(target.id) ?? []).filter((next) => next.kind === 'algorithm'));
    }
    return [...new Set(found)];
  };
  for (const asset of cbom.assets) {
    if (!LINKED_KINDS.has(asset.kind) && asset.kind !== 'protocol') continue;
    const algorithms = algorithmsFor(asset);
    if (algorithms.length) links.algorithmsOf.set(asset.id, algorithms);
    for (const algorithm of algorithms) push(asset.kind === 'protocol' ? links.protocolsOf : links.linkedTo, algorithm.id, asset);
  }
  return links;
}
