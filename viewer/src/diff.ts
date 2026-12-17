// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Compare two CBOMs: assets added, removed and changed. Assets match by bom-ref
// when both documents carry it, and otherwise by type, name and primitive, so
// BOMs from other tools (one component per occurrence, random bom-refs) compare too.
import type { Asset, Cbom, Json } from './cbom.ts';
import { isObject } from './cbom.ts';

export interface DiffEntry {
  name: string;
  kind: string;
  primitive: string | null;
  before: Asset[];
  after: Asset[];
  changes: string[];
}

export interface CbomDiff {
  added: DiffEntry[];
  removed: DiffEntry[];
  changed: DiffEntry[];
  unchanged: number;
}

/** JSON with sorted keys, so property order does not count as a change. */
export function canonical(value: Json | undefined): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (isObject(value)) {
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value ?? null);
}

/** Leaf values of an asset's identifying fields, keyed by path. */
function flatProperties(asset: Asset): Map<string, string> {
  const flat = new Map<string, string>();
  const walk = (value: Json | undefined, path: string): void => {
    if (isObject(value)) {
      for (const [key, item] of Object.entries(value)) walk(item, path ? `${path}.${key}` : key);
    } else if (Array.isArray(value) && value.some((item) => isObject(item) || Array.isArray(item))) {
      value.forEach((item, position) => walk(item, `${path}[${position}]`));
    } else if (value !== undefined) {
      flat.set(path, canonical(value));
    }
  };
  for (const field of ['name', 'version', 'purl', 'cryptoProperties']) walk(asset.raw[field], field);
  return flat;
}

function occurrenceCount(assets: Asset[]): number {
  return assets.reduce((total, asset) => total + Math.max(asset.occurrences.length, 1), 0);
}

function propertyChanges(before: Asset[], after: Asset[]): string[] {
  if (before.length === 1 && after.length === 1) {
    const [a, b] = [flatProperties(before[0]), flatProperties(after[0])];
    const keys = [...new Set([...a.keys(), ...b.keys()])].sort();
    return keys
      .filter((key) => a.get(key) !== b.get(key))
      .map((key) => `${key}: ${a.get(key) ?? '(none)'} → ${b.get(key) ?? '(none)'}`);
  }
  const signature = (assets: Asset[]) => [...new Set(assets.map((asset) => canonical([...flatProperties(asset)])))].sort().join('\n');
  return signature(before) === signature(after) ? [] : ['properties changed'];
}

function entry(before: Asset[], after: Asset[]): DiffEntry {
  const sample = after[0] ?? before[0];
  const changes: string[] = [];
  if (before.length && after.length) {
    const [countBefore, countAfter] = [occurrenceCount(before), occurrenceCount(after)];
    if (countBefore !== countAfter) changes.push(`occurrences: ${countBefore} → ${countAfter}`);
    changes.push(...propertyChanges(before, after));
  }
  return { name: sample.name, kind: sample.kind, primitive: sample.primitive, before, after, changes };
}

function fallbackKey(asset: Asset): string {
  return [asset.kind, asset.name.toLowerCase(), asset.primitive ?? ''].join('\u0000');
}

function group(assets: Asset[]): Map<string, Asset[]> {
  const groups = new Map<string, Asset[]>();
  for (const asset of assets) {
    const key = fallbackKey(asset);
    groups.set(key, [...(groups.get(key) ?? []), asset]);
  }
  return groups;
}

export function diffCboms(before: Cbom, after: Cbom): CbomDiff {
  const afterRefs = new Map(after.assets.filter((asset) => asset.bomRef).map((asset) => [asset.bomRef as string, asset]));
  const pairs: DiffEntry[] = [];
  const matchedAfter = new Set<Asset>();
  const restBefore: Asset[] = [];
  for (const asset of before.assets) {
    const match = asset.bomRef ? afterRefs.get(asset.bomRef) : undefined;
    if (match && !matchedAfter.has(match)) {
      matchedAfter.add(match);
      pairs.push(entry([asset], [match]));
    } else {
      restBefore.push(asset);
    }
  }
  const restAfter = group(after.assets.filter((asset) => !matchedAfter.has(asset)));
  const result: CbomDiff = { added: [], removed: [], changed: [], unchanged: 0 };
  for (const [key, assets] of group(restBefore)) {
    const counterpart = restAfter.get(key);
    restAfter.delete(key);
    if (counterpart) pairs.push(entry(assets, counterpart));
    else result.removed.push(entry(assets, []));
  }
  for (const assets of restAfter.values()) result.added.push(entry([], assets));
  for (const pair of pairs) {
    if (pair.changes.length) result.changed.push(pair);
    else result.unchanged += 1;
  }
  const byName = (a: DiffEntry, b: DiffEntry) => a.name.localeCompare(b.name) || a.kind.localeCompare(b.kind);
  result.added.sort(byName);
  result.removed.sort(byName);
  result.changed.sort(byName);
  return result;
}
