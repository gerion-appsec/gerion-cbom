// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Read any CycloneDX document (1.4 to 1.7) into the viewer's model. Only
// documented CycloneDX fields are read, and every `gerion:` property is optional.

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type JsonObject = { [key: string]: Json };

export interface Occurrence {
  location: string;
  line: number | null;
  offset: number | null;
  symbol: string | null;
  context: string | null;
}

export interface Asset {
  /** Unique within the document: the bom-ref, or `#<path>` without one. */
  id: string;
  /** Position in the top-level `components`, which policy verdicts use. Null when nested. */
  index: number | null;
  /** Id of the enclosing component for nested components (CBOMkit nests algorithms under libraries). */
  parent: string | null;
  bomRef: string | null;
  name: string;
  /** `cryptoProperties.assetType`, `library`, or the component type. */
  kind: string;
  primitive: string | null;
  oid: string | null;
  occurrences: Occurrence[];
  raw: JsonObject;
}

export interface Relation {
  from: string;
  to: string;
  kind: string;
}

export interface Vcs {
  url: string;
  commit: string | null;
}

export interface Cbom {
  specVersion: string | null;
  serialNumber: string | null;
  application: { name: string; version: string | null; bomRef: string | null } | null;
  tools: string[];
  vcs: Vcs | null;
  assets: Asset[];
  byId: Map<string, Asset>;
  relations: Relation[];
  document: JsonObject;
}

export class CbomError extends Error {}

export const LIBRARY_TYPES = new Set(['library', 'framework']);

export function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function text(value: unknown): string | null {
  return typeof value === 'string' && value !== '' ? value : null;
}

function integer(value: unknown): number | null {
  return typeof value === 'number' && Number.isInteger(value) ? value : null;
}

function objects(value: unknown): JsonObject[] {
  return Array.isArray(value) ? value.filter(isObject) : [];
}

export function parseCbomText(source: string): Cbom {
  let document: unknown;
  try {
    document = JSON.parse(source.replace(/^﻿/, ''));
  } catch (error) {
    throw new CbomError(`Not valid JSON: ${(error as Error).message}`);
  }
  return readCbom(document);
}

function readOccurrences(component: JsonObject): Occurrence[] {
  const evidence = isObject(component.evidence) ? component.evidence : {};
  return objects(evidence.occurrences)
    .filter((item) => text(item.location) !== null)
    .map((item) => ({
      location: item.location as string,
      line: integer(item.line),
      offset: integer(item.offset),
      symbol: text(item.symbol),
      context: text(item.additionalContext),
    }));
}

function assetKind(component: JsonObject): string {
  const crypto = isObject(component.cryptoProperties) ? component.cryptoProperties : null;
  const assetType = crypto ? text(crypto.assetType) : null;
  if (assetType) return assetType;
  const type = text(component.type) ?? 'unknown';
  return LIBRARY_TYPES.has(type) ? 'library' : type;
}

function readAsset(component: JsonObject, id: string, index: number | null, parent: string | null): Asset {
  const crypto = isObject(component.cryptoProperties) ? component.cryptoProperties : {};
  const algorithm = isObject(crypto.algorithmProperties) ? crypto.algorithmProperties : {};
  return {
    id,
    index,
    parent,
    bomRef: text(component['bom-ref']),
    name: text(component.name) ?? '(unnamed)',
    kind: assetKind(component),
    primitive: text(algorithm.primitive),
    oid: text(crypto.oid),
    occurrences: readOccurrences(component),
    raw: component,
  };
}

/** Flatten nested components; ids fall back to the component's position. */
function readAssets(components: JsonObject[]): Asset[] {
  const assets: Asset[] = [];
  const used = new Set<string>();
  const visit = (list: unknown, path: string, parent: string | null): void => {
    (Array.isArray(list) ? list : []).forEach((component, position) => {
      if (!isObject(component)) return;
      const here = path ? `${path}.${position}` : `${position}`;
      const bomRef = text(component['bom-ref']);
      const id = bomRef && !used.has(bomRef) ? bomRef : `#${here}`;
      used.add(id);
      assets.push(readAsset(component, id, parent === null ? position : null, parent));
      visit(component.components, here, id);
    });
  };
  visit(components, '', null);
  return assets;
}

function refsIn(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  if (!Array.isArray(value)) return [];
  return value.flatMap((item) => (typeof item === 'string' ? [item] : isObject(item) && text(item.ref) ? [item.ref as string] : []));
}

/** References inside `cryptoProperties`: `*Ref` fields, ref arrays and cipher suites. */
function cryptoRelations(asset: Asset): Relation[] {
  const relations: Relation[] = [];
  const walk = (value: unknown, depth: number): void => {
    if (!isObject(value) || depth > 4) return;
    for (const [key, item] of Object.entries(value)) {
      if (key.endsWith('Ref') || key === 'relatedCryptographicAssets' || key === 'cryptoRefArray') {
        for (const to of refsIn(item)) relations.push({ from: asset.id, to, kind: key });
      } else if (key === 'cipherSuites') {
        for (const suite of objects(item)) {
          for (const to of refsIn(suite.algorithms)) relations.push({ from: asset.id, to, kind: 'cipherSuite' });
        }
      } else if (isObject(item)) {
        walk(item, depth + 1);
      }
    }
  };
  walk(asset.raw.cryptoProperties, 0);
  return relations;
}

function readRelations(document: JsonObject, assets: Asset[]): Relation[] {
  const relations: Relation[] = [];
  for (const dependency of objects(document.dependencies)) {
    const from = text(dependency.ref);
    if (!from) continue;
    for (const to of refsIn(dependency.dependsOn)) relations.push({ from, to, kind: 'dependsOn' });
    for (const to of refsIn(dependency.provides)) relations.push({ from, to, kind: 'provides' });
  }
  for (const asset of assets) relations.push(...cryptoRelations(asset));
  const seen = new Set<string>();
  return relations.filter((relation) => {
    const key = `${relation.from}\u0000${relation.to}\u0000${relation.kind}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function readTools(metadata: JsonObject): string[] {
  const tools = metadata.tools;
  const entries = Array.isArray(tools)
    ? objects(tools)
    : isObject(tools)
      ? [...objects(tools.components), ...objects(tools.services)]
      : [];
  return entries
    .map((tool) => [text(tool.vendor), text(tool.name), text(tool.version)].filter(Boolean).join(' '))
    .filter((label) => label !== '');
}

function readVcs(component: JsonObject | null): Vcs | null {
  if (!component) return null;
  const reference = objects(component.externalReferences).find((item) => item.type === 'vcs' && text(item.url));
  if (!reference) return null;
  const pedigree = isObject(component.pedigree) ? component.pedigree : {};
  const version = text(component.version);
  const commit =
    objects(pedigree.commits).map((item) => text(item.uid)).find(Boolean) ??
    (version && /^[0-9a-f]{40}$/i.test(version) ? version : null);
  return { url: reference.url as string, commit };
}

export function readCbom(document: unknown): Cbom {
  if (!isObject(document) || document.bomFormat !== 'CycloneDX') {
    throw new CbomError('Not a CycloneDX document: bomFormat must be "CycloneDX".');
  }
  const metadata = isObject(document.metadata) ? document.metadata : {};
  const component = isObject(metadata.component) ? metadata.component : null;
  const assets = readAssets(objects(document.components));
  return {
    specVersion: text(document.specVersion),
    serialNumber: text(document.serialNumber),
    application: component
      ? { name: text(component.name) ?? '(unnamed)', version: text(component.version), bomRef: text(component['bom-ref']) }
      : null,
    tools: readTools(metadata),
    vcs: readVcs(component),
    assets,
    byId: new Map(assets.map((asset) => [asset.id, asset])),
    relations: readRelations(document, assets),
    document,
  };
}

/** Names of the libraries that `provide` each asset id. */
export function providers(cbom: Cbom): Map<string, string[]> {
  const result = new Map<string, string[]>();
  for (const relation of cbom.relations) {
    if (relation.kind !== 'provides') continue;
    const library = cbom.byId.get(relation.from);
    const names = result.get(relation.to) ?? [];
    names.push(library ? library.name : relation.from);
    result.set(relation.to, names);
  }
  return result;
}

export function countBy<T>(items: T[], key: (item: T) => string | null): Map<string, number> {
  const counts = new Map<string, number>();
  for (const item of items) {
    const value = key(item) ?? 'none';
    counts.set(value, (counts.get(value) ?? 0) + 1);
  }
  return new Map([...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])));
}
