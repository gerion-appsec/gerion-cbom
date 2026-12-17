// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// The dependency graph as nodes and edges, independent of the renderer. Edges
// between the same two nodes merge (material `dependsOn` and `algorithmRef`
// usually point at the same algorithm). The application `dependsOn` every
// asset, so its edge to an asset that a library provides, or to material
// linked to an algorithm, is marked `redundant`: the view hides those unless
// asked, and every asset stays connected to the application through the rest.
import type { Cbom } from './cbom.ts';
import type { Role } from './insights.ts';
import type { Verdict } from './policy.ts';
import { verdictRole } from './policy.ts';

export type NodeKind = 'application' | 'library' | 'algorithm' | 'related-crypto-material' | 'certificate' | 'protocol' | 'other';

export const NODE_KINDS: NodeKind[] = ['application', 'library', 'algorithm', 'related-crypto-material', 'certificate', 'protocol', 'other'];

/** Colour role of a node: the verdict role, or `unassessed` for types the policy does not judge. */
export type NodeRole = Role | 'unassessed';

export interface GraphNode {
  id: string;
  name: string;
  kind: NodeKind;
  role: NodeRole;
  result: string | null;
  occurrences: number;
  degree: number;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  kinds: string[];
  fromApplication: boolean;
  redundant: boolean;
}

export interface GraphModel {
  nodes: GraphNode[];
  edges: GraphEdge[];
  applicationId: string | null;
}

export const APPLICATION_ID = '__application__';

const LINK_KINDS = new Set(['dependsOn', 'algorithmRef', 'relatedCryptographicAssets', 'signatureAlgorithmRef', 'subjectPublicKeyRef', 'cipherSuite', 'cryptoRefArray']);

export function nodeKind(kind: string): NodeKind {
  return (NODE_KINDS as string[]).includes(kind) && kind !== 'application' ? (kind as NodeKind) : 'other';
}

export function buildGraph(cbom: Cbom, verdicts: Map<string, Verdict> | null): GraphModel {
  const nodes = new Map<string, GraphNode>();
  const appRef = cbom.application?.bomRef ?? null;
  const applicationId = cbom.application ? APPLICATION_ID : null;
  if (cbom.application) {
    nodes.set(APPLICATION_ID, { id: APPLICATION_ID, name: cbom.application.name, kind: 'application', role: 'unassessed', result: null, occurrences: 0, degree: 0 });
  }
  for (const asset of cbom.assets) {
    const verdict = verdicts?.get(asset.id);
    nodes.set(asset.id, {
      id: asset.id,
      name: asset.name,
      kind: nodeKind(asset.kind),
      role: verdict ? verdictRole(verdict.result) : 'unassessed',
      result: verdict?.result ?? null,
      occurrences: asset.occurrences.length,
      degree: 0,
    });
  }
  const resolve = (ref: string): string | null => {
    if (applicationId && ref === appRef) return applicationId;
    return nodes.has(ref) && ref !== APPLICATION_ID ? ref : null;
  };

  const edges = new Map<string, GraphEdge>();
  const addEdge = (from: string, to: string, kind: string) => {
    if (from === to) return;
    const id = `${from}\u0000${to}`;
    const edge = edges.get(id) ?? { id, source: from, target: to, kinds: [], fromApplication: from === applicationId, redundant: false };
    if (!edge.kinds.includes(kind)) edge.kinds.push(kind);
    edges.set(id, edge);
  };
  for (const relation of cbom.relations) {
    const from = resolve(relation.from);
    const to = resolve(relation.to);
    if (from && to && (relation.kind === 'provides' || LINK_KINDS.has(relation.kind))) addEdge(from, to, relation.kind);
  }
  for (const asset of cbom.assets) {
    if (asset.parent && nodes.has(asset.parent)) addEdge(asset.parent, asset.id, 'contains');
  }

  // The application edge is redundant when another path reaches the asset:
  // a library provides it, it nests in another component, or it links to an algorithm.
  const reached = new Set<string>();
  for (const edge of edges.values()) {
    if (edge.fromApplication) continue;
    const source = nodes.get(edge.source)!;
    if (edge.kinds.includes('provides') || edge.kinds.includes('contains')) reached.add(edge.target);
    else if (source.kind !== 'library') reached.add(edge.source);
  }
  for (const edge of edges.values()) {
    if (edge.fromApplication && reached.has(edge.target)) edge.redundant = true;
  }
  for (const edge of edges.values()) {
    if (edge.redundant) continue;
    nodes.get(edge.source)!.degree += 1;
    nodes.get(edge.target)!.degree += 1;
  }
  return { nodes: [...nodes.values()], edges: [...edges.values()], applicationId };
}

/** Keyboard order of the nodes: application, then by type, then by name. */
export function nodeOrder<T extends { kind: NodeKind; name: string; id: string }>(nodes: T[]): T[] {
  return [...nodes].sort((a, b) => NODE_KINDS.indexOf(a.kind) - NODE_KINDS.indexOf(b.kind) || a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
}

/** A label short enough for a node; the detail panel shows the full name. */
export function shortLabel(name: string, max = 26): string {
  return name.length > max ? `${name.slice(0, max - 1)}…` : name;
}
