// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Quantum-safety verdicts from the Rego policy compiled to Wasm. `gerion-cbom
// check` evaluates the same policy.wasm, so the viewer and CI cannot disagree.
import { loadPolicy } from '@open-policy-agent/opa-wasm';

import type { Cbom } from './cbom.ts';

export const VERDICTS_ENTRYPOINT = 'policies/quantum_safe/verdicts';
export const DENY_ENTRYPOINT = 'policies/quantum_safe/deny';

export type PolicyProfile = 'default' | 'nist-ir-8547' | 'cnsa-2.0';

export type CnsaCategory =
  | 'web-browsers-servers-and-cloud-services'
  | 'software-and-firmware-signing'
  | 'traditional-networking-equipment'
  | 'operating-systems'
  | 'niche-equipment'
  | 'custom-applications-and-legacy-equipment';

export const DEFAULT_PROFILE: PolicyProfile = 'default';
export const DEFAULT_CNSA_CATEGORY: CnsaCategory = 'web-browsers-servers-and-cloud-services';

export const PROFILE_OPTIONS: [PolicyProfile, string][] = [
  ['default', 'Default'],
  ['nist-ir-8547', 'NIST IR 8547'],
  ['cnsa-2.0', 'CNSA 2.0'],
];

export const CNSA_CATEGORY_OPTIONS: [CnsaCategory, string][] = [
  ['web-browsers-servers-and-cloud-services', 'Web browsers, servers & cloud'],
  ['software-and-firmware-signing', 'Software & firmware signing'],
  ['traditional-networking-equipment', 'Traditional networking'],
  ['operating-systems', 'Operating systems'],
  ['niche-equipment', 'Niche equipment'],
  ['custom-applications-and-legacy-equipment', 'Custom apps & legacy'],
];

export function profileLabel(profile: PolicyProfile): string {
  return PROFILE_OPTIONS.find(([value]) => value === profile)?.[1] ?? profile;
}

export interface PolicyOptions {
  profile?: PolicyProfile;
  cnsaCategory?: CnsaCategory;
  failBefore?: number;
}

/** One entry of the `verdicts` entrypoint, exactly as the policy returns it. */
export interface PolicyVerdict {
  index: number;
  'bom-ref': string | null;
  rule: string;
  result: string;
  reason: string;
  deadline: number | null;
  requirement: string;
}

export interface Verdict extends PolicyVerdict {
  denied: boolean;
}

export interface PolicyResult {
  verdicts: PolicyVerdict[];
  denied: PolicyVerdict[];
}

export type Evaluator = (document: unknown, options?: PolicyOptions) => PolicyResult;

function resultOf(resultSet: unknown): PolicyVerdict[] {
  const first = Array.isArray(resultSet) ? resultSet[0] : undefined;
  const value = first && typeof first === 'object' ? (first as { result?: unknown }).result : undefined;
  return Array.isArray(value) ? [...(value as PolicyVerdict[])].sort((a, b) => a.index - b.index) : [];
}

function buildInput(document: unknown, options?: PolicyOptions): unknown {
  if (!document || typeof document !== 'object' || Array.isArray(document)) return document;
  const input: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(document as Record<string, unknown>)) {
    if (key !== 'profile' && key !== 'cnsa_category' && key !== 'fail_before') input[key] = value;
  }
  const profile = options?.profile ?? DEFAULT_PROFILE;
  input.profile = profile;
  if (profile === 'cnsa-2.0') {
    input.cnsa_category = options?.cnsaCategory ?? DEFAULT_CNSA_CATEGORY;
  }
  if (options?.failBefore !== undefined) {
    input.fail_before = options.failBefore;
  }
  return input;
}

/** Load the policy once; the evaluator reuses its memory for every document. */
export async function createEvaluator(wasm: Uint8Array): Promise<Evaluator> {
  const policy = await loadPolicy(wasm);
  return (document, options) => {
    const input = buildInput(document, options);
    return {
      verdicts: resultOf(policy.evaluate(input, VERDICTS_ENTRYPOINT)),
      denied: resultOf(policy.evaluate(input, DENY_ENTRYPOINT)),
    };
  };
}

/** Map verdicts to asset ids through the top-level component index. */
export function verdictsByAsset(cbom: Cbom, result: PolicyResult): Map<string, Verdict> {
  const denied = new Set(result.denied.map((entry) => entry.index));
  const byIndex = new Map(cbom.assets.filter((asset) => asset.index !== null).map((asset) => [asset.index, asset.id]));
  const verdicts = new Map<string, Verdict>();
  for (const entry of result.verdicts) {
    const id = byIndex.get(entry.index);
    if (id !== undefined) verdicts.set(id, { ...entry, denied: denied.has(entry.index) });
  }
  return verdicts;
}

export function decodeBase64(encoded: string): Uint8Array {
  const binary = atob(encoded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/** Display label and colour role of a policy result. */
export function verdictRole(result: string | undefined): 'vulnerable' | 'weak' | 'unknown' | 'safe' | 'neutral' {
  if (result === 'quantum-vulnerable') return 'vulnerable';
  if (result === 'quantum-safe') return 'safe';
  if (result === 'unknown') return 'unknown';
  if (result && /weak|deprecated|broken/.test(result)) return 'weak';
  return 'neutral';
}

export function verdictLabel(result: string | undefined): string {
  if (result === undefined) return 'not assessed';
  if (result === 'na') return 'not applicable';
  if (result === 'weak') return 'broken today';
  return result;
}
