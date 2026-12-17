// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// The migration plan behind the overview: which algorithms must change, how
// urgently, to what, and where they are. The algorithm is the unit; its keys,
// certificates, providing libraries and protocols come from hierarchy.ts.
//
// Two urgencies, kept apart, both decided by the policy (policies/quantum_safe.rego):
//  - broken: the `weak` verdict, classically weak today (MD5, SHA-1, DES, RC4,
//    short RSA keys, non-cryptographic random...);
//  - quantum: the `quantum-vulnerable` verdict for public-key algorithms that
//    Shor's algorithm breaks.
// The policy judges an RSA signature over SHA-1 `weak`, so it counts as broken.
//
// GUIDANCE is the one table of recommended replacements. It is guidance from
// public NIST documents, not a policy verdict, and the UI says so. The name
// patterns below only choose which entry a `weak` algorithm gets.
import type { Asset, Cbom } from './cbom.ts';
import { isObject } from './cbom.ts';
import type { Links } from './hierarchy.ts';
import { buildLinks, LINKED_KINDS } from './hierarchy.ts';
import type { Verdict } from './policy.ts';

export type Urgency = 'broken' | 'quantum';

export interface Guidance {
  id: string;
  urgency: Urgency;
  /** What the algorithms in the row do, for the row title. */
  purpose: string;
  /** Recommended replacement. */
  replacement: string;
  /** Why it has to change, in one sentence. */
  why: string;
  /** One row per family, or one row for the whole entry. */
  groupBy: 'family' | 'entry';
  /** Weight in the impact order (uses × weight). */
  weight: number;
}

/**
 * Recommended replacements. Sources: NIST FIPS 203 (ML-KEM), FIPS 204
 * (ML-DSA), FIPS 205 (SLH-DSA), SP 800-131A Rev. 2 (transitions, 112-bit
 * minimum), SP 800-208 and the IETF hybrid key exchange drafts for TLS
 * (X25519MLKEM768). Update this table, not the views.
 */
export const GUIDANCE: Record<string, Guidance> = {
  'weak-hash': {
    id: 'weak-hash', urgency: 'broken', purpose: 'hash', groupBy: 'family', weight: 3,
    replacement: 'SHA-256 or SHA3-256; Argon2id for passwords',
    why: 'Collisions can be computed today, so signatures, integrity checks and fingerprints built on it can be forged.',
  },
  'weak-signature-hash': {
    id: 'weak-signature-hash', urgency: 'broken', purpose: 'signature over SHA-1 or MD5', groupBy: 'entry', weight: 3,
    replacement: 'Sign with SHA-256 or stronger now, then move to ML-DSA',
    why: 'A hash collision lets an attacker reuse a signature on a different message today; the public-key part is also quantum-vulnerable.',
  },
  'weak-cipher': {
    id: 'weak-cipher', urgency: 'broken', purpose: 'cipher', groupBy: 'family', weight: 3,
    replacement: 'AES-256-GCM or ChaCha20-Poly1305',
    why: 'The key or block is too short: the cipher can be brute-forced or attacked with practical effort today.',
  },
  'weak-random': {
    id: 'weak-random', urgency: 'broken', purpose: 'non-cryptographic random', groupBy: 'entry', weight: 3,
    replacement: 'A CSPRNG: SecureRandom in Java, secrets or os.urandom in Python',
    why: 'Its output is predictable. It must not produce keys, tokens, nonces or passwords; other uses can stay.',
  },
  'weak-strength': {
    id: 'weak-strength', urgency: 'broken', purpose: 'key or curve too small', groupBy: 'family', weight: 3,
    replacement: 'RSA or DH with 3072-bit keys, curves P-256 or larger; then the post-quantum replacement',
    why: 'The key or curve is smaller than NIST SP 800-131A allows (2048-bit RSA, DSA and DH; 224-bit curves): it can be broken today.',
  },
  'quantum-key-establishment': {
    id: 'quantum-key-establishment', urgency: 'quantum', purpose: 'key agreement', groupBy: 'family', weight: 2,
    replacement: 'ML-KEM-768 (FIPS 203); in TLS the hybrid X25519MLKEM768',
    why: 'Traffic recorded today can be decrypted once a quantum computer exists (harvest now, decrypt later), so key establishment goes first.',
  },
  'quantum-encryption': {
    id: 'quantum-encryption', urgency: 'quantum', purpose: 'public-key encryption', groupBy: 'family', weight: 2,
    replacement: 'ML-KEM (FIPS 203) to agree a key, then AES-256-GCM',
    why: 'Data encrypted today can be decrypted once a quantum computer exists (harvest now, decrypt later).',
  },
  'quantum-signature': {
    id: 'quantum-signature', urgency: 'quantum', purpose: 'signature', groupBy: 'family', weight: 1,
    replacement: 'ML-DSA (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots and firmware',
    why: 'A quantum computer running Shor’s algorithm recovers the private key and can forge signatures.',
  },
  'quantum-public-key': {
    id: 'quantum-public-key', urgency: 'quantum', purpose: 'public-key, use not stated', groupBy: 'family', weight: 1,
    replacement: 'ML-DSA for signatures, ML-KEM for key establishment: check how the key is used',
    why: 'A quantum computer running Shor’s algorithm recovers the private key. The BOM does not say whether it signs or encrypts.',
  },
  'profile-symmetric': {
    id: 'profile-symmetric', urgency: 'quantum', purpose: 'symmetric cipher below profile parameters', groupBy: 'family', weight: 1,
    replacement: 'AES-256-GCM',
    why: 'The selected policy profile requires stronger symmetric key parameters (for example AES-256 under CNSA 2.0).',
  },
  'profile-hash': {
    id: 'profile-hash', urgency: 'quantum', purpose: 'hash or MAC below profile parameters', groupBy: 'family', weight: 1,
    replacement: 'SHA-384 or SHA-512',
    why: 'The selected policy profile requires a longer digest (for example SHA-384/512 under CNSA 2.0 or >=256-bit under NIST IR 8547).',
  },
};

/** Which guidance a `weak` algorithm gets; the policy has already judged it. */
const WEAK_KIND = {
  hash: /^(MD2|MD4|MD5|SHA-?0|SHA-?1)$/i,
  signatureHash: /(^|[^A-Z0-9])(MD2|MD5|SHA-?1)(?![0-9])/i,
  cipher: /^(DES|3DES|DESEDE|TDEA|TRIPLEDES|RC2|RC4|ARC4|ARCFOUR|BLOWFISH)([-_/ ]|$)/i,
  random: /^(java\.util\.Random|Random|ThreadLocalRandom|java\.util\.concurrent\.ThreadLocalRandom|SplittableRandom|Math\.random|random\.(?!SystemRandom\b)[\w.]+|random)$/,
};

const FAMILY_LABELS: Record<string, string> = {
  'RSASSA-PKCS1': 'RSA PKCS#1 v1.5 signatures',
  'RSASSA-PSS': 'RSA-PSS signatures',
  'RSAES-OAEP': 'RSA-OAEP encryption',
  'RSAES-PKCS1': 'RSA PKCS#1 v1.5 encryption',
  ECDSA: 'ECDSA signatures',
  EdDSA: 'EdDSA signatures',
  DSA: 'DSA signatures',
  ECDH: 'ECDH key agreement',
  DH: 'Diffie-Hellman key agreement',
  FFDH: 'Diffie-Hellman key agreement',
  RSA: 'RSA keys',
  EC: 'Elliptic-curve keys',
};

function algorithmFamily(asset: Asset): string | null {
  const crypto = isObject(asset.raw.cryptoProperties) ? asset.raw.cryptoProperties : {};
  const properties = isObject(crypto.algorithmProperties) ? crypto.algorithmProperties : {};
  return typeof properties.algorithmFamily === 'string' && properties.algorithmFamily ? properties.algorithmFamily : null;
}

/** The family, or the name up to the first dash ("RSA-2048" → "RSA"). */
export function familyOf(asset: Asset): string {
  return algorithmFamily(asset) ?? asset.name.split('-')[0];
}

/** The guidance entry for an algorithm the policy judged `weak` or `quantum-vulnerable`, else null. */
export function guidanceFor(asset: Asset, verdict: Verdict | undefined): Guidance | null {
  if (asset.kind !== 'algorithm') return null;
  const family = algorithmFamily(asset) ?? '';
  const primitive = asset.primitive ?? '';
  if (verdict?.result === 'weak') {
    const signs = primitive === 'signature' || /with/i.test(asset.name);
    if (signs && WEAK_KIND.signatureHash.test(asset.name)) return GUIDANCE['weak-signature-hash'];
    if (WEAK_KIND.hash.test(asset.name) || WEAK_KIND.hash.test(family)) return GUIDANCE['weak-hash'];
    if (WEAK_KIND.cipher.test(asset.name) || WEAK_KIND.cipher.test(family)) return GUIDANCE['weak-cipher'];
    if (WEAK_KIND.random.test(asset.name)) return GUIDANCE['weak-random'];
    return GUIDANCE['weak-strength'];
  }
  if (verdict?.result !== 'quantum-vulnerable') return null;
  if (['ae', 'block-cipher', 'stream-cipher', 'key-wrap'].includes(primitive)) return GUIDANCE['profile-symmetric'];
  if (['hash', 'mac', 'xof'].includes(primitive)) return GUIDANCE['profile-hash'];
  if (primitive === 'key-agree' || primitive === 'kem' || /^(ECDH|DH|FFDH|X25519|X448|ECMQV)$/i.test(family)) return GUIDANCE['quantum-key-establishment'];
  if (/^RSAES/i.test(family)) return GUIDANCE['quantum-encryption'];
  if (primitive === 'signature' || /^(ECDSA|EdDSA|DSA|RSASSA)/i.test(family)) return GUIDANCE['quantum-signature'];
  return GUIDANCE['quantum-public-key'];
}

export interface PlanRow {
  key: string;
  title: string;
  guidance: Guidance;
  algorithms: Asset[];
  /** Occurrences of the algorithms in the source. */
  uses: number;
  /** Of those, occurrences in test code (isTestPath). */
  testUses: number;
  /** Distinct files with an occurrence of the algorithms or their linked keys and certificates. */
  files: number;
  /** Keys and other material linked to the algorithms. */
  keys: Asset[];
  certificates: Asset[];
  libraries: Asset[];
  protocols: Asset[];
  impact: number;
}

/** Algorithms that need no change, one row per family: post-quantum, or symmetric and hash of adequate strength. */
export interface ProtectedRow {
  key: string;
  title: string;
  status: 'post-quantum' | 'no change';
  algorithms: Asset[];
  uses: number;
  testUses: number;
  files: number;
  libraries: Asset[];
}

export interface Place {
  path: string;
  broken: number;
  quantum: number;
  test: boolean;
}

/** Test code by path convention: test directories, and Java, Kotlin, Python, Go and JS test file names. */
export function isTestPath(path: string): boolean {
  const segments = path.toLowerCase().split('/');
  const file = segments.at(-1) ?? '';
  return segments.slice(0, -1).some((segment) => ['test', 'tests', 'testsuite', 'testing', '__tests__', 'spec', 'it'].includes(segment))
    || /(^test_.*\.py|_test\.(py|go)|tests?\.(java|kt|scala|groovy)|\.(test|spec)\.[jt]sx?)$/.test(file);
}

export interface Plan {
  links: Links;
  algorithms: Asset[];
  broken: PlanRow[];
  quantum: PlanRow[];
  brokenAlgorithms: Asset[];
  /** Quantum-vulnerable algorithms that are not also broken today. */
  quantumAlgorithms: Asset[];
  /** Keys, material and certificates linked to a quantum-vulnerable algorithm. */
  quantumKeys: Asset[];
  quantumCertificates: Asset[];
  quantumLibraries: Asset[];
  /** Algorithms the policy could not classify. */
  reviewAlgorithms: Asset[];
  /** Keys, material and certificates with no algorithm the policy could judge. */
  reviewLinked: Asset[];
  postQuantum: Asset[];
  /** Algorithms that need no change: symmetric and hash algorithms of adequate strength. */
  noChange: Asset[];
  /** postQuantum and noChange as rows, post-quantum first, then by uses. */
  protectedRows: ProtectedRow[];
  /** Algorithms without a verdict (the policy did not run). */
  unassessed: Asset[];
  /** Urgency of algorithms, and of keys and certificates through their algorithm. */
  urgency: Map<string, Urgency>;
  /** Plan rows each asset belongs to (algorithms, and keys and certificates through them). */
  rowsOf: Map<string, string[]>;
  files: Place[];
  folders: Place[];
}

function folderOf(path: string): string {
  const cut = path.lastIndexOf('/');
  return cut > 0 ? path.slice(0, cut) : '(top level)';
}

function places(entries: Map<string, Place>): Place[] {
  return [...entries.values()].sort((a, b) => b.broken + b.quantum - (a.broken + a.quantum) || b.broken - a.broken || a.path.localeCompare(b.path));
}

export function buildPlan(cbom: Cbom, verdicts: Map<string, Verdict> | null): Plan {
  const links = buildLinks(cbom);
  const resultOf = (asset: Asset) => verdicts?.get(asset.id)?.result;
  const algorithms = cbom.assets.filter((asset) => asset.kind === 'algorithm');
  const rows = new Map<string, PlanRow>();
  const urgency = new Map<string, Urgency>();
  const rowsOf = new Map<string, string[]>();
  const addRow = (assetId: string, key: string) => {
    const list = rowsOf.get(assetId) ?? [];
    if (!list.includes(key)) list.push(key);
    rowsOf.set(assetId, list);
  };

  for (const asset of algorithms) {
    const guidance = guidanceFor(asset, verdicts?.get(asset.id));
    if (!guidance) continue;
    const family = familyOf(asset);
    const key = guidance.groupBy === 'entry' ? guidance.id : `${guidance.id}:${family}`;
    let row = rows.get(key);
    if (!row) {
      const title = guidance.groupBy === 'entry' ? guidance.purpose[0].toUpperCase() + guidance.purpose.slice(1) : (FAMILY_LABELS[family] ?? `${family} (${guidance.purpose})`);
      row = { key, title, guidance, algorithms: [], uses: 0, testUses: 0, files: 0, keys: [], certificates: [], libraries: [], protocols: [], impact: 0 };
      rows.set(key, row);
    }
    row.algorithms.push(asset);
    urgency.set(asset.id, guidance.urgency);
    addRow(asset.id, key);
  }

  const fileCounts = new Map<string, Place>();
  const folderCounts = new Map<string, Place>();
  const count = (path: string, which: Urgency) => {
    for (const [map, key] of [[fileCounts, path], [folderCounts, folderOf(path)]] as const) {
      const place = map.get(key) ?? { path: key, broken: 0, quantum: 0, test: isTestPath(map === fileCounts ? key : `${key}/x`) };
      place[which] += 1;
      map.set(key, place);
    }
  };
  const unique = (items: Asset[]) => [...new Set(items)];
  for (const row of rows.values()) {
    const linked = unique(row.algorithms.flatMap((algorithm) => links.linkedTo.get(algorithm.id) ?? []));
    row.keys = linked.filter((asset) => asset.kind !== 'certificate');
    row.certificates = linked.filter((asset) => asset.kind === 'certificate');
    row.libraries = unique(row.algorithms.flatMap((algorithm) => links.providers.get(algorithm.id) ?? [])).sort((a, b) => a.name.localeCompare(b.name));
    row.protocols = unique(row.algorithms.flatMap((algorithm) => links.protocolsOf.get(algorithm.id) ?? []));
    row.uses = row.algorithms.reduce((sum, algorithm) => sum + algorithm.occurrences.length, 0);
    row.testUses = row.algorithms.reduce((sum, algorithm) => sum + algorithm.occurrences.filter((occurrence) => isTestPath(occurrence.location)).length, 0);
    const files = new Set<string>();
    for (const asset of [...row.algorithms, ...linked]) for (const occurrence of asset.occurrences) files.add(occurrence.location);
    row.files = files.size;
    row.impact = row.uses * row.guidance.weight;
    row.algorithms.sort((a, b) => b.occurrences.length - a.occurrences.length || a.name.localeCompare(b.name));
    for (const asset of linked) {
      addRow(asset.id, row.key);
      if (urgency.get(asset.id) !== 'broken') urgency.set(asset.id, row.guidance.urgency);
    }
  }
  for (const asset of cbom.assets) {
    const which = urgency.get(asset.id);
    if (which) for (const occurrence of asset.occurrences) count(occurrence.location, which);
  }

  const ordered = [...rows.values()].sort((a, b) => b.impact - a.impact || b.files - a.files || a.title.localeCompare(b.title));
  const broken = ordered.filter((row) => row.guidance.urgency === 'broken');
  const quantum = ordered.filter((row) => row.guidance.urgency === 'quantum');
  const brokenAlgorithms = algorithms.filter((asset) => urgency.get(asset.id) === 'broken');
  const quantumAlgorithms = algorithms.filter((asset) => urgency.get(asset.id) === 'quantum');
  const quantumLinked = unique(quantum.flatMap((row) => [...row.keys, ...row.certificates]));
  const linkedKinds = cbom.assets.filter((asset) => LINKED_KINDS.has(asset.kind));
  const postQuantum = algorithms.filter((asset) => !urgency.has(asset.id) && resultOf(asset) === 'quantum-safe');
  const noChange = algorithms.filter((asset) => !urgency.has(asset.id) && resultOf(asset) === 'na');
  return {
    links,
    algorithms,
    broken,
    quantum,
    brokenAlgorithms,
    quantumAlgorithms,
    quantumKeys: quantumLinked.filter((asset) => asset.kind !== 'certificate'),
    quantumCertificates: quantumLinked.filter((asset) => asset.kind === 'certificate'),
    quantumLibraries: unique(quantum.flatMap((row) => row.libraries)),
    reviewAlgorithms: algorithms.filter((asset) => !urgency.has(asset.id) && resultOf(asset) === 'unknown'),
    reviewLinked: linkedKinds.filter((asset) => !urgency.has(asset.id) && resultOf(asset) === 'unknown'),
    postQuantum,
    noChange,
    protectedRows: protectedRows(links, postQuantum, noChange),
    unassessed: algorithms.filter((asset) => !urgency.has(asset.id) && resultOf(asset) === undefined),
    urgency,
    rowsOf,
    files: places(fileCounts),
    folders: places(folderCounts),
  };
}

function protectedRows(links: Links, postQuantum: Asset[], noChange: Asset[]): ProtectedRow[] {
  const rows = new Map<string, ProtectedRow>();
  for (const [status, assets] of [['post-quantum', postQuantum], ['no change', noChange]] as const) {
    for (const asset of assets) {
      const family = familyOf(asset);
      const key = `${status}:${family}`;
      let row = rows.get(key);
      if (!row) {
        row = { key, title: family, status, algorithms: [], uses: 0, testUses: 0, files: 0, libraries: [] };
        rows.set(key, row);
      }
      row.algorithms.push(asset);
    }
  }
  for (const row of rows.values()) {
    row.algorithms.sort((a, b) => b.occurrences.length - a.occurrences.length || a.name.localeCompare(b.name));
    row.uses = row.algorithms.reduce((sum, asset) => sum + asset.occurrences.length, 0);
    row.testUses = row.algorithms.reduce((sum, asset) => sum + asset.occurrences.filter((occurrence) => isTestPath(occurrence.location)).length, 0);
    row.files = new Set(row.algorithms.flatMap((asset) => asset.occurrences.map((occurrence) => occurrence.location))).size;
    row.libraries = [...new Set(row.algorithms.flatMap((asset) => links.providers.get(asset.id) ?? []))].sort((a, b) => a.name.localeCompare(b.name));
  }
  return [...rows.values()].sort((a, b) => (a.status === b.status ? 0 : a.status === 'post-quantum' ? -1 : 1) || b.uses - a.uses || a.title.localeCompare(b.title));
}

/** The finding in one sentence, for the Markdown report. */
export function planHeadline(plan: Plan, assessed: boolean): string {
  const broken = plan.brokenAlgorithms.length;
  const quantum = plan.quantumAlgorithms.length;
  const noun = (count: number) => (count === 1 ? 'algorithm is' : 'algorithms are');
  if (!plan.algorithms.length) return 'No algorithms in this BOM';
  if (!assessed) return broken ? `${broken} ${noun(broken)} broken today` : `${plan.algorithms.length} algorithms; no quantum-safety verdicts`;
  if (!broken && !quantum) return `None of the ${plan.algorithms.length} algorithms needs migrating`;
  if (!broken) return `${quantum} of ${plan.algorithms.length} algorithms ${quantum === 1 ? 'is' : 'are'} quantum-vulnerable`;
  if (!quantum) return `${broken} ${noun(broken)} broken today`;
  return `${broken} ${noun(broken)} broken today; ${quantum} more ${quantum === 1 ? 'is' : 'are'} quantum-vulnerable`;
}
