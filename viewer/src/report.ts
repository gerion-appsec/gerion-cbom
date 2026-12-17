// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// The Markdown exports, with the prose the overview keeps in its info tips:
// what each section means, how assets hang from the algorithms, what the
// verdicts mean and that replacements are guidance. DOM-free.
import type { Asset } from './cbom.ts';
import type { AssetRow } from './exporters.ts';
import { markdownCell, toMarkdown } from './exporters.ts';
import type { PlanRow } from './plan.ts';
import { planHeadline } from './plan.ts';
import { profileLabel } from './policy.ts';
import type { OpenCbom } from './ui/views.ts';

const HIERARCHY = [
  'The algorithm is the unit of migration. Keys and other material, and certificates, belong to an algorithm',
  '(`algorithmRef`, `signatureAlgorithmRef`, `dependsOn`) and take its verdict; libraries provide algorithms',
  '(`provides`); protocols use them (cipher suites). Replacing an algorithm means replacing its keys and',
  'certificates, usually by upgrading or reconfiguring the library that provides it.',
].join(' ');

const VERDICTS = [
  '- **broken today** (`weak`): classically weak, attackable now without a quantum computer: MD5, SHA-1 and other',
  '  broken hashes, signatures over them, DES, triple DES, RC2, RC4, Blowfish, RSA, DSA and DH keys under 2048 bits,',
  '  elliptic curves under 224 bits and non-cryptographic random number generators. Fix these first.',
  '- **quantum-vulnerable**: public-key algorithms (RSA, elliptic curves, DSA, DH) that Shor’s algorithm breaks on a',
  '  large quantum computer. Plan their migration to ML-KEM, ML-DSA or SLH-DSA.',
  '- **unknown**: the policy could not judge the asset; review it by hand.',
  '- **quantum-safe**: a NIST post-quantum algorithm.',
  '- **not applicable** (`na`): symmetric and hash algorithms of adequate strength; a quantum computer only halves',
  '  their strength, so they need no change.',
  '- **not assessed**: libraries and protocols, which the policy does not judge.',
].join('\n');

const GUIDANCE_NOTE = 'Replacements are guidance from NIST SP 800-131A Rev. 2 and FIPS 203, 204 and 205, not a policy verdict. Check protocol support and interoperability before changing an algorithm; hybrid modes keep a classical fallback.';

const names = (assets: Asset[], limit = 4): string => {
  const unique = [...new Set(assets.map((asset) => asset.name))];
  return unique.length > limit ? `${unique.slice(0, limit).join(', ')} and ${unique.length - limit} more` : unique.join(', ');
};

function table(headers: string[], rows: (string | number)[][], numeric: number[] = []): string {
  return [
    `| ${headers.map(markdownCell).join(' | ')} |`,
    `| ${headers.map((_, index) => (numeric.includes(index) ? '---:' : '---')).join(' | ')} |`,
    ...rows.map((row) => `| ${row.map(markdownCell).join(' | ')} |`),
  ].join('\n');
}

function planTable(rows: PlanRow[]): string {
  return table(
    ['#', 'Algorithm', 'Members', 'Replace with (guidance)', 'Uses', 'In tests', 'Files', 'Keys and certificates', 'Provided by'],
    rows.map((row, index) => [
      index + 1, row.title, names(row.algorithms), row.guidance.replacement, row.uses, row.testUses, row.files,
      [row.keys.length ? `${row.keys.length} keys` : '', row.certificates.length ? `${row.certificates.length} certificates` : ''].filter(Boolean).join(', ') || '—',
      names(row.libraries, 3) || 'not stated',
    ]),
    [0, 4, 5, 6],
  );
}

/** The overview as a Markdown report. */
export function overviewReport(open: OpenCbom): string {
  const { cbom, plan } = open;
  const title = cbom.application?.name ?? open.title;
  const kinds = ['algorithm', 'related-crypto-material', 'certificate', 'protocol', 'library'];
  const labels: Record<string, string> = { algorithm: 'Algorithms', 'related-crypto-material': 'Keys and other material', certificate: 'Certificates', protocol: 'Protocols', library: 'Libraries' };
  const lines: string[] = [
    `# Cryptography migration report: ${markdownCell(title)}`,
    '',
    `Source: \`${markdownCell(open.title)}\`, CycloneDX ${cbom.specVersion ?? '(version not stated)'}${cbom.tools.length ? `, made by ${markdownCell(cbom.tools.join(', '))}` : ''}${open.profile !== 'default' ? `, policy profile: ${profileLabel(open.profile)}${open.profile === 'cnsa-2.0' ? ` (${open.cnsaCategory})` : ''}` : ''}.`,
    '',
    open.verdicts ? `**${planHeadline(plan, true)}.**` : `**Policy verdicts are not available**${open.policyError ? `: ${markdownCell(open.policyError)}` : ''}.`,
    '',
    'This report answers three questions: what has to be migrated, where it is in the code, and where to start.',
    'Verdicts come from the gerion-cbom quantum-safety policy (`policies/quantum_safe.rego`), the same one',
    '`gerion-cbom check` runs.',
    '',
    '## How the assets hang together',
    '',
    HIERARCHY,
    '',
    table(['Type', 'Count', 'How it hangs from the algorithms'], kinds.map((kind) => {
      const assets = cbom.assets.filter((asset) => asset.kind === kind);
      const linked = assets.filter((asset) => plan.links.algorithmsOf.has(asset.id)).length;
      const how = kind === 'algorithm' ? `${plan.brokenAlgorithms.length} broken today, ${plan.quantumAlgorithms.length} quantum-vulnerable, ${plan.reviewAlgorithms.length} to review, ${plan.postQuantum.length + plan.noChange.length} need no change`
        : kind === 'library' ? `provide ${assets.reduce((sum, library) => sum + (plan.links.provides.get(library.id)?.length ?? 0), 0)} algorithms and protocols`
          : `${linked} name their algorithm, ${assets.length - linked} do not`;
      return [labels[kind], assets.length, how];
    }), [1]),
    '',
    '## What the verdicts mean',
    '',
    VERDICTS,
    '',
    '## Fix now: broken today',
    '',
    plan.broken.length
      ? 'Algorithms the policy judges `weak`, one row per family, ordered by uses. They are attackable today, so they come before the post-quantum work. A non-cryptographic random only needs replacing where it produces keys, tokens, nonces or passwords.'
      : 'Nothing is broken today.',
  ];
  if (plan.broken.length) lines.push('', planTable(plan.broken));
  lines.push('', '## Post-quantum migration', '',
    plan.quantum.length
      ? `Quantum-vulnerable algorithms, one row per family, ordered by impact (uses × urgency). Key establishment and encryption count double: traffic and data recorded today can be decrypted once a quantum computer exists ("harvest now, decrypt later"). They carry ${plan.quantumKeys.length} keys and ${plan.quantumCertificates.length} certificates and are provided by ${plan.quantumLibraries.length} libraries.`
      : open.verdicts ? 'No algorithm is quantum-vulnerable.' : 'Without the policy, quantum-vulnerable algorithms cannot be listed.');
  if (plan.quantum.length) lines.push('', planTable(plan.quantum));
  lines.push('', `> ${GUIDANCE_NOTE}`, '', '## Already protected', '',
    'Algorithms that need no change: NIST post-quantum algorithms, and symmetric and hash algorithms of adequate strength.');
  if (plan.protectedRows.length) {
    lines.push('', table(['Algorithm', 'Members', 'Status', 'Uses', 'Files', 'Provided by'],
      plan.protectedRows.map((row) => [row.title, names(row.algorithms), row.status === 'post-quantum' ? 'post-quantum' : 'no change needed', row.uses, row.files, names(row.libraries, 3) || 'not stated']), [3, 4]));
  }
  const places = plan.folders.filter((place) => !place.test).slice(0, 10);
  lines.push('', '## Where it is', '',
    'Uses of broken and quantum-vulnerable algorithms and of their keys, per folder, outside test code (recognised by path: `test`/`tests` directories and test file names). Start where the counts are highest.');
  if (places.length) lines.push('', table(['Folder', 'Broken today', 'Quantum-vulnerable'], places.map((place) => [place.path, place.broken, place.quantum]), [1, 2]));
  const review = [...plan.reviewAlgorithms, ...plan.reviewLinked];
  lines.push('', '## To review by hand', '',
    review.length
      ? 'The policy could not judge these (verdict `unknown`): keys and certificates the BOM does not link to an algorithm, and algorithms the policy does not recognise.'
      : 'Nothing: the policy judged every algorithm, key and certificate.');
  if (review.length) {
    lines.push('', table(['Asset', 'Type', 'Uses', 'Reason'], review.sort((a, b) => b.occurrences.length - a.occurrences.length).map((asset) => [asset.name, asset.kind, asset.occurrences.length, open.verdicts?.get(asset.id)?.reason ?? '']), [2]));
  }
  return `${lines.join('\n')}\n`;
}

/** The filtered asset table as Markdown, after a short explanation of its columns and verdicts. */
export function assetsReport(title: string, rows: AssetRow[], total: number): string {
  return [
    `# Cryptographic assets: ${markdownCell(title)}`,
    '',
    `${rows.length} of ${total} assets. Each row is one asset of the CBOM: an algorithm, a key or other material, a certificate, a protocol or a library. Keys and certificates take the verdict of the algorithm they belong to; libraries and protocols are not assessed. Occurrences counts the places in the source that use the asset.`,
    '',
    VERDICTS,
    '',
    toMarkdown(rows),
    '',
  ].join('\n');
}
