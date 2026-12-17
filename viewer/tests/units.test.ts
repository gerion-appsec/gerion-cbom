// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Exports, source links, table filters, the graph model and the overview figures.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { parseCbomText } from '../src/cbom.ts';
import { toCsv, toMarkdown } from '../src/exporters.ts';
import { APPLICATION_ID, buildGraph, nodeOrder, shortLabel } from '../src/graph.ts';
import { buildLinks } from '../src/hierarchy.ts';
import { buildPlan, guidanceFor, isTestPath, planHeadline } from '../src/plan.ts';
import { repositoryBase, sourceLink } from '../src/links.ts';
import { NO_FILTERS, filterAndSort, tableRows } from '../src/table.ts';
import { Chart } from 'chart.js';

import { applyDefaults, stackedBarsConfig } from '../src/charts.ts';
import { fixture, policyEvaluator, testHost } from './helpers.ts';
import { verdictsByAsset } from '../src/policy.ts';
import { relativeLuminance, rgbaColor } from '../src/theme.ts';

const COMMIT = '0123456789abcdef0123456789abcdef01234567';

describe('exports', () => {
  const rows = [
    { name: 'A|B\nC', type: 'algorithm', primitive: 'hash', library: 'x', verdict: 'na', occurrences: 2 },
    { name: '=HYPERLINK("x")', type: 'algorithm', primitive: '', library: 'a, b', verdict: 'unknown', occurrences: 1 },
  ];

  it('escapes Markdown cells', () => {
    const lines = toMarkdown(rows).split('\n');
    assert.equal(lines[0], '| Name | Type | Primitive | Library | Verdict | Occurrences |');
    assert.equal(lines[2], '| A\\|B C | algorithm | hash | x | na | 2 |');
  });

  it('quotes CSV cells and neutralises formulas', () => {
    const lines = toCsv(rows).split('\r\n');
    assert.equal(lines[1], '"A|B\nC",algorithm,hash,x,na,2');
    assert.equal(lines[2], `"'=HYPERLINK(""x"")",algorithm,,"a, b",unknown,1`);
  });
});

describe('source links', () => {
  const vcs = { url: 'https://github.com/org/repo.git', commit: COMMIT };

  it('links an occurrence at the commit and line', () => {
    assert.equal(sourceLink(vcs, 'src/a b.py', 12), `https://github.com/org/repo/blob/${COMMIT}/src/a%20b.py#L12`);
  });

  it('refuses anything but https, a hexadecimal commit and a relative path', () => {
    assert.equal(repositoryBase({ url: 'javascript:alert(1)//github.com/a/b', commit: COMMIT }), null);
    assert.equal(repositoryBase({ url: 'http://github.com/org/repo', commit: COMMIT }), null);
    assert.equal(repositoryBase({ url: 'file:///tmp/repo.git', commit: COMMIT }), null);
    assert.equal(repositoryBase({ url: 'https://user:token@github.com/org/repo', commit: COMMIT }), null);
    assert.equal(sourceLink({ ...vcs, commit: 'main' }, 'a.py', 1), null);
    assert.equal(sourceLink(vcs, '/etc/passwd', 1), null);
    assert.equal(sourceLink(vcs, '../a.py', 1), null);
    assert.equal(sourceLink(vcs, 'javascript:alert(1)', 1), null);
    assert.equal(sourceLink(null, 'a.py', 1), null);
  });
});

describe('asset table', () => {
  const cbom = parseCbomText(fixture('demo-v1.cbom.json'));
  const rows = tableRows(cbom, null);

  it('filters by type, primitive, library and search text', () => {
    const pick = (filters: object) => filterAndSort(rows, { ...NO_FILTERS, ...filters }, { key: 'name', direction: 1 }).map((item) => item.row.name);
    assert.deepEqual(pick({ kind: 'algorithm', primitive: 'hash' }), ['MD5', 'SHA-256']);
    assert.deepEqual(pick({ library: 'pyca/cryptography' }), ['RSA-2048']);
    assert.deepEqual(pick({ search: 'tokens.java' }), ['DES', 'EC', 'Java Cryptography Extension (JCE)', 'SHA-256']);
  });

  it('sorts by occurrences in both directions', () => {
    const sorted = filterAndSort(rows, NO_FILTERS, { key: 'occurrences', direction: -1 });
    assert.equal(sorted[0].row.name, 'Java Cryptography Extension (JCE)');
    assert.equal(filterAndSort(rows, NO_FILTERS, { key: 'occurrences', direction: 1 })[0].row.occurrences, 1);
  });
});

async function demo(name = 'demo-v1.cbom.json') {
  const cbom = parseCbomText(fixture(name));
  const evaluate = await policyEvaluator();
  return { cbom, verdicts: verdictsByAsset(cbom, evaluate(cbom.document)) };
}

describe('graph model', () => {
  it('draws the application, every asset and the merged edges', async () => {
    const { cbom, verdicts } = await demo();
    const graph = buildGraph(cbom, verdicts);
    assert.equal(graph.applicationId, APPLICATION_ID);
    assert.equal(graph.nodes.length, 10);
    assert.equal(graph.edges.length, 16);
    const material = graph.edges.find((edge) => edge.source === 'crypto/private-key/rsa-2048')!;
    assert.equal(material.target, 'crypto/algorithm/rsa-2048@1.2.840.113549.1.1.1');
    assert.deepEqual([...material.kinds].sort().slice(0, 2), ['algorithmRef', 'dependsOn']);
  });

  it('hides the application edges that another path already explains', async () => {
    const { cbom, verdicts } = await demo();
    const graph = buildGraph(cbom, verdicts);
    const fromApplication = graph.edges.filter((edge) => edge.fromApplication);
    assert.equal(fromApplication.length, 9);
    const kept = fromApplication.filter((edge) => !edge.redundant).map((edge) => edge.target).sort();
    assert.deepEqual(kept, ['pkg:maven/java/jce', 'pkg:pypi/cryptography', 'pkg:pypi/python']);
    assert.equal(graph.edges.filter((edge) => !edge.redundant).length, 10);
  });

  it('colours nodes by verdict and orders them for the keyboard', async () => {
    const { cbom, verdicts } = await demo();
    const graph = buildGraph(cbom, verdicts);
    const role = (id: string) => graph.nodes.find((node) => node.id === id)?.role;
    assert.equal(role('crypto/algorithm/rsa-2048@1.2.840.113549.1.1.1'), 'vulnerable');
    assert.equal(role('crypto/private-key/rsa-2048'), 'vulnerable');
    assert.equal(role('crypto/algorithm/sha-256@2.16.840.1.101.3.4.2.1'), 'neutral');
    assert.equal(role('pkg:pypi/python'), 'unassessed');
    assert.equal(graph.nodes.find((node) => node.name === 'DES')?.role, 'weak', 'the policy judges DES broken today');
    assert.deepEqual(nodeOrder(graph.nodes).slice(0, 2).map((node) => node.kind), ['application', 'library']);
    assert.equal(shortLabel('x'.repeat(40)).length, 26);
  });

  it('links nested components to their parent when a BOM has no dependencies', () => {
    const graph = buildGraph(parseCbomText(fixture('cbomkit-style.cbom.json')), null);
    assert.equal(graph.applicationId, null);
    const contains = graph.edges.filter((edge) => edge.kinds.includes('contains'));
    assert.ok(contains.length > 0);
    const library = graph.nodes.find((node) => node.name === 'bouncycastle')!;
    assert.ok(contains.some((edge) => edge.source === library.id));
  });
});

/** A one-component CBOM for the guidance rules. */
function algorithm(name: string, primitive: string, classicalSecurityLevel?: number) {
  const algorithmProperties: Record<string, unknown> = { primitive };
  if (classicalSecurityLevel !== undefined) algorithmProperties.classicalSecurityLevel = classicalSecurityLevel;
  return parseCbomText(JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    components: [{ type: 'cryptographic-asset', name, 'bom-ref': 'a', cryptoProperties: { assetType: 'algorithm', algorithmProperties } }],
  })).assets[0];
}

describe('hierarchy', () => {
  it('hangs keys from their algorithm and algorithms from their library', async () => {
    const { cbom } = await demo();
    const links = buildLinks(cbom);
    const names = (assets: { name: string }[] | undefined) => (assets ?? []).map((asset) => asset.name).sort();
    assert.deepEqual(names(links.algorithmsOf.get('crypto/private-key/rsa-2048')), ['RSA-2048']);
    assert.deepEqual(names(links.linkedTo.get('crypto/algorithm/rsa-2048@1.2.840.113549.1.1.1')), ['RSA-2048']);
    assert.deepEqual(names(links.providers.get('crypto/algorithm/rsa-2048@1.2.840.113549.1.1.1')), ['pyca/cryptography']);
    assert.deepEqual(names(links.provides.get('pkg:maven/java/jce')), ['DES', 'EC', 'SHA-256']);
  });
});

describe('migration plan', () => {
  it('splits broken-today from quantum-vulnerable, one row per family, with keys and libraries', async () => {
    const { cbom, verdicts } = await demo();
    const plan = buildPlan(cbom, verdicts);
    assert.deepEqual(plan.broken.map((row) => row.title), ['DES (cipher)', 'MD5 (hash)']);
    assert.deepEqual(plan.quantum.map((row) => row.title).sort(), ['Elliptic-curve keys', 'RSA keys']);
    const rsa = plan.quantum.find((row) => row.title === 'RSA keys')!;
    assert.deepEqual(rsa.keys.map((key) => key.name), ['RSA-2048']);
    assert.deepEqual(rsa.libraries.map((library) => library.name), ['pyca/cryptography']);
    assert.equal(rsa.guidance.urgency, 'quantum');
    assert.match(rsa.guidance.replacement, /ML-DSA/);
    assert.equal(plan.urgency.get('crypto/private-key/rsa-2048'), 'quantum', 'a key takes its algorithm\u2019s urgency');
    assert.equal(plan.quantumKeys.length, 1);
    assert.equal(plan.quantumLibraries.length, 2);
    assert.equal(planHeadline(plan, true), '2 algorithms are broken today; 2 more are quantum-vulnerable');
  });

  it('leaves every algorithm unassessed without the policy: the policy decides what is broken', async () => {
    const { cbom } = await demo();
    const plan = buildPlan(cbom, null);
    assert.equal(plan.broken.length, 0);
    assert.equal(plan.quantum.length, 0);
    assert.equal(plan.unassessed.length, 5);
  });

  it('takes the urgency from the verdict and chooses the guidance from the name and primitive', () => {
    type V = Parameters<typeof guidanceFor>[1];
    const weak = { result: 'weak' } as V;
    const vulnerable = { result: 'quantum-vulnerable' } as V;
    assert.equal(guidanceFor(algorithm('MD5', 'hash', 0), weak)?.id, 'weak-hash');
    assert.equal(guidanceFor(algorithm('MD5', 'hash', 0), undefined), null, 'no verdict, no urgency');
    assert.equal(guidanceFor(algorithm('SHA1withRSA', 'signature'), weak)?.id, 'weak-signature-hash');
    assert.equal(guidanceFor(algorithm('3DES', 'block-cipher'), weak)?.id, 'weak-cipher');
    assert.equal(guidanceFor(algorithm('Blowfish', 'block-cipher'), weak)?.id, 'weak-cipher');
    assert.equal(guidanceFor(algorithm('java.util.Random', 'other', 0), weak)?.id, 'weak-random');
    assert.equal(guidanceFor(algorithm('RSA-1024', 'pke', 80), weak)?.id, 'weak-strength');
    assert.equal(guidanceFor(algorithm('DSA-1024', 'signature'), weak)?.id, 'weak-strength', 'a short DSA key is about the key, not the hash');
    assert.equal(guidanceFor(algorithm('ECDH', 'key-agree', 128), vulnerable)?.id, 'quantum-key-establishment');
    assert.equal(guidanceFor(algorithm('ECDSA-P-256-SHA-256', 'signature', 128), vulnerable)?.id, 'quantum-signature');
    assert.equal(guidanceFor(algorithm('AES-256-GCM', 'ae', 256), { result: 'na' } as V), null);
  });

  it('recognises test code by path', () => {
    for (const path of ['src/test/java/a/FooTest.java', 'tests/unit/x.py', 'pkg/test_crypto.py', 'cmd/x_test.go', 'web/a.spec.ts']) assert.ok(isTestPath(path), path);
    for (const path of ['src/main/java/a/Foo.java', 'authlib/jose/rfc7518/jws_algs.py', 'contest/x.py']) assert.equal(isTestPath(path), false, path);
  });

  it('turns short hex colours into rgba() and reads luminance for node icons', () => {
    assert.equal(rgbaColor('#fff3'), 'rgba(255, 255, 255, 0.2)');
    assert.equal(rgbaColor('#0f172a80'), 'rgba(15, 23, 42, 0.502)');
    assert.equal(rgbaColor('#0077BB'), '#0077BB');
    assert.equal(relativeLuminance('#FFFFFF'), 1);
    assert.equal(relativeLuminance('#000'), 0);
  });
});

describe('charts', () => {
  // Regression: applyDefaults() replaced Chart.defaults.animation with
  // { duration: 250 }. Chart.js reads the keys of that object to build each
  // property animation, so colours lost `type: 'color'`; the first hover over a
  // bar threw in the shared animation loop and no chart drew again in any tab,
  // which left "Where it is" empty in the served viewer.
  it('keeps the Chart.js animation keys, so colours still interpolate on hover', () => {
    const { host } = testHost();
    applyDefaults(host.doc);
    const keys = Object.keys(Chart.defaults.animation);
    for (const key of ['type', 'fn', 'easing', 'duration']) assert.ok(keys.includes(key), `animation.${key} is kept`);
    assert.equal((Chart.defaults.animation as { duration: number }).duration, 250);
    assert.equal((Chart.defaults.animations as Record<string, { type?: string }>).colors.type, 'color');
  });

  it('animates only numbers and colours in the bars', () => {
    const { host } = testHost();
    const config = stackedBarsConfig(host.doc, ['a'], [{ label: 'x', color: '#f00', values: [1] }]);
    for (const dataset of config.data.datasets) {
      for (const key of ['borderWidth', 'borderRadius', 'barThickness'] as const) assert.equal(typeof dataset[key], 'number', `${key} is a number`);
      for (const key of ['backgroundColor', 'borderColor'] as const) assert.equal(typeof dataset[key], 'string', `${key} is a colour`);
    }
  });

  it('hands a bar click to the view only after Chart.js has finished with the event', async () => {
    const { host } = testHost();
    const selected: number[] = [];
    const config = stackedBarsConfig(host.doc, ['a', 'b'], [{ label: 'x', color: '#f00', values: [1, 2] }], (index) => selected.push(index));
    const onClick = config.options?.onClick as (event: unknown, elements: { index: number }[], chart: unknown) => void;
    onClick({}, [{ index: 1 }], {});
    assert.deepEqual(selected, [], 'not inside the Chart.js handler');
    await new Promise((done) => setTimeout(done, 0));
    assert.deepEqual(selected, [1]);
  });
});
