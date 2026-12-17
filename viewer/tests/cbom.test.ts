// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Acceptance "Any CycloneDX": gerion-cbom 1.6 and 1.7, a pre-Phase-4 BOM, a
// CBOMkit-style BOM and a plain 1.4 SBOM all parse, and asset counts match.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { CbomError, parseCbomText, providers } from '../src/cbom.ts';
import { fixture } from './helpers.ts';

function componentCount(text: string): number {
  const count = (list: unknown): number =>
    Array.isArray(list) ? list.reduce((total: number, item) => total + 1 + count((item as { components?: unknown }).components), 0) : 0;
  return count(JSON.parse(text).components);
}

const FIXTURES = [
  'demo-v1.cbom.json',
  'demo-v2.cbom.json',
  'demo-v1-no-evidence.cbom.json',
  'demo-v2-1.6.cbom.json',
  'webgoat.cbom.json',
  'cbomkit-style.cbom.json',
  'cyclonedx-1.4-sbom.json',
];

describe('any CycloneDX document', () => {
  for (const name of FIXTURES) {
    it(`reads ${name} with one asset per component`, () => {
      const text = fixture(name);
      const cbom = parseCbomText(text);
      assert.equal(cbom.assets.length, componentCount(text));
      assert.equal(new Set(cbom.assets.map((asset) => asset.id)).size, cbom.assets.length);
      for (const relation of cbom.relations) assert.ok(relation.from && relation.to);
    });
  }

  it('reads the gerion-cbom 1.7 graph: application, providers, material links', () => {
    const cbom = parseCbomText(fixture('demo-v1.cbom.json'));
    assert.equal(cbom.specVersion, '1.7');
    assert.deepEqual(cbom.application, { name: 'demo', version: null, bomRef: 'app:demo' });
    assert.deepEqual(cbom.tools, ['gerion-cbom 0.3.0']);
    const rsaKey = cbom.byId.get('crypto/private-key/rsa-2048');
    assert.equal(rsaKey?.kind, 'related-crypto-material');
    const kinds = cbom.relations.filter((relation) => relation.from === rsaKey?.id).map((relation) => relation.kind).sort();
    assert.deepEqual(kinds, ['algorithmRef', 'dependsOn', 'relatedCryptographicAssets']);
    assert.deepEqual(providers(cbom).get('crypto/algorithm/sha-256@2.16.840.1.101.3.4.2.1')?.sort(), [
      'Java Cryptography Extension (JCE)',
      'Python Standard Library',
    ]);
    const sha = cbom.byId.get('crypto/algorithm/sha-256@2.16.840.1.101.3.4.2.1');
    assert.deepEqual(sha?.occurrences.map((occurrence) => occurrence.location), ['app/crypto_utils.py', 'src/main/java/demo/Tokens.java']);
  });

  it('tolerates a missing metadata.component, missing dependencies and no bom-ref', () => {
    const cbom = parseCbomText(fixture('cbomkit-style.cbom.json'));
    assert.equal(cbom.application, null);
    assert.equal(cbom.vcs, null);
    assert.deepEqual(cbom.tools, ['Synthetic CBOMkit-style output 1.0.0']);
    const unnamedRef = cbom.assets.find((asset) => asset.name === 'SHA256withECDSA');
    assert.equal(unnamedRef?.id, '#5');
    assert.equal(unnamedRef?.index, 5);
    const nested = cbom.assets.find((asset) => asset.name === 'ML-KEM-768');
    assert.equal(nested?.index, null);
    assert.deepEqual(
      cbom.relations.filter((relation) => relation.kind === 'cipherSuite').map((relation) => relation.to),
      ['6c2f6f0e-8a4d-4c55-9d0b-1f2a3b4c5d01'],
    );
    const bare = parseCbomText('{"bomFormat": "CycloneDX", "specVersion": "1.5"}');
    assert.deepEqual([bare.assets.length, bare.relations.length, bare.application], [0, 0, null]);
  });

  it('reads 1.4 tool arrays and library types', () => {
    const cbom = parseCbomText(fixture('cyclonedx-1.4-sbom.json'));
    assert.deepEqual(cbom.tools, ['Example sbom-tool 2.0']);
    assert.deepEqual(cbom.assets.map((asset) => asset.kind), ['library', 'library', 'file']);
  });

  it('reads the repository and commit of a remote scan', () => {
    const document = JSON.parse(fixture('demo-v1.cbom.json'));
    document.metadata.component.externalReferences = [{ type: 'vcs', url: 'https://example.com/org/demo.git' }];
    document.metadata.component.pedigree = { commits: [{ uid: '0123456789abcdef0123456789abcdef01234567' }] };
    const cbom = parseCbomText(JSON.stringify(document));
    assert.deepEqual(cbom.vcs, { url: 'https://example.com/org/demo.git', commit: '0123456789abcdef0123456789abcdef01234567' });
  });

  it('rejects documents that are not CycloneDX JSON', () => {
    assert.throws(() => parseCbomText('{'), CbomError);
    assert.throws(() => parseCbomText('[]'), CbomError);
    assert.throws(() => parseCbomText('{"bomFormat": "SPDX"}'), CbomError);
    assert.equal(parseCbomText('﻿{"bomFormat": "CycloneDX"}').assets.length, 0);
  });
});
