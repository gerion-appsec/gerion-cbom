// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Acceptance "Same verdicts": the viewer evaluates the committed policy.wasm
// with the pinned opa-wasm SDK. Its verdicts must equal the expected files,
// which `opa eval` produced and which tests/test_cli.py compares with
// `gerion-cbom check --format json`.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';

import { parseCbomText } from '../src/cbom.ts';
import { verdictLabel, verdictRole, verdictsByAsset } from '../src/policy.ts';
import { POLICY_FIXTURES, fixture, policyEvaluator, policyFixtures } from './helpers.ts';

describe('policy verdicts in the viewer', () => {
  for (const name of policyFixtures()) {
    it(`matches opa eval for ${name}`, async () => {
      const evaluate = await policyEvaluator();
      const document = JSON.parse(readFileSync(join(POLICY_FIXTURES, name), 'utf8'));
      const expected = JSON.parse(readFileSync(join(POLICY_FIXTURES, name.replace('.cbom.json', '.verdicts.json')), 'utf8'));
      const result = evaluate(document);
      assert.deepEqual(result.verdicts, expected.verdicts);
      assert.deepEqual(result.denied, expected.deny);
    });
  }

  it('maps verdicts to assets by component index, including assets without bom-ref', async () => {
    const cbom = parseCbomText(fixture('cbomkit-style.cbom.json'));
    const verdicts = verdictsByAsset(cbom, (await policyEvaluator())(cbom.document));
    assert.equal(verdicts.get('#5')?.result, 'quantum-vulnerable');
    assert.equal(verdicts.get('#5')?.denied, true);
    assert.equal(verdicts.get('6c2f6f0e-8a4d-4c55-9d0b-1f2a3b4c5d01')?.result, 'na');
    assert.equal(verdicts.has('pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78'), false);
  });

  it('evaluates the same document repeatedly with the same result', async () => {
    const evaluate = await policyEvaluator();
    const document = JSON.parse(fixture('demo-v1.cbom.json'));
    assert.deepEqual(evaluate(document), evaluate(document));
  });

  it('names verdicts and their colour roles', () => {
    assert.equal(verdictRole('quantum-vulnerable'), 'vulnerable');
    assert.equal(verdictRole('quantum-safe'), 'safe');
    assert.equal(verdictRole('unknown'), 'unknown');
    assert.equal(verdictRole('classically-weak'), 'weak');
    assert.equal(verdictRole('na'), 'neutral');
    assert.equal(verdictLabel('na'), 'not applicable');
    assert.equal(verdictLabel(undefined), 'not assessed');
  });

  it('evaluates nist-ir-8547, cnsa-2.0 categories, hybrids and failBefore in Wasm', async () => {
    const evaluate = await policyEvaluator();
    const bom = {
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      profile: 'cnsa-2.0', // untrusted input key must be ignored
      components: [
        { type: 'cryptographic-asset', 'bom-ref': 'rsa', name: 'RSA-2048', cryptoProperties: { assetType: 'algorithm', oid: '1.2.840.113549.1.1.1', algorithmProperties: { primitive: 'pke', parameterSetIdentifier: '2048', classicalSecurityLevel: 112, nistQuantumSecurityLevel: 0 } } },
        { type: 'cryptographic-asset', 'bom-ref': 'aes128', name: 'AES-128-GCM', cryptoProperties: { assetType: 'algorithm', oid: '2.16.840.1.101.3.4.1.6', algorithmProperties: { primitive: 'ae', parameterSetIdentifier: '128' } } },
        { type: 'cryptographic-asset', 'bom-ref': 'hyb768', name: 'X25519MLKEM768', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'key-agree' } } },
        { type: 'cryptographic-asset', 'bom-ref': 'hyb1024', name: 'SecP384r1MLKEM1024', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'key-agree' } } },
        { type: 'cryptographic-asset', 'bom-ref': 'comp87', name: 'id-MLDSA87-ECDSA-P384-SHA512', cryptoProperties: { assetType: 'algorithm', oid: '1.3.6.1.5.5.7.6.49', algorithmProperties: { primitive: 'signature' } } },
      ],
    };

    const byRef = (result: ReturnType<typeof evaluate>) => new Map(result.verdicts.map((v) => [v['bom-ref'], v]));

    const def = byRef(evaluate(bom));
    assert.equal(def.get('aes128')?.result, 'na');
    assert.equal(def.get('hyb768')?.result, 'quantum-safe');
    assert.equal(def.get('comp87')?.result, 'quantum-safe');

    const nist = byRef(evaluate(bom, { profile: 'nist-ir-8547' }));
    assert.equal(nist.get('rsa')?.deadline, 2030);
    assert.equal(nist.get('aes128')?.result, 'quantum-safe');
    assert.equal(nist.get('hyb768')?.result, 'quantum-safe');

    const cnsaWeb = evaluate(bom, { profile: 'cnsa-2.0' });
    const cnsaWebMap = byRef(cnsaWeb);
    assert.equal(cnsaWebMap.get('aes128')?.result, 'quantum-vulnerable');
    assert.equal(cnsaWebMap.get('aes128')?.deadline, 2030);
    assert.equal(cnsaWebMap.get('rsa')?.deadline, 2033);
    assert.equal(cnsaWebMap.get('hyb768')?.result, 'quantum-vulnerable');
    assert.equal(cnsaWebMap.get('hyb1024')?.result, 'quantum-safe');
    assert.equal(cnsaWebMap.get('comp87')?.result, 'quantum-safe');

    const cnsaFw = byRef(evaluate(bom, { profile: 'cnsa-2.0', cnsaCategory: 'software-and-firmware-signing' }));
    assert.equal(cnsaFw.get('rsa')?.deadline, 2030);

    const gated = evaluate(bom, { profile: 'cnsa-2.0', failBefore: 2030 });
    assert.deepEqual(gated.denied.map((d) => d['bom-ref']), ['aes128']);
  });
});
