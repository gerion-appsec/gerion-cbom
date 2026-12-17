// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Acceptance "Diff": two CBOMs of two commits of the demo project.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { parseCbomText } from '../src/cbom.ts';
import { diffCboms } from '../src/diff.ts';
import { fixture } from './helpers.ts';

const names = (entries: { name: string }[]) => entries.map((entry) => entry.name);

describe('comparing two CBOMs', () => {
  it('reports the migration between demo v1 and v2', () => {
    const diff = diffCboms(parseCbomText(fixture('demo-v1.cbom.json')), parseCbomText(fixture('demo-v2.cbom.json')));
    assert.deepEqual(names(diff.added), ['AES-GCM', 'ML-KEM-768', 'RSA-3072', 'RSA-3072']);
    assert.deepEqual(names(diff.removed), ['DES', 'MD5', 'RSA-2048', 'RSA-2048']);
    assert.deepEqual(names(diff.changed), ['SHA-256']);
    assert.deepEqual(diff.changed[0].changes, ['occurrences: 2 → 3']);
    assert.equal(diff.unchanged, 4);
    assert.ok([...diff.added, ...diff.removed].every((entry) => entry.changes.length === 0));
  });

  it('reports nothing between a CBOM and itself', () => {
    const cbom = parseCbomText(fixture('demo-v2.cbom.json'));
    const diff = diffCboms(cbom, cbom);
    assert.deepEqual([diff.added.length, diff.removed.length, diff.changed.length, diff.unchanged], [0, 0, 0, cbom.assets.length]);
  });

  it('lists the property that changed for a matched asset', () => {
    const before = JSON.parse(fixture('demo-v1.cbom.json'));
    const after = structuredClone(before);
    after.components[0].cryptoProperties.algorithmProperties.mode = 'ecb';
    const diff = diffCboms(parseCbomText(JSON.stringify(before)), parseCbomText(JSON.stringify(after)));
    assert.deepEqual(names(diff.changed), ['DES']);
    assert.deepEqual(diff.changed[0].changes, ['cryptoProperties.algorithmProperties.mode: "cbc" → "ecb"']);
  });

  it('matches BOMs without stable bom-refs by type, name and primitive', () => {
    const before = JSON.parse(fixture('cbomkit-style.cbom.json'));
    const after = structuredClone(before);
    for (const component of after.components) if (component['bom-ref']?.startsWith('6c2f')) component['bom-ref'] = `x-${component['bom-ref']}`;
    after.components.splice(1, 1);
    const diff = diffCboms(parseCbomText(JSON.stringify(before)), parseCbomText(JSON.stringify(after)));
    assert.deepEqual(names(diff.added), []);
    assert.deepEqual(names(diff.removed), []);
    assert.deepEqual(names(diff.changed), ['AES128-GCM']);
    assert.equal(diff.changed[0].changes[0], 'occurrences: 2 → 1');
  });
});
