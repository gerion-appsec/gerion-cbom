// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Where the first screen spends its time: parse, read, policy (Node, no DOM).
// Usage: node scripts/profile.ts CBOM...
import { readFileSync } from 'node:fs';
import { argv } from 'node:process';

import { parseCbomText } from '../src/cbom.ts';
import { createEvaluator } from '../src/policy.ts';
import { POLICY_WASM } from './paths.ts';

const evaluator = await createEvaluator(readFileSync(POLICY_WASM));
for (const path of argv.slice(2)) {
  const text = readFileSync(path, 'utf8');
  let start = performance.now();
  const document = JSON.parse(text);
  const parsed = performance.now() - start;
  start = performance.now();
  const cbom = parseCbomText(text);
  const read = performance.now() - start - parsed;
  start = performance.now();
  const verdicts = evaluator(cbom.document);
  const policy = performance.now() - start;
  console.log(JSON.stringify({ path, components: document.components?.length, parseMs: Math.round(parsed), readMs: Math.round(read), policyMs: Math.round(policy), verdicts: verdicts.verdicts.length }));
}
