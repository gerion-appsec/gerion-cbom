// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Compile policies/ to Wasm with OPA and store it in the Python package, where
// `gerion-cbom check` loads it and the viewer build inlines it.
//
//   node scripts/build-policy.ts          write python/gerion_cbom/policy.wasm
//   node scripts/build-policy.ts --check  fail if the committed file differs
//
// Set OPA to choose the binary (default: `opa` on PATH). CI pins OPA 1.23.3.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';

import { ENTRYPOINTS, POLICY_WASM, REPOSITORY } from './paths.ts';

/** Return the file stored as `name` in an uncompressed tar archive. */
export function tarMember(archive: Uint8Array, name: string): Uint8Array {
  const decoder = new TextDecoder();
  let offset = 0;
  while (offset + 512 <= archive.length) {
    const header = archive.subarray(offset, offset + 512);
    const memberName = decoder.decode(header.subarray(0, 100)).replace(/\0.*$/s, '');
    if (!memberName) break;
    const size = Number.parseInt(decoder.decode(header.subarray(124, 136)).replace(/\0.*$/s, '').trim(), 8);
    const start = offset + 512;
    if (memberName === name) return archive.slice(start, start + size);
    offset = start + Math.ceil(size / 512) * 512;
  }
  throw new Error(`${name} is not in the OPA bundle`);
}

export function compilePolicy(opa = process.env.OPA ?? 'opa'): Uint8Array {
  const work = mkdtempSync(join(tmpdir(), 'gerion-policy-'));
  try {
    const bundle = join(work, 'bundle.tar.gz');
    const entrypoints = ENTRYPOINTS.flatMap((entrypoint) => ['-e', entrypoint]);
    execFileSync(
      opa,
      // A relative path from the repository root: OPA embeds the source path in the
      // Wasm, so an absolute one would make the output depend on the checkout location.
      ['build', '-t', 'wasm', '--ignore', '*_test.rego', ...entrypoints, '-o', bundle, 'policies'],
      { cwd: REPOSITORY, stdio: ['ignore', 'ignore', 'inherit'] },
    );
    return tarMember(gunzipSync(readFileSync(bundle)), '/policy.wasm');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

function main(): void {
  const wasm = compilePolicy();
  if (process.argv.includes('--check')) {
    const committed = readFileSync(POLICY_WASM);
    if (!committed.equals(wasm)) {
      console.error(`${POLICY_WASM} is out of date: run npm run build:policy`);
      process.exit(1);
    }
    console.log(`${POLICY_WASM} is up to date (${wasm.length} bytes)`);
    return;
  }
  writeFileSync(POLICY_WASM, wasm);
  console.log(`wrote ${POLICY_WASM} (${wasm.length} bytes)`);
}

if (import.meta.main) main();
