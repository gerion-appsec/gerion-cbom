// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { parseHTML } from 'linkedom';

import { POLICY_WASM, REPOSITORY, VIEWER } from '../scripts/paths.ts';
import type { Evaluator } from '../src/policy.ts';
import { createEvaluator } from '../src/policy.ts';
import type { Host } from '../src/ui/app.ts';

export const FIXTURES = join(VIEWER, 'tests', 'fixtures');
export const POLICY_FIXTURES = join(REPOSITORY, 'tests', 'fixtures', 'policy');

export function fixture(name: string): string {
  return readFileSync(join(FIXTURES, name), 'utf8');
}

export function policyFixtures(): string[] {
  return readdirSync(POLICY_FIXTURES)
    .filter((name) => name.endsWith('.cbom.json'))
    .sort();
}

let evaluator: Promise<Evaluator> | null = null;

/** The committed policy.wasm, evaluated with the pinned opa-wasm SDK. */
export function policyEvaluator(): Promise<Evaluator> {
  evaluator ??= createEvaluator(new Uint8Array(readFileSync(POLICY_WASM)));
  return evaluator;
}

export const LOGO_LIGHT = 'data:image/svg+xml;base64,TElHSFQ=';
export const LOGO_DARK = 'data:image/svg+xml;base64,REFSSw==';

export function memoryStorage(): Storage {
  const items = new Map<string, string>();
  return {
    get length() {
      return items.size;
    },
    clear: () => items.clear(),
    getItem: (key) => items.get(key) ?? null,
    key: (index) => [...items.keys()][index] ?? null,
    removeItem: (key) => void items.delete(key),
    setItem: (key, value) => void items.set(key, String(value)),
  };
}

/** A DOM document and viewer host for rendering tests. */
export function testHost(theme: 'light' | 'dark' = 'light'): { host: Host; root: HTMLElement; copied: string[] } {
  const { document } = parseHTML(`<!DOCTYPE html><html data-theme="${theme}"><head></head><body><div id="app"></div></body></html>`);
  const copied: string[] = [];
  const host: Host = {
    doc: document as unknown as Document,
    storage: memoryStorage(),
    evaluator: policyEvaluator(),
    copy: async (text) => {
      copied.push(text);
    },
  };
  return { host, root: document.getElementById('app') as unknown as HTMLElement, copied };
}
