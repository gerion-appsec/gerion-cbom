// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Entry point of the single-file viewer. The build defines the constants
// below: the compiled policy, the two logos and the version. Nothing else is
// loaded, and a CBOM is only fetched when `gerion-cbom view` serves the file.
import { createEvaluator, decodeBase64 } from './policy.ts';
import { applyTheme, preferredTheme, storedTheme } from './theme.ts';
import { ViewerApp } from './ui/app.ts';

declare const POLICY_WASM_BASE64: string;
declare const LOGO_LIGHT: string;
declare const LOGO_DARK: string;
declare const VIEWER_VERSION: string;

function localStorageOrNull(): Storage | null {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

async function copyText(text: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    return;
  } catch {
    // file:// and sandboxed frames may refuse the async clipboard; fall back below.
  }
  const area = document.createElement('textarea');
  area.value = text;
  area.setAttribute('readonly', '');
  area.className = 'visually-hidden';
  document.body.appendChild(area);
  area.select();
  const copied = document.execCommand('copy');
  area.remove();
  if (!copied) throw new Error('copy refused');
}

/** When `gerion-cbom view` serves the viewer, open the CBOMs it lists. */
async function openServedCboms(app: ViewerApp): Promise<void> {
  const local = location.protocol === 'http:' && (location.hostname === '127.0.0.1' || location.hostname === 'localhost');
  if (!local) return;
  const response = await fetch('cboms/index.json', { cache: 'no-store' });
  if (!response.ok) return;
  const index = (await response.json()) as { name: string; url: string }[];
  for (const entry of index) {
    if (!/^cboms\/\d+$/.test(entry.url)) continue;
    const file = await fetch(entry.url, { cache: 'no-store' });
    if (file.ok) await app.openText(String(entry.name), await file.text());
  }
}

function start(): void {
  const storage = localStorageOrNull();
  applyTheme(document, storedTheme(storage) ?? preferredTheme(window));
  const evaluator = createEvaluator(decodeBase64(POLICY_WASM_BASE64));
  evaluator.catch(() => undefined);
  const root = document.getElementById('app');
  if (!root) return;
  const app = new ViewerApp(
    { doc: document, storage, evaluator, copy: copyText },
    { logoLight: LOGO_LIGHT, logoDark: LOGO_DARK, version: VIEWER_VERSION },
    root,
  );
  document.addEventListener('paste', (event) => {
    const target = event.target as HTMLElement | null;
    if (target?.closest('input, textarea, dialog')) return;
    const text = event.clipboardData?.getData('text/plain');
    if (text?.trim().startsWith('{')) void app.openText('Pasted CBOM', text);
  });
  openServedCboms(app).catch((error: Error) => app.notify(`Could not load the served CBOMs: ${error.message}`, true));
}

start();
