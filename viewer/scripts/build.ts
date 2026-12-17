// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Build the single-file viewer: one HTML document with the script, styles,
// fonts, logos and compiled policy inlined, and a Content-Security-Policy that
// allows no network request except to its own origin (for `gerion-cbom view`).
//
//   node scripts/build.ts          write viewer/dist and the Python package copy
//   node scripts/build.ts --check  rebuild and fail if a committed copy differs
//
// The output depends only on the sources, the pinned npm packages and
// python/gerion_cbom/policy.wasm, so CI can rebuild it and diff.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

import { build } from 'esbuild';

import { DIST_HTML, PACKAGE_HTML, POLICY_WASM, REPOSITORY, SIZE_BUDGET, VIEWER } from './paths.ts';

const THEME_SCRIPT =
  "(function(){var t;try{t=localStorage.getItem('gerion-cbom-viewer-theme')}catch(e){}" +
  "if(t!=='light'&&t!=='dark')t=matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light';" +
  "document.documentElement.setAttribute('data-theme',t)})()";

const FONTS: Record<string, string> = {
  __FONT_INTER_400__: '@fontsource/inter/files/inter-latin-400-normal.woff2',
  __FONT_INTER_500__: '@fontsource/inter/files/inter-latin-500-normal.woff2',
  __FONT_INTER_600__: '@fontsource/inter/files/inter-latin-600-normal.woff2',
  __FONT_MONTSERRAT_500__: '@fontsource/montserrat/files/montserrat-latin-500-normal.woff2',
  __FONT_MONTSERRAT_700__: '@fontsource/montserrat/files/montserrat-latin-700-normal.woff2',
};

/** Browsers that Tailwind CSS 4 supports (cascade layers, @property, color-mix). */
const TARGETS = ['es2022', 'chrome111', 'firefox128', 'safari16.4'];

function dataUri(type: string, bytes: Buffer): string {
  return `data:${type};base64,${bytes.toString('base64')}`;
}

function sha256(text: string): string {
  return `'sha256-${createHash('sha256').update(text, 'utf8').digest('base64')}'`;
}

function workspaceVersion(): string {
  const cargo = readFileSync(join(REPOSITORY, 'Cargo.toml'), 'utf8');
  const match = /^\[workspace\.package\][^[]*?^version\s*=\s*"([^"]+)"/ms.exec(cargo);
  if (!match) throw new Error('No [workspace.package] version in Cargo.toml');
  return match[1];
}

/** The policy must import no host builtins: the viewer and Python provide none. */
function checkPolicy(wasm: Buffer): void {
  const memory = new WebAssembly.Memory({ initial: 5 });
  const noop = () => 0;
  const env = { memory, opa_abort: noop, opa_println: noop, opa_builtin0: noop, opa_builtin1: noop, opa_builtin2: noop, opa_builtin3: noop, opa_builtin4: noop };
  const instance = new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array(wasm)), { env });
  const exports = instance.exports as Record<string, (...args: number[]) => number>;
  const address = exports.opa_json_dump(exports.builtins());
  const bytes = new Uint8Array(memory.buffer, address);
  const text = new TextDecoder().decode(bytes.subarray(0, bytes.indexOf(0)));
  if (text !== '{}') throw new Error(`policy.wasm imports host builtins ${text}; rewrite the policy without them`);
}

async function bundleScript(wasm: Buffer, version: string): Promise<string> {
  const brand = (name: string) => JSON.stringify(dataUri('image/svg+xml', readFileSync(join(VIEWER, 'brand', name))));
  const result = await build({
    entryPoints: [join(VIEWER, 'src', 'main.ts')],
    bundle: true,
    minify: true,
    format: 'iife',
    platform: 'browser',
    target: TARGETS,
    charset: 'utf8',
    legalComments: 'eof',
    write: false,
    logLevel: 'warning',
    alias: { yaml: join(VIEWER, 'src', 'yaml-stub.ts') },
    define: {
      POLICY_WASM_BASE64: JSON.stringify(wasm.toString('base64')),
      LOGO_LIGHT: brand('logo-light.svg'),
      LOGO_DARK: brand('logo-dark.svg'),
      VIEWER_VERSION: JSON.stringify(version),
    },
  });
  return result.outputFiles[0].text.trimEnd();
}

/**
 * Tailwind CSS 4 with DaisyUI 5, from src/styles.css, which keeps only the utility
 * and component classes that the viewer's sources use. Then the fonts go in.
 */
function bundleStyles(): string {
  const cli = join(VIEWER, 'node_modules', '@tailwindcss', 'cli', 'dist', 'index.mjs');
  let css = execFileSync(process.execPath, [cli, '--input', join('src', 'styles.css'), '--minify'], {
    cwd: VIEWER,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 16 * 1024 * 1024,
  });
  for (const [placeholder, file] of Object.entries(FONTS)) {
    if (!css.includes(placeholder)) throw new Error(`styles lost the ${placeholder} placeholder`);
    css = css.replace(placeholder, dataUri('font/woff2', readFileSync(join(VIEWER, 'node_modules', file))));
  }
  return `/* Inter and Montserrat: SIL Open Font License 1.1 (@fontsource). */${css.trimEnd()}`;
}

export async function buildViewer(): Promise<string> {
  const wasm = readFileSync(POLICY_WASM);
  checkPolicy(wasm);
  const version = workspaceVersion();
  const styles = bundleStyles();
  const script = await bundleScript(wasm, version);
  if (/<\/script/i.test(script) || /<\/style/i.test(styles)) throw new Error('inline code contains a closing tag');
  const csp = [
    "default-src 'none'",
    `script-src ${sha256(THEME_SCRIPT)} ${sha256(script)} 'wasm-unsafe-eval'`,
    `style-src ${sha256(styles)}`,
    'img-src data:',
    'font-src data:',
    "connect-src 'self'",
    "base-uri 'none'",
    "form-action 'none'",
  ].join('; ');
  const replacements: Record<string, string> = {
    __CSP__: csp,
    __VERSION__: version,
    __FAVICON__: dataUri('image/svg+xml', readFileSync(join(VIEWER, 'brand', 'favicon.svg'))),
    __THEME_SCRIPT__: THEME_SCRIPT,
    __STYLES__: styles,
    __SCRIPT__: script,
  };
  let html = readFileSync(join(VIEWER, 'src', 'index.html'), 'utf8');
  for (const [placeholder, value] of Object.entries(replacements)) html = html.replace(placeholder, () => value);
  const size = Buffer.byteLength(html);
  if (size > SIZE_BUDGET) throw new Error(`viewer is ${size} bytes, over the ${SIZE_BUDGET}-byte budget`);
  return html;
}

async function main(): Promise<void> {
  const html = await buildViewer();
  const outputs = [DIST_HTML, PACKAGE_HTML];
  if (process.argv.includes('--check')) {
    const stale = outputs.filter((path) => {
      try {
        return readFileSync(path, 'utf8') !== html;
      } catch {
        return true;
      }
    });
    if (stale.length) {
      console.error(`Out of date: ${stale.join(', ')}. Run npm run build.`);
      process.exit(1);
    }
    console.log(`viewer is up to date (${Buffer.byteLength(html)} bytes)`);
    return;
  }
  for (const path of outputs) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, html);
  }
  console.log(`wrote ${outputs.join(' and ')} (${Buffer.byteLength(html)} bytes)`);
}

if (import.meta.main) await main();
