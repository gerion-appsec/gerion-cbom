// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Acceptance "One file" and "Brand": the build emits exactly one HTML file
// under the size budget that equals the committed copies, compiles the
// stylesheet with Tailwind and DaisyUI, embeds the fonts and both
// logos, keeps text contrast at 4.5:1 in both themes and reaches nothing on
// the network.
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { before, describe, it } from 'node:test';

import { buildViewer } from '../scripts/build.ts';
import { DIST_HTML, PACKAGE_HTML, SIZE_BUDGET, VIEWER } from '../scripts/paths.ts';
import type { Rgba } from './color.ts';
import { contrast, over, parseColor, sameColor } from './color.ts';

let html = '';
let css = '';

/** Blocks of the minified CSS whose selector list contains one of `items` exactly. */
function tokens(items: string[], exclude = /theme-controller/): Map<string, string> {
  const result = new Map<string, string>();
  for (const [, selector, body] of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    if (exclude.test(selector)) continue;
    const list = selector.split(',').map((item) => item.trim().replace(/"/g, ''));
    if (!list.some((item) => items.includes(item))) continue;
    for (const [, name, value] of body.matchAll(/(--[\w-]+):([^;]+)/g)) result.set(name, value.trim());
  }
  return result;
}

/** The theme's custom properties: the unlayered :root, then the dark overrides. */
function theme(name: 'light' | 'dark'): (token: string) => string {
  const defined = new Map([...tokens([':root']), ...(name === 'dark' ? tokens(['[data-theme=dark]']) : [])]);
  const resolve = (value: string, depth = 0): string => {
    const match = /^var\((--[\w-]+)(?:,\s*([^)]+))?\)$/.exec(value.trim());
    if (!match || depth > 10) return value.trim();
    const next = defined.get(match[1]) ?? match[2];
    if (next === undefined) throw new Error(`${name}: ${match[1]} is not defined`);
    return resolve(next, depth + 1);
  };
  return (token) => {
    const value = defined.get(token);
    if (value === undefined) throw new Error(`${name}: ${token} is not defined`);
    return resolve(value);
  };
}

/** DaisyUI's own theme block for a theme (base colours). */
function daisy(name: 'light' | 'dark'): Map<string, string> {
  return tokens([`[data-theme=${name}]`], /^$/);
}

/** `color-mix(in srgb, A p%, B)` for opaque B. */
function mix(color: Rgba, share: number, base: Rgba): Rgba {
  return over([color[0], color[1], color[2], color[3] * share], base);
}

// The tokens of the Gerion look that the viewer must keep (src/styles/theme.css).
const TOKENS: Record<'light' | 'dark', Record<string, string>> = {
  light: {
    '--color-severity-critical': '#B91C1C', '--color-severity-high': '#EA580C', '--color-severity-medium': '#EAB308',
    '--color-severity-low': '#3B82F6', '--color-severity-info': '#6B7280', '--color-gerion-blue': '#0088CC',
    '--color-gerion-savings': '#00B894', '--surface-page': '#f8fafc', '--surface-glass': 'rgba(255,255,255,.72)',
    '--color-card': '#FFFFFF', '--color-text': '#1E1E1E', '--color-text-secondary': '#666666',
    '--chart-series': '#0077BB', '--chart-neutral': '#94A3B8', '--chart-grid': '#EEF1F5', '--chart-axis': '#CBD5E1',
  },
  dark: {
    '--color-severity-critical': '#E5484D', '--color-severity-high': '#FF9A3D', '--color-severity-medium': '#FDE047',
    '--color-severity-low': '#60A5FA', '--color-severity-info': '#9CA3AF', '--color-gerion-blue': '#0088CC',
    '--color-gerion-savings': '#34D399', '--surface-page': '#0f172a', '--surface-glass': 'rgba(30,41,59,.45)',
    '--color-card': '#1e293b', '--color-text': '#F4F4F4', '--color-text-secondary': '#CCCCCC',
    '--chart-series': '#3A8FE0', '--chart-neutral': '#64748B', '--chart-grid': 'rgba(255,255,255,.07)', '--chart-axis': 'rgba(255,255,255,.2)',
  },
};

before(async () => {
  html = await buildViewer();
  css = /<style>([\s\S]*?)<\/style>/.exec(html)?.[1] ?? '';
});

describe('one file', () => {
  it('emits exactly one HTML file under the 1.5 MB budget, identical to the committed copies', () => {
    assert.deepEqual(readdirSync(join(VIEWER, 'dist')), ['gerion-cbom-viewer.html']);
    assert.equal(SIZE_BUDGET, 1536 * 1024);
    assert.ok(Buffer.byteLength(html) < SIZE_BUDGET, `${Buffer.byteLength(html)} bytes`);
    assert.ok(readFileSync(DIST_HTML, 'utf8') === html, 'viewer/dist is stale: run npm run build');
    assert.ok(readFileSync(PACKAGE_HTML, 'utf8') === html, 'the Python package copy is stale: run npm run build');
  });

  it('allows no network request and loads nothing external', () => {
    const csp = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(html)?.[1] ?? '';
    const directives = new Map(csp.split(';').map((part) => part.trim().split(/\s+/)).map(([name, ...values]) => [name, values]));
    assert.deepEqual(directives.get('default-src'), ["'none'"]);
    assert.deepEqual(directives.get('connect-src'), ["'self'"]);
    assert.deepEqual(directives.get('img-src'), ['data:']);
    assert.deepEqual(directives.get('font-src'), ['data:']);
    assert.ok(directives.get('script-src')?.every((value) => value.startsWith("'sha256-") || value === "'wasm-unsafe-eval'"));
    assert.deepEqual(directives.get('style-src')?.length, 1);
    assert.ok(directives.get('style-src')?.every((value) => value.startsWith("'sha256-")));
    assert.doesNotMatch(html, /<(script|link|img|iframe)[^>]+(src|href)="(?!data:)/i);
    assert.doesNotMatch(css, /url\(\s*["']?(?:https?:|\/\/|\/|\.)/i, 'a url() outside data: would be a request');
    assert.doesNotMatch(css, /@import/);
    assert.equal((html.match(/<script/g) ?? []).length, 2);
    assert.equal((html.match(/<style/g) ?? []).length, 1);
    assert.match(html, /<template id="__________cytoscape_stylesheet"><\/template>/, 'Cytoscape would otherwise add a <style> the CSP blocks');
  });
});

const TYPES = ['--type-algorithm', '--type-material', '--type-certificate', '--type-protocol', '--type-library', '--type-application', '--type-other'];

describe('brand', () => {
  it('compiles the stylesheet with Tailwind 4 and DaisyUI 5, keeping only used classes', () => {
    assert.match(css, /tailwindcss v4\.3\.5/);
    assert.match(css, /daisyUI 5\.8\.3/);
    for (const used of ['.glass-card', '.metric-value-xl', '.kpi-chip', '.badge-critical', '.filter-field', '.seg-bar', '.meter', '.btn-primary', '.top-navbar', '.sidebar .nav-link', '.section-title', '.segmented', '.doc-tab', '.doc-close', '.type-chip', '.type-related-crypto-material', '.summary-cell', '.plan-card', '.legend-fill', '.modal-box', '.modal-backdrop', '.join-item']) {
      assert.ok(css.includes(used), `${used} is compiled`);
    }
    for (const unused of ['.carousel', '.drawer-side', '.rating', '.timeline']) assert.ok(!css.includes(unused), `${unused} is not compiled`);
  });

  it('keeps the Gerion tokens in both themes', () => {
    for (const name of ['light', 'dark'] as const) {
      const token = theme(name);
      for (const [key, expected] of Object.entries(TOKENS[name])) {
        assert.ok(sameColor(parseColor(token(key)), parseColor(expected)), `${name} ${key}: ${token(key)} is not ${expected}`);
      }
    }
    assert.match(css, /\[data-theme=dark\] \.theme-icon-sun\{display:block\}/);
    assert.match(css, /Montserrat[^}]*700|700[^}]*Montserrat/);
  });

  it('embeds Inter 400, 500 and 600 and Montserrat 500 and 700 as WOFF2 data URIs', () => {
    const faces = [...css.matchAll(/@font-face\{([^}]*)\}/g)].map(([, body]) => body);
    const described = faces.map((body) => `${/font-family:([^;]+)/.exec(body)?.[1].replace(/["']/g, '')} ${/font-weight:(\d+)/.exec(body)?.[1]}`);
    assert.deepEqual(described.sort(), ['Inter 400', 'Inter 500', 'Inter 600', 'Montserrat 500', 'Montserrat 700']);
    for (const body of faces) assert.match(body, /url\(data:font\/woff2;base64,[A-Za-z0-9+/=]{10000,}\)/);
  });

  it('embeds both logos and the favicon, and shows the wordmark and product name', () => {
    for (const name of ['logo-light.svg', 'logo-dark.svg', 'favicon.svg']) {
      const encoded = readFileSync(join(VIEWER, 'brand', name)).toString('base64');
      assert.ok(html.includes(encoded), `${name} is not embedded`);
    }
    assert.ok(html.includes('GERION') && html.includes('CBOM Viewer'));
  });

  it('draws the asset type colours at 3:1 or more on cards and pages, apart from the severity hues', () => {
    for (const name of ['light', 'dark'] as const) {
      const token = theme(name);
      const color = (key: string): Rgba => parseColor(token(key));
      for (const key of TYPES) {
        for (const surface of ['--color-card', '--surface-page']) {
          const ratio = contrast(color(key), color(surface));
          assert.ok(ratio >= 3, `${name} ${key} on ${surface}: ${ratio.toFixed(2)}:1`);
        }
        for (const severity of ['--color-severity-critical', '--color-severity-high', '--color-severity-medium', '--color-gerion-savings']) {
          assert.ok(!sameColor(color(key), color(severity)), `${name} ${key} is not ${severity}`);
        }
      }
    }
  });

  it('keeps text contrast at 4.5:1 or more in both themes', () => {
    for (const name of ['light', 'dark'] as const) {
      const token = theme(name);
      const color = (key: string): Rgba => parseColor(token(key));
      const base = daisy(name);
      const page = color('--surface-page');
      const card = color('--color-card');
      const text = color('--color-text');
      const secondary = color('--color-text-secondary');
      const tint = (key: string, share: number) => mix(color(key), share, card);
      const pairs: [string, Rgba, Rgba][] = [
        ['text on page', text, page],
        ['text on card', text, card],
        ['text on navbar glass', color('--color-navbar-text'), over(color('--surface-glass'), page)],
        ['secondary on page', secondary, page],
        ['secondary on card', secondary, card],
        ['table header on bg-secondary', secondary, color('--color-bg-secondary')],
        ['chip text on DaisyUI base-200', secondary, parseColor(base.get('--color-base-200')!)],
        ['sidebar text', color('--color-sidebar-text'), color('--color-sidebar-bg')],
        ['link on page', color('--viewer-link'), page],
        ['link on card', color('--viewer-link'), card],
        ['button and active link text', color('--color-primary-content'), color('--color-primary')],
        ['chart ticks on card', color('--chart-muted'), card],
        ['text on hero strip', text, tint('--color-gerion-blue', 0.06)],
        ...(['--color-severity-critical', '--color-severity-high', '--color-severity-medium', '--color-severity-low', '--color-severity-info', '--color-gerion-savings'] as const).map(
          (key): [string, Rgba, Rgba] => [`badge text on ${key}`, text, tint(key, 0.13)],
        ),
        ['verdict box', text, tint('--color-severity-critical', 0.14)],
        ['what-to-do box', text, tint('--color-gerion-savings', 0.07)],
        ...TYPES.map((key): [string, Rgba, Rgba] => [`type chip text on ${key}`, text, tint(key, 0.1)]),
      ];
      for (const [label, foreground, background] of pairs) {
        const ratio = contrast(over(foreground, background), background);
        assert.ok(ratio >= 4.5, `${name} ${label}: ${ratio.toFixed(2)}:1`);
      }
    }
  });
});
