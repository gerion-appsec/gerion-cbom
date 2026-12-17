// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Open the built viewer from file:// in headless Chrome with every http(s) and
// WebSocket request blocked, load CBOMs through the file input and report the
// time from choosing the file to the overview (charts included), and from
// choosing the Graph view to a laid-out graph. Screenshots cover every view.
//
//   node scripts/browser-check.ts [--screenshots DIR] [--dark] CBOM.json...
//   node scripts/browser-check.ts --served URL
//
// `--served` opens a running `gerion-cbom view` instead (only its origin may be
// fetched) and checks the CBOMs it serves.
//
// Set CHROME to the browser binary (default: google-chrome-stable, chromium).
// Exits 1 on a network request, a console error, a CSP violation, an error
// toast, or a theme toggle that does not swap the logo.
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import { DIST_HTML, VIEWER } from './paths.ts';

type Message = { id?: number; method?: string; params?: Record<string, unknown>; result?: Record<string, unknown>; error?: { message: string } };

function findChrome(): string {
  const candidates = [process.env.CHROME, 'google-chrome-stable', 'google-chrome', 'chromium', 'chromium-browser'].filter(Boolean) as string[];
  for (const candidate of candidates) {
    if (spawnSync(candidate, ['--version'], { stdio: 'ignore' }).status === 0) return candidate;
  }
  throw new Error('No Chrome or Chromium found; set CHROME');
}

class Session {
  private nextId = 1;
  private readonly pending = new Map<number, (message: Message) => void>();
  readonly events: Message[] = [];
  private readonly socket: WebSocket;
  private readonly listeners: ((message: Message) => void)[] = [];

  constructor(socket: WebSocket) {
    this.socket = socket;
    socket.addEventListener('message', (event) => {
      const message = JSON.parse(String(event.data)) as Message;
      if (message.id !== undefined) this.pending.get(message.id)?.(message);
      else {
        this.events.push(message);
        for (const listener of this.listeners) listener(message);
      }
    });
  }

  static async connect(url: string): Promise<Session> {
    const socket = new WebSocket(url);
    await new Promise((done, fail) => {
      socket.addEventListener('open', done, { once: true });
      socket.addEventListener('error', fail, { once: true });
    });
    return new Session(socket);
  }

  on(listener: (message: Message) => void): void {
    this.listeners.push(listener);
  }

  send(method: string, params: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
    const id = this.nextId++;
    this.socket.send(JSON.stringify({ id, method, params }));
    return new Promise((done, fail) => {
      this.pending.set(id, (message) => (message.error ? fail(new Error(`${method}: ${message.error.message}`)) : done(message.result ?? {})));
    });
  }

  async evaluate<T>(expression: string): Promise<T> {
    const result = await this.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
    return (result.result as { value: T }).value;
  }

  close(): void {
    this.socket.close();
  }
}

async function launch(chrome: string, profile: string): Promise<{ wsUrl: string; stop: () => void }> {
  const child = spawn(chrome, [
    '--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--no-first-run',
    '--no-default-browser-check', '--disable-background-networking', '--disable-component-update',
    '--disable-sync', '--disable-extensions', '--window-size=1366,900', 'about:blank',
  ], { stdio: ['ignore', 'ignore', 'pipe'] });
  const wsUrl = await new Promise<string>((done, fail) => {
    let output = '';
    child.stderr.on('data', (chunk: Buffer) => {
      output += chunk.toString();
      const match = /DevTools listening on (ws:\/\/\S+)/.exec(output);
      if (match) done(match[1]);
    });
    child.on('exit', () => fail(new Error(`Chrome exited: ${output}`)));
  });
  return { wsUrl, stop: () => child.kill() };
}

async function pageSession(browserUrl: string): Promise<Session> {
  const { port } = new URL(browserUrl);
  const targets = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()) as { type: string; webSocketDebuggerUrl: string }[];
  const page = targets.find((target) => target.type === 'page');
  if (!page) throw new Error('No page target');
  return Session.connect(page.webSocketDebuggerUrl);
}

async function waitFor<T>(session: Session, expression: string, timeoutMs = 15000): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const value = await session.evaluate<T | null>(expression);
    if (value !== null && value !== undefined) return value;
    await new Promise((done) => setTimeout(done, 20));
  }
  throw new Error(`Timed out waiting for ${expression}`);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const shotIndex = args.indexOf('--screenshots');
  const screenshots = shotIndex >= 0 ? resolve(args.splice(shotIndex, 2)[1]) : null;
  const servedIndex = args.indexOf('--served');
  const served = servedIndex >= 0 ? new URL(args.splice(servedIndex, 2)[1]) : null;
  const dark = args.includes('--dark');
  const fixtures = args.filter((arg) => arg !== '--dark').map((arg) => resolve(arg));
  if (!fixtures.length && !served) fixtures.push(join(VIEWER, 'tests', 'fixtures', 'demo-v1.cbom.json'));
  if (screenshots) mkdirSync(screenshots, { recursive: true });

  const profile = mkdtempSync(join(tmpdir(), 'gerion-viewer-chrome-'));
  const browser = await launch(findChrome(), profile);
  const report: Record<string, unknown> = {};
  const external: string[] = [];
  const problems: string[] = [];
  try {
    const page = await pageSession(browser.wsUrl);
    page.on((message) => {
      if (message.method === 'Network.requestWillBeSent') {
        const url = String((message.params?.request as { url: string }).url);
        if (!/^(file|data|blob):/.test(url) && !(served && url.startsWith(served.origin))) external.push(url);
      }
      if (message.method === 'Runtime.exceptionThrown') {
        const details = message.params?.exceptionDetails as { text?: string; exception?: { description?: string } };
        problems.push(`exception: ${details.exception?.description ?? details.text}`);
      }
      if (message.method === 'Runtime.consoleAPICalled' && ['error', 'warning'].includes(String(message.params?.type))) {
        problems.push(`console.${message.params?.type}: ${JSON.stringify((message.params?.args as { value?: unknown; description?: string }[]).map((arg) => arg.value ?? arg.description))}`);
      }
      if (message.method === 'Log.entryAdded') {
        const entry = message.params?.entry as { level: string; text: string; stackTrace?: { callFrames: { functionName: string; lineNumber: number; columnNumber: number }[] } };
        const frame = entry.stackTrace?.callFrames[0];
        if (entry.level === 'error') problems.push(`log: ${entry.text}${frame ? ` at ${frame.functionName || '?'} ${frame.lineNumber + 1}:${frame.columnNumber + 1}` : ''}`);
      }
      if (message.method === 'Fetch.requestPaused') {
        const url = String((message.params?.request as { url: string }).url);
        if (served && url.startsWith(served.origin)) void page.send('Fetch.continueRequest', { requestId: message.params?.requestId });
        else void page.send('Fetch.failRequest', { requestId: message.params?.requestId, errorReason: 'BlockedByClient' });
      }
    });
    await page.send('Network.enable');
    await page.send('Fetch.enable', { patterns: [{ urlPattern: 'http*' }, { urlPattern: 'ws*' }] });
    await page.send('Page.enable');
    await page.send('Runtime.enable');
    await page.send('Log.enable');
    // BC_WIDTH and BC_DPR emulate another window width and device pixel ratio.
    if (process.env.BC_WIDTH || process.env.BC_DPR) {
      await page.send('Emulation.setDeviceMetricsOverride', { width: Number(process.env.BC_WIDTH ?? 1366), height: 900, deviceScaleFactor: Number(process.env.BC_DPR ?? 1), mobile: false });
    }
    if (dark) await page.send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: 'dark' }] });
    await page.send('Page.navigate', { url: served ? served.href : pathToFileURL(DIST_HTML).href });
    await waitFor(page, "document.querySelector('.topbar') ? true : null");
    if (served) {
      // The served CBOMs open one after another; wait until the tab count settles.
      let tabs = -1;
      for (let stable = 0; stable < 5; ) {
        const now = await waitFor<number>(page, "document.querySelectorAll('.doc-tab').length || null", 60000);
        stable = now === tabs ? stable + 1 : 0;
        tabs = now;
        await settle(page);
      }
      fixtures.push(...(await page.evaluate<string[]>("[...document.querySelectorAll('.doc-tab')].map((tab) => tab.textContent.trim())")));
    }
    report.theme = await page.evaluate("document.documentElement.getAttribute('data-theme')");
    report.header = await page.evaluate("document.querySelector('.brand').textContent");
    if (screenshots) {
      await settle(page);
      await shot(page, join(screenshots, `empty${dark ? '-dark' : ''}.png`));
    }

    const timings: Record<string, number> = {};
    for (const fixture of served ? [] : fixtures) {
      await page.evaluate(`(() => {
        window.__t0 = null; window.__t1 = null;
        const input = document.querySelector('input[type=file]');
        input.addEventListener('change', () => { window.__t0 = performance.now(); }, { once: true, capture: true });
        const count = document.querySelectorAll('.doc-tab').length;
        new MutationObserver((_, observer) => {
          if (document.querySelectorAll('.doc-tab').length > count && document.querySelector('#headline')) {
            window.__t1 = performance.now(); observer.disconnect();
          }
        }).observe(document.body, { childList: true, subtree: true });
      })()`);
      const { root } = (await page.send('DOM.getDocument')) as { root: { nodeId: number } };
      const { nodeId } = (await page.send('DOM.querySelector', { nodeId: root.nodeId, selector: 'input[type=file]' })) as { nodeId: number };
      await page.send('DOM.setFileInputFiles', { nodeId, files: [fixture] });
      const elapsed = await waitFor<number>(page, 'window.__t1 !== null && window.__t0 !== null ? window.__t1 - window.__t0 : null');
      timings[fixture] = Math.round(elapsed);
      report[`headline ${fixture}`] = await page.evaluate("document.querySelector('#headline').textContent");
    }
    report.firstScreenMs = timings;
    report.where = await whereCheck(page, fixtures);
    report.fontsReady = await page.evaluate(
      "document.fonts.ready.then(() => ['400 1em Inter', '500 1em Inter', '600 1em Inter', '500 1em Montserrat', '700 1em Montserrat'].map((font) => document.fonts.check(font)))",
    );

    // Graph: from the click on the Graph view to a laid-out graph, per CBOM.
    const graphTimes: Record<string, { renderMs: number; layoutMs: number; nodes: number; edges: number }> = {};
    for (const [index, fixture] of fixtures.entries()) {
      await page.evaluate(`document.querySelectorAll('.doc-tab')[${index}].click()`);
      await page.evaluate(`(() => {
        window.__g0 = performance.now(); window.__g1 = null;
        ${VIEW('Graph')}.click();
        window.__g1 = performance.now();
      })()`);
      const result = await waitFor<{ renderMs: number; layoutMs: number; nodes: number; edges: number }>(page, `(() => {
        const canvas = document.querySelector('.graph-canvas[data-layout-ms]');
        if (!canvas) return null;
        return { renderMs: Math.round(window.__g1 - window.__g0), layoutMs: Number(canvas.dataset.layoutMs),
          nodes: Number(canvas.dataset.nodes), edges: Number(canvas.dataset.edges) };
      })()`);
      graphTimes[fixture] = result;
    }
    report.graph = graphTimes;

    // The detail dialog: a row opens it, Escape closes it and focus returns to the row.
    await page.evaluate(`document.querySelectorAll('.doc-tab')[0].click()`);
    await page.evaluate(`${VIEW('Assets')}.click()`);
    await page.evaluate("document.querySelector('tbody tr[tabindex]').focus(); document.querySelector('tbody tr[tabindex]').click()");
    report.modalOpens = await page.evaluate<boolean>("document.querySelector('dialog.detail-modal').open");
    await page.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    await page.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    await settle(page);
    report.modalEscapeCloses = await page.evaluate<boolean>("!document.querySelector('dialog.detail-modal').open");
    report.modalFocusReturns = await page.evaluate<boolean>("document.activeElement === document.querySelector('tbody tr[tabindex]')");

    if (screenshots) {
      const suffix = dark ? '-dark' : '';
      // The overview of every open CBOM, named after its file.
      for (const [index, fixture] of fixtures.entries()) {
        await page.evaluate(`document.querySelectorAll('.doc-tab')[${index}].click()`);
        await page.evaluate(`${VIEW('Overview')}.click()`);
        await settle(page);
        const name = basename(fixture).replace(/\.cbom\.json$|\.json$/, '');
        await shot(page, join(screenshots, `overview-${name}${suffix}.png`), true);
      }
      await page.evaluate(`document.querySelectorAll('.doc-tab')[0].click()`);
      await page.evaluate(`${VIEW('Assets')}.click()`);
      await settle(page);
      await shot(page, join(screenshots, `assets${suffix}.png`));
      await page.evaluate("[...document.querySelectorAll('tbody tr')].find((row) => row.querySelector('.badge-high'))?.click()");
      await settle(page);
      await shot(page, join(screenshots, `asset-detail${suffix}.png`));
      await page.evaluate("document.querySelector('.detail-close').click()");
      await page.evaluate(`${VIEW('Graph')}.click()`);
      await waitFor(page, "document.querySelector('.graph-canvas[data-layout-ms]') ? true : null");
      await settle(page);
      await shot(page, join(screenshots, `graph${suffix}.png`));
      await page.evaluate(`(() => {
        const rows = [...document.querySelectorAll('.graph-list tbody tr')];
        const row = rows.find((item) => item.querySelector('.badge-high') && /algorithm/.test(item.textContent));
        row?.querySelector('button').click();
      })()`);
      await settle(page);
      await shot(page, join(screenshots, `graph-selected${suffix}.png`));
      await page.evaluate("document.querySelector('.detail-close').click()");
      if (fixtures.length > 1) {
        await page.evaluate(`${VIEW('Compare')}.click()`);
        await settle(page);
        await shot(page, join(screenshots, `compare${suffix}.png`), true);
      }
    }
    const before = await page.evaluate<string>("document.querySelector('.brand img').src");
    await page.evaluate("document.querySelector('.theme-button').click()");
    const after = await page.evaluate<string>("document.querySelector('.brand img').src");
    report.themeToggleSwapsLogo = before !== after;
    report.themeAfterToggle = await page.evaluate("document.documentElement.getAttribute('data-theme')");
    report.toasts = await page.evaluate("[...document.querySelectorAll('.viewer-status .alert-error')].map((item) => item.textContent)");
    report.externalRequests = external;
    report.problems = problems;
    page.close();
  } finally {
    browser.stop();
    rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  }
  console.log(JSON.stringify(report, null, 2));
  const emptyWhere = Object.entries(report.where as Record<string, Record<string, WhereResult>>)
    .flatMap(([fixture, combos]) => Object.entries(combos)
      .filter(([, result]) => result.rows > 0 && (!result.drawn || !/^[1-9][\d,]* of /.test(result.clicked ?? '')))
      .map(([combo, result]) => `${fixture} ${combo}: ${result.drawn ? `bar click → ${result.clicked}` : 'no bars drawn'}`));
  if (emptyWhere.length) problems.push(`"Where it is" fails: ${emptyWhere.join('; ')}`);
  if (external.length || problems.length || (report.toasts as string[]).length || !report.themeToggleSwapsLogo) process.exit(1);
}

interface WhereResult {
  /** Places in the table twin. */
  rows: number;
  /** Whether the chart canvas has painted bar pixels. */
  drawn: boolean;
  empty: string;
  /** After a click on the first bar: "N of M assets", or where the click left the viewer. */
  clicked?: string;
}

/** Every Folders/Files × Source/With tests combination of "Where it is", per open CBOM. */
async function whereCheck(page: Session, fixtures: string[]): Promise<Record<string, Record<string, WhereResult>>> {
  const results: Record<string, Record<string, WhereResult>> = {};
  for (const [index, fixture] of fixtures.entries()) {
    await page.evaluate(`document.querySelectorAll('.doc-tab')[${index}].click()`);
    await page.evaluate(`${VIEW('Overview')}.click()`);
    results[fixture] = {};
    for (const unit of ['Folders', 'Files']) {
      for (const scope of ['Source', 'With tests']) {
        for (const label of [unit, scope]) {
          await page.evaluate(`[...document.querySelectorAll('.where-card .segmented button')].find((button) => button.textContent.trim() === ${JSON.stringify(label)})?.click()`);
        }
        await settle(page);
        results[fixture][`${unit}/${scope}`] = await page.evaluate<WhereResult>(`(() => {
          const card = document.querySelector('.where-card');
          const canvas = card?.querySelector('canvas');
          // A bar pixel: saturated red or orange, opaque.
          let bar = -1;
          if (canvas && canvas.width && canvas.height) {
            const pixels = canvas.getContext('2d').getImageData(0, 0, canvas.width, canvas.height).data;
            for (let i = 0; i < pixels.length; i += 4) {
              if (pixels[i] > 170 && pixels[i + 1] < 150 && pixels[i + 2] < 110 && pixels[i + 3] > 200) { bar = i / 4; break; }
            }
          }
          window.__bar = null;
          if (bar >= 0) {
            canvas.scrollIntoView({ block: 'center' });
            const box = canvas.getBoundingClientRect();
            const scale = canvas.width / box.width;
            window.__bar = { x: box.left + (bar % canvas.width) / scale + 4, y: box.top + Math.floor(bar / canvas.width) / scale + 5 };
          }
          return { rows: card ? card.querySelectorAll('.chart-table tbody tr').length : -1, drawn: bar >= 0, empty: card?.querySelector('p.py-8')?.textContent ?? '' };
        })()`);
        const point = await page.evaluate<{ x: number; y: number } | null>('window.__bar');
        if (point) {
          for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) await page.send('Input.dispatchMouseEvent', { type, x: point.x, y: point.y, button: 'left', clickCount: 1 });
          await settle(page);
          results[fixture][`${unit}/${scope}`].clicked = await page.evaluate<string>(
            "document.querySelector('.view-tab[aria-current=page]')?.textContent.trim() === 'Assets' ? (document.querySelector('.count')?.textContent ?? '') : 'stayed on the overview'",
          );
          await page.evaluate(`${VIEW('Overview')}.click()`);
        }
      }
    }
  }
  return results;
}

/** The sidebar link of a view. */
function VIEW(label: string): string {
  return `[...document.querySelectorAll('.view-tab')].find((tab) => tab.textContent.trim() === ${JSON.stringify(label)})`;
}

/** Let the fade-in and the chart animations finish. */
async function settle(page: Session): Promise<void> {
  await page.evaluate('new Promise((done) => setTimeout(done, 600))');
}

async function shot(page: Session, path: string, fullPage = false): Promise<void> {
  // Start every capture at the top: earlier steps scroll the page and its scroll containers.
  await page.evaluate("for (const node of document.querySelectorAll('*')) if (node.scrollTop) node.scrollTop = 0; window.scrollTo(0, 0)");
  if (fullPage) {
    // A tall viewport, so charts resize and draw before the capture.
    const height = await page.evaluate<number>('document.documentElement.scrollHeight');
    await page.send('Emulation.setDeviceMetricsOverride', { width: 1366, height, deviceScaleFactor: 1, mobile: false });
    await settle(page);
  }
  const { data } = (await page.send('Page.captureScreenshot', { format: 'png' })) as { data: string };
  writeFileSync(path, Buffer.from(data, 'base64'));
  if (fullPage) await page.send('Emulation.clearDeviceMetricsOverride');
}

if (import.meta.main) await main();
