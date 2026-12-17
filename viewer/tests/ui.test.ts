// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Acceptance "Untrusted text" and the theme toggle: every value from a CBOM is
// rendered as text, and the toggle swaps theme and logo.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { el } from '../src/dom.ts';
import { THEME_KEY } from '../src/theme.ts';
import { ViewerApp } from '../src/ui/app.ts';
import { LOGO_DARK, LOGO_LIGHT, fixture, testHost } from './helpers.ts';

const BRAND = { logoLight: LOGO_LIGHT, logoDark: LOGO_DARK, version: 'test' };
const HOSTILE = '<img src=x onerror=alert(1)>';

function hostileBom(): string {
  const document = JSON.parse(fixture('demo-v1.cbom.json'));
  document.metadata.component.name = HOSTILE;
  document.metadata.component.externalReferences = [{ type: 'vcs', url: `javascript:alert(1)//${HOSTILE}` }];
  document.metadata.component.pedigree = { commits: [{ uid: '0123456789abcdef0123456789abcdef01234567' }] };
  document.metadata.tools.components[0].name = HOSTILE;
  for (const component of document.components) {
    component.name = `${HOSTILE} ${component.name}`;
    for (const occurrence of component.evidence?.occurrences ?? []) {
      occurrence.location = `${HOSTILE}/x.py`;
      occurrence.additionalContext = HOSTILE;
    }
    if (component.cryptoProperties?.algorithmProperties) component.cryptoProperties.algorithmProperties.primitive = HOSTILE;
  }
  return JSON.stringify(document);
}

const VIEWS = ['overview', 'assets', 'graph', 'compare'] as const;

describe('untrusted CBOM text', () => {
  it('renders a component named <img src=x onerror=alert(1)> as text in every view', async () => {
    const { host, root } = testHost();
    const app = new ViewerApp(host, BRAND, root);
    await app.openText(HOSTILE, hostileBom());
    await app.openText('demo-v1.cbom.json', fixture('demo-v1.cbom.json'));
    app.active = 0;
    for (const view of VIEWS) {
      app.view = view;
      app.selected = app.docs[0].cbom.assets[0].id;
      app.render();
      for (const details of root.querySelectorAll('details')) details.dispatchEvent(new host.doc.defaultView!.Event('toggle'));
      const images = [...root.querySelectorAll('img')];
      assert.equal(images.length, 1, `${view}: only the logo is an image`);
      assert.ok(images[0].getAttribute('src')?.startsWith('data:image/svg+xml'));
      assert.equal(root.querySelectorAll('[onerror]').length, 0);
      for (const anchor of root.querySelectorAll('a')) assert.match(anchor.getAttribute('href') ?? '', /^https:\/\//);
      assert.ok(root.textContent?.includes(HOSTILE), `${view}: the name is shown as text`);
    }
  });

  it('refuses event handler, href and style attributes in the element builder', () => {
    const { host } = testHost();
    assert.throws(() => el(host.doc, 'div', { onclick: 'x' }));
    assert.throws(() => el(host.doc, 'a', { href: 'javascript:x' }));
    assert.throws(() => el(host.doc, 'div', { style: 'color:red' }));
  });

  it('shows a parse error without opening a tab', async () => {
    const { host, root } = testHost();
    const app = new ViewerApp(host, BRAND, root);
    assert.equal(await app.openText('broken.json', '{"bomFormat":'), null);
    assert.equal(app.docs.length, 0);
    assert.match(root.querySelector('.status')?.textContent ?? '', /broken\.json: Not valid JSON/);
  });
});

describe('overview and export', () => {
  it('leads with the finding and copies the filtered table', async () => {
    const { host, root, copied } = testHost();
    const app = new ViewerApp(host, BRAND, root);
    await app.openText('demo-v1.cbom.json', fixture('demo-v1.cbom.json'));
    assert.equal(root.querySelector('#headline')?.firstChild?.textContent, 'demo', 'the title is the application');
    assert.deepEqual([...root.querySelectorAll('#headline .status-badges .badge')].map((badge) => badge.textContent), ['2 broken today', '2 quantum-vulnerable']);
    app.view = 'assets';
    app.filters = { ...app.filters, verdict: 'quantum-vulnerable' };
    app.render();
    assert.equal(root.querySelectorAll('tbody tr').length, 3);
    const buttons = [...root.querySelectorAll('button')];
    buttons.find((button) => button.textContent === 'Copy CSV')!.dispatchEvent(new host.doc.defaultView!.Event('click'));
    await new Promise((done) => setTimeout(done, 0));
    assert.equal(copied[0].split('\r\n').filter(Boolean).length, 4);
  });
});

describe('asset detail', () => {
  it('shows security levels, identity confidence and the source symbol', async () => {
    const { host, root } = testHost();
    const app = new ViewerApp(host, BRAND, root);
    await app.openText('demo-v1.cbom.json', fixture('demo-v1.cbom.json'));
    app.view = 'assets';
    app.selected = 'crypto/algorithm/rsa-2048@1.2.840.113549.1.1.1';
    app.render();
    const detail = root.querySelector('.detail')?.textContent ?? '';
    for (const text of ['classicalSecurityLevel', '112', 'nistQuantumSecurityLevel', 'evidence.identity', 'confidence', 'keygen']) {
      assert.ok(detail.includes(text), `detail shows ${text}`);
    }
    const occurrence = root.querySelector('.detail ol li')?.textContent ?? '';
    assert.equal(occurrence, 'app/crypto_utils.py:15 rsa.generate_private_key');
  });

  it('opens a CBOM without those fields', async () => {
    const { host, root } = testHost();
    const app = new ViewerApp(host, BRAND, root);
    assert.ok(await app.openText('demo-v1-no-evidence.cbom.json', fixture('demo-v1-no-evidence.cbom.json')));
    assert.equal(root.querySelector('#headline')?.firstChild?.textContent, 'demo', 'the title is the application');
    assert.deepEqual([...root.querySelectorAll('#headline .status-badges .badge')].map((badge) => badge.textContent), ['2 broken today', '2 quantum-vulnerable']);
  });
});

describe('theme', () => {
  it('toggles data-theme, swaps the logo and remembers the choice', () => {
    const { host, root } = testHost('light');
    const app = new ViewerApp(host, BRAND, root);
    const logo = root.querySelector('.brand img')!;
    assert.equal(logo.getAttribute('src'), LOGO_LIGHT);
    app.toggleTheme();
    assert.equal(host.doc.documentElement.getAttribute('data-theme'), 'dark');
    assert.equal(logo.getAttribute('src'), LOGO_DARK);
    assert.equal(host.storage?.getItem(THEME_KEY), 'dark');
    app.toggleTheme();
    assert.equal(logo.getAttribute('src'), LOGO_LIGHT);
  });
});

const click = (host: ReturnType<typeof testHost>['host'], element: Element | null | undefined) => element!.dispatchEvent(new host.doc.defaultView!.Event('click', { bubbles: true }));

describe('overview dashboard', () => {
  it('answers what to migrate: four connected numbers, two urgencies, one row per family', async () => {
    const { host, root } = testHost();
    const app = new ViewerApp(host, BRAND, root);
    await app.openText('demo-v1.cbom.json', fixture('demo-v1.cbom.json'));
    const cells = [...root.querySelectorAll('.summary-cell')];
    assert.deepEqual(cells.map((cell) => cell.querySelector('.metric-value-xl')?.textContent), ['5', '2', '2', '0']);
    assert.ok(cells[2].textContent?.includes('They carry 1 key') && cells[2].textContent.includes('Provided by 2 libraries'), cells[2].textContent ?? '');
    assert.equal(root.querySelectorAll('.summary-strip .tooltip').length, 4, 'every number explains itself');
    const rows = (urgency: string) => [...root.querySelectorAll(`.plan-${urgency} tbody tr`)];
    assert.deepEqual(rows('broken').map((row) => row.querySelector('td:nth-child(2) .font-semibold')?.textContent), ['DES (cipher)', 'MD5 (hash)']);
    assert.equal(rows('quantum').length, 2);
    const rsa = rows('quantum').find((row) => row.textContent?.includes('RSA keys'))!;
    assert.ok(rsa.textContent?.includes('ML-DSA') && rsa.textContent.includes('1 key') && rsa.textContent.includes('pyca/cryptography'), rsa.textContent ?? '');
    assert.ok(root.querySelector('.plan-quantum')?.textContent?.includes('guidance'), 'replacements are marked as guidance');
    assert.ok(!root.querySelector('.hero-amount-huge'), 'no readiness percentage');
    click(host, rsa);
    assert.equal(app.view, 'assets');
    assert.equal(app.filters.migration, 'row:quantum-public-key:RSA');
    assert.deepEqual([...root.querySelectorAll('tbody tr')].map((row) => row.querySelector('td')?.firstChild?.textContent), ['RSA-2048', 'RSA-2048']);
  });

  it('puts the inventory first, then the numbers, then fix now, migration and what is already protected', async () => {
    const { host, root } = testHost();
    const app = new ViewerApp(host, BRAND, root);
    await app.openText('demo-v1.cbom.json', fixture('demo-v1.cbom.json'));
    const order = [...root.querySelectorAll('.inventory, .summary-strip, .plan-card')].map((section) => section.getAttribute('aria-label'));
    assert.deepEqual(order, ['Inventory', 'Summary', 'Fix now', 'Post-quantum migration', 'Already protected']);
    const protectedRows = [...root.querySelectorAll('.plan-protected tbody tr')].map((row) => row.querySelector('td .font-semibold')?.textContent);
    assert.ok(protectedRows.includes('SHA-2') || protectedRows.some((title) => title?.startsWith('SHA')), protectedRows.join(', '));
    for (const title of root.querySelectorAll('.plan-card h2, .inventory h2')) assert.ok((title.textContent ?? '').length < 30, `short title: ${title.textContent}`);
    assert.equal(root.querySelectorAll('.plan-card h2 .tooltip, .inventory h2 .tooltip').length, 4, 'each panel explains itself in an info tip');
  });

  it('copies a Markdown report that explains the hierarchy, the verdicts and the guidance', async () => {
    const { host, root, copied } = testHost();
    const app = new ViewerApp(host, BRAND, root);
    await app.openText('demo-v1.cbom.json', fixture('demo-v1.cbom.json'));
    click(host, [...root.querySelectorAll('button')].find((button) => button.textContent === 'Copy Markdown report'));
    await new Promise((done) => setTimeout(done, 0));
    const report = copied[0];
    for (const text of ['# Cryptography migration report: demo', '## How the assets hang together', 'The algorithm is the unit of migration', '## What the verdicts mean', '**broken today** (`weak`)', '## Fix now: broken today', '| DES (cipher) |', '## Post-quantum migration', 'not a policy verdict', '## Already protected', '## Where it is', '## To review by hand']) {
      assert.ok(report.includes(text), `report has ${text}`);
    }
  });

  it('filters the assets from a summary number', async () => {
    const { host, root } = testHost();
    const app = new ViewerApp(host, BRAND, root);
    await app.openText('demo-v1.cbom.json', fixture('demo-v1.cbom.json'));
    click(host, [...root.querySelectorAll('.summary-cell')].find((cell) => cell.textContent?.startsWith('Broken today')));
    assert.equal(app.filters.migration, 'urgency:broken');
    assert.equal(root.querySelectorAll('tbody tr').length, 2);
    assert.ok([...root.querySelectorAll('tbody .badge-critical')].every((badge) => badge.textContent === 'broken today'));
  });

  it('puts CBOM text in chart labels only as text', async () => {
    const { host, root } = testHost();
    const app = new ViewerApp(host, BRAND, root);
    await app.openText(HOSTILE, hostileBom());
    const twins = [...root.querySelectorAll('.chart-table td')].map((cell) => cell.textContent);
    assert.ok(twins.includes(HOSTILE), 'a hostile folder is a table cell text');
    for (const canvas of root.querySelectorAll('canvas')) assert.equal(canvas.children.length, 0);
    assert.equal(root.querySelectorAll('img').length, 1);
  });
});

describe('asset dialog and pages', () => {
  /** demo-v1 with 30 more algorithms, enough for two pages of 25. */
  function longBom(): string {
    const document = JSON.parse(fixture('demo-v1.cbom.json'));
    const template = document.components.find((component: { name: string }) => component.name === 'SHA-256');
    for (let index = 0; index < 30; index += 1) document.components.push({ ...template, name: `ALG-${String(index).padStart(2, '0')}`, 'bom-ref': `extra/${index}` });
    return JSON.stringify(document);
  }

  it('opens a row in a dialog that steps through the list and closes on Escape', async () => {
    const { host, root } = testHost();
    const app = new ViewerApp(host, BRAND, root);
    await app.openText('demo-v1.cbom.json', fixture('demo-v1.cbom.json'));
    app.view = 'assets';
    app.render();
    const dialog = root.querySelector('dialog.detail-modal')!;
    assert.equal(dialog.hasAttribute('open'), false);
    const first = root.querySelector('tbody tr')!;
    click(host, first);
    assert.equal(dialog.hasAttribute('open'), true);
    assert.equal(dialog.querySelector('#detail-title')?.textContent, first.querySelector('td div')?.textContent);
    assert.equal(first.getAttribute('aria-selected'), 'true');
    assert.match(dialog.textContent ?? '', /1 \/ 9/);
    click(host, dialog.querySelector('[aria-label="Next asset"]'));
    assert.match(dialog.textContent ?? '', /2 \/ 9/);
    // linkedom has neither showModal() nor KeyboardEvent: the dialog falls back to the open attribute and its own Escape.
    dialog.dispatchEvent(Object.assign(new host.doc.defaultView!.Event('keydown', { bubbles: true }), { key: 'Escape' }));
    assert.equal(dialog.hasAttribute('open'), false);
    assert.equal(app.selected, null);
  });

  it('shows the hierarchy: an algorithm lists its key and library, a key names its algorithm', async () => {
    const { root, host } = testHost();
    const app = new ViewerApp(host, BRAND, root);
    await app.openText('demo-v1.cbom.json', fixture('demo-v1.cbom.json'));
    app.view = 'assets';
    app.selected = 'crypto/algorithm/rsa-2048@1.2.840.113549.1.1.1';
    app.render();
    const where = () => root.querySelector('.detail')?.textContent ?? '';
    assert.ok(where().includes('Keys and certificates for this algorithm (1)') && where().includes('pyca/cryptography'), where().slice(0, 400));
    assert.ok(where().includes('ML-DSA'), 'what to do names the replacement');
    app.selected = 'crypto/private-key/rsa-2048';
    app.render();
    assert.ok(where().includes('Algorithm') && where().includes('RSA-2048'), where().slice(0, 400));
  });

  it('pages the table and offers page sizes', async () => {
    const { host, root } = testHost();
    const app = new ViewerApp(host, BRAND, root);
    await app.openText('long.cbom.json', longBom());
    app.view = 'assets';
    app.render();
    assert.equal(root.querySelectorAll('tbody tr').length, 25);
    assert.match(root.querySelector('.pagination')?.textContent ?? '', /Page 1 of 2/);
    click(host, root.querySelector('.pagination [aria-label="Next page"]'));
    assert.equal(root.querySelectorAll('tbody tr').length, 14);
    const size = root.querySelector('.pagination select') as HTMLSelectElement;
    for (const option of size.querySelectorAll('option')) option.toggleAttribute('selected', option.getAttribute('value') === '50');
    size.dispatchEvent(new host.doc.defaultView!.Event('change'));
    assert.equal(root.querySelectorAll('tbody tr').length, 39);
    assert.match(root.querySelector('.pagination')?.textContent ?? '', /Page 1 of 1/);
  });

  it('marks every asset type with its own chip and icon', async () => {
    const { host, root } = testHost();
    const app = new ViewerApp(host, BRAND, root);
    await app.openText('demo-v1.cbom.json', fixture('demo-v1.cbom.json'));
    app.view = 'assets';
    app.render();
    for (const kind of ['algorithm', 'related-crypto-material', 'library']) {
      const chip = root.querySelector(`tbody .type-chip.type-${kind}`);
      assert.ok(chip?.querySelector('svg'), `${kind} chip has an icon`);
    }
  });
});

describe('document tabs', () => {
  it('puts open CBOMs in tabs above the content, with close and +', async () => {
    const { host, root } = testHost();
    const app = new ViewerApp(host, BRAND, root);
    await app.openText('one.cbom.json', fixture('demo-v1.cbom.json'));
    await app.openText('two.cbom.json', fixture('demo-v1-no-evidence.cbom.json'));
    assert.ok(!root.querySelector('.sidebar .doc-tab'), 'the sidebar keeps the views only');
    assert.deepEqual([...root.querySelectorAll('.sidebar .nav-link')].map((link) => link.textContent?.trim()), ['Overview', 'Assets', 'Graph', 'Compare']);
    const tabs = () => [...root.querySelectorAll('.main-content .doc-tab')];
    assert.deepEqual(tabs().map((tab) => tab.getAttribute('aria-selected')), ['false', 'true']);
    click(host, tabs()[0]);
    assert.equal(app.active, 0);
    assert.equal(tabs()[0].getAttribute('role'), 'tab');
    let picked = false;
    root.querySelector('input[type=file]')!.addEventListener('click', () => { picked = true; });
    click(host, root.querySelector('.doc-add'));
    assert.ok(picked, '+ opens the file picker');
    click(host, root.querySelectorAll('.doc-close')[1]);
    assert.equal(app.docs.length, 1);
    assert.equal(tabs().length, 1);
  });
});

describe('graph view', () => {
  it('lists every node, filters like Assets, opens a node in the shared dialog and draws a legend', async () => {
    const { host, root } = testHost();
    const app = new ViewerApp(host, BRAND, root);
    await app.openText('demo-v1.cbom.json', fixture('demo-v1.cbom.json'));
    app.view = 'graph';
    app.render();
    const rows = () => [...root.querySelectorAll('.graph-list tbody tr')];
    assert.equal(rows().length, 10, 'the application and nine assets');
    assert.equal(root.querySelector('.graph-list')?.hasAttribute('hidden'), false, 'without a canvas the list is the graph');
    const toggle = (label: string) => [...root.querySelectorAll('.filter-toggle')].find((item) => item.textContent?.startsWith(label))!.querySelector('input')!;
    assert.ok(toggle('algorithm').closest('.filter-toggle')?.querySelector('svg.type-icon'), 'type filters carry the type icon');
    const library = toggle('library');
    library.checked = false;
    library.dispatchEvent(new host.doc.defaultView!.Event('change'));
    assert.equal(rows().filter((row) => !row.hasAttribute('hidden')).length, 7);
    const vulnerable = toggle('quantum-vulnerable');
    vulnerable.checked = false;
    vulnerable.dispatchEvent(new host.doc.defaultView!.Event('change'));
    assert.equal(rows().filter((row) => !row.hasAttribute('hidden')).length, 4);
    assert.ok(toggle('broken today'), 'broken today is a fill of its own');
    const des = rows().find((row) => row.textContent?.startsWith('DES'))!;
    click(host, des.querySelector('button'));
    const detail = root.querySelector('dialog.detail-modal[open] .detail')?.textContent ?? '';
    assert.ok(detail.includes('Occurrences (1)') && detail.includes('AES-256-GCM'), detail.slice(0, 200));
    assert.equal(app.view, 'graph', 'selecting a node stays in the graph');
    const legend = root.querySelector('.graph-legend')?.textContent ?? '';
    for (const text of ['application', 'library', 'algorithm', 'material', 'broken today', 'quantum-vulnerable', 'not assessed', 'Library provides the algorithm', 'Key or certificate']) assert.ok(legend.includes(text), `legend shows ${text}`);
  });

  it('keeps graph filters when the theme changes', async () => {
    const { host, root } = testHost();
    const app = new ViewerApp(host, BRAND, root);
    await app.openText('demo-v1.cbom.json', fixture('demo-v1.cbom.json'));
    app.view = 'graph';
    app.render();
    const input = [...root.querySelectorAll('.filter-toggle')].find((item) => item.textContent?.startsWith('library'))!.querySelector('input')!;
    input.checked = false;
    input.dispatchEvent(new host.doc.defaultView!.Event('change'));
    app.toggleTheme();
    const after = (label: string) => [...root.querySelectorAll('.filter-toggle')].find((item) => item.textContent?.startsWith(label))!.querySelector('input')!;
    assert.equal(host.doc.documentElement.getAttribute('data-theme'), 'dark');
    assert.equal(after('library').hasAttribute('checked'), false);
    assert.equal(after('algorithm').hasAttribute('checked'), true);
  });
});

describe('layout', () => {
  it('collapses the sidebar and remembers it', () => {
    const { host, root } = testHost();
    new ViewerApp(host, BRAND, root);
    root.querySelector('.sidebar-toggle')!.dispatchEvent(new host.doc.defaultView!.Event('click'));
    assert.ok(root.querySelector('.sidebar')?.classList.contains('collapsed'));
    assert.ok(root.querySelector('.main-content')?.classList.contains('sidebar-collapsed'));
    const second = testHost();
    second.host.storage = host.storage;
    new ViewerApp(second.host, BRAND, second.root);
    assert.ok(second.root.querySelector('.sidebar')?.classList.contains('collapsed'));
  });
});

describe('policy profile selector and deadlines', () => {
  it('defaults to the default profile, switches profiles, and shows deadlines in the detail dialog', async () => {
    const { host, root } = testHost();
    const app = new ViewerApp(host, BRAND, root);
    await app.openText('demo-v1.cbom.json', fixture('demo-v1.cbom.json'));

    const profileButtons = () => [...root.querySelectorAll('.profile-selector .segmented button')];
    assert.deepEqual(profileButtons().map((button) => button.textContent), ['Default', 'NIST IR 8547', 'CNSA 2.0']);
    assert.equal(profileButtons()[0].getAttribute('aria-pressed'), 'true');
    assert.equal(root.querySelector('.profile-selector select'), null, 'CNSA category selector is hidden outside CNSA 2.0');

    // In default profile, RSA-2048 has no deadline in the detail dialog.
    app.openDetail('crypto/algorithm/rsa-2048@1.2.840.113549.1.1.1');
    assert.equal(root.querySelector('.detail-modal .deadline'), null);
    assert.equal(root.querySelector('.detail-modal .deadline-badge'), null);

    // Switch to NIST IR 8547: RSA-2048 gets deadline 2030 and detail dialog shows it.
    await app.setProfile('nist-ir-8547');
    assert.equal(app.profile, 'nist-ir-8547');
    assert.equal(profileButtons()[1].getAttribute('aria-pressed'), 'true');
    assert.equal(root.querySelector('.detail-modal .deadline')?.textContent, 'Deadline: 2030');
    assert.equal(root.querySelector('.detail-modal .deadline-badge')?.textContent, 'deadline 2030');
    assert.match(root.querySelector('.detail-modal .requirement')?.textContent ?? '', /NIST IR 8547/);

    // Switch to CNSA 2.0: SHA-256 becomes quantum-vulnerable (deadline 2030) and RSA-2048 is 2033 under default category.
    await app.setProfile('cnsa-2.0');
    assert.equal(profileButtons()[2].getAttribute('aria-pressed'), 'true');
    const categorySelect = root.querySelector('.profile-selector select') as HTMLSelectElement | null;
    assert.ok(categorySelect, 'CNSA 2.0 shows category selector');
    assert.equal(root.querySelector('.detail-modal .deadline')?.textContent, 'Deadline: 2033');

    const sha256 = app.docs[0].cbom.assets.find((asset) => asset.name === 'SHA-256')!;
    const shaVerdict = app.docs[0].verdicts?.get(sha256.id);
    assert.equal(shaVerdict?.result, 'quantum-vulnerable');
    assert.equal(shaVerdict?.deadline, 2030);
    assert.equal(shaVerdict?.reason, 'below CNSA 2.0 parameters');

    // Switch CNSA category to software-and-firmware-signing: RSA-2048 deadline moves to 2030.
    await app.setProfile('cnsa-2.0', 'software-and-firmware-signing');
    assert.equal(root.querySelector('.detail-modal .deadline')?.textContent, 'Deadline: 2030');
  });
});
