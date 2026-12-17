// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// The viewer's shell: a glass
// top navbar with the logo, the wordmark and the theme toggle; a sidebar with
// the views; document tabs for the open CBOMs above the main content; a footer.
// One detail dialog (detail-modal.ts) serves every view.
import { CbomError, parseCbomText } from '../cbom.ts';
import { destroyCharts } from '../charts.ts';
import { append, clear, el, image } from '../dom.ts';
import type { CnsaCategory, Evaluator, PolicyProfile } from '../policy.ts';
import { DEFAULT_CNSA_CATEGORY, DEFAULT_PROFILE, verdictsByAsset } from '../policy.ts';
import { buildPlan } from '../plan.ts';
import type { Filters, Sort } from '../table.ts';
import { NO_FILTERS } from '../table.ts';
import type { Theme } from '../theme.ts';
import { applyTheme, currentTheme, storeTheme } from '../theme.ts';
import type { AssetsState } from './assets-view.ts';
import { renderAssets } from './assets-view.ts';
import { emptyState, pageHeader } from './components.ts';
import { renderAssetDetail } from './detail.ts';
import { DetailModal } from './detail-modal.ts';
import type { GraphState } from './graph-view.ts';
import { destroyGraph, newGraphState, renderGraphView } from './graph-view.ts';
import type { IconName } from './icons.ts';
import { icon } from './icons.ts';
import { renderOverview } from './overview.ts';
import type { OpenCbom, ViewContext } from './views.ts';
import { renderCompare } from './views.ts';

export interface Brand {
  logoLight: string;
  logoDark: string;
  version: string;
}

export interface Host {
  doc: Document;
  storage: Storage | null;
  evaluator: Promise<Evaluator>;
  copy(text: string): Promise<void>;
}

type View = 'overview' | 'assets' | 'graph' | 'compare';

const VIEWS: [View, string, IconName][] = [
  ['overview', 'Overview', 'dashboard'],
  ['assets', 'Assets', 'findings'],
  ['graph', 'Graph', 'graph'],
  ['compare', 'Compare', 'compare'],
];

const SIDEBAR_KEY = 'gerion-cbom-viewer-sidebar';

export class ViewerApp {
  readonly docs: OpenCbom[] = [];
  active = 0;
  view: View = 'overview';
  filters: Filters = { ...NO_FILTERS };
  sort: Sort = { key: 'name', direction: 1 };
  selected: string | null = null;
  page = 1;
  perPage = 25;
  pair = { before: 0, after: 1 };
  profile: PolicyProfile = DEFAULT_PROFILE;
  cnsaCategory: CnsaCategory = DEFAULT_CNSA_CATEGORY;
  private sequence: string[] | undefined;
  private selectListeners: ((assetId: string | null) => void)[] = [];
  private readonly modal: DetailModal;
  private readonly graphStates = new Map<number, GraphState>();
  private nextKey = 1;
  private readonly doc: Document;
  private readonly logo: HTMLImageElement;
  private readonly themeButton: HTMLButtonElement;
  private readonly sidebar: HTMLElement;
  private readonly viewNav: HTMLElement;
  private readonly tabs: HTMLElement;
  private readonly tabStrip: HTMLElement;
  private readonly main: HTMLElement;
  private readonly footer: HTMLElement;
  private readonly status: HTMLElement;
  private readonly fileInput: HTMLInputElement;
  private readonly pasteDialog: HTMLDialogElement;
  private readonly pasteText: HTMLTextAreaElement;
  private readonly host: Host;
  private readonly brand: Brand;

  constructor(host: Host, brand: Brand, root: HTMLElement) {
    this.host = host;
    this.brand = brand;
    const doc = host.doc;
    this.doc = doc;
    this.logo = image(doc, this.logoFor(currentTheme(doc)), { alt: 'Gerion logo', class: 'logo', width: 32, height: 32 });
    this.themeButton = el(doc, 'button', { type: 'button', class: 'theme-button w-9 h-9 flex items-center justify-center rounded-md text-[var(--color-navbar-text)] hover:bg-base-content/10 transition-colors' },
      icon(doc, 'sun', 'theme-icon-sun h-5 w-5'),
      icon(doc, 'moon', 'theme-icon-moon h-5 w-5'));
    this.themeButton.addEventListener('click', () => this.toggleTheme());
    this.fileInput = el(doc, 'input', { type: 'file', multiple: true, accept: '.json,.cdx,application/json', class: 'visually-hidden', 'aria-label': 'CBOM files', tabindex: -1 });
    this.fileInput.addEventListener('change', () => {
      void this.openFiles([...(this.fileInput.files ?? [])]);
      this.fileInput.value = '';
    });
    const openButton = el(doc, 'button', { type: 'button', class: 'btn btn-primary btn-sm gap-1.5' }, icon(doc, 'upload', 'h-4 w-4'), el(doc, 'span', { class: 'hidden sm:inline' }, 'Open CBOM'));
    openButton.setAttribute('aria-label', 'Open CBOM files');
    openButton.addEventListener('click', () => this.fileInput.click());
    const pasteButton = el(doc, 'button', { type: 'button', class: 'btn btn-ghost btn-sm gap-1.5' }, icon(doc, 'clipboard', 'h-4 w-4'), el(doc, 'span', { class: 'hidden sm:inline' }, 'Paste JSON'));
    pasteButton.setAttribute('aria-label', 'Paste CycloneDX JSON');
    pasteButton.addEventListener('click', () => this.showPaste());
    const menu = el(doc, 'button', { type: 'button', class: 'md:hidden btn btn-ghost btn-sm btn-square', 'aria-label': 'Show navigation' }, icon(doc, 'menu', 'w-6 h-6'));
    menu.addEventListener('click', () => this.sidebar.classList.toggle('mobile-open'));
    const header = el(doc, 'nav', { class: 'top-navbar topbar', 'aria-label': 'Gerion CBOM Viewer' },
      el(doc, 'div', { class: 'navbar-brand brand' }, this.logo, el(doc, 'span', { class: 'logo-text wordmark' }, 'GERION'), el(doc, 'span', { class: 'navbar-product product' }, 'CBOM Viewer')),
      el(doc, 'div', { class: 'navbar-actions actions' }, menu, openButton, pasteButton, this.themeButton),
      this.fileInput);

    this.viewNav = el(doc, 'div', { role: 'list' });
    this.tabs = el(doc, 'div', { class: 'doc-tabs', role: 'tablist', 'aria-label': 'Open CBOMs' });
    const add = el(doc, 'button', { type: 'button', class: 'doc-add', title: 'Open another CBOM', 'aria-label': 'Open another CBOM' }, icon(doc, 'plus', 'h-4 w-4'));
    add.addEventListener('click', () => this.fileInput.click());
    this.tabStrip = el(doc, 'div', { class: 'doc-strip' }, this.tabs, add);
    this.tabs.addEventListener('keydown', (event) => this.tabKeys(event));
    const collapse = el(doc, 'button', { type: 'button', class: 'sidebar-toggle hidden md:block', 'aria-label': 'Collapse the sidebar' }, icon(doc, 'collapse', 'w-5 h-5'));
    collapse.addEventListener('click', () => this.toggleSidebar());
    this.sidebar = el(doc, 'aside', { id: 'sidebar', class: 'sidebar' },
      el(doc, 'nav', { class: 'sidebar-nav', 'aria-label': 'Views' }, this.viewNav),
      el(doc, 'div', { class: 'sidebar-footer' }, collapse));
    this.main = el(doc, 'main', { id: 'main', class: 'main-content' });
    this.footer = el(doc, 'footer', { class: 'footer viewer-footer py-4 px-8' },
      el(doc, 'div', { class: 'flex items-center justify-center w-full gap-4 flex-wrap text-center' },
        el(doc, 'p', { class: 'text-sm m-0' }, `gerion-cbom viewer ${brand.version}`),
        el(doc, 'p', { class: 'text-xs text-muted' }, 'Files are read in this browser and never uploaded.')));
    this.status = el(doc, 'div', { class: 'status viewer-status', role: 'status', 'aria-live': 'polite' });
    this.pasteText = el(doc, 'textarea', { class: 'textarea textarea-bordered w-full h-64 font-mono text-xs', 'aria-label': 'CycloneDX JSON', spellcheck: 'false', placeholder: '{"bomFormat": "CycloneDX", ...}' });
    this.pasteDialog = this.buildPasteDialog();
    this.modal = new DetailModal(doc, (assetId) => {
      const open = this.docs[this.active];
      const asset = open?.cbom.byId.get(assetId);
      return asset ? renderAssetDetail(this.context([]), asset) : null;
    }, (assetId) => {
      this.selected = assetId;
      for (const listener of this.selectListeners) listener(assetId);
    });
    append(root, header, this.sidebar, this.main, this.footer, this.status, this.pasteDialog, this.modal.dialog);
    if (this.storedSidebar() === 'collapsed') this.setSidebar(true);
    this.installDrop(root);
    this.updateThemeButton();
    this.render();
  }

  private logoFor(theme: Theme): string {
    return theme === 'dark' ? this.brand.logoDark : this.brand.logoLight;
  }

  /** static/js/modules/theme.js toggleTheme(), with localStorage instead of a cookie. */
  toggleTheme(): void {
    const theme: Theme = currentTheme(this.doc) === 'dark' ? 'light' : 'dark';
    applyTheme(this.doc, theme);
    storeTheme(this.host.storage, theme);
    this.updateThemeButton();
    // Canvases read the theme's tokens when they draw: draw them again.
    if (this.docs.length && (this.view === 'overview' || this.view === 'graph')) {
      const scroll = this.doc.defaultView?.scrollY ?? 0;
      this.render();
      this.doc.defaultView?.scrollTo?.(0, scroll);
    }
  }

  private updateThemeButton(): void {
    const theme = currentTheme(this.doc);
    this.logo.src = this.logoFor(theme);
    const target = theme === 'dark' ? 'light' : 'dark';
    this.themeButton.setAttribute('aria-label', `Switch to ${target} theme`);
    this.themeButton.setAttribute('title', `Switch to ${target} theme`);
  }

  private storedSidebar(): string | null {
    try {
      return this.host.storage?.getItem(SIDEBAR_KEY) ?? null;
    } catch {
      return null;
    }
  }

  private setSidebar(collapsed: boolean): void {
    this.sidebar.classList.toggle('collapsed', collapsed);
    this.main.classList.toggle('sidebar-collapsed', collapsed);
    this.footer.classList.toggle('sidebar-collapsed', collapsed);
  }

  /** static/js/modules/theme.js toggleSidebar(). */
  private toggleSidebar(): void {
    const collapsed = !this.sidebar.classList.contains('collapsed');
    this.setSidebar(collapsed);
    try {
      this.host.storage?.setItem(SIDEBAR_KEY, collapsed ? 'collapsed' : 'open');
    } catch {
      // Storage may be refused; the sidebar still collapses.
    }
  }

  private buildPasteDialog(): HTMLDialogElement {
    const doc = this.doc;
    const open = el(doc, 'button', { type: 'button', class: 'btn btn-primary' }, 'Open');
    const cancel = el(doc, 'button', { type: 'button', class: 'btn btn-ghost' }, 'Cancel');
    const dialog = el(doc, 'dialog', { class: 'modal', 'aria-labelledby': 'paste-title' },
      el(doc, 'div', { class: 'modal-box w-[96vw] max-w-3xl rounded-2xl' },
        el(doc, 'h2', { id: 'paste-title', class: 'section-title mb-1' }, 'Paste a CycloneDX JSON document'),
        el(doc, 'p', { class: 'text-sm text-muted mb-4' }, 'It is read in this browser only.'),
        this.pasteText,
        el(doc, 'div', { class: 'modal-action' }, cancel, open)));
    cancel.addEventListener('click', () => dialog.close());
    open.addEventListener('click', () => {
      const text = this.pasteText.value;
      dialog.close();
      this.pasteText.value = '';
      void this.openText('Pasted CBOM', text);
    });
    return dialog;
  }

  private showPaste(): void {
    if (typeof this.pasteDialog.showModal === 'function') this.pasteDialog.showModal();
    else this.pasteDialog.setAttribute('open', '');
    this.pasteText.focus();
  }

  private installDrop(root: HTMLElement): void {
    const body = this.doc.body;
    root.addEventListener('dragover', (event) => {
      event.preventDefault();
      body.classList.add('dragging');
    });
    root.addEventListener('dragleave', () => body.classList.remove('dragging'));
    root.addEventListener('drop', (event) => {
      event.preventDefault();
      body.classList.remove('dragging');
      void this.openFiles([...(event.dataTransfer?.files ?? [])]);
    });
  }

  notify(message: string, error = false): void {
    const line = el(this.doc, 'div', { class: `alert ${error ? 'alert-error error' : 'alert-success'} py-2 px-4 rounded-lg text-sm shadow` }, el(this.doc, 'span', {}, message));
    this.status.appendChild(line);
    setTimeout(() => line.remove(), error ? 8000 : 3000);
  }

  copy(text: string, what: string): void {
    this.host.copy(text).then(
      () => this.notify(`Copied ${what}.`),
      () => this.notify(`Could not copy ${what}: the browser refused clipboard access.`, true),
    );
  }

  async openFiles(files: File[]): Promise<void> {
    for (const file of files) {
      try {
        await this.openText(file.name, await file.text());
      } catch (error) {
        this.notify(`${file.name}: ${(error as Error).message}`, true);
      }
    }
  }

  /** Parse, evaluate the policy and show a CBOM in a new tab. */
  async openText(title: string, text: string): Promise<OpenCbom | null> {
    let cbom;
    try {
      cbom = parseCbomText(text);
    } catch (error) {
      if (!(error instanceof CbomError)) throw error;
      this.notify(`${title}: ${error.message}`, true);
      return null;
    }
    let verdicts = null;
    let policyError: string | null = null;
    try {
      const evaluate = await this.host.evaluator;
      verdicts = verdictsByAsset(cbom, evaluate(cbom.document, { profile: this.profile, cnsaCategory: this.cnsaCategory }));
    } catch (error) {
      policyError = `Policy verdicts are not available: ${(error as Error).message ?? error}`;
    }
    const open: OpenCbom = {
      key: this.nextKey++,
      title,
      cbom,
      verdicts,
      plan: buildPlan(cbom, verdicts),
      policyError,
      profile: this.profile,
      cnsaCategory: this.cnsaCategory,
    };
    this.docs.push(open);
    this.active = this.docs.length - 1;
    this.view = 'overview';
    this.filters = { ...NO_FILTERS };
    this.selected = null;
    this.page = 1;
    if (this.docs.length >= 2) this.pair = { before: this.docs.length - 2, after: this.docs.length - 1 };
    this.render();
    return open;
  }

  /** Switch the active policy profile (and optional CNSA 2.0 category) and re-evaluate open CBOMs. */
  async setProfile(profile: PolicyProfile, cnsaCategory?: CnsaCategory): Promise<void> {
    this.profile = profile;
    if (cnsaCategory !== undefined) this.cnsaCategory = cnsaCategory;
    let evaluate: Evaluator | null = null;
    let policyError: string | null = null;
    try {
      evaluate = await this.host.evaluator;
    } catch (error) {
      policyError = `Policy verdicts are not available: ${(error as Error).message ?? error}`;
    }
    for (const open of this.docs) {
      open.profile = this.profile;
      open.cnsaCategory = this.cnsaCategory;
      if (evaluate) {
        try {
          open.verdicts = verdictsByAsset(
            open.cbom,
            evaluate(open.cbom.document, { profile: this.profile, cnsaCategory: this.cnsaCategory }),
          );
          open.policyError = null;
        } catch (error) {
          open.verdicts = null;
          open.policyError = `Policy verdicts are not available: ${(error as Error).message ?? error}`;
        }
      } else {
        open.verdicts = null;
        open.policyError = policyError;
      }
      open.plan = buildPlan(open.cbom, open.verdicts);
    }
    this.render();
  }

  close(index: number): void {
    const [closed] = this.docs.splice(index, 1);
    if (closed) this.graphStates.delete(closed.key);
    this.active = Math.min(this.active, Math.max(this.docs.length - 1, 0));
    this.pair = { before: 0, after: Math.min(1, this.docs.length - 1) };
    if (this.view === 'compare' && this.docs.length < 2) this.view = 'overview';
    this.selected = null;
    this.render();
  }

  private graphState(open: OpenCbom): GraphState {
    let state = this.graphStates.get(open.key);
    if (!state) {
      state = newGraphState();
      this.graphStates.set(open.key, state);
    }
    return state;
  }

  private context(mounts: (() => void)[]): ViewContext {
    return {
      doc: this.doc,
      open: this.docs[this.active],
      select: (assetId, sequence) => this.openDetail(assetId, sequence),
      onSelect: (listener) => void this.selectListeners.push(listener),
      showAssets: (filters) => {
        this.modal.close();
        this.filters = { ...NO_FILTERS, ...filters };
        this.page = 1;
        this.view = 'assets';
        this.render();
      },
      copy: (text, what) => this.copy(text, what),
      setProfile: (profile, cnsaCategory) => this.setProfile(profile, cnsaCategory),
      rerender: () => this.render(),
      afterMount: (callback) => mounts.push(callback),
    };
  }

  /** Show an asset in the detail dialog, over whichever view is open. */
  openDetail(assetId: string, sequence?: string[]): void {
    if (sequence) this.sequence = sequence;
    this.modal.show(assetId, sequence ?? (this.sequence?.includes(assetId) ? this.sequence : undefined));
  }

  render(): void {
    destroyCharts();
    destroyGraph();
    this.selectListeners = [];
    this.renderNav();
    this.renderTabs();
    clear(this.main);
    if (this.docs.length) this.main.appendChild(this.tabStrip);
    this.main.classList.toggle('has-tabs', this.docs.length > 0);
    this.sidebar.classList.remove('mobile-open');
    const frame = el(this.doc, 'div', { class: 'max-w-[1600px] mx-auto px-4 sm:px-6 lg:px-8 py-8 fade-in view', role: 'region', 'aria-label': this.docs.length ? this.viewLabel() : 'Open a CBOM' });
    this.main.appendChild(frame);
    if (!this.docs.length) {
      this.modal.close();
      frame.appendChild(this.emptyState());
      return;
    }
    const mounts: (() => void)[] = [];
    const context = this.context(mounts);
    if (this.view === 'overview') frame.appendChild(renderOverview(context));
    else if (this.view === 'assets') frame.appendChild(this.renderAssets(context));
    else if (this.view === 'graph') frame.appendChild(renderGraphView(context, this.graphState(context.open)));
    else frame.appendChild(renderCompare(context, this.docs, this.pair, (pair) => {
      this.pair = pair;
      this.render();
    }));
    for (const mount of mounts) mount();
    const open = this.docs[this.active];
    if (this.selected && open.cbom.byId.has(this.selected)) this.openDetail(this.selected);
    else if (this.modal.isOpen) this.modal.close();
    else this.selected = null;
  }

  private viewLabel(): string {
    return VIEWS.find(([view]) => view === this.view)?.[1] ?? '';
  }

  private renderAssets(context: ViewContext): HTMLElement {
    // The view reads and writes the app's own filters, sort and selection.
    const app = this;
    const state: AssetsState = {
      get filters() { return app.filters; },
      set filters(value) { app.filters = value; },
      get sort() { return app.sort; },
      set sort(value) { app.sort = value; },
      get page() { return app.page; },
      set page(value) { app.page = value; },
      get perPage() { return app.perPage; },
      set perPage(value) { app.perPage = value; },
    };
    return renderAssets(context, state, () => this.render());
  }

  private renderNav(): void {
    clear(this.viewNav);
    for (const [view, label, iconName] of VIEWS) {
      if (view === 'compare' && this.docs.length < 2) continue;
      const current = this.docs.length > 0 && this.view === view;
      const button = el(this.doc, 'button', {
        type: 'button',
        class: current ? 'nav-link view-tab active' : 'nav-link view-tab',
        'aria-current': current ? 'page' : null,
        disabled: this.docs.length === 0,
        title: label,
      }, icon(this.doc, iconName, 'nav-icon'), el(this.doc, 'span', { class: 'nav-text' }, label));
      button.addEventListener('click', () => {
        this.view = view;
        this.render();
      });
      this.viewNav.appendChild(el(this.doc, 'div', { class: 'nav-item', role: 'listitem' }, button));
    }
  }

  /** Document tabs above the content: name, close button, and "+" to open another. */
  private renderTabs(): void {
    clear(this.tabs);
    this.docs.forEach((open, index) => {
      const current = index === this.active;
      const select = el(this.doc, 'button', {
        type: 'button',
        role: 'tab',
        class: current ? 'doc-tab active' : 'doc-tab',
        'aria-selected': String(current),
        tabindex: current ? 0 : -1,
        title: open.title,
      }, icon(this.doc, 'document', 'h-4 w-4 shrink-0'), el(this.doc, 'span', { class: 'doc-name' }, open.title));
      select.addEventListener('click', () => this.activate(index));
      const close = el(this.doc, 'button', { type: 'button', class: 'doc-close close', 'aria-label': `Close ${open.title}`, title: `Close ${open.title}` }, icon(this.doc, 'x', 'h-3.5 w-3.5'));
      close.addEventListener('click', () => this.close(index));
      this.tabs.appendChild(el(this.doc, 'div', { class: current ? 'doc-item active' : 'doc-item', role: 'presentation' }, select, close));
    });
    // Keep the active tab in view when the strip overflows.
    const active = this.tabs.querySelector('.doc-item.active') as HTMLElement | null;
    active?.scrollIntoView?.({ block: 'nearest', inline: 'nearest' });
  }

  private activate(index: number): void {
    this.active = index;
    this.selected = null;
    this.filters = { ...NO_FILTERS };
    this.page = 1;
    if (this.view === 'compare') this.view = 'overview';
    this.render();
    (this.tabs.querySelectorAll('.doc-tab')[index] as HTMLElement | undefined)?.focus?.();
  }

  /** Arrow keys, Home and End move between tabs (WAI-ARIA tabs); Delete closes one. */
  private tabKeys(event: KeyboardEvent): void {
    const tabs = [...this.tabs.querySelectorAll('.doc-tab')];
    const index = tabs.indexOf(event.target as Element);
    if (index < 0) return;
    const keys: Record<string, number> = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: tabs.length - 1 };
    if (event.key in keys) {
      this.activate((keys[event.key] + tabs.length) % tabs.length);
      event.preventDefault();
    } else if (event.key === 'Delete') {
      this.close(index);
      event.preventDefault();
    }
  }

  private emptyState(): HTMLElement {
    const doc = this.doc;
    const choose = el(doc, 'button', { type: 'button', class: 'btn btn-primary gap-1.5' }, icon(doc, 'upload', 'h-4 w-4'), 'Choose CBOM files');
    choose.addEventListener('click', () => this.fileInput.click());
    const paste = el(doc, 'button', { type: 'button', class: 'btn btn-ghost gap-1.5' }, icon(doc, 'clipboard', 'h-4 w-4'), 'Paste JSON');
    paste.addEventListener('click', () => this.showPaste());
    return el(doc, 'section', { class: 'empty' },
      pageHeader(doc, el(doc, 'h1', { class: 'text-3xl font-bold' }, 'Open a CycloneDX CBOM'), 'Inventory, quantum-safety verdicts, dependency graph and comparison of CycloneDX 1.4–1.7 BOMs, from any tool.'),
      el(doc, 'div', { class: 'glass-card drop-zone' },
        emptyState(doc, 'upload', 'Drop CBOM files here', 'Drop one or more CycloneDX JSON files anywhere on this page, choose them, or paste JSON. Several files open side by side, and two can be compared.', choose, paste)),
      el(doc, 'p', { class: 'text-xs text-muted mt-4 flex items-center gap-1.5' }, icon(doc, 'shield', 'h-4 w-4'), 'Nothing leaves this browser: the viewer makes no network requests.'));
  }
}
