// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// The dialog that shows an asset's detail: previous/next walk the list the user
// came from, Escape and the backdrop close it, and focus returns to the
// element that opened it. A native <dialog> with showModal() keeps the focus
// inside while it is open.
import { append, clear, el } from '../dom.ts';
import type { DetailParts } from './detail.ts';
import { icon } from './icons.ts';

export class DetailModal {
  readonly dialog: HTMLDialogElement;
  private readonly doc: Document;
  private readonly box: HTMLElement;
  private readonly badges: HTMLElement;
  private readonly title: HTMLElement;
  private readonly body: HTMLElement;
  private readonly prev: HTMLButtonElement;
  private readonly next: HTMLButtonElement;
  private readonly position: HTMLElement;
  private returnFocus: Element | null = null;
  private sequence: string[] = [];
  private current: string | null = null;
  private readonly render: (assetId: string) => DetailParts | null;
  private readonly onChange: (assetId: string | null) => void;

  /** `render` builds the parts for an id; `onChange` hears the new id, or null on close. */
  constructor(doc: Document, render: (assetId: string) => DetailParts | null, onChange: (assetId: string | null) => void) {
    this.doc = doc;
    this.render = render;
    this.onChange = onChange;
    this.badges = el(doc, 'div', {});
    this.title = el(doc, 'h2', { id: 'detail-title', class: 'section-title text-lg wrap-anywhere', tabindex: -1 });
    this.body = el(doc, 'div', { class: 'flex-grow overflow-y-auto' });
    this.prev = this.navButton('arrow-left', 'Previous asset', -1);
    this.next = this.navButton('arrow-right', 'Next asset', 1);
    this.position = el(doc, 'span', { class: 'text-xs text-muted figure px-1' });
    const close = el(doc, 'button', { type: 'button', class: 'btn btn-ghost btn-sm btn-square detail-close', 'aria-label': 'Close' }, icon(doc, 'x', 'h-4 w-4'));
    close.addEventListener('click', () => this.close());
    this.box = el(doc, 'div', { class: 'modal-box detail w-[96vw] max-w-6xl max-h-[92vh] p-0 rounded-2xl flex flex-col overflow-hidden' },
      el(doc, 'header', { class: 'border-b border-base-200 px-6 py-4 flex items-start justify-between gap-4 shrink-0' },
        el(doc, 'div', { class: 'min-w-0' }, this.badges, this.title),
        el(doc, 'div', { class: 'flex items-center gap-1 shrink-0' }, this.prev, this.position, this.next,
          el(doc, 'span', { class: 'mx-1 h-5 w-px bg-base-300', 'aria-hidden': 'true' }), close)),
      this.body);
    const backdrop = el(doc, 'div', { class: 'modal-backdrop' });
    backdrop.addEventListener('click', () => this.close());
    this.dialog = el(doc, 'dialog', { class: 'modal detail-modal', 'aria-labelledby': 'detail-title' }, this.box, backdrop);
    // Escape: the browser fires `cancel` and closes the dialog; tidy up on `close`.
    this.dialog.addEventListener('close', () => this.closed());
    this.dialog.addEventListener('keydown', (event) => {
      const target = event.target as Element | null;
      if (target?.closest('input, select, textarea, summary, pre')) return;
      if (event.key === 'ArrowLeft' || event.key === 'ArrowRight') {
        this.step(event.key === 'ArrowLeft' ? -1 : 1);
        event.preventDefault();
      } else if (event.key === 'Escape' && typeof this.dialog.showModal !== 'function') {
        this.close();
      }
    });
  }

  get isOpen(): boolean {
    return this.dialog.hasAttribute('open');
  }

  get assetId(): string | null {
    return this.current;
  }

  /** Show an asset. Without a sequence the previous one is kept when it contains the asset. */
  show(assetId: string, sequence?: string[]): void {
    if (sequence) this.sequence = sequence;
    if (!this.sequence.includes(assetId)) this.sequence = [assetId];
    const parts = this.render(assetId);
    if (!parts) return;
    this.current = assetId;
    clear(this.badges);
    this.badges.appendChild(parts.badges);
    this.title.textContent = parts.title;
    clear(this.body);
    append(this.body, parts.body);
    this.body.scrollTop = 0;
    const index = this.sequence.indexOf(assetId);
    this.prev.disabled = index <= 0;
    this.next.disabled = index < 0 || index >= this.sequence.length - 1;
    this.position.textContent = this.sequence.length > 1 ? `${index + 1} / ${this.sequence.length}` : '';
    if (!this.isOpen) {
      const active = this.doc.activeElement;
      this.returnFocus = active && !this.dialog.contains(active) ? active : null;
      if (typeof this.dialog.showModal === 'function') this.dialog.showModal();
      else this.dialog.setAttribute('open', '');
      this.dialog.classList.add('modal-open');
    }
    this.title.focus?.();
    this.onChange(assetId);
  }

  close(): void {
    if (!this.isOpen) return;
    if (typeof this.dialog.close === 'function') this.dialog.close();
    else {
      this.dialog.removeAttribute('open');
      this.closed();
    }
  }

  private closed(): void {
    this.dialog.classList.remove('modal-open');
    this.current = null;
    const target = this.returnFocus as HTMLElement | null;
    this.returnFocus = null;
    this.onChange(null);
    if (target?.isConnected) target.focus?.();
  }

  private step(direction: number): void {
    const index = this.current ? this.sequence.indexOf(this.current) : -1;
    const target = this.sequence[index + direction];
    if (index >= 0 && target) this.show(target);
  }

  private navButton(name: 'arrow-left' | 'arrow-right', label: string, direction: number): HTMLButtonElement {
    const button = el(this.doc, 'button', { type: 'button', class: 'btn btn-ghost btn-sm btn-square', title: label, 'aria-label': label }, icon(this.doc, name, 'h-4 w-4'));
    button.addEventListener('click', () => this.step(direction));
    return button;
  }
}
