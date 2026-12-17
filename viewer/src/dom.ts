// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Element builder. Every string becomes a text node and attributes are set
// with setAttribute, so values from a CBOM are never parsed as markup. Event
// handler attributes and `href` are refused here: links go through `link()`.

export type Child = Node | string | number | null | undefined | false;
export type Attributes = Record<string, string | number | boolean | null | undefined>;

export function el<K extends keyof HTMLElementTagNameMap>(
  doc: Document,
  tag: K,
  attributes: Attributes = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const element = doc.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) {
    if (/^on/i.test(name) || name === 'href' || name === 'src' || name === 'style') {
      throw new Error(`el() does not set ${name}`);
    }
    if (value === null || value === undefined || value === false) continue;
    element.setAttribute(name, value === true ? '' : String(value));
  }
  append(element, ...children);
  return element;
}

export function append(parent: Node, ...children: Child[]): void {
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    parent.appendChild(typeof child === 'object' ? child : parent.ownerDocument!.createTextNode(String(child)));
  }
}

export function clear(element: Element): void {
  while (element.firstChild) element.removeChild(element.firstChild);
}

/**
 * Set CSS custom properties through the CSSOM, which the Content Security
 * Policy allows (style attributes are refused). Values come from the viewer's
 * own constants, never from a CBOM.
 */
export function cssVars<T extends Element>(element: T, values: Record<string, string>): T {
  const style = (element as unknown as ElementCSSInlineStyle).style;
  for (const [name, value] of Object.entries(values)) style?.setProperty(name, value);
  return element;
}

/** An external link; the caller has validated the URL (see links.ts). */
export function link(doc: Document, url: string, ...children: Child[]): HTMLAnchorElement {
  const anchor = el(doc, 'a', { target: '_blank', rel: 'noopener noreferrer' }, ...children);
  anchor.href = url;
  return anchor;
}

/** An image from a data URI built into the viewer. */
export function image(doc: Document, dataUri: string, attributes: Attributes = {}): HTMLImageElement {
  if (!dataUri.startsWith('data:image/')) throw new Error('image() accepts only embedded data URIs');
  const img = el(doc, 'img', attributes);
  img.src = dataUri;
  return img;
}
