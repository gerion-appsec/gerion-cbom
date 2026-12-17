// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// CSS colour parsing and WCAG 2.1 contrast for the brand tests.

export type Rgba = [number, number, number, number];

function oklchToRgb(lightness: number, chroma: number, hue: number): [number, number, number] {
  const radians = (hue * Math.PI) / 180;
  const [l, a, b] = [lightness, chroma * Math.cos(radians), chroma * Math.sin(radians)];
  const l_ = (l + 0.3963377774 * a + 0.2158037573 * b) ** 3;
  const m_ = (l - 0.1055613458 * a - 0.0638541728 * b) ** 3;
  const s_ = (l - 0.0894841775 * a - 1.291485548 * b) ** 3;
  const linear = [
    4.0767416621 * l_ - 3.3077115913 * m_ + 0.2309699292 * s_,
    -1.2684380046 * l_ + 2.6097574011 * m_ - 0.3413193965 * s_,
    -0.0041960863 * l_ - 0.7034186147 * m_ + 1.707614701 * s_,
  ];
  const encode = (value: number) => {
    const clamped = Math.min(Math.max(value, 0), 1);
    return 255 * (clamped <= 0.0031308 ? 12.92 * clamped : 1.055 * clamped ** (1 / 2.4) - 0.055);
  };
  return [encode(linear[0]), encode(linear[1]), encode(linear[2])];
}

export function parseColor(value: string): Rgba {
  const text = value.trim().toLowerCase();
  let match = /^#([0-9a-f]{3,8})$/.exec(text);
  if (match) {
    let hex = match[1];
    if (hex.length <= 4) hex = [...hex].map((digit) => digit + digit).join('');
    const channels = hex.match(/../g)!.map((pair) => Number.parseInt(pair, 16));
    return [channels[0], channels[1], channels[2], channels.length === 4 ? channels[3] / 255 : 1];
  }
  match = /^rgba?\(([^)]+)\)$/.exec(text);
  if (match) {
    const parts = match[1].split(/[\s,/]+/).filter(Boolean).map(Number);
    return [parts[0], parts[1], parts[2], parts[3] ?? 1];
  }
  match = /^oklch\(([\d.]+)%?\s+([\d.]+)\s+([\d.]+)\)$/.exec(text);
  if (match) {
    const lightness = Number(match[1]) / (text.includes('%') ? 100 : 1);
    return [...oklchToRgb(lightness, Number(match[2]), Number(match[3])), 1];
  }
  throw new Error(`Unsupported colour ${value}`);
}

/** Composite a colour over an opaque background. */
export function over(color: Rgba, background: Rgba): Rgba {
  const alpha = color[3];
  return [0, 1, 2].map((i) => color[i] * alpha + background[i] * (1 - alpha)).concat(1) as Rgba;
}

function luminance([r, g, b]: Rgba): number {
  const channel = (value: number) => {
    const c = value / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
}

export function contrast(foreground: Rgba, background: Rgba): number {
  const [a, b] = [luminance(foreground), luminance(background)].sort((x, y) => y - x);
  return (a + 0.05) / (b + 0.05);
}

export function sameColor(a: Rgba, b: Rgba): boolean {
  return a.every((channel, index) => Math.abs(channel - b[index]) <= (index === 3 ? 0.01 : 1));
}
