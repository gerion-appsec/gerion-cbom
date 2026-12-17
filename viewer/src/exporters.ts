// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Copy the filtered asset table as Markdown or CSV. Values are escaped for each
// format; CSV cells that a spreadsheet would read as a formula are prefixed.

export interface AssetRow {
  name: string;
  type: string;
  primitive: string;
  library: string;
  verdict: string;
  occurrences: number;
}

const COLUMNS: [keyof AssetRow, string][] = [
  ['name', 'Name'],
  ['type', 'Type'],
  ['primitive', 'Primitive'],
  ['library', 'Library'],
  ['verdict', 'Verdict'],
  ['occurrences', 'Occurrences'],
];

export function markdownCell(value: string | number): string {
  return String(value)
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/[\r\n]+/g, ' ')
    .replace(/[<>]/g, (character) => (character === '<' ? '&lt;' : '&gt;'));
}

export function toMarkdown(rows: AssetRow[]): string {
  const header = `| ${COLUMNS.map(([, title]) => title).join(' | ')} |`;
  const rule = `| ${COLUMNS.map(([key]) => (key === 'occurrences' ? '---:' : '---')).join(' | ')} |`;
  const body = rows.map((row) => `| ${COLUMNS.map(([key]) => markdownCell(row[key])).join(' | ')} |`);
  return [header, rule, ...body].join('\n');
}

function csvCell(value: string | number): string {
  let cell = String(value);
  if (typeof value === 'string' && /^[=+\-@\t\r]/.test(cell)) cell = `'${cell}`;
  return /[",\r\n]/.test(cell) ? `"${cell.replace(/"/g, '""')}"` : cell;
}

export function toCsv(rows: AssetRow[]): string {
  const lines = [COLUMNS.map(([, title]) => title).join(',')];
  for (const row of rows) lines.push(COLUMNS.map(([key]) => csvCell(row[key])).join(','));
  return `${lines.join('\r\n')}\r\n`;
}
