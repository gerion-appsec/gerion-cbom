// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Small readers over an asset's CycloneDX properties, shared by the migration
// plan and the detail dialog. Nothing here touches the DOM.
import type { Asset, Json } from './cbom.ts';
import { isObject } from './cbom.ts';

/** Colour role of a policy verdict (policy.ts verdictRole). */
export type Role = 'vulnerable' | 'weak' | 'unknown' | 'safe' | 'neutral';

function algorithmProperties(asset: Asset): Record<string, Json> {
  const crypto = isObject(asset.raw.cryptoProperties) ? asset.raw.cryptoProperties : {};
  return isObject(crypto.algorithmProperties) ? crypto.algorithmProperties : {};
}

function level(asset: Asset, key: 'classicalSecurityLevel' | 'nistQuantumSecurityLevel'): number | null {
  const value = algorithmProperties(asset)[key];
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : null;
}

/** `classicalSecurityLevel` in bits, or null when absent or not a number. */
export function classicalLevel(asset: Asset): number | null {
  return level(asset, 'classicalSecurityLevel');
}

/** `nistQuantumSecurityLevel` (0–6), or null when absent or not a number. */
export function quantumLevel(asset: Asset): number | null {
  return level(asset, 'nistQuantumSecurityLevel');
}
