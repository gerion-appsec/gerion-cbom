// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const VIEWER = join(dirname(fileURLToPath(import.meta.url)), '..');
export const REPOSITORY = join(VIEWER, '..');
export const POLICY_WASM = join(REPOSITORY, 'python', 'gerion_cbom', 'policy.wasm');
export const DIST_HTML = join(VIEWER, 'dist', 'gerion-cbom-viewer.html');
export const PACKAGE_HTML = join(REPOSITORY, 'python', 'gerion_cbom', 'gerion-cbom-viewer.html');
export const ENTRYPOINTS = ['policies/quantum_safe/verdicts', 'policies/quantum_safe/deny'];
export const SIZE_BUDGET = 1536 * 1024;
