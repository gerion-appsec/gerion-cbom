// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// The viewer bundles @open-policy-agent/opa-wasm with this module in place of
// `yaml`, which the SDK needs only for the yaml.* builtins. The policy uses no
// host builtins (the build fails otherwise), so this code never runs.
function unavailable(): never {
  throw new Error('yaml builtins are not available in the gerion-cbom viewer');
}

export const parse = unavailable;
export const stringify = unavailable;
export default { parse, stringify };
