// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Source links for occurrences. Built only from an https VCS URL, a hexadecimal
// commit and a relative path, so a CBOM cannot inject another scheme or host.
import type { Vcs } from './cbom.ts';

const COMMIT = /^[0-9a-f]{7,64}$/i;

/** `https://host/org/repo` from the VCS reference, or null if it is not https. */
export function repositoryBase(vcs: Vcs | null): string | null {
  if (!vcs) return null;
  let url: URL;
  try {
    url = new URL(vcs.url);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' || url.username || url.password || !url.hostname) return null;
  const path = url.pathname.replace(/\/+$/, '').replace(/\.git$/, '');
  return path.split('/').filter(Boolean).length >= 2 ? `https://${url.host}${path}` : null;
}

function isRelativePath(location: string): boolean {
  return (
    location !== '' &&
    !location.startsWith('/') &&
    !/^[a-z][a-z0-9+.-]*:/i.test(location) &&
    !location.split(/[\\/]/).some((segment) => segment === '..')
  );
}

export function sourceLink(vcs: Vcs | null, location: string, line: number | null): string | null {
  const base = repositoryBase(vcs);
  if (!base || !vcs?.commit || !COMMIT.test(vcs.commit) || !isRelativePath(location)) return null;
  const path = location.split('/').map(encodeURIComponent).join('/');
  return `${base}/blob/${vcs.commit}/${path}${line ? `#L${line}` : ''}`;
}
