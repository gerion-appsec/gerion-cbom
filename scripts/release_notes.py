# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check that a tag matches the version and print its changelog section.

Usage: python scripts/release_notes.py v1.2.3
"""

import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def release_notes(tag: str, version: str, changelog: str) -> str:
    """The changelog section of ``version``; ``ValueError`` if anything does not match."""
    if tag != f"v{version}":
        raise ValueError(f"tag {tag} does not match version {version} in Cargo.toml")
    heading = re.escape(f"## [{version}]")
    section = re.search(
        rf"^{heading} - \d{{4}}-\d{{2}}-\d{{2}}\n(.*?)(?=^## \[|\Z)",
        changelog,
        re.MULTILINE | re.DOTALL,
    )
    if section is None or not section[1].strip():
        raise ValueError(f"CHANGELOG.md has no dated section for {version}")
    return section[1].strip()


def main() -> int:
    """Print the notes, or the error and exit 1."""
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    cargo = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    version = cargo["workspace"]["package"]["version"]
    viewer = json.loads((ROOT / "viewer" / "package.json").read_text(encoding="utf-8"))
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    try:
        if viewer["version"] != version:
            raise ValueError(f"viewer/package.json has {viewer['version']}, not {version}")
        print(release_notes(sys.argv[1], version, changelog))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
