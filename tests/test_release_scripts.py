# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The scripts that the release workflow runs."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))

from pypi_readme import REPOSITORY, absolute_links
from release_notes import release_notes

CHANGELOG = """# Changelog

## [Unreleased]

## [1.2.0] - 2030-01-02

### Fixed

- One thing.

## [1.1.0] - 2029-01-02

- Older.
"""


def test_notes_are_the_section_of_the_version() -> None:
    assert release_notes("v1.2.0", "1.2.0", CHANGELOG) == "### Fixed\n\n- One thing."
    assert release_notes("v1.1.0", "1.1.0", CHANGELOG) == "- Older."


@pytest.mark.parametrize(
    ("tag", "version", "message"),
    [("v1.2.1", "1.2.0", "does not match"), ("v1.3.0", "1.3.0", "no dated section")],
)
def test_mismatches_are_refused(tag: str, version: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        release_notes(tag, version, CHANGELOG)


def test_only_relative_links_become_absolute() -> None:
    text = "[a](docs/a.md#b) [c](https://example.org) [d](#d)"
    assert absolute_links(text, "v1") == (
        f"[a]({REPOSITORY}/blob/v1/docs/a.md#b) [c](https://example.org) [d](#d)"
    )
