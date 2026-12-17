# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Make the relative links of README.md absolute, because PyPI does not resolve them.

The release workflow runs it before building. Usage: python scripts/pypi_readme.py REF
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "https://github.com/gerion-appsec/gerion-cbom"


def absolute_links(text: str, ref: str) -> str:
    """Point every relative link to the file in the repository at ``ref``."""
    return re.sub(r"\]\((?!https?://|#)([^)\s]+)\)", rf"]({REPOSITORY}/blob/{ref}/\1)", text)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    readme = ROOT / "README.md"
    readme.write_text(absolute_links(readme.read_text(encoding="utf-8"), sys.argv[1]), "utf-8")
