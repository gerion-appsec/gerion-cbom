# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

import json

import gerion_cbom
import pytest


@pytest.fixture
def temp_scan_root(tmp_path):
    """
    Creates a temporary directory structure:
    /scan_root
    ├── .gitignore (ignores 'ignored_secret.py')
    ├── main.py (Should be found)
    ├── ignored_secret.py (Should be IGNORED)
    └── src/
        └── legacy/
            └── old.java (Should be found - Recursive)
    """
    root = tmp_path / "scan_root"
    root.mkdir()

    # 1. .ignore (files ignored by rg/ignore-crate, works without .git repo)
    (root / ".ignore").write_text("ignored_secret.py\n")

    # 2. main.py (Target)
    (root / "main.py").write_text("""
import hashlib
hashlib.sha256()
""")

    # 3. ignored_secret.py (Ignored Target)
    (root / "ignored_secret.py").write_text("""
import hashlib
hashlib.md5()
""")

    # 4. Deeply nested java file
    legacy_dir = root / "src" / "legacy"
    legacy_dir.mkdir(parents=True)
    (legacy_dir / "old.java").write_text("""
class Old {
    void init() {
        Cipher.getInstance("DES");
    }
}
""")

    return root


def test_recursive_scan_with_ignore(temp_scan_root):
    """
    Verifies that:
    1. Scan is recursive (finds src/legacy/old.java)
    2. .gitignore is respected (DOES NOT find ignored_secret.py)
    3. Normal files are found (main.py)
    """
    print(f"Scanning {temp_scan_root}")
    json_result = gerion_cbom.scan_directory(str(temp_scan_root))
    bom = json.loads(json_result)

    components = bom.get("components", [])
    component_names = [c["name"] for c in components]

    print("Found components:", component_names)

    # 1. Verify Recursion
    # Logic changed: Aggregation means "DES" is the component name.
    # We must check if any component named "DES" has evidence pointing to "old.java".

    found_deep_java = False
    for c in components:
        if "DES" in c["name"]:
            # check evidence
            evidence = c.get("evidence", {}).get("occurrences", [])
            for occ in evidence:
                if "old.java" in occ["location"]:
                    found_deep_java = True
                    break

    assert found_deep_java, "Failed to find deep java file (Recursion broken)"

    # 2. Verify Normal File
    found_main_py = False
    for c in components:
        if "SHA-256" in c["name"]:
            evidence = c.get("evidence", {}).get("occurrences", [])
            for occ in evidence:
                if "main.py" in occ["location"]:
                    found_main_py = True
                    break

    assert found_main_py, "Failed to find main.py"

    # 3. Verify .gitignore check
    # We expect MD5 to be ABSENT because it's only in ignored_secret.py
    for name in component_names:
        if "MD5" in name:
            assert "ignored_secret.py" not in name, f"Found ignored file! {name}"

    # Double check that no component references ignored_secret.py
    assert not any("ignored_secret.py" in name for name in component_names), (
        "Strict check: ignored_secret.py should not be in any component name"
    )


def test_gitignore_without_git_and_hidden_venv(tmp_path):
    """
    Verifies that in a directory with no .git folder:
    1. .gitignore rules are respected (skips ignored_secret.py)
    2. hidden subdirectories like .venv are skipped
    3. normal files (main.py and src/legacy/old.java) are still scanned
    """
    root = tmp_path / "unpacked_archive"
    root.mkdir()

    (root / ".gitignore").write_text("ignored_secret.py\n")
    (root / "main.py").write_text("import hashlib\nhashlib.sha256()\n")
    (root / "ignored_secret.py").write_text("import hashlib\nhashlib.md5()\n")

    venv_lib = root / ".venv" / "lib"
    venv_lib.mkdir(parents=True)
    (venv_lib / "site.py").write_text("import hashlib\nhashlib.sha1()\n")

    legacy_dir = root / "src" / "legacy"
    legacy_dir.mkdir(parents=True)
    (legacy_dir / "old.java").write_text(
        'class Old { void init() { Cipher.getInstance("DES"); } }\n'
    )

    bom = json.loads(gerion_cbom.scan_directory(str(root)))
    components = bom.get("components", [])
    locations = {
        occ["location"] for c in components for occ in c.get("evidence", {}).get("occurrences", [])
    }

    assert any(loc.endswith("main.py") for loc in locations)
    assert any(loc.endswith("old.java") for loc in locations)
    assert not any("ignored_secret.py" in loc for loc in locations)
    assert not any(".venv" in loc for loc in locations)

    algo_names = {
        c["name"]
        for c in components
        if c.get("cryptoProperties", {}).get("assetType") == "algorithm"
    }
    assert "SHA-256" in algo_names
    assert "DES" in algo_names
    assert "MD5" not in algo_names
    assert "SHA-1" not in algo_names
