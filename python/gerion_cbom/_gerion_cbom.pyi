"""Type stub of the native extension built from ``crates/binding``."""

def scan_directory(
    path: str,
    *,
    spec_version: str = "1.7",
    name: str | None = None,
    emit_unresolved: bool = True,
    scan_material: bool = True,
) -> str:
    """Scan a file or directory and return a CycloneDX JSON document."""

def scan_checkout(
    path: str,
    *,
    vcs_url: str,
    commit: str,
    spec_version: str = "1.7",
    name: str | None = None,
    emit_unresolved: bool = True,
    scan_material: bool = True,
) -> str:
    """Scan a repository checkout and record its repository URL and commit."""

def scan_code_str(code: str, lang: str) -> str:
    """Scan source text with a registered language scanner and return findings as JSON."""
