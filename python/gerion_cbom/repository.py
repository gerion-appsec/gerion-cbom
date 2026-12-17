# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Shallow checkouts of remote repositories for ``gerion-cbom scan URL``.

The checkout is only read by the scanner. Git runs with hooks disabled, symlinks
checked out as plain files and Git LFS smudging skipped, so nothing from the
repository is executed. The temporary directory is removed on success and on error.
"""

import os
import re
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit, urlunsplit

SCHEMES = ("https", "ssh", "file")
URL_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
REF_PATTERN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._/+-]*$")
GIT_CONFIG = (
    "-c",
    f"core.hooksPath={os.devnull}",
    "-c",
    "core.symlinks=false",
    "-c",
    "advice.detachedHead=false",
)


class RepositoryError(RuntimeError):
    """The repository URL is invalid or could not be checked out."""


@dataclass(frozen=True)
class RepositoryUrl:
    """A parsed repository URL.

    Attributes:
        clone_url: The URL passed to ``git``; user information and query are kept.
        ref: The branch, tag or commit after ``@``, or ``None`` for the default branch.
        name: The repository name, without ``.git``.
        public_url: The URL without credentials, query or fragment, safe to record.
    """

    clone_url: str
    ref: str | None
    name: str
    public_url: str


@dataclass(frozen=True)
class Checkout:
    """A shallow checkout.

    Attributes:
        path: The checkout directory, removed when the context manager exits.
        commit: The full hash of the checked-out commit.
    """

    path: Path
    commit: str


def is_repository_url(target: str) -> bool:
    """Tell whether ``target`` looks like a URL (``scheme://``) rather than a local path."""
    return URL_PATTERN.match(target) is not None


def parse_repository_url(target: str) -> RepositoryUrl:
    """Split ``scheme://host/org/repo[@ref]`` into a clone URL, ref and name.

    Args:
        target: The URL given on the command line.

    Returns:
        The parsed URL.

    Raises:
        RepositoryError: If the scheme is not supported, the ref is invalid or no
            repository name can be derived.
    """
    parts = urlsplit(target)
    if parts.scheme not in SCHEMES:
        raise RepositoryError(
            f"Unsupported repository URL scheme '{parts.scheme}': use https://, ssh:// or file://."
        )
    path, ref = parts.path, ""
    if "@" in path:
        path, _, ref = path.rpartition("@")
        if not REF_PATTERN.match(ref):
            raise RepositoryError(f"Invalid Git ref '{ref}' in repository URL.")
    name = path.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
    if not name or name in (".", ".."):
        raise RepositoryError(f"Cannot determine the repository name from '{target}'.")
    host = parts.hostname or ""
    if parts.port is not None:
        host = f"{host}:{parts.port}"
    return RepositoryUrl(
        clone_url=urlunsplit((parts.scheme, parts.netloc, path, parts.query, "")),
        ref=ref or None,
        name=name,
        public_url=urlunsplit((parts.scheme, host, path, "", "")),
    )


def run_git(args: list[str], cwd: Path) -> str:
    """Run ``git`` with hooks and symlinks disabled and return its standard output.

    Args:
        args: The git arguments after the fixed ``-c`` options.
        cwd: The working directory.

    Returns:
        The standard output of the command.

    Raises:
        RepositoryError: If git is not installed or the command fails.
    """
    environment = {**os.environ, "GIT_LFS_SKIP_SMUDGE": "1"}
    try:
        # The executable is the fixed name `git` looked up on PATH, as the error message for
        # a missing git says, and `args` are built by this module from the validated URL and ref.
        completed = subprocess.run(  # noqa: S603
            ["git", *GIT_CONFIG, *args],  # noqa: S607
            cwd=cwd,
            env=environment,
            capture_output=True,
            text=True,
            check=True,
        )
    except FileNotFoundError as exc:
        raise RepositoryError("Scanning a repository URL needs git on PATH.") from exc
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr.strip().splitlines()
        raise RepositoryError(
            f"git {args[0]} failed: {detail[-1] if detail else exc.returncode}"
        ) from exc
    return completed.stdout


@contextmanager
def shallow_checkout(repository: RepositoryUrl) -> Iterator[Checkout]:
    """Fetch one commit into a temporary directory named after the repository.

    Args:
        repository: The parsed repository URL.

    Yields:
        The checkout, valid until the context manager exits.

    Raises:
        RepositoryError: If git is missing or any git command fails.
    """
    with TemporaryDirectory(prefix="gerion-cbom-") as temp:
        path = Path(temp) / repository.name
        path.mkdir()
        run_git(["init", "--quiet"], path)
        run_git(["remote", "add", "origin", repository.clone_url], path)
        run_git(
            ["fetch", "--quiet", "--depth", "1", "--no-tags", "origin", repository.ref or "HEAD"],
            path,
        )
        run_git(["checkout", "--quiet", "--detach", "FETCH_HEAD"], path)
        commit = run_git(["rev-parse", "HEAD"], path).strip()
        yield Checkout(path=path, commit=commit)
