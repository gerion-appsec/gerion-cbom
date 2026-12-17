# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Command line of ``gerion-cbom``: ``scan``, ``check`` and ``view``.

``scan`` writes a CycloneDX cryptographic bill of materials for a path or repository URL,
``check`` evaluates the bundled quantum-safety policy against a CBOM, and ``view`` serves
the single-file viewer from 127.0.0.1.
"""

import json
import time
import webbrowser
from enum import StrEnum
from importlib.metadata import version
from pathlib import Path
from shutil import copymode
from tempfile import TemporaryDirectory
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text
from typer.core import TyperGroup

from ._gerion_cbom import scan_checkout, scan_directory
from .check import CbomError, load_cbom, render_json, render_sarif, render_text
from .policy import DEFAULT_PROFILE, PolicyError, evaluate_bom
from .repository import (
    is_repository_url,
    parse_repository_url,
    shallow_checkout,
)
from .serve import ViewerServer

EXIT_DENIED = 4


class DefaultScanGroup(TyperGroup):
    """Run ``scan`` when the first argument is not a command, so ``gerion-cbom PATH`` works."""

    def parse_args(  # type: ignore[override]
        self, ctx: typer.Context, args: list[str]
    ) -> list[str]:
        """Prepend ``scan`` when the first argument is neither a command nor a group option.

        Args:
            ctx: The parsing context.
            args: The command line arguments.

        Returns:
            The arguments after the base class parsed them.
        """
        group_options = {name for param in self.get_params(ctx) for name in param.opts}
        if args and args[0] not in self.commands and args[0] not in group_options:
            args = ["scan", *args]
        return super().parse_args(ctx, args)


app = typer.Typer(
    cls=DefaultScanGroup,
    help="Scan Java, Kotlin and Python source for cryptographic assets.",
    no_args_is_help=True,
)


class SpecVersion(StrEnum):
    """CycloneDX schema versions the scanner can write."""

    V1_6 = "1.6"
    V1_7 = "1.7"


class CheckFormat(StrEnum):
    """Report formats of ``check``."""

    TEXT = "text"
    JSON = "json"
    SARIF = "sarif"


class PolicyProfile(StrEnum):
    """Policy profiles of ``check``."""

    DEFAULT = "default"
    NIST_IR_8547 = "nist-ir-8547"
    CNSA_2_0 = "cnsa-2.0"


class CnsaCategory(StrEnum):
    """NSA CNSA 2.0 system categories."""

    WEB_BROWSERS_SERVERS_AND_CLOUD_SERVICES = "web-browsers-servers-and-cloud-services"
    SOFTWARE_AND_FIRMWARE_SIGNING = "software-and-firmware-signing"
    TRADITIONAL_NETWORKING_EQUIPMENT = "traditional-networking-equipment"
    OPERATING_SYSTEMS = "operating-systems"
    NICHE_EQUIPMENT = "niche-equipment"
    CUSTOM_APPLICATIONS_AND_LEGACY_EQUIPMENT = "custom-applications-and-legacy-equipment"


def show_version(value: bool) -> None:
    """Print the installed version and exit when ``--version`` is given."""
    if value:
        typer.echo(f"gerion-cbom {version('gerion-cbom')}")
        raise typer.Exit()


VersionOption = Annotated[
    bool,
    typer.Option(
        "--version", callback=show_version, is_eager=True, help="Show the installed version."
    ),
]


@app.callback()
def main(version: VersionOption = False) -> None:
    """Scan Java, Kotlin and Python source for cryptographic assets.

    `gerion-cbom PATH` is short for `gerion-cbom scan PATH`.
    """


def print_components(console: Console, components: list[dict[str, Any]]) -> None:
    """Print the detected assets as a table, or say that there are none."""
    if not components:
        console.print("No cryptographic assets detected.")
        return

    table = Table(title="Detected Cryptographic Assets")
    table.add_column("Asset Name", style="cyan")
    table.add_column("Type", style="magenta")
    table.add_column("OID", style="green")
    for component in components:
        props = component.get("cryptoProperties", {})
        table.add_row(
            Text(component["name"]),
            props.get("assetType", component["type"]),
            props.get("oid") or "N/A",
        )
    console.print(table)
    console.print(f"Total: {len(components)} components")


def write_report(output: Path, document: str) -> None:
    """Write the report to ``output``, or to stdout for ``-``.

    A regular file is replaced atomically and keeps its permissions; a device or pipe
    is written to directly.

    Args:
        output: The destination path, or ``-`` for stdout.
        document: The report text; a newline is added when writing to a file.
    """
    if output == Path("-"):
        typer.echo(document)
        return

    destination = output.resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists() and not destination.is_file():
        # Preserve streaming to devices and named pipes.
        destination.write_text(document + "\n", encoding="utf-8")
        return

    with TemporaryDirectory(dir=destination.parent) as temp:
        staged = Path(temp) / "report"
        staged.write_text(document + "\n", encoding="utf-8")
        if destination.exists():
            copymode(destination, staged)
        staged.replace(destination)


def report_results(
    bom: dict[str, Any],
    console: Console,
    errors: Console,
    quiet: bool,
    output: Path,
    duration: float,
) -> bool:
    """Display scan coverage and return whether the report is partial.

    Args:
        bom: The scanned CycloneDX document.
        console: Where the summary and the component table go.
        errors: Where scan errors go.
        quiet: Print only the scan errors.
        output: The report destination, named in the summary.
        duration: The scan time in seconds.

    Returns:
        True when some file failed or the traversal reported errors.
    """
    properties = bom["metadata"]["properties"]
    coverage = {item["name"]: item["value"] for item in properties}
    failed = coverage["gerion:cbom:files-failed"]
    walk_errors = coverage["gerion:cbom:walk-errors"]
    partial = bool(failed != "0" or walk_errors != "0")
    if not quiet:
        status = "Partial scan" if partial else "Complete"
        destination = "stdout" if output == Path("-") else str(output)
        console.print(f"{status} in {duration:.2f}s — BOM written to {destination}")
        console.print(
            f"Files scanned: {coverage['gerion:cbom:files-scanned']}  Failed: {failed}  Traversal errors: {walk_errors}"
        )
    for item in properties:
        if item["name"] == "gerion:cbom:scan-error":
            errors.print(item["value"], style="yellow")
    if not quiet:
        print_components(console, bom["components"])
    return partial


def scan_repository(
    target: str,
    spec_version: SpecVersion,
    name: str | None,
    emit_unresolved: bool,
    scan_material: bool,
    console: Console,
    quiet: bool,
) -> str:
    """Scan a shallow checkout of a repository URL and record its URL and commit.

    Args:
        target: The repository URL, optionally ending in ``@ref``.
        spec_version: The CycloneDX version to write.
        name: The application name, or ``None`` to use the repository name.
        emit_unresolved: Report algorithms chosen at runtime.
        scan_material: Also read key, certificate and configuration files.
        console: Where progress goes.
        quiet: Print no progress.

    Returns:
        The CycloneDX JSON document.
    """
    repository = parse_repository_url(target)
    if not quiet:
        console.print(f"Cloning: {repository.public_url} ({repository.ref or 'default branch'})")
    with shallow_checkout(repository) as checkout:
        if not quiet:
            console.print(f"Scanning commit {checkout.commit}")
        return scan_checkout(
            str(checkout.path),
            vcs_url=repository.public_url,
            commit=checkout.commit,
            spec_version=spec_version.value,
            name=name,
            emit_unresolved=emit_unresolved,
            scan_material=scan_material,
        )


def scan_path(
    path: Path,
    output: Path,
    spec_version: SpecVersion,
    name: str | None,
    emit_unresolved: bool,
    scan_material: bool,
    console: Console,
    quiet: bool,
) -> str:
    """Scan a local file or directory.

    Args:
        path: The file or directory.
        output: The report destination, which must not be the scan input.
        spec_version: The CycloneDX version to write.
        name: The application name, or ``None`` to derive it.
        emit_unresolved: Report algorithms chosen at runtime.
        scan_material: Also read key, certificate and configuration files.
        console: Where progress goes.
        quiet: Print no progress.

    Returns:
        The CycloneDX JSON document.

    Raises:
        ValueError: If the path does not exist or is the report destination.
        RuntimeError: If the native scanner fails.
    """
    if not path.exists():
        raise ValueError(f"Path '{path}' does not exist.")
    if output != Path("-") and output.exists() and path.samefile(output):
        raise ValueError("The report destination is the scan input.")
    if not quiet:
        console.print(f"Scanning: {path.absolute()}")
    return scan_directory(
        str(path),
        spec_version=spec_version.value,
        name=name,
        emit_unresolved=emit_unresolved,
        scan_material=scan_material,
    )


@app.command()
def scan(
    target: Annotated[
        str,
        typer.Argument(
            metavar="PATH_OR_URL",
            help="File, directory or repository URL (https://host/org/repo[@ref], ssh:// or file://).",
        ),
    ],
    output: Annotated[
        Path,
        typer.Option(
            "--output", "-o", envvar="GERION_CBOM_OUTPUT", help="JSON file, or - for stdout."
        ),
    ] = Path("cbom.json"),
    spec_version: Annotated[
        SpecVersion,
        typer.Option(envvar="GERION_CBOM_SPEC_VERSION", help="CycloneDX schema version."),
    ] = SpecVersion.V1_7,
    name: Annotated[
        str | None,
        typer.Option("--name", help="Override the application name in metadata.component."),
    ] = None,
    no_unresolved: Annotated[
        bool,
        typer.Option(
            "--no-unresolved",
            help="Omit unresolved-<role> algorithms for crypto calls chosen at runtime.",
        ),
    ] = False,
    no_material: Annotated[
        bool,
        typer.Option(
            "--no-material",
            help=(
                "Read source code only: skip certificate, key and keystore files, "
                "TLS configuration files and library versions from manifests."
            ),
        ),
    ] = False,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="Show only errors.")] = False,
    fail_on_partial: Annotated[
        bool,
        typer.Option("--fail-on-partial", help="Exit with code 3 after writing a partial report."),
    ] = False,
    version: VersionOption = False,
) -> None:
    """Scan a path or a repository URL and write a CycloneDX cryptographic bill of materials.

    A repository URL is cloned with depth 1 into a temporary directory that is
    always removed. Its code is parsed, never built or executed.
    """
    stdout_report = output == Path("-")
    console = Console(stderr=stdout_report, markup=False, highlight=False)
    errors = Console(stderr=True, markup=False, highlight=False)
    remote = is_repository_url(target)
    start = time.perf_counter()
    try:
        if remote:
            document = scan_repository(
                target, spec_version, name, not no_unresolved, not no_material, console, quiet
            )
        else:
            document = scan_path(
                Path(target),
                output,
                spec_version,
                name,
                not no_unresolved,
                not no_material,
                console,
                quiet,
            )
        write_report(output, document)
    except (OSError, RuntimeError, ValueError) as exc:
        errors.print(f"Error: {exc}", style="red")
        raise typer.Exit(1) from exc

    partial = report_results(
        json.loads(document), console, errors, quiet, output, time.perf_counter() - start
    )
    if partial and fail_on_partial:
        raise typer.Exit(3)


@app.command()
def check(
    cbom: Annotated[Path, typer.Argument(help="CycloneDX JSON document to evaluate.")],
    output_format: Annotated[
        CheckFormat, typer.Option("--format", "-f", help="Report format.")
    ] = CheckFormat.TEXT,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write the report to a file instead of stdout."),
    ] = None,
    profile: Annotated[
        PolicyProfile | None,
        typer.Option(
            "--profile",
            "-p",
            help="Policy profile: default, nist-ir-8547, or cnsa-2.0.",
        ),
    ] = None,
    cnsa_category: Annotated[
        CnsaCategory | None,
        typer.Option(
            "--cnsa-category",
            help=(
                "NSA CNSA 2.0 system category (only with --profile cnsa-2.0; "
                "defaults to web-browsers-servers-and-cloud-services)."
            ),
        ),
    ] = None,
    fail_before: Annotated[
        int | None,
        typer.Option(
            "--fail-before",
            min=1,
            help="Deny only verdicts whose deadline is at or before this year.",
        ),
    ] = None,
) -> None:
    """Evaluate the bundled quantum-safety policy against CBOM.

    Prints one verdict per asset and a summary. The CBOM is never modified.
    Exit codes: 0 when no asset is denied, 4 when the policy denies at least one,
    1 for an unreadable or invalid CBOM.
    """
    effective_profile = profile.value if profile is not None else DEFAULT_PROFILE
    if cnsa_category is not None and effective_profile != PolicyProfile.CNSA_2_0.value:
        raise typer.BadParameter(
            "--cnsa-category requires --profile cnsa-2.0.",
            param_hint="--cnsa-category",
        )
    include_profile = profile is not None or cnsa_category is not None or fail_before is not None
    errors = Console(stderr=True, markup=False, highlight=False)
    try:
        if output is not None and output.exists() and cbom.exists() and cbom.samefile(output):
            raise ValueError("The report destination is the CBOM being checked.")
        bom = load_cbom(cbom)
        report = evaluate_bom(
            bom,
            profile=effective_profile,
            cnsa_category=cnsa_category.value if cnsa_category is not None else None,
            fail_before=fail_before,
        )
        if output_format is CheckFormat.JSON:
            document = render_json(cbom, bom, report, include_profile=include_profile)
        elif output_format is CheckFormat.SARIF:
            document = render_sarif(cbom, bom, report, include_profile=include_profile)
        else:
            document = render_text(bom, report, include_profile=include_profile)
        write_report(output or Path("-"), document)
    except (OSError, CbomError, PolicyError, ValueError) as exc:
        errors.print(f"Error: {exc}", style="red")
        raise typer.Exit(1) from exc
    if report.denied:
        raise typer.Exit(EXIT_DENIED)


@app.command()
def view(
    cboms: Annotated[
        list[Path] | None, typer.Argument(help="CBOMs to open in the viewer.", exists=True)
    ] = None,
    port: Annotated[int, typer.Option(help="Port on 127.0.0.1 (0 picks a free one).")] = 0,
    no_browser: Annotated[
        bool, typer.Option("--no-browser", help="Print the URL without opening a browser.")
    ] = False,
) -> None:
    """Open the viewer, with the given CBOMs, from a local server on 127.0.0.1.

    It serves the same single HTML file that also works from file://. Stop with Ctrl+C.
    """
    for path in cboms or []:
        if not path.is_file():
            raise typer.BadParameter(f"'{path}' is not a file.", param_hint="CBOMS")
    try:
        server = ViewerServer(cboms or [], port=port)
    except OSError as exc:
        Console(stderr=True, markup=False).print(f"Error: {exc}", style="red")
        raise typer.Exit(1) from exc
    typer.echo(f"Viewer at {server.url} (Ctrl+C to stop)")
    if not no_browser:
        webbrowser.open(server.url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.httpd.server_close()


if __name__ == "__main__":
    app()
