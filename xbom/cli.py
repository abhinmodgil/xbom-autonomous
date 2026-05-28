from __future__ import annotations

import json
from pathlib import Path
from typing import Callable

import click

from pipeline.kev import kev_entry_count, load_kev_catalog
from pipeline.orchestrator import run_pipeline
from tools.common import ToolExecutionError
from tools import cyclonedx_cli_wrapper, dependency_check_wrapper, npm_wrapper, spdx_tools_wrapper, syft_wrapper


ScanFunction = Callable[[str], dict]

SCANNERS: dict[str, ScanFunction] = {
    "syft": syft_wrapper.scan,
    "cyclonedx": cyclonedx_cli_wrapper.scan,
    "dependency-check": dependency_check_wrapper.scan,
    "npm": npm_wrapper.scan,
    "spdx": spdx_tools_wrapper.scan,
}


@click.group()
def main() -> None:
    """Autonomous xBOM CLI."""


@main.command()
@click.option("--tool", "tool_name", type=click.Choice(sorted(SCANNERS)), required=True)
@click.option("--target", "target_path", required=True, help="Source folder, manifest path, or image reference file.")
@click.option("--output", "output_path", type=click.Path(path_type=Path), help="Optional JSON output path.")
def scan(tool_name: str, target_path: str, output_path: Path | None) -> None:
    """Run one Phase 1 scanner wrapper."""
    try:
        result = SCANNERS[tool_name](target_path)
    except ToolExecutionError as exc:
        raise click.ClickException(
            f"{exc}\nstdout:\n{exc.stdout.strip()}\nstderr:\n{exc.stderr.strip()}"
        ) from exc

    rendered = json.dumps(result, indent=2, default=str)

    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered + "\n", encoding="utf-8")
        click.echo(str(output_path))
    else:
        click.echo(rendered)


@main.command(name="pipeline")
@click.option("--target", "target_path", required=True, help="Source folder, manifest path, or image reference file.")
@click.option("--output", "output_path", type=click.Path(path_type=Path), required=True, help="Canonical CycloneDX output path.")
@click.option("--offline", is_flag=True, help="Disable OSV and NVD API enrichment.")
@click.option("--no-osv", is_flag=True, help="Disable OSV enrichment.")
@click.option("--no-nvd", is_flag=True, help="Disable NVD enrichment.")
@click.option(
    "--cert-in-advisories",
    type=click.Path(path_type=Path),
    help="Optional local CERT-In advisory JSON cache for CVE correlation.",
)
@click.option(
    "--cert-in-url",
    "cert_in_urls",
    multiple=True,
    help="Fetch and cache a specific public CERT-In advisory URL for CVE correlation.",
)
@click.option("--include-dependency-check", is_flag=True, help="Include local Dependency-Check findings.")
@click.option("--no-validate", is_flag=True, help="Skip final CycloneDX CLI validation.")
@click.option("--no-operations", is_flag=True, help="Skip Phase 4 logs, storage, attestation, and alert side effects.")
def pipeline_command(
    target_path: str,
    output_path: Path,
    offline: bool,
    no_osv: bool,
    no_nvd: bool,
    cert_in_advisories: Path | None,
    cert_in_urls: tuple[str, ...],
    include_dependency_check: bool,
    no_validate: bool,
    no_operations: bool,
) -> None:
    """Run the Phase 2 deterministic SBOM pipeline."""
    try:
        bom = run_pipeline(
            target_path,
            output_path,
            enrich=not offline,
            use_osv=not no_osv and not offline,
            use_nvd=not no_nvd and not offline,
            include_dependency_check=include_dependency_check,
            cert_in_advisory_file=cert_in_advisories,
            cert_in_urls=list(cert_in_urls),
            validate=not no_validate,
            operational=not no_operations,
        )
    except ToolExecutionError as exc:
        raise click.ClickException(
            f"{exc}\nstdout:\n{exc.stdout.strip()}\nstderr:\n{exc.stderr.strip()}"
        ) from exc
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc

    click.echo(str(output_path))
    click.echo(f"components={len(bom.get('components', []))} vulnerabilities={len(bom.get('vulnerabilities', []))}")


@main.group(name="refresh-intel")
def refresh_intel() -> None:
    """Refresh local threat-intelligence caches from upstream sources."""


@refresh_intel.command(name="kev")
@click.option("--offline", is_flag=True, help="Do not download; just report the current cache state.")
def refresh_intel_kev(offline: bool) -> None:
    """Download the latest CISA Known Exploited Vulnerabilities catalog.

    By default this fetches the current catalog from CISA and writes it to
    outputs/kev_catalog.json.  Pass --offline to skip the download and only
    report the current cache state.

    Example:

    \b
        xbom refresh-intel kev
        xbom refresh-intel kev --offline
    """
    if offline:
        count = kev_entry_count()
        if count:
            click.echo(f"KEV cache: {count} entries (use without --offline to refresh).")
        else:
            click.echo("KEV cache is empty. Run without --offline to download the catalog.")
        return

    click.echo("Downloading CISA KEV catalog...")
    try:
        load_kev_catalog(online=True)
    except Exception as exc:
        raise click.ClickException(f"KEV download failed: {exc}") from exc
    count = kev_entry_count()
    click.echo(f"KEV catalog updated: {count} entries saved to outputs/kev_catalog.json.")


if __name__ == "__main__":
    main()
