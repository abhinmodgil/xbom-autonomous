from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from tools.common import PROJECT_ROOT


REPORTS_DIR = PROJECT_ROOT / "reports"


@dataclass(frozen=True)
class ReportResult:
    markdown_path: Path
    summary_path: Path
    pushed: bool
    push_status: str

    def to_dict(self) -> dict[str, str | bool]:
        return {
            "markdown_path": str(self.markdown_path),
            "summary_path": str(self.summary_path),
            "pushed": self.pushed,
            "push_status": self.push_status,
        }


def export_scan_report(
    bom: dict[str, Any],
    *,
    target_path: str,
    output_path: str | Path,
    trace_id: str,
    reports_dir: Path | None = None,
    generated_at: datetime | None = None,
) -> ReportResult:
    """Write a scan report and optionally push it to GitHub.

    The report intentionally summarises the xBOM instead of committing the full
    generated BOM. That keeps the raw machine-readable output under ``outputs/``
    while giving reviewers a GitHub-friendly report.
    """
    load_dotenv(PROJECT_ROOT / ".env")

    generated = generated_at or datetime.now(timezone.utc)
    target_label = _safe_name(Path(target_path).expanduser().name or "target")
    stamp = generated.replace(microsecond=0).strftime("%Y%m%dT%H%M%SZ")
    report_root = reports_dir or Path(os.getenv("XBOM_REPORTS_DIR", str(REPORTS_DIR)))
    if not report_root.is_absolute():
        report_root = PROJECT_ROOT / report_root
    destination = report_root / target_label
    destination.mkdir(parents=True, exist_ok=True)

    summary = _summary_payload(bom, target_label=target_label, output_path=output_path, trace_id=trace_id, generated=generated)
    markdown_path = destination / f"{stamp}_{trace_id[:8]}_report.md"
    summary_path = destination / f"{stamp}_{trace_id[:8]}_summary.json"
    markdown_path.write_text(_render_markdown(summary), encoding="utf-8")
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    pushed = False
    push_status = "auto-push disabled"
    if _env_enabled("XBOM_REPORT_AUTO_PUSH"):
        pushed, push_status = _push_report_files([markdown_path, summary_path])

    return ReportResult(markdown_path=markdown_path, summary_path=summary_path, pushed=pushed, push_status=push_status)


def _summary_payload(
    bom: dict[str, Any],
    *,
    target_label: str,
    output_path: str | Path,
    trace_id: str,
    generated: datetime,
) -> dict[str, Any]:
    components = [item for item in bom.get("components", []) or [] if isinstance(item, dict)]
    vulnerabilities = [item for item in bom.get("vulnerabilities", []) or [] if isinstance(item, dict)]
    severity_counts: dict[str, int] = {}
    source_counts: dict[str, int] = {}

    for vulnerability in vulnerabilities:
        severity = _severity(vulnerability)
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        source = vulnerability.get("source", {}).get("name") if isinstance(vulnerability.get("source"), dict) else "xBOM"
        source = str(source or "xBOM")
        source_counts[source] = source_counts.get(source, 0) + 1

    return {
        "generated_at": generated.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "trace_id": trace_id,
        "target": target_label,
        "xbom_output": str(Path(output_path).name),
        "bom_format": bom.get("bomFormat", ""),
        "spec_version": bom.get("specVersion", ""),
        "component_count": len(components),
        "vulnerability_count": len(vulnerabilities),
        "severity_counts": dict(sorted(severity_counts.items())),
        "source_counts": dict(sorted(source_counts.items())),
        "top_components": _top_components(components),
        "top_vulnerabilities": _top_vulnerabilities(vulnerabilities),
    }


def _render_markdown(summary: dict[str, Any]) -> str:
    lines = [
        f"# xBOM Scan Report - {summary['target']}",
        "",
        f"- Generated: `{summary['generated_at']}`",
        f"- Trace ID: `{summary['trace_id']}`",
        f"- xBOM output: `{summary['xbom_output']}`",
        f"- Format: `{summary['bom_format']} {summary['spec_version']}`",
        f"- Components: `{summary['component_count']}`",
        f"- Vulnerabilities: `{summary['vulnerability_count']}`",
        "",
        "## Severity Counts",
        "",
        *_table(summary["severity_counts"] or {"none": 0}, ["Severity", "Count"]),
        "",
        "## Source Counts",
        "",
        *_table(summary["source_counts"] or {"none": 0}, ["Source", "Count"]),
        "",
        "## Top Components",
        "",
        *_component_table(summary["top_components"]),
        "",
        "## Top Vulnerabilities",
        "",
        *_vulnerability_table(summary["top_vulnerabilities"]),
        "",
    ]
    return "\n".join(lines)


def _table(counts: dict[str, int], headers: list[str]) -> list[str]:
    rows = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    for key, value in counts.items():
        rows.append(f"| `{key}` | `{value}` |")
    return rows


def _component_table(components: list[dict[str, str]]) -> list[str]:
    rows = ["| Name | Version | PURL |", "| --- | --- | --- |"]
    if not components:
        rows.append("| none |  |  |")
        return rows
    for component in components:
        rows.append(
            f"| `{component['name']}` | `{component['version']}` | `{component['purl']}` |"
        )
    return rows


def _vulnerability_table(vulnerabilities: list[dict[str, str]]) -> list[str]:
    rows = ["| ID | Severity | Source | Affects |", "| --- | --- | --- | --- |"]
    if not vulnerabilities:
        rows.append("| none |  |  |  |")
        return rows
    for vulnerability in vulnerabilities:
        rows.append(
            f"| `{vulnerability['id']}` | `{vulnerability['severity']}` | `{vulnerability['source']}` | `{vulnerability['affects']}` |"
        )
    return rows


def _top_components(components: list[dict[str, Any]], limit: int = 25) -> list[dict[str, str]]:
    rows = []
    for component in sorted(
        components,
        key=lambda item: (_safe_component_name(str(item.get("name", ""))).lower(), str(item.get("version", ""))),
    )[:limit]:
        rows.append(
            {
                "name": _safe_component_name(str(component.get("name") or "unknown")),
                "version": str(component.get("version") or ""),
                "purl": str(component.get("purl") or ""),
            }
        )
    return rows


def _top_vulnerabilities(vulnerabilities: list[dict[str, Any]], limit: int = 25) -> list[dict[str, str]]:
    ranked = sorted(vulnerabilities, key=lambda item: (_severity_rank(_severity(item)), str(item.get("id", ""))), reverse=True)
    rows = []
    for vulnerability in ranked[:limit]:
        source = vulnerability.get("source", {}).get("name") if isinstance(vulnerability.get("source"), dict) else "xBOM"
        rows.append(
            {
                "id": str(vulnerability.get("id") or "unknown"),
                "severity": _severity(vulnerability),
                "source": str(source or "xBOM"),
                "affects": _affected_ref(vulnerability),
            }
        )
    return rows


def _severity(vulnerability: dict[str, Any]) -> str:
    ratings = vulnerability.get("ratings", []) or []
    for rating in ratings:
        if isinstance(rating, dict) and rating.get("severity"):
            return str(rating["severity"]).lower()
    return "unknown"


def _severity_rank(severity: str) -> int:
    return {"critical": 5, "high": 4, "medium": 3, "moderate": 3, "low": 2, "unknown": 1}.get(severity, 0)


def _affected_ref(vulnerability: dict[str, Any]) -> str:
    affects = vulnerability.get("affects", []) or []
    for affect in affects:
        if isinstance(affect, dict) and affect.get("ref"):
            return str(affect["ref"])
    return ""


def _safe_component_name(value: str) -> str:
    if "/" in value or "\\" in value:
        return Path(value).name or "file"
    return value


def _push_report_files(paths: list[Path]) -> tuple[bool, str]:
    remote = os.getenv("XBOM_REPORT_GIT_REMOTE", "origin")
    branch = os.getenv("XBOM_REPORT_GIT_BRANCH", "")
    relative_paths = [str(path.resolve().relative_to(PROJECT_ROOT)) for path in paths]
    stamp = datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%d %H:%M:%SZ")
    message = f"Add xBOM scan report {stamp}"

    try:
        _git(["add", "--", *relative_paths])
        diff = subprocess.run(["git", "diff", "--cached", "--quiet", "--", *relative_paths], cwd=PROJECT_ROOT, check=False)
        if diff.returncode == 0:
            return False, "no report changes to push"
        _git(["commit", "-m", message, "--", *relative_paths])
        push_args = ["push", remote]
        if branch:
            push_args.append(f"HEAD:{branch}")
        _git(push_args)
        return True, f"pushed to {remote}{('/' + branch) if branch else ''}"
    except Exception as exc:
        _git(["reset", "--", *relative_paths], check=False)
        return False, f"auto-push failed: {exc}"


def _git(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=PROJECT_ROOT, capture_output=True, text=True, check=check, timeout=120)


def _env_enabled(name: str) -> bool:
    if os.getenv("PYTEST_CURRENT_TEST"):
        return False
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _safe_name(value: str) -> str:
    cleaned = "".join(char if char.isalnum() or char in {"-", "_", "."} else "-" for char in value)
    return cleaned.strip("-") or "target"
