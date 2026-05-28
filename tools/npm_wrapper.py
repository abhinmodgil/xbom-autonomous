from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from tools.common import ToolExecutionError


def scan(target_path: str) -> dict[str, Any]:
    target = Path(target_path).expanduser().resolve()
    if not target.exists() or not target.is_dir():
        raise FileNotFoundError(f"npm wrapper requires a local npm project directory: {target_path}")
    if not (target / "package.json").exists():
        raise FileNotFoundError(f"npm wrapper requires package.json: {target}")

    sbom_command = ["npm", "sbom", "--sbom-format", "cyclonedx"]
    sbom_completed = _run_npm_json(sbom_command, target, allowed_returncodes={0})
    bom = _parse_json(sbom_completed.stdout, sbom_command)

    audit_command = ["npm", "audit", "--json"]
    audit_completed = _run_npm_json(audit_command, target, allowed_returncodes={0, 1})
    audit = _parse_json(audit_completed.stdout, audit_command)

    dry_run = _audit_fix_dry_run(target)
    vulnerabilities = _audit_to_cyclonedx_vulnerabilities(audit, dry_run, bom)
    if vulnerabilities:
        bom["vulnerabilities"] = vulnerabilities

    return {
        "tool": "npm",
        "target": str(target),
        "format": "cyclonedx-json",
        "command": sbom_command,
        "audit_command": audit_command,
        "bom": bom,
        "audit": audit,
        "audit_fix_dry_run": dry_run,
    }


def _run_npm_json(command: list[str], cwd: Path, *, allowed_returncodes: set[int]) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(command, cwd=cwd, capture_output=True, text=True, check=False, timeout=300)
    if completed.returncode not in allowed_returncodes:
        raise ToolExecutionError(command, completed.returncode, completed.stdout, completed.stderr)
    return completed


def _parse_json(text: str, command: list[str]) -> dict[str, Any]:
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ToolExecutionError(command, 1, text, f"Invalid JSON output: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ToolExecutionError(command, 1, text, "Expected JSON object output.")
    return parsed


def _audit_fix_dry_run(cwd: Path) -> dict[str, Any]:
    command = ["npm", "audit", "fix", "--dry-run", "--json"]
    completed = _run_npm_json(command, cwd, allowed_returncodes={0, 1})
    try:
        return _parse_json(_json_tail(completed.stdout), command)
    except ToolExecutionError:
        return {}


def _json_tail(stdout: str) -> str:
    start = stdout.find("{")
    return stdout[start:] if start >= 0 else stdout


def _audit_to_cyclonedx_vulnerabilities(
    audit: dict[str, Any],
    dry_run: dict[str, Any],
    bom: dict[str, Any],
) -> list[dict[str, Any]]:
    components_by_name = _components_by_name(bom)
    dry_run_fixes = _dry_run_fixes(dry_run)
    vulnerabilities: list[dict[str, Any]] = []
    for package_name, report in sorted((audit.get("vulnerabilities") or {}).items()):
        if not isinstance(report, dict):
            continue
        component = components_by_name.get(package_name, {})
        ref = component.get("bom-ref") or component.get("purl") or package_name
        advisories = [item for item in report.get("via", []) or [] if isinstance(item, dict)]
        if not advisories and isinstance(report.get("via"), list):
            advisories = [{"title": f"Vulnerability via {via}", "url": "", "severity": report.get("severity", "")} for via in report["via"] if isinstance(via, str)]
        for advisory in advisories:
            vulnerability_id = _advisory_id(advisory)
            fix = _fix_for(package_name, report.get("fixAvailable"), dry_run_fixes)
            properties = [
                {"name": "xbom:enrichment-source", "value": "npm audit"},
                {"name": "xbom:npm-package", "value": package_name},
                {"name": "xbom:npm-range", "value": str(advisory.get("range") or report.get("range") or "")},
            ]
            if fix.get("name"):
                properties.append({"name": "xbom:fix-package", "value": fix["name"]})
            if fix.get("version"):
                properties.append({"name": "xbom:fixed-version", "value": fix["version"]})
            if fix.get("is_semver_major"):
                properties.append({"name": "xbom:fix-is-semver-major", "value": "true"})
            vulnerabilities.append(
                {
                    "id": vulnerability_id,
                    "source": {"name": "npm audit", "url": str(advisory.get("url") or "")},
                    "description": str(advisory.get("title") or ""),
                    "ratings": [
                        {
                            "method": "CVSSv3",
                            "score": _cvss_score(advisory),
                            "severity": _cyclonedx_severity(advisory.get("severity") or report.get("severity")),
                        }
                    ],
                    "affects": [{"ref": ref}],
                    "properties": properties,
                }
            )
    return vulnerabilities


def _components_by_name(bom: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(component.get("name", "")): component
        for component in bom.get("components", []) or []
        if isinstance(component, dict) and component.get("name")
    }


def _dry_run_fixes(dry_run: dict[str, Any]) -> dict[str, dict[str, str]]:
    fixes: dict[str, dict[str, str]] = {}
    for change in dry_run.get("change", []) or []:
        if not isinstance(change, dict):
            continue
        old = change.get("from") or {}
        new = change.get("to") or {}
        name = str(old.get("name") or new.get("name") or "")
        version = str(new.get("version") or "")
        if name and version:
            fixes[name] = {"name": name, "version": version}
    return fixes


def _fix_for(package_name: str, fix_available: Any, dry_run_fixes: dict[str, dict[str, str]]) -> dict[str, Any]:
    if package_name in dry_run_fixes:
        return dry_run_fixes[package_name]
    if isinstance(fix_available, dict):
        return {
            "name": str(fix_available.get("name") or package_name),
            "version": str(fix_available.get("version") or ""),
            "is_semver_major": bool(fix_available.get("isSemVerMajor")),
        }
    if fix_available is True:
        return {"name": package_name, "version": ""}
    return {}


def _advisory_id(advisory: dict[str, Any]) -> str:
    url = str(advisory.get("url") or "")
    if "/" in url:
        return url.rstrip("/").rsplit("/", 1)[-1]
    source = advisory.get("source")
    return f"npm-advisory-{source}" if source else str(advisory.get("title") or "npm-advisory")


def _cvss_score(advisory: dict[str, Any]) -> float | None:
    cvss = advisory.get("cvss")
    if isinstance(cvss, dict) and isinstance(cvss.get("score"), int | float):
        return float(cvss["score"])
    return None


def _cyclonedx_severity(value: Any) -> str:
    severity = str(value or "unknown").lower()
    return {"moderate": "medium"}.get(severity, severity)
