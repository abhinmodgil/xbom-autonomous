from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from pipeline.cert_in import CERTInClient, CERTInAdvisory, load_cert_in_advisories, save_cert_in_advisories
from pipeline.alerting import build_siem_alert, write_alert
from pipeline.attestation import create_in_toto_attestation
from pipeline.enrichment import enrich_bom
from pipeline.ecosystem import detect_ecosystems
from pipeline.merge import merge_cyclonedx_boms
from pipeline.observability import JsonLogger, new_trace_id
from pipeline.report_export import export_scan_report
from pipeline.retry import with_retries
from pipeline.storage import VersionedStorage
from pipeline.validation import validate_cyclonedx_bom
from tools import dependency_check_wrapper, npm_wrapper, syft_wrapper


ScanFunction = Callable[[str], dict[str, Any]]


def _extract_dependency_check_vulnerabilities(report: dict[str, Any], bom: dict[str, Any]) -> list[dict[str, Any]]:
    components_by_name = {
        str(component.get("name", "")).lower(): component.get("bom-ref", component.get("purl", ""))
        for component in bom.get("components", []) or []
    }
    vulnerabilities: list[dict[str, Any]] = []

    for dependency in report.get("dependencies", []) or []:
        file_name = str(dependency.get("fileName") or dependency.get("filePath") or "").lower()
        ref = ""
        for name, bom_ref in components_by_name.items():
            if name and name in file_name:
                ref = bom_ref
                break
        if not ref:
            ref = dependency.get("filePath") or dependency.get("fileName") or "dependency-check:unknown"

        for vulnerability in dependency.get("vulnerabilities", []) or []:
            vuln_id = vulnerability.get("name")
            if not vuln_id:
                continue
            vulnerabilities.append(
                {
                    "id": vuln_id,
                    "source": {"name": "OWASP Dependency-Check"},
                    "description": vulnerability.get("description", ""),
                    "ratings": [
                        {
                            "method": "CVSSv3",
                            "score": vulnerability.get("cvssv3", {}).get("baseScore"),
                            "severity": str(vulnerability.get("severity", "")).lower(),
                        }
                    ],
                    "affects": [{"ref": ref}],
                    "properties": [{"name": "xbom:enrichment-source", "value": "Dependency-Check"}],
                }
            )
    return vulnerabilities


def run_pipeline(
    target_path: str,
    output_path: str | Path | None = None,
    *,
    enrich: bool = True,
    use_osv: bool = True,
    use_nvd: bool = True,
    include_dependency_check: bool = False,
    cert_in_advisory_file: str | Path | None = None,
    cert_in_urls: list[str] | None = None,
    validate: bool = True,
    operational: bool = True,
    trace_id: str | None = None,
    generated_at: datetime | None = None,
    syft_scan: ScanFunction = syft_wrapper.scan,
    npm_scan: ScanFunction = npm_wrapper.scan,
    dependency_check_scan: ScanFunction = dependency_check_wrapper.scan,
) -> dict[str, Any]:
    active_trace_id = trace_id or new_trace_id()
    logger = JsonLogger()
    logger.log("scan.started", active_trace_id, target=target_path)
    ecosystem = detect_ecosystems(target_path)
    logger.log("ecosystem.detected", active_trace_id, target=target_path, ecosystem=ecosystem.to_dict())

    syft_result = with_retries(lambda: syft_scan(target_path), attempts=2)
    scanner_boms = [("syft", syft_result["bom"])]
    if ecosystem.primary == "npm":
        npm_result = with_retries(lambda: npm_scan(target_path), attempts=2)
        scanner_boms.append(("npm", npm_result["bom"]))

    bom = merge_cyclonedx_boms(scanner_boms, target_path, generated_at=generated_at)
    bom.setdefault("metadata", {}).setdefault("properties", []).append(
        {"name": "xbom:trace-id", "value": active_trace_id}
    )
    bom["metadata"]["properties"].append({"name": "xbom:ecosystem-primary", "value": ecosystem.primary})
    for detected in ecosystem.detected:
        bom["metadata"]["properties"].append({"name": "xbom:ecosystem", "value": detected})
    for scanner in ecosystem.recommended_scanners:
        bom["metadata"]["properties"].append({"name": "xbom:recommended-scanner", "value": scanner})

    if include_dependency_check:
        report = with_retries(lambda: dependency_check_scan(target_path), attempts=2)["report"]
        dependency_check_vulns = _extract_dependency_check_vulnerabilities(report, bom)
        if dependency_check_vulns:
            bom["vulnerabilities"] = dependency_check_vulns

    if enrich:
        cert_in_advisories: list[CERTInAdvisory] = []
        if cert_in_advisory_file:
            cert_in_advisories.extend(load_cert_in_advisories(cert_in_advisory_file))
        if cert_in_urls:
            client = CERTInClient()
            fetched = [with_retries(lambda url=url: client.fetch_advisory(url), attempts=2) for url in cert_in_urls]
            cert_in_advisories.extend(fetched)
            if cert_in_advisory_file:
                save_cert_in_advisories(cert_in_advisory_file, cert_in_advisories)

        bom = enrich_bom(bom, use_osv=use_osv, use_nvd=use_nvd, cert_in_advisories=cert_in_advisories)

    if validate:
        validate_cyclonedx_bom(bom)

    if output_path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(bom, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if operational:
            storage_record = VersionedStorage().record_output(active_trace_id, target_path, path)
            attestation_path = path.with_suffix(path.suffix + ".intoto.json")
            create_in_toto_attestation(path, attestation_path, {"trace_id": active_trace_id, "target": target_path})
            vulnerability_count = len(bom.get("vulnerabilities", []) or [])
            if vulnerability_count:
                alert = build_siem_alert(
                    active_trace_id,
                    "high",
                    "xBOM vulnerabilities detected",
                    {"target": target_path, "output_path": str(path), "vulnerability_count": vulnerability_count},
                )
                write_alert(alert)
            logger.log(
                "scan.completed",
                active_trace_id,
                target=target_path,
                output_path=str(path),
                attestation_path=str(attestation_path),
                sha256=storage_record["sha256"],
                component_count=len(bom.get("components", []) or []),
                vulnerability_count=vulnerability_count,
            )
            report_result = export_scan_report(
                bom,
                target_path=target_path,
                output_path=path,
                trace_id=active_trace_id,
            )
            logger.log("scan.reported", active_trace_id, **report_result.to_dict())

    return bom
