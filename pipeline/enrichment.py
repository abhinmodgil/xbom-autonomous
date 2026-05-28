from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import requests

from pipeline.cert_in import CERTInAdvisory, annotate_vulnerabilities_with_cert_in
from tools.common import PROJECT_ROOT


OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
NVD_CVES_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_LOG_PATH = PROJECT_ROOT / "logs" / "external_api_calls.jsonl"


class ExternalCallLogger:
    def __init__(self, path: Path = DEFAULT_LOG_PATH) -> None:
        self.path = path

    def log(self, provider: str, method: str, url: str, payload_hint: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        event = {
            "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "provider": provider,
            "method": method,
            "url": url,
            "payload_hint": payload_hint,
        }
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(event, sort_keys=True) + "\n")


class OSVClient:
    def __init__(
        self,
        session: requests.Session | None = None,
        logger: ExternalCallLogger | None = None,
        timeout: int = 30,
    ) -> None:
        self.session = session or requests.Session()
        self.logger = logger or ExternalCallLogger()
        self.timeout = timeout

    def query_purls(self, purls: list[str]) -> dict[str, list[dict[str, Any]]]:
        if not purls:
            return {}

        queries = [{"package": {"purl": purl}} for purl in purls]
        self.logger.log("OSV", "POST", OSV_BATCH_URL, {"purl_count": len(purls)})
        response = self.session.post(OSV_BATCH_URL, json={"queries": queries}, timeout=self.timeout)
        response.raise_for_status()
        results = response.json().get("results", [])

        vulnerabilities: dict[str, list[dict[str, Any]]] = {}
        for purl, result in zip(purls, results):
            vulnerabilities[purl] = result.get("vulns", []) or []
        return vulnerabilities


class NVDClient:
    def __init__(
        self,
        session: requests.Session | None = None,
        logger: ExternalCallLogger | None = None,
        timeout: int = 30,
    ) -> None:
        self.session = session or requests.Session()
        self.logger = logger or ExternalCallLogger()
        self.timeout = timeout
        self.api_key = os.getenv("XBOM_NVD_API_KEY", "")

    def query_component(self, name: str, version: str | None) -> list[dict[str, Any]]:
        keyword = " ".join(part for part in [name, version or ""] if part).strip()
        if not keyword:
            return []

        params = {"keywordSearch": keyword, "resultsPerPage": "20"}
        headers = {"apiKey": self.api_key} if self.api_key else {}
        self.logger.log("NVD", "GET", NVD_CVES_URL, {"keyword": keyword})
        response = self.session.get(NVD_CVES_URL, params=params, headers=headers, timeout=self.timeout)
        response.raise_for_status()
        return response.json().get("vulnerabilities", []) or []


def _component_ref_by_purl(components: Iterable[dict[str, Any]]) -> dict[str, str]:
    return {
        component["purl"]: component.get("bom-ref", component["purl"])
        for component in components
        if component.get("purl")
    }


def _rating_from_osv(vulnerability: dict[str, Any]) -> list[dict[str, Any]]:
    ratings: list[dict[str, Any]] = []
    for severity in vulnerability.get("severity", []) or []:
        if severity.get("type") == "CVSS_V3" and severity.get("score"):
            ratings.append({"method": "CVSSv3", "vector": severity["score"]})
    return ratings


def _fixed_versions_from_osv(vulnerability: dict[str, Any]) -> list[str]:
    fixed_versions: set[str] = set()
    for affected in vulnerability.get("affected", []) or []:
        for version_range in affected.get("ranges", []) or []:
            for event in version_range.get("events", []) or []:
                fixed = event.get("fixed")
                if fixed:
                    fixed_versions.add(str(fixed))
    return sorted(fixed_versions)


def _rating_from_nvd(cve: dict[str, Any]) -> list[dict[str, Any]]:
    metrics = cve.get("metrics", {})
    for key, method in [("cvssMetricV31", "CVSSv3"), ("cvssMetricV30", "CVSSv3"), ("cvssMetricV2", "CVSSv2")]:
        values = metrics.get(key) or []
        if not values:
            continue
        cvss = values[0].get("cvssData", {})
        rating: dict[str, Any] = {"method": method}
        if cvss.get("baseScore") is not None:
            rating["score"] = cvss["baseScore"]
        if cvss.get("baseSeverity"):
            rating["severity"] = str(cvss["baseSeverity"]).lower()
        if cvss.get("vectorString"):
            rating["vector"] = cvss["vectorString"]
        return [rating]
    return []


def _description_from_nvd(cve: dict[str, Any]) -> str:
    descriptions = cve.get("descriptions", []) or []
    for item in descriptions:
        if item.get("lang") == "en" and item.get("value"):
            return item["value"]
    return ""


def _dedupe_vulnerabilities(vulnerabilities: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for vuln in vulnerabilities:
        vuln_id = vuln.get("id", "")
        affects = vuln.get("affects", []) or []
        ref = affects[0].get("ref", "") if affects else ""
        key = (vuln_id, ref)
        if key in merged:
            sources = merged[key].setdefault("properties", [])
            for prop in vuln.get("properties", []) or []:
                if prop not in sources:
                    sources.append(prop)
            continue
        merged[key] = vuln
    return sorted(merged.values(), key=lambda item: (str(item.get("id", "")), repr(item.get("affects", []))))


def enrich_bom(
    bom: dict[str, Any],
    *,
    use_osv: bool = True,
    use_nvd: bool = True,
    cert_in_advisories: list[CERTInAdvisory] | None = None,
    osv_client: OSVClient | None = None,
    nvd_client: NVDClient | None = None,
) -> dict[str, Any]:
    components = bom.get("components", []) or []
    purl_to_ref = _component_ref_by_purl(components)
    vulnerabilities: list[dict[str, Any]] = list(bom.get("vulnerabilities", []) or [])
    enrichment_errors: list[dict[str, str]] = []

    if use_osv and purl_to_ref:
        client = osv_client or OSVClient()
        osv_results = client.query_purls(sorted(purl_to_ref))
        for purl, vulns in osv_results.items():
            for vuln in vulns:
                vuln_id = vuln.get("id")
                if not vuln_id:
                    continue
                # Collect CVE aliases so EPSS/KEV lookups can resolve GHSA/GO IDs.
                cve_aliases = [
                    str(alias)
                    for alias in (vuln.get("aliases") or [])
                    if str(alias).upper().startswith("CVE-")
                ]
                vulnerabilities.append(
                    {
                        "id": vuln_id,
                        "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{vuln_id}"},
                        "description": vuln.get("summary") or vuln.get("details", ""),
                        "ratings": _rating_from_osv(vuln),
                        "affects": [{"ref": purl_to_ref[purl]}],
                        "properties": [
                            {"name": "xbom:enrichment-source", "value": "OSV"},
                            *[
                                {"name": "xbom:cve-alias", "value": alias}
                                for alias in cve_aliases
                            ],
                            *[
                                {"name": "xbom:fixed-version", "value": fixed_version}
                                for fixed_version in _fixed_versions_from_osv(vuln)
                            ],
                        ],
                    }
                )

    if use_nvd:
        client = nvd_client or NVDClient()
        for component in components:
            if component.get("type") != "library" or not component.get("purl"):
                continue
            name = component.get("name")
            if not name:
                continue
            ref = component.get("bom-ref") or component.get("purl") or name
            try:
                nvd_items = client.query_component(str(name), component.get("version"))
            except Exception as exc:
                enrichment_errors.append({"source": "NVD", "component": str(name), "error": str(exc)})
                break
            for item in nvd_items:
                cve = item.get("cve", {})
                cve_id = cve.get("id")
                if not cve_id:
                    continue
                vulnerabilities.append(
                    {
                        "id": cve_id,
                        "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"},
                        "description": _description_from_nvd(cve),
                        "ratings": _rating_from_nvd(cve),
                        "affects": [{"ref": ref}],
                        "properties": [
                            {"name": "xbom:enrichment-source", "value": "NVD"},
                            {"name": "xbom:nvd-match-type", "value": "keyword-candidate"},
                        ],
                    }
                )

    if cert_in_advisories:
        vulnerabilities = annotate_vulnerabilities_with_cert_in(vulnerabilities, cert_in_advisories)

    enriched = dict(bom)
    enriched["vulnerabilities"] = _dedupe_vulnerabilities(vulnerabilities)
    properties = enriched.setdefault("metadata", {}).setdefault("properties", [])
    properties.append(
        {
            "name": "xbom:vulnerability-enrichment",
            "value": ",".join(
                source
                for source, enabled in [
                    ("OSV", use_osv),
                    ("NVD", use_nvd),
                    ("CERT-In", bool(cert_in_advisories)),
                ]
                if enabled
            )
            or "disabled",
        }
    )
    for error in enrichment_errors:
        properties.append({"name": "xbom:enrichment-error", "value": json.dumps(error, sort_keys=True)})
    return enriched
