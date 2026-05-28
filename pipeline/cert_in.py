from __future__ import annotations

import html
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

import requests

from tools.common import PROJECT_ROOT


CERT_IN_ID_PATTERN = re.compile(r"\b(?:CIVN|CIAD|CIPS)-\d{4}-\d{4}\b")
CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


@dataclass(frozen=True)
class CERTInAdvisory:
    cert_in_id: str
    title: str
    severity: str
    cves: list[str]
    source_url: str
    published: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _normalise_text(raw_html: str) -> str:
    no_tags = re.sub(r"<[^>]+>", " ", raw_html)
    return re.sub(r"\s+", " ", html.unescape(no_tags)).strip()


def parse_cert_in_advisory_html(raw_html: str, source_url: str) -> CERTInAdvisory:
    text = _normalise_text(raw_html)
    advisory_id = _first_match(CERT_IN_ID_PATTERN, text)
    if not advisory_id:
        raise ValueError("CERT-In advisory ID not found in advisory HTML.")

    title = _extract_title(text, advisory_id)
    severity = _extract_label(text, "Severity Rating") or ""
    published = _extract_label(text, "Original Issue Date") or ""
    cves = sorted({match.upper() for match in CVE_PATTERN.findall(text)})

    return CERTInAdvisory(
        cert_in_id=advisory_id,
        title=title,
        severity=severity,
        cves=cves,
        source_url=source_url,
        published=published,
    )


def load_cert_in_advisories(path: str | Path) -> list[CERTInAdvisory]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    items = raw.get("advisories", raw) if isinstance(raw, dict) else raw
    advisories: list[CERTInAdvisory] = []
    for item in items:
        advisories.append(
            CERTInAdvisory(
                cert_in_id=item["cert_in_id"],
                title=item.get("title", ""),
                severity=item.get("severity", ""),
                cves=sorted({str(cve).upper() for cve in item.get("cves", [])}),
                source_url=item.get("source_url", ""),
                published=item.get("published", ""),
            )
        )
    return advisories


def save_cert_in_advisories(path: str | Path, advisories: Iterable[CERTInAdvisory]) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = {"advisories": [advisory.to_dict() for advisory in advisories]}
    destination.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


class CERTInClient:
    def __init__(
        self,
        session: requests.Session | None = None,
        logger: Any | None = None,
        timeout: int = 30,
    ) -> None:
        self.session = session or requests.Session()
        self.logger = logger or _ExternalCallLogger()
        self.timeout = timeout

    def fetch_advisory(self, url: str) -> CERTInAdvisory:
        host = urlparse(url).netloc.lower()
        if host != "www.cert-in.org.in":
            raise ValueError("CERT-In advisory URL must be hosted on www.cert-in.org.in")

        self.logger.log("CERT-In", "GET", url, {"purpose": "advisory-fetch"})
        response = self.session.get(url, timeout=self.timeout)
        response.raise_for_status()
        return parse_cert_in_advisory_html(response.text, url)


def annotate_vulnerabilities_with_cert_in(
    vulnerabilities: list[dict[str, Any]],
    advisories: Iterable[CERTInAdvisory],
) -> list[dict[str, Any]]:
    advisory_by_cve: dict[str, list[CERTInAdvisory]] = {}
    for advisory in advisories:
        for cve in advisory.cves:
            advisory_by_cve.setdefault(cve.upper(), []).append(advisory)

    annotated: list[dict[str, Any]] = []
    for vulnerability in vulnerabilities:
        cves = _vulnerability_cve_ids(vulnerability)
        matches = []
        for cve in cves:
            matches.extend(advisory_by_cve.get(cve, []))
        if not matches:
            annotated.append(vulnerability)
            continue

        updated = dict(vulnerability)
        properties = list(updated.get("properties", []) or [])
        references = list(updated.get("references", []) or [])
        for advisory in matches:
            _append_unique_property(properties, "xbom:cert-in-id", advisory.cert_in_id)
            _append_unique_property(properties, "xbom:cert-in-severity", advisory.severity)
            _append_unique_property(properties, "xbom:cert-in-title", advisory.title)
            _append_unique_property(properties, "xbom:enrichment-source", "CERT-In")
            if advisory.source_url:
                reference = {"id": advisory.cert_in_id, "source": {"name": "CERT-In", "url": advisory.source_url}}
                if reference not in references:
                    references.append(reference)

        updated["properties"] = properties
        if references:
            updated["references"] = references
        annotated.append(updated)

    return annotated


def _vulnerability_cve_ids(vulnerability: dict[str, Any]) -> list[str]:
    """Return direct and alias CVE IDs carried by a vulnerability record."""
    seen: set[str] = set()
    cves: list[str] = []
    primary = str(vulnerability.get("id", "")).upper()
    if primary.startswith("CVE-"):
        seen.add(primary)
        cves.append(primary)
    for prop in vulnerability.get("properties", []) or []:
        if not isinstance(prop, dict):
            continue
        if prop.get("name") != "xbom:cve-alias":
            continue
        alias = str(prop.get("value", "")).upper()
        if alias.startswith("CVE-") and alias not in seen:
            seen.add(alias)
            cves.append(alias)
    return cves


def _append_unique_property(properties: list[dict[str, str]], name: str, value: str) -> None:
    if not value:
        return
    prop = {"name": name, "value": value}
    if prop not in properties:
        properties.append(prop)


def _first_match(pattern: re.Pattern[str], text: str) -> str:
    match = pattern.search(text)
    return match.group(0) if match else ""


def _extract_label(text: str, label: str) -> str:
    if label == "Severity Rating":
        severity = re.search(r"Severity Rating\s*:\s*(LOW|MEDIUM|HIGH|CRITICAL)", text, flags=re.IGNORECASE)
        return severity.group(1).upper() if severity else ""
    match = re.search(rf"{re.escape(label)}\s*:\s*([^:]+?)(?=\s+[A-Z][A-Za-z ]+\s*:|$)", text)
    return match.group(1).strip() if match else ""


def _extract_title(text: str, advisory_id: str) -> str:
    start = text.find(advisory_id)
    if start == -1:
        return ""
    after_id = text[start + len(advisory_id) :].strip()
    match = re.match(r"(.+?)(?:\s+Original Issue Date\s*:|\s+Severity Rating\s*:|$)", after_id)
    return match.group(1).strip() if match else ""


class _ExternalCallLogger:
    def __init__(self, path: Path = PROJECT_ROOT / "logs" / "external_api_calls.jsonl") -> None:
        self.path = path

    def log(self, provider: str, method: str, url: str, payload_hint: dict[str, Any]) -> None:
        from datetime import datetime, timezone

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
