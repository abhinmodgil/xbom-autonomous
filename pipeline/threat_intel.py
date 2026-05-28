from __future__ import annotations

import html
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import requests

from pipeline.cert_in import load_cert_in_advisories
from pipeline.enrichment import ExternalCallLogger, NVD_CVES_URL
from tools.common import PROJECT_ROOT


CERT_IN_YEAR_URL = "https://www.cert-in.org.in/s2cMainServlet?pageid=VLNLIST02&year={year}"


def latest_nvd_vulnerabilities(days: int = 7, limit: int = 20, session: requests.Session | None = None) -> list[dict[str, Any]]:
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=days)
    params = {
        "pubStartDate": start.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "pubEndDate": now.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "resultsPerPage": str(limit),
    }
    ExternalCallLogger().log("NVD", "GET", NVD_CVES_URL, {"purpose": "latest-dashboard", "days": days, "limit": limit})
    response = (session or requests.Session()).get(NVD_CVES_URL, params=params, timeout=30)
    response.raise_for_status()
    items = response.json().get("vulnerabilities", []) or []
    return [_normalise_nvd_item(item) for item in items[:limit]]


def cached_cert_in_advisories(path: Path | None = None, limit: int = 20) -> list[dict[str, Any]]:
    candidates = [
        path,
        PROJECT_ROOT / "outputs" / "cert_in_advisories.json",
        PROJECT_ROOT / "tests" / "golden_dataset" / "cert_in_advisories.json",
    ]
    for candidate in candidates:
        if candidate and candidate.exists():
            advisories = load_cert_in_advisories(candidate)
            return [
                {
                    "id": advisory.cert_in_id,
                    "title": advisory.title,
                    "severity": advisory.severity,
                    "published": advisory.published,
                    "source": "CERT-In",
                    "url": advisory.source_url,
                    "cves": advisory.cves,
                }
                for advisory in advisories[:limit]
            ]
    return []


def latest_cert_in_vulnerability_notes(
    year: int = 2026,
    limit: int = 20,
    session: requests.Session | None = None,
) -> list[dict[str, Any]]:
    url = CERT_IN_YEAR_URL.format(year=year)
    ExternalCallLogger().log("CERT-In", "GET", url, {"purpose": "year-vulnerability-notes", "year": year, "limit": limit})
    response = (session or requests.Session()).get(url, timeout=30)
    response.raise_for_status()
    return parse_cert_in_year_notes(response.text, year=year, limit=limit)


def parse_cert_in_year_notes(raw_html: str, *, year: int, limit: int = 20) -> list[dict[str, Any]]:
    pattern = re.compile(
        r'href="(?P<href>[^"]*VLCODE=(?P<id>CIVN-' + str(year) + r'-\d+)[^"]*)"'
        r".{0,900}?"
        r'<span class="DateContent">\s*(?P<date>.*?)\s*</span>'
        r".{0,900}?"
        r'<span style="padding-left:15px">\s*(?P<title>.*?)\s*</span>',
        re.IGNORECASE | re.DOTALL,
    )
    notes: list[dict[str, Any]] = []
    seen: set[str] = set()
    for match in pattern.finditer(raw_html):
        note_id = match.group("id")
        if note_id in seen:
            continue
        seen.add(note_id)
        notes.append(
            {
                "id": note_id,
                "title": _clean_html_text(match.group("title")),
                "severity": "",
                "published": _clean_html_text(match.group("date")).strip("() "),
                "source": "CERT-In",
                "url": urljoin("https://www.cert-in.org.in/", html.unescape(match.group("href"))),
                "cves": [],
            }
        )
        if len(notes) >= limit:
            break
    return notes


def dashboard_threat_intel(*, online: bool = False, days: int = 7, limit: int = 20) -> dict[str, Any]:
    nvd: list[dict[str, Any]] = []
    errors: list[str] = []
    if online:
        try:
            nvd = latest_nvd_vulnerabilities(days=days, limit=limit)
        except Exception as exc:
            errors.append(f"NVD latest fetch failed: {exc}")
    cert_in = cached_cert_in_advisories(limit=limit)
    return {
        "online": online,
        "days": days,
        "nvd": nvd,
        "cert_in": cert_in,
        "notes": [
            "NVD latest data uses the official NVD CVE API 2.0 when online=true.",
            "CERT-In is shown from a local advisory cache or explicitly imported advisories; no broad site crawl is performed.",
        ],
        "errors": errors,
    }


def dashboard_cert_in_intel(*, online: bool = False, year: int = 2026, limit: int = 20) -> dict[str, Any]:
    errors: list[str] = []
    if online:
        try:
            notes = latest_cert_in_vulnerability_notes(year=year, limit=limit)
        except Exception as exc:
            notes = cached_cert_in_advisories(limit=limit)
            errors.append(f"CERT-In live fetch failed; using cache: {exc}")
    else:
        notes = cached_cert_in_advisories(limit=limit)
    return {
        "online": online,
        "year": year,
        "cert_in": notes,
        "notes": [
            "CERT-In live data is parsed from the official yearly vulnerability notes page when online=true.",
            "Offline mode uses the local advisory cache.",
        ],
        "errors": errors,
    }


def _normalise_nvd_item(item: dict[str, Any]) -> dict[str, Any]:
    cve = item.get("cve", {})
    metrics = cve.get("metrics", {})
    severity = ""
    score = None
    for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
        values = metrics.get(key) or []
        if values:
            cvss = values[0].get("cvssData", {})
            severity = str(cvss.get("baseSeverity") or values[0].get("baseSeverity") or "")
            score = cvss.get("baseScore")
            break
    description = ""
    for desc in cve.get("descriptions", []) or []:
        if desc.get("lang") == "en":
            description = desc.get("value", "")
            break
    return {
        "id": cve.get("id", ""),
        "source": "NVD",
        "published": cve.get("published", ""),
        "last_modified": cve.get("lastModified", ""),
        "severity": severity,
        "score": score,
        "description": description,
        "url": f"https://nvd.nist.gov/vuln/detail/{cve.get('id', '')}",
    }


def _clean_html_text(value: str) -> str:
    value = re.sub(r"<[^>]+>", " ", value)
    return " ".join(html.unescape(value).split())
