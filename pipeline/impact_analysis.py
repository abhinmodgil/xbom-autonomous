from __future__ import annotations

from urllib.parse import unquote
from typing import Any


SEVERITY_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "moderate": 2,
    "low": 1,
    "unknown": 0,
    "": 0,
}

# EPSS threshold above which a finding is treated as "High" even if CVSS is Medium.
EPSS_HIGH_THRESHOLD = 0.50


def analyse_bom_impact(
    bom: dict[str, Any],
    *,
    cert_in_notes: list[dict[str, Any]] | None = None,
    epss_scores: dict[str, dict[str, Any]] | None = None,
    kev_set: set[str] | None = None,
) -> dict[str, Any]:
    """Correlate BOM vulnerabilities to components and produce prioritised findings.

    Parameters
    ----------
    bom:
        Enriched CycloneDX BOM dict.
    cert_in_notes:
        Optional pre-loaded CERT-In advisory records.
    epss_scores:
        Optional {CVE-ID: {epss, percentile}} mapping from pipeline.epss.
    kev_set:
        Optional set of CVE IDs in the CISA KEV catalog from pipeline.kev.
    """
    components_by_ref = _components_by_ref(bom.get("components", []) or [])
    notes = cert_in_notes or []
    scores = epss_scores or {}
    kev = kev_set or set()

    findings = [
        _finding_from_vulnerability(vulnerability, components_by_ref, notes, scores, kev)
        for vulnerability in bom.get("vulnerabilities", []) or []
        if isinstance(vulnerability, dict)
    ]
    findings = sorted(
        findings,
        key=lambda item: (
            -SEVERITY_ORDER.get(item["severity"].lower(), 0),
            # KEV entries first within the same severity tier
            not item["kev_listed"],
            # Higher EPSS first within the same tier
            -(item["epss_score"] or 0.0),
            item["component_name"],
            item["id"],
        ),
    )

    affected_components = {
        item["component_ref"]
        for item in findings
        if item["component_ref"] and item["confidence"] in {"confirmed", "candidate"}
    }
    cert_in_matches = [item for item in findings if item["cert_in"]]
    kev_matches = [item for item in findings if item["kev_listed"]]
    source_counts: dict[str, int] = {}
    for finding in findings:
        for source in finding["sources"]:
            source_counts[source] = source_counts.get(source, 0) + 1

    return {
        "summary": {
            "component_count": len(bom.get("components", []) or []),
            "affected_component_count": len(affected_components),
            "finding_count": len(findings),
            "critical_count": sum(1 for item in findings if item["severity"].lower() == "critical"),
            "high_count": sum(1 for item in findings if item["severity"].lower() == "high"),
            "cert_in_match_count": len(cert_in_matches),
            "kev_match_count": len(kev_matches),
            "source_counts": source_counts,
        },
        "findings": findings,
        "notes": [
            "Confirmed findings are vulnerabilities already mapped to components in this xBOM.",
            "OSV and npm audit matches are confirmed; NVD keyword candidates should be reviewed before action.",
            "CERT-In matches are exact when a CERT-In advisory references the same CVE.",
            "KEV = CISA Known Exploited Vulnerabilities. These are confirmed active exploits in the wild.",
            "EPSS = Exploit Prediction Scoring System (FIRST.org). Probability of exploitation in next 30 days.",
        ],
    }


def _finding_from_vulnerability(
    vulnerability: dict[str, Any],
    components_by_ref: dict[str, dict[str, Any]],
    cert_in_notes: list[dict[str, Any]],
    epss_scores: dict[str, dict[str, Any]],
    kev_set: set[str],
) -> dict[str, Any]:
    ref = _first_affected_ref(vulnerability)
    component = components_by_ref.get(ref, {})
    properties = _properties_by_name(vulnerability.get("properties", []) or [])
    sources = _sources(vulnerability, properties)
    severity, score = _severity_and_score(vulnerability, properties)
    cert_in_matches = _cert_in_matches(vulnerability, component, properties, cert_in_notes)

    vuln_id = str(vulnerability.get("id", "")).upper()

    # OSV advisories (GHSA-*, GO-*, RUSTSEC-*) carry CVE aliases stored as
    # xbom:cve-alias properties.  EPSS and KEV only understand CVE IDs, so
    # resolve to the first CVE alias when the primary ID is not a CVE.
    cve_aliases = [
        v.upper()
        for v in properties.get("xbom:cve-alias", [])
        if str(v).upper().startswith("CVE-")
    ]
    epss_lookup_id = vuln_id if vuln_id.startswith("CVE-") else (cve_aliases[0] if cve_aliases else vuln_id)

    epss_data = epss_scores.get(epss_lookup_id, {})
    epss_score_val: float | None = epss_data.get("epss")
    epss_pct_val: float | None = epss_data.get("percentile")
    # KEV: check both the primary ID and all CVE aliases.
    kev_listed = bool(
        (vuln_id and vuln_id in kev_set)
        or any(alias in kev_set for alias in cve_aliases)
    )

    confidence = _confidence(ref, sources, properties)
    url = _source_url(vulnerability)
    fixed_versions = sorted(set(properties.get("xbom:fixed-version", [])))
    fix_package = next(iter(properties.get("xbom:fix-package", [])), "")
    is_major_fix = "true" in {value.lower() for value in properties.get("xbom:fix-is-semver-major", [])}

    return {
        "id": str(vulnerability.get("id", "")),
        "cve_id": cve_aliases[0] if cve_aliases else (str(vulnerability.get("id", "")) if str(vulnerability.get("id", "")).upper().startswith("CVE-") else ""),
        "cve_aliases": cve_aliases,
        "component_ref": ref,
        "component_name": str(component.get("name") or ref or "unknown"),
        "component_version": str(component.get("version") or ""),
        "component_purl": str(component.get("purl") or ""),
        "description": str(vulnerability.get("description") or ""),
        "severity": severity,
        "score": score,
        "epss_score": epss_score_val,
        "epss_percentile": epss_pct_val,
        "kev_listed": kev_listed,
        "priority": _priority(severity, cert_in_matches, kev_listed=kev_listed, epss_score=epss_score_val),
        "sources": sources,
        "confidence": confidence,
        "match_basis": _match_basis(ref, properties),
        "fixed_versions": fixed_versions,
        "fix_package": fix_package,
        "fix_is_semver_major": is_major_fix,
        "patch_recommendation": _patch_recommendation(component, fixed_versions, fix_package, is_major_fix),
        "suggested_patch_commands": _patch_commands(component, fixed_versions, fix_package),
        "cert_in": cert_in_matches,
        "url": url,
    }


def _components_by_ref(components: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for component in components:
        for ref in [component.get("bom-ref"), component.get("purl")]:
            if ref:
                indexed[str(ref)] = component
    return indexed


def _first_affected_ref(vulnerability: dict[str, Any]) -> str:
    affects = vulnerability.get("affects", []) or []
    for item in affects:
        if isinstance(item, dict) and item.get("ref"):
            return str(item["ref"])
    return ""


def _properties_by_name(properties: list[dict[str, Any]]) -> dict[str, list[str]]:
    grouped: dict[str, list[str]] = {}
    for prop in properties:
        name = str(prop.get("name", ""))
        value = str(prop.get("value", ""))
        if name and value:
            grouped.setdefault(name, []).append(value)
    return grouped


def _sources(vulnerability: dict[str, Any], properties: dict[str, list[str]]) -> list[str]:
    sources = set(properties.get("xbom:enrichment-source", []))
    source_name = vulnerability.get("source", {}).get("name") if isinstance(vulnerability.get("source"), dict) else ""
    if source_name:
        sources.add(str(source_name))
    return sorted(sources) or ["xBOM"]


def _severity_and_score(vulnerability: dict[str, Any], properties: dict[str, list[str]]) -> tuple[str, float | None]:
    cert_in_severity = next(iter(properties.get("xbom:cert-in-severity", [])), "")
    ratings = vulnerability.get("ratings", []) or []
    for rating in ratings:
        severity = str(rating.get("severity") or cert_in_severity or "unknown")
        score = rating.get("score")
        return severity.lower(), score if isinstance(score, int | float) else None
    return (cert_in_severity or "unknown").lower(), None


def _cert_in_matches(
    vulnerability: dict[str, Any],
    component: dict[str, Any],
    properties: dict[str, list[str]],
    cert_in_notes: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    vuln_id = str(vulnerability.get("id", "")).upper()
    cve_aliases = {
        str(value).upper()
        for value in properties.get("xbom:cve-alias", [])
        if str(value).upper().startswith("CVE-")
    }
    property_ids = set(properties.get("xbom:cert-in-id", []))
    matches: list[dict[str, Any]] = []
    for cert_id in property_ids:
        matches.append({"id": cert_id, "title": _property_title(properties), "confidence": "exact-cve", "url": ""})

    component_name = str(component.get("name") or "").lower()
    for note in cert_in_notes:
        note_id = str(note.get("id", ""))
        if note_id in property_ids:
            continue
        cves = {str(cve).upper() for cve in note.get("cves", []) or []}
        title = str(note.get("title") or note.get("description") or "")
        if (vuln_id and vuln_id in cves) or bool(cve_aliases & cves):
            matches.append(
                {"id": note_id, "title": title, "confidence": "exact-cve", "url": str(note.get("url", ""))}
            )
        elif component_name and component_name in title.lower():
            matches.append(
                {"id": note_id, "title": title, "confidence": "weak-title", "url": str(note.get("url", ""))}
            )
    return _dedupe_cert_in_matches(matches)


def _property_title(properties: dict[str, list[str]]) -> str:
    return next(iter(properties.get("xbom:cert-in-title", [])), "")


def _dedupe_cert_in_matches(matches: list[dict[str, Any]]) -> list[dict[str, Any]]:
    deduped: dict[str, dict[str, Any]] = {}
    for match in matches:
        key = str(match.get("id", ""))
        if key and key not in deduped:
            deduped[key] = match
    return sorted(deduped.values(), key=lambda item: str(item.get("id", "")))


def _confidence(ref: str, sources: list[str], properties: dict[str, list[str]]) -> str:
    if not ref:
        return "unmapped"
    if "keyword-candidate" in properties.get("xbom:nvd-match-type", []):
        return "candidate"
    if any(source in {"OSV", "Dependency-Check", "npm audit"} for source in sources):
        return "confirmed"
    if "NVD" in sources:
        return "candidate"
    return "confirmed"


def _match_basis(ref: str, properties: dict[str, list[str]]) -> str:
    if not ref:
        return "No affected component reference present in vulnerability record."
    if "keyword-candidate" in properties.get("xbom:nvd-match-type", []):
        return "NVD keyword candidate mapped to affected component reference."
    return "Vulnerability record includes affected component reference."


def _priority(
    severity: str,
    cert_in_matches: list[dict[str, Any]],
    *,
    kev_listed: bool = False,
    epss_score: float | None = None,
) -> str:
    # KEV always wins — these are confirmed active exploits in the wild.
    if kev_listed:
        return "Immediate"
    severity_score = SEVERITY_ORDER.get(severity.lower(), 0)
    if severity_score >= 4:
        return "Immediate"
    # High EPSS elevates priority even when CVSS severity is only medium.
    if epss_score is not None and epss_score >= EPSS_HIGH_THRESHOLD:
        return "High"
    if severity_score >= 3 or cert_in_matches:
        return "High"
    if severity_score == 2:
        return "Medium"
    return "Review"


def _patch_recommendation(
    component: dict[str, Any],
    fixed_versions: list[str],
    fix_package: str = "",
    is_major_fix: bool = False,
) -> str:
    name = str(component.get("name") or "component")
    target = fix_package or name
    if fixed_versions:
        caution = " This is a semver-major update; test compatibility carefully." if is_major_fix else ""
        if target != name:
            return f"Upgrade {target} to a fixed version: {', '.join(fixed_versions)} to remediate {name}.{caution}"
        return f"Upgrade {name} to a fixed version: {', '.join(fixed_versions)}.{caution}"
    if fix_package:
        if fix_package != name:
            return f"Update {fix_package} to remediate {name}; the current intelligence did not provide an exact fixed version."
        return f"Update {name}; the current intelligence did not provide an exact fixed version."
    return f"Review the upstream advisory for {name}; no fixed version is present in the current xBOM intelligence."


def _patch_commands(component: dict[str, Any], fixed_versions: list[str], fix_package: str = "") -> list[str]:
    purl = str(component.get("purl") or "")
    name = str(component.get("name") or "")
    package_type = _purl_type(purl)
    package_name = fix_package or _purl_name(purl) or name
    if not package_name:
        return []
    if not fixed_versions:
        return [f"npm update {package_name}"] if package_type == "npm" or fix_package else []
    fixed = fixed_versions[0]
    if package_type == "pypi":
        return [f'pip install --upgrade "{package_name}>={fixed}"']
    if package_type == "npm":
        return [f"npm install {package_name}@{fixed}"]
    if package_type == "maven":
        return [f"Update Maven dependency {package_name} to version {fixed}"]
    if package_type == "golang":
        return [f"go get {package_name}@{fixed}"]
    if package_type == "cargo":
        return [f"cargo update -p {package_name} --precise {fixed}"]
    return [f"Upgrade {package_name} to {fixed}"]


def _purl_type(purl: str) -> str:
    if not purl.startswith("pkg:"):
        return ""
    return purl.removeprefix("pkg:").split("/", 1)[0].lower()


def _purl_name(purl: str) -> str:
    if not purl.startswith("pkg:") or "/" not in purl:
        return ""
    remainder = purl.removeprefix("pkg:").split("/", 1)[1]
    name = remainder.split("?", 1)[0].split("#", 1)[0].rsplit("@", 1)[0]
    return unquote(name)


def _source_url(vulnerability: dict[str, Any]) -> str:
    source = vulnerability.get("source", {})
    if isinstance(source, dict) and source.get("url"):
        return str(source["url"])
    return ""
