from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any


KEEP_PROPERTY_NAMES = {
    "syft:package:language",
    "syft:package:type",
    "xbom:source-tools",
}


def compact_component(component: dict[str, Any]) -> dict[str, Any]:
    """Keep component prompts comfortably inside a small local model context."""

    compact: dict[str, Any] = {
        "ref": component.get("bom-ref") or component.get("purl") or component.get("name", ""),
        "type": component.get("type", ""),
        "name": _safe_name(str(component.get("name", ""))),
        "version": component.get("version", ""),
        "group": component.get("group", ""),
        "purl": component.get("purl", ""),
        "cpe": component.get("cpe", ""),
        "licenses": _compact_licenses(component.get("licenses", []) or []),
        "properties": _compact_properties(component.get("properties", []) or []),
    }
    return {key: value for key, value in compact.items() if not _is_empty(value)}


def compact_vulnerability(vulnerability: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": vulnerability.get("id", ""),
        "source": vulnerability.get("source", {}),
        "ratings": vulnerability.get("ratings", [])[:2],
        "affects": vulnerability.get("affects", [])[:5],
        "properties": [
            prop
            for prop in vulnerability.get("properties", []) or []
            if str(prop.get("name", "")).startswith("xbom:")
        ][:8],
    }


def compact_report_context(xbom: dict[str, Any]) -> dict[str, Any]:
    classifications = xbom.get("xbomClassification", []) or []
    priorities = xbom.get("xbomPrioritisation", []) or []
    components = xbom.get("components", []) or []
    vulnerabilities = xbom.get("vulnerabilities", []) or []
    return {
        "component_count": len(components),
        "vulnerability_count": len(vulnerabilities),
        "classification_counts": dict(Counter(item.get("bucket", "UNKNOWN") for item in classifications)),
        "priority_counts": dict(Counter(item.get("priority", "unknown") for item in priorities)),
        "sample_components": [compact_component(component) for component in components[:10]],
        "classifications": classifications[:25],
        "prioritised_vulnerabilities": priorities[:25],
    }


def _compact_licenses(licenses: list[dict[str, Any]]) -> list[str]:
    values: list[str] = []
    for item in licenses[:3]:
        license_data = item.get("license", {}) if isinstance(item, dict) else {}
        value = license_data.get("id") or license_data.get("name")
        if value:
            values.append(str(value))
    return values


def _compact_properties(properties: list[dict[str, Any]]) -> dict[str, str]:
    compact: dict[str, str] = {}
    for prop in properties:
        name = prop.get("name")
        if name in KEEP_PROPERTY_NAMES and prop.get("value") is not None:
            compact[str(name)] = str(prop["value"])
    return compact


def _is_empty(value: Any) -> bool:
    return value is None or value == "" or value == [] or value == {}


def _safe_name(name: str) -> str:
    if name.startswith("/") or "/Users/" in name:
        return Path(name).name
    return name
