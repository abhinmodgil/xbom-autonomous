from __future__ import annotations

import hashlib
import uuid
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


TOOL_PROPERTY = "xbom:source-tools"


def _component_key(component: dict[str, Any]) -> str:
    purl = component.get("purl")
    if purl:
        return f"purl:{purl}".lower()

    group = component.get("group") or ""
    name = component.get("name") or ""
    version = component.get("version") or ""
    component_type = component.get("type") or ""
    return f"fallback:{component_type}:{group}:{name}:{version}".lower()


def _bom_ref_for(component: dict[str, Any]) -> str:
    purl = component.get("purl")
    if purl:
        digest = hashlib.sha256(purl.encode("utf-8")).hexdigest()[:24]
        return f"pkg:{digest}"

    key = _component_key(component)
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]
    return f"component:{digest}"


def _merge_lists(existing: list[Any], incoming: list[Any]) -> list[Any]:
    seen: set[str] = set()
    merged: list[Any] = []
    for item in [*existing, *incoming]:
        marker = repr(sorted(item.items())) if isinstance(item, dict) else repr(item)
        if marker in seen:
            continue
        seen.add(marker)
        merged.append(item)
    return merged


def _add_source_tool(component: dict[str, Any], tool_name: str) -> None:
    properties = component.setdefault("properties", [])
    for prop in properties:
        if prop.get("name") == TOOL_PROPERTY:
            values = {value.strip() for value in str(prop.get("value", "")).split(",") if value.strip()}
            values.add(tool_name)
            prop["value"] = ",".join(sorted(values))
            return

    properties.append({"name": TOOL_PROPERTY, "value": tool_name})


def _merge_component(existing: dict[str, Any], incoming: dict[str, Any], tool_name: str) -> dict[str, Any]:
    for field in ("licenses", "externalReferences", "properties", "hashes", "evidence"):
        if field in incoming:
            current = existing.get(field, [])
            candidate = incoming[field]
            if isinstance(current, list) and isinstance(candidate, list):
                existing[field] = _merge_lists(current, candidate)
            elif field not in existing:
                existing[field] = deepcopy(candidate)

    for field in ("description", "publisher", "scope", "copyright", "cpe"):
        if not existing.get(field) and incoming.get(field):
            existing[field] = incoming[field]

    _add_source_tool(existing, tool_name)
    return existing


def merge_cyclonedx_boms(
    scanner_boms: list[tuple[str, dict[str, Any]]],
    target_path: str,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Merge CycloneDX BOM component lists into one deterministic BOM."""

    generated = generated_at or datetime.now(timezone.utc)
    components_by_key: dict[str, dict[str, Any]] = {}
    vulnerabilities: list[dict[str, Any]] = []

    for tool_name, bom in scanner_boms:
        ref_map: dict[str, str] = {}
        for raw_component in bom.get("components", []) or []:
            if not isinstance(raw_component, dict):
                continue
            component = deepcopy(raw_component)
            original_refs = [str(ref) for ref in [component.get("bom-ref"), component.get("purl")] if ref]
            key = _component_key(component)
            merged_ref = _bom_ref_for(component)
            component["bom-ref"] = merged_ref
            for original_ref in original_refs:
                ref_map[original_ref] = merged_ref
            _add_source_tool(component, tool_name)
            if key in components_by_key:
                _merge_component(components_by_key[key], component, tool_name)
            else:
                components_by_key[key] = component
        for vulnerability in bom.get("vulnerabilities", []) or []:
            if isinstance(vulnerability, dict):
                updated = deepcopy(vulnerability)
                for affect in updated.get("affects", []) or []:
                    if isinstance(affect, dict) and affect.get("ref") in ref_map:
                        affect["ref"] = ref_map[str(affect["ref"])]
                vulnerabilities.append(updated)

    components = sorted(
        components_by_key.values(),
        key=lambda item: (
            str(item.get("purl") or ""),
            str(item.get("type") or ""),
            str(item.get("group") or ""),
            str(item.get("name") or "").lower(),
            str(item.get("version") or ""),
        ),
    )

    serial_seed = "\n".join(
        [
            str(Path(target_path).expanduser()),
            *[str(component.get("bom-ref", "")) for component in components],
        ]
    )
    serial = uuid.uuid5(uuid.NAMESPACE_URL, f"xbom-autonomous:{serial_seed}")

    merged = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": generated.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "xbom-autonomous",
                        "version": "0.1.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": Path(target_path).expanduser().name or "target",
                "bom-ref": "target:root",
            },
            "properties": [
                {"name": "xbom:phase", "value": "Phase 2"},
                {"name": "xbom:dedupe-key", "value": "purl"},
            ],
        },
        "components": components,
    }
    if vulnerabilities:
        merged["vulnerabilities"] = vulnerabilities
    return merged
