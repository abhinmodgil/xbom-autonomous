from __future__ import annotations

from typing import Any

from agent.classifier_agent import JsonClient, classify_component
from agent.prioritiser_agent import prioritise_vulnerability
from agent.reporter_agent import generate_report


def run_agent_layer(xbom: dict[str, Any], client: JsonClient | None = None) -> dict[str, Any]:
    classified_components = [
        classify_component(component, client=client) for component in xbom.get("components", []) or []
    ]
    component_context = {
        item["component_ref"]: item for item in classified_components if item.get("component_ref")
    }
    prioritised_vulnerabilities = [
        prioritise_vulnerability(vulnerability, component_context=component_context, client=client)
        for vulnerability in xbom.get("vulnerabilities", []) or []
    ]
    enriched = dict(xbom)
    enriched["properties"] = list(enriched.get("properties", []) or [])
    enriched["xbomClassification"] = classified_components
    enriched["xbomPrioritisation"] = prioritised_vulnerabilities
    enriched["xbomReport"] = generate_report(enriched, client=client)
    return enriched
