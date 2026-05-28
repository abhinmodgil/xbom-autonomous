from __future__ import annotations

import json
from typing import Any

from agent.classifier_agent import JsonClient
from agent.context import compact_vulnerability
from agent.ollama_client import OllamaClient
from agent.prompts import load_prompt


def prioritise_vulnerability(
    vulnerability: dict[str, Any],
    component_context: dict[str, Any] | None = None,
    client: JsonClient | None = None,
) -> dict[str, Any]:
    model_client = client or OllamaClient()
    response = model_client.generate_json(
        load_prompt("prioritiser_v1.md"),
        json.dumps(
            {
                "vulnerability": compact_vulnerability(vulnerability),
                "component_context": component_context or {},
            },
            sort_keys=True,
        ),
    )
    priority = str(response.get("priority", "medium")).lower()
    if priority not in {"critical", "high", "medium", "low"}:
        priority = "medium"
    return {
        "vulnerability_id": vulnerability.get("id", ""),
        "priority": priority,
        "score": max(0.0, min(float(response.get("score", 0.0)), 100.0)),
        "rationale": str(response.get("rationale", "")),
    }
