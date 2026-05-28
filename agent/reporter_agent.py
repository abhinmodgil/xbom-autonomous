from __future__ import annotations

import json
from typing import Any

from agent.classifier_agent import JsonClient
from agent.context import compact_report_context
from agent.ollama_client import OllamaClient
from agent.prompts import load_prompt


def generate_report(xbom: dict[str, Any], client: JsonClient | None = None) -> dict[str, Any]:
    model_client = client or OllamaClient()
    response = model_client.generate_json(
        load_prompt("reporter_v1.md"),
        json.dumps({"xbom_summary": compact_report_context(xbom)}, sort_keys=True),
    )
    return {
        "executive_summary": str(response.get("executive_summary", "")),
        "top_risks": list(response.get("top_risks", []) or []),
        "recommended_actions": list(response.get("recommended_actions", []) or []),
    }
