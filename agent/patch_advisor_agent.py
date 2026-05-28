from __future__ import annotations

import json
from typing import Any

from agent.classifier_agent import JsonClient
from agent.ollama_client import OllamaClient
from agent.prompts import load_prompt


def explain_patch_for_finding(
    finding: dict[str, Any],
    client: JsonClient | None = None,
    *,
    use_llm: bool = True,
) -> dict[str, Any]:
    compact = _compact_finding(finding)
    if not use_llm:
        fallback = _fallback_advice(compact)
        fallback["model_skipped"] = "Local LLM not requested; showing deterministic patch guidance."
        return fallback

    if compact["confidence"] != "confirmed":
        fallback = _fallback_advice(compact)
        fallback["model_skipped"] = "Local LLM skipped because this finding is not confirmed. Review the candidate match before patching."
        return fallback

    model_client = client or OllamaClient()
    try:
        response = model_client.generate_json(
            load_prompt("patch_advisor_v1.md"),
            json.dumps({"finding": compact}, sort_keys=True),
        )
    except Exception as exc:
        fallback = _fallback_advice(compact)
        fallback["model_error"] = str(exc)
        return fallback
    return _normalise_advice(response, compact)


def _compact_finding(finding: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(finding.get("id", "")),
        "component_name": str(finding.get("component_name", "")),
        "component_version": str(finding.get("component_version", "")),
        "component_purl": str(finding.get("component_purl", "")),
        "severity": str(finding.get("severity", "")),
        "score": finding.get("score"),
        "priority": str(finding.get("priority", "")),
        "sources": list(finding.get("sources", []) or [])[:5],
        "confidence": str(finding.get("confidence", "")),
        "description": _truncate(str(finding.get("description", "")), 900),
        "fixed_versions": list(finding.get("fixed_versions", []) or [])[:10],
        "patch_recommendation": str(finding.get("patch_recommendation", "")),
        "suggested_patch_commands": list(finding.get("suggested_patch_commands", []) or [])[:5],
        "cert_in": list(finding.get("cert_in", []) or [])[:5],
        "url": str(finding.get("url", "")),
    }


def _normalise_advice(response: dict[str, Any], finding: dict[str, Any]) -> dict[str, Any]:
    fallback = _fallback_advice(finding)
    return {
        "plain_english": str(response.get("plain_english") or fallback["plain_english"]),
        "why_affected": str(response.get("why_affected") or fallback["why_affected"]),
        "patch_recommendation": str(response.get("patch_recommendation") or fallback["patch_recommendation"]),
        "suggested_commands": _string_list(response.get("suggested_commands")) or fallback["suggested_commands"],
        "validation_steps": _string_list(response.get("validation_steps")) or fallback["validation_steps"],
        "rollback_notes": str(response.get("rollback_notes") or fallback["rollback_notes"]),
        "confidence": str(response.get("confidence") or fallback["confidence"]),
        "sources_used": _string_list(response.get("sources_used")) or fallback["sources_used"],
    }


def _fallback_advice(finding: dict[str, Any]) -> dict[str, Any]:
    component = finding.get("component_name") or "the affected component"
    vulnerability_id = finding.get("id") or "the vulnerability"
    confidence = str(finding.get("confidence") or "review")
    recommendation = finding.get("patch_recommendation") or (
        f"Review upstream advisories for {component}; no fixed version was available in the current data."
    )
    if confidence != "confirmed":
        plain_english = f"{vulnerability_id} is a {confidence} match for {component}, not a confirmed affected dependency."
        why_affected = "The current evidence is not strong enough to recommend an automatic patch without human review."
        recommendation = f"Review the source advisory and confirm that {component} is truly affected before changing dependencies."
    else:
        plain_english = f"{vulnerability_id} is mapped to {component} in the loaded xBOM."
        why_affected = str(finding.get("match_basis") or "The vulnerability record is associated with this component.")
    return {
        "plain_english": plain_english,
        "why_affected": why_affected,
        "patch_recommendation": recommendation,
        "suggested_commands": list(finding.get("suggested_patch_commands", []) or []),
        "validation_steps": [
            "Apply the dependency update in a branch.",
            "Run the project test suite.",
            "Regenerate the xBOM and confirm the finding no longer appears.",
        ],
        "rollback_notes": "Keep the previous lockfile or dependency manifest version available so the change can be reverted if tests fail.",
        "confidence": confidence,
        "sources_used": list(finding.get("sources", []) or []),
    }


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if str(item).strip()]


def _truncate(value: str, limit: int) -> str:
    if len(value) <= limit:
        return value
    return value[: limit - 3].rstrip() + "..."
