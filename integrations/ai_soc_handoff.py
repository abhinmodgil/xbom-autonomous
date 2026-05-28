from __future__ import annotations

import os
from typing import Any

import requests


def build_handoff_payload(trace_id: str, xbom: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": "xbom.ai_soc_handoff.v1",
        "trace_id": trace_id,
        "component_count": len(xbom.get("components", []) or []),
        "vulnerability_count": len(xbom.get("vulnerabilities", []) or []),
        "classification_count": len(xbom.get("xbomClassification", []) or []),
    }


class AISOCClient:
    def __init__(self, url: str | None = None, token: str | None = None, session: requests.Session | None = None) -> None:
        self.url = url or os.getenv("AI_SOC_HANDOFF_URL", "")
        self.token = token or os.getenv("AI_SOC_HANDOFF_TOKEN", "")
        self.session = session or requests.Session()

    def enabled(self) -> bool:
        return bool(self.url and self.token)

    def push_handoff(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.enabled():
            raise RuntimeError("AI SOC handoff is not configured.")
        response = self.session.post(
            self.url,
            json=payload,
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
            timeout=30,
        )
        response.raise_for_status()
        return response.json() if response.content else {"status": "accepted"}
