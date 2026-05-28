from __future__ import annotations

import os
from typing import Any

import requests


class MISPConnector:
    def __init__(self, url: str | None = None, api_key: str | None = None, session: requests.Session | None = None) -> None:
        self.url = (url or os.getenv("MISP_URL", "")).rstrip("/")
        self.api_key = api_key or os.getenv("MISP_API_KEY", "")
        self.session = session or requests.Session()

    def enabled(self) -> bool:
        return bool(self.url and self.api_key)

    def build_event(self, xbom: dict[str, Any]) -> dict[str, Any]:
        return {
            "Event": {
                "info": "Autonomous xBOM vulnerability intelligence",
                "distribution": "0",
                "threat_level_id": "2",
                "analysis": "1",
                "Attribute": [
                    {
                        "type": "comment",
                        "category": "External analysis",
                        "value": (
                            f"components={len(xbom.get('components', []) or [])} "
                            f"vulnerabilities={len(xbom.get('vulnerabilities', []) or [])}"
                        ),
                    }
                ],
            }
        }

    def push_event(self, event: dict[str, Any]) -> dict[str, Any]:
        if not self.enabled():
            raise RuntimeError("MISP integration is not configured.")
        response = self.session.post(
            f"{self.url}/events/add",
            json=event,
            headers={"Authorization": self.api_key, "Accept": "application/json", "Content-Type": "application/json"},
            timeout=30,
        )
        response.raise_for_status()
        return response.json() if response.content else {"status": "accepted"}
