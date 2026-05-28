from __future__ import annotations

import os
from typing import Any

import requests


class WazuhConnector:
    def __init__(self, url: str | None = None, token: str | None = None, session: requests.Session | None = None) -> None:
        self.url = (url or os.getenv("WAZUH_URL", "")).rstrip("/")
        self.token = token or os.getenv("WAZUH_API_KEY", "")
        self.session = session or requests.Session()

    def enabled(self) -> bool:
        return bool(self.url and self.token)

    def build_event(self, alert: dict[str, Any]) -> dict[str, Any]:
        return {"rule": {"groups": ["xbom", "supply_chain"]}, "alert": alert}

    def push_event(self, event: dict[str, Any]) -> dict[str, Any]:
        if not self.enabled():
            raise RuntimeError("Wazuh integration is not configured.")
        response = self.session.post(
            f"{self.url}/manager/logs",
            json=event,
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
            timeout=30,
        )
        response.raise_for_status()
        return response.json() if response.content else {"status": "accepted"}
