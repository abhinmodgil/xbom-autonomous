from __future__ import annotations

import json
import os
from typing import Any
from urllib.parse import urlparse

import requests


LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


class OllamaClient:
    def __init__(
        self,
        model: str | None = None,
        base_url: str | None = None,
        timeout: int = 120,
        session: requests.Session | None = None,
    ) -> None:
        self.model = model or os.getenv("XBOM_OLLAMA_MODEL", "foundation-sec-8b-instruct:latest")
        self.base_url = (base_url or os.getenv("XBOM_OLLAMA_BASE_URL", "http://127.0.0.1:11434")).rstrip("/")
        self.timeout = timeout
        self.session = session or requests.Session()
        self._assert_local_url()

    def generate_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        payload = {
            "model": self.model,
            "system": system_prompt,
            "prompt": user_prompt,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.0},
        }
        response = self.session.post(f"{self.base_url}/api/generate", json=payload, timeout=self.timeout)
        response.raise_for_status()
        raw = response.json().get("response", "{}")
        return _parse_json_object(raw)

    def _assert_local_url(self) -> None:
        parsed = urlparse(self.base_url)
        if parsed.scheme not in {"http", "https"} or parsed.hostname not in LOCAL_HOSTS:
            raise ValueError("Ollama base URL must point to localhost for local-first operation.")


def _parse_json_object(text: str) -> dict[str, Any]:
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise
        parsed = json.loads(text[start : end + 1])
    if not isinstance(parsed, dict):
        raise ValueError("Expected Ollama response to contain a JSON object.")
    return parsed
