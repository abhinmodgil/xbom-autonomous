from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tools.common import PROJECT_ROOT


def build_siem_alert(trace_id: str, severity: str, title: str, details: dict[str, Any]) -> dict[str, Any]:
    return {
        "trace_id": trace_id,
        "severity": severity.upper(),
        "title": title,
        "details": details,
        "schema": "xbom.alert.v1",
    }


def write_alert(alert: dict[str, Any], path: Path | None = None) -> Path:
    destination = path or PROJECT_ROOT / "logs" / "alerts.jsonl"
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(alert, sort_keys=True) + "\n")
    return destination
