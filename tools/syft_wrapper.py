from __future__ import annotations

from typing import Any

from tools.common import parse_json, resolve_binary, resolve_target, run_command


def scan(target_path: str) -> dict[str, Any]:
    target = resolve_target(target_path)
    command = [resolve_binary("syft"), "scan", target, "-o", "cyclonedx-json", "-q"]
    completed = run_command(command)
    bom = parse_json(completed.stdout, command)

    return {
        "tool": "syft",
        "target": target,
        "format": "cyclonedx-json",
        "command": command,
        "bom": bom,
    }
