from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from tools.common import parse_json, resolve_binary, resolve_target, run_command


def scan(target_path: str) -> dict[str, Any]:
    target = resolve_target(target_path)
    syft_command = [resolve_binary("syft"), "scan", target, "-o", "cyclonedx-json", "-q"]
    syft_completed = run_command(syft_command)
    bom = parse_json(syft_completed.stdout, syft_command)

    with tempfile.TemporaryDirectory(prefix="xbom-cyclonedx-") as tmpdir:
        bom_path = Path(tmpdir) / "bom.cdx.json"
        bom_path.write_text(json.dumps(bom, indent=2), encoding="utf-8")
        validate_command = [
            resolve_binary("cyclonedx"),
            "validate",
            "--input-file",
            str(bom_path),
            "--input-format",
            "json",
            "--fail-on-errors",
        ]
        validation = run_command(validate_command)

    return {
        "tool": "cyclonedx-cli",
        "target": target,
        "format": "cyclonedx-json",
        "command": validate_command,
        "producer_command": syft_command,
        "validation_stdout": validation.stdout,
        "validation_stderr": validation.stderr,
        "bom": bom,
    }
