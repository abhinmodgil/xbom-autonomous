from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from tools.common import parse_json, resolve_binary, resolve_target, run_command


def scan(target_path: str) -> dict[str, Any]:
    target = resolve_target(target_path)
    syft_command = [resolve_binary("syft"), "scan", target, "-o", "spdx-json", "-q"]
    syft_completed = run_command(syft_command)
    spdx_document = parse_json(syft_completed.stdout, syft_command)

    with tempfile.TemporaryDirectory(prefix="xbom-spdx-") as tmpdir:
        spdx_path = Path(tmpdir) / "bom.spdx.json"
        spdx_path.write_text(json.dumps(spdx_document, indent=2), encoding="utf-8")
        validate_command = [resolve_binary("pyspdxtools"), "--infile", str(spdx_path)]
        validation = run_command(validate_command)

    return {
        "tool": "spdx-tools",
        "target": target,
        "format": "spdx-json",
        "command": validate_command,
        "producer_command": syft_command,
        "validation_stdout": validation.stdout,
        "validation_stderr": validation.stderr,
        "spdx": spdx_document,
    }
