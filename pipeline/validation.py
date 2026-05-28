from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from tools.common import ToolExecutionError, resolve_binary, run_command


def validate_cyclonedx_bom(bom: dict[str, Any]) -> None:
    with tempfile.TemporaryDirectory(prefix="xbom-cdx-validate-") as tmpdir:
        bom_path = Path(tmpdir) / "bom.json"
        bom_path.write_text(json.dumps(bom, indent=2, sort_keys=True), encoding="utf-8")
        command = [
            resolve_binary("cyclonedx"),
            "validate",
            "--input-file",
            str(bom_path),
            "--input-format",
            "json",
            "--fail-on-errors",
        ]
        try:
            run_command(command)
        except ToolExecutionError:
            raise
