from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from tools.common import (
    PROJECT_ROOT,
    dependency_check_should_update,
    docker_available,
    parse_json,
    resolve_binary,
    run_command,
    target_mount_path,
)


DEPENDENCY_CHECK_DATA = PROJECT_ROOT / "tools" / "dependency-check-data"
LOCAL_FIRST_FLAGS = [
    "--disableOssIndex",
    "--disableNodeAudit",
    "--disableYarnAudit",
    "--disablePnpmAudit",
]


def _host_command(target: Path, output_dir: Path) -> list[str]:
    command = [
        resolve_binary("dependency-check.sh"),
        "--project",
        "xbom-autonomous",
        "--scan",
        str(target),
        "--format",
        "JSON",
        "--out",
        str(output_dir),
        "--data",
        str(DEPENDENCY_CHECK_DATA),
        *LOCAL_FIRST_FLAGS,
    ]
    if not dependency_check_should_update():
        command.append("--noupdate")
    return command


def _docker_command(target: Path, output_dir: Path) -> list[str]:
    command = [
        "docker",
        "run",
        "--rm",
        "-v",
        f"{target}:/scan:ro",
        "-v",
        f"{output_dir}:/out",
        "-v",
        f"{DEPENDENCY_CHECK_DATA}:/data",
        "xbom-autonomous:phase0",
        "dependency-check.sh",
        "--project",
        "xbom-autonomous",
        "--scan",
        "/scan",
        "--format",
        "JSON",
        "--out",
        "/out",
        "--data",
        "/data",
        *LOCAL_FIRST_FLAGS,
    ]
    if not dependency_check_should_update():
        command.append("--noupdate")
    return command


def scan(target_path: str) -> dict[str, Any]:
    target = target_mount_path(target_path)
    DEPENDENCY_CHECK_DATA.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="xbom-depcheck-") as tmpdir:
        output_dir = Path(tmpdir)
        command = _docker_command(target, output_dir) if docker_available() else _host_command(target, output_dir)
        completed = run_command(command, timeout=1800)
        report_path = output_dir / "dependency-check-report.json"
        report = parse_json(report_path.read_text(encoding="utf-8"), command)

    return {
        "tool": "dependency-check",
        "target": str(target),
        "format": "dependency-check-json",
        "command": command,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "report": report,
    }
