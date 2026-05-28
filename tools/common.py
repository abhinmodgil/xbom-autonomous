from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[1]
TOOLS_BIN = PROJECT_ROOT / "tools" / "bin"
VENV_BIN = PROJECT_ROOT / ".venv" / "bin"
DEFAULT_TIMEOUT_SECONDS = 300


class ToolExecutionError(RuntimeError):
    def __init__(self, command: list[str], returncode: int, stdout: str, stderr: str) -> None:
        self.command = command
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        super().__init__(f"Command failed ({returncode}): {' '.join(command)}")


def resolve_binary(name: str) -> str:
    candidates = [
        TOOLS_BIN / name,
        VENV_BIN / name,
        PROJECT_ROOT / "tools" / "dependency-check" / "dependency-check" / "bin" / name,
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)

    resolved = shutil.which(name)
    if resolved:
        return resolved

    raise FileNotFoundError(f"Required tool binary not found: {name}")


def resolve_target(target_path: str) -> str:
    target = Path(target_path).expanduser()
    if target.exists():
        target = target.resolve()
        if target.is_dir():
            return f"dir:{target}"
        if target.is_file() and target.name in {"image.txt", "reference.txt", "image-reference.txt"}:
            for line in target.read_text(encoding="utf-8").splitlines():
                stripped = line.strip()
                if stripped and not stripped.startswith("#"):
                    return stripped
        return f"file:{target}"

    return target_path


def target_mount_path(target_path: str) -> Path:
    target = Path(target_path).expanduser()
    if not target.exists():
        raise FileNotFoundError(f"Dependency-Check wrapper requires a local filesystem target: {target_path}")
    return target.resolve()


def run_command(command: list[str], timeout: int = DEFAULT_TIMEOUT_SECONDS) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(command, capture_output=True, text=True, check=False, timeout=timeout)
    if completed.returncode != 0:
        raise ToolExecutionError(command, completed.returncode, completed.stdout, completed.stderr)
    return completed


def parse_json(text: str, command: list[str]) -> dict[str, Any]:
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ToolExecutionError(command, 1, text, f"Invalid JSON output: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ToolExecutionError(command, 1, text, "Expected JSON object output.")
    return parsed


def docker_available() -> bool:
    return shutil.which("docker") is not None


def dependency_check_should_update() -> bool:
    return os.getenv("XBOM_DEPENDENCY_CHECK_UPDATE", "").lower() in {"1", "true", "yes"}
