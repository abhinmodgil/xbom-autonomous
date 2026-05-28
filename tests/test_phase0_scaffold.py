from __future__ import annotations

import importlib.metadata
import subprocess
from pathlib import Path

from openpyxl import load_workbook


PROJECT_ROOT = Path(__file__).resolve().parents[1]


REQUIRED_DIRS = [
    "docs",
    "docs/phase_notes",
    "docs/prompts",
    "tools",
    "agent",
    "pipeline",
    "integrations",
    "gui",
    "targets",
    "outputs",
    "tests",
    "tests/golden_dataset",
    "logs",
]

REQUIRED_FILES = [
    "README.md",
    "requirements.txt",
    "Dockerfile",
    "docker-compose.yml",
    ".env.example",
    "xbom_project_tracker.xlsx",
]

REQUIRED_SHEETS = [
    "Phases",
    "Modules",
    "Checkpoints",
    "Test Cases",
    "Outputs",
    "Tools Inventory",
    "Decisions Log",
    "Integration Roadmap",
]


def test_required_phase0_structure_exists() -> None:
    for relative_path in REQUIRED_DIRS:
        assert (PROJECT_ROOT / relative_path).is_dir(), relative_path

    for relative_path in REQUIRED_FILES:
        assert (PROJECT_ROOT / relative_path).is_file(), relative_path


def test_tracker_has_required_sheets() -> None:
    workbook = load_workbook(PROJECT_ROOT / "xbom_project_tracker.xlsx", read_only=True)
    assert workbook.sheetnames == REQUIRED_SHEETS


def test_local_toolchain_artifacts_are_present() -> None:
    assert (PROJECT_ROOT / "tools/bin/syft").is_file()
    assert (PROJECT_ROOT / "tools/bin/cyclonedx").is_file()
    assert (PROJECT_ROOT / "tools/bin/dependency-check.sh").is_symlink()
    assert importlib.metadata.version("spdx-tools") == "0.8.5"


def test_locally_executable_tools_report_versions() -> None:
    commands = [
        [PROJECT_ROOT / "tools/bin/syft", "version"],
        [PROJECT_ROOT / "tools/bin/cyclonedx", "--version"],
    ]

    for command in commands:
        completed = subprocess.run(command, capture_output=True, text=True, check=False, timeout=20)
        assert completed.returncode == 0, completed.stderr
        assert completed.stdout.strip()
