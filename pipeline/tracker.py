from __future__ import annotations

import argparse
import shutil
import subprocess
from datetime import date, datetime
from pathlib import Path
from typing import Iterable

from openpyxl import Workbook, load_workbook
from openpyxl.formatting.rule import FormulaRule
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter


PROJECT_ROOT = Path(__file__).resolve().parents[1]
TRACKER_PATH = PROJECT_ROOT / "xbom_project_tracker.xlsx"


SHEETS: dict[str, list[str]] = {
    "Phases": ["Phase", "Title", "Goal", "Status", "Start Date", "End Date", "Notes"],
    "Modules": [
        "Module ID",
        "Module Name",
        "Phase",
        "Description",
        "Inputs",
        "Outputs",
        "Dependencies",
        "Status",
        "Owner",
        "File Path",
    ],
    "Checkpoints": [
        "Checkpoint ID",
        "Phase",
        "Module",
        "Description",
        "Success Criteria",
        "Status",
        "Date Verified",
        "Verified By",
        "Notes",
    ],
    "Test Cases": [
        "Test ID",
        "Module",
        "Test Type (Unit/Integration/Regression)",
        "Description",
        "Input",
        "Expected Output",
        "Actual Output",
        "Status (Pass/Fail/Pending)",
        "Date",
        "Notes",
    ],
    "Outputs": [
        "Output ID",
        "Phase",
        "Module",
        "File Path",
        "Format",
        "Size",
        "Generated On",
        "Validated (Y/N)",
        "Notes",
    ],
    "Tools Inventory": [
        "Tool",
        "Version",
        "Purpose",
        "Install Method",
        "Verified Working",
        "License",
        "Reference Link",
    ],
    "Decisions Log": [
        "Date",
        "Decision",
        "Rationale",
        "Alternatives Considered",
        "Impact",
    ],
    "Integration Roadmap": [
        "Target System",
        "Integration Type",
        "Phase Planned",
        "Status",
        "Notes",
    ],
}


PHASE_ROWS = [
    [
        "Phase 0",
        "Environment Setup & Tracker Initialisation",
        "Create isolated scaffold, reproducible environment, tracker, and scanner inventory.",
        "Pending",
        "",
        "",
        "Stop after completion and confirm before Phase 1.",
    ],
    [
        "Phase 1",
        "Manual Tool Wrappers",
        "Wrap Syft, CycloneDX CLI, Dependency-Check, and SPDX Tools behind scan functions.",
        "Pending",
        "",
        "",
        "CLI only.",
    ],
    [
        "Phase 2",
        "Deterministic Pipeline",
        "Merge, deduplicate, enrich, validate, and emit canonical CycloneDX SBOM.",
        "Pending",
        "",
        "",
        "OSV/NVD calls must be logged.",
    ],
    [
        "Phase 3",
        "AI Agent Layer",
        "Use local Ollama agents for xBOM classification, prioritisation, and reports.",
        "Pending",
        "",
        "",
        "Foundation-Sec-8B primary; Llama 3.1 8B fallback.",
    ],
    [
        "Phase 4",
        "Productisation & Continuous Operation",
        "Add scheduler, watcher, storage, signatures, alerting, observability, and stubs.",
        "Pending",
        "",
        "",
        "Unattended operation checkpoint.",
    ],
    [
        "Phase 5",
        "Web GUI",
        "Build professional browser UI for scans, xBOM viewing, queues, reports, and settings.",
        "Pending",
        "",
        "",
        "React + Tailwind planned.",
    ],
    [
        "Phase 6",
        "Real Integrations",
        "Implement AI SOC handoff, MISP publishing, and Wazuh integration.",
        "Pending",
        "",
        "",
        "Future phase.",
    ],
]


MODULE_ROWS = [
    [
        "M0-001",
        "Project Scaffold",
        "Phase 0",
        "Repository layout, baseline docs, config templates, and reproducible runtime files.",
        "Project brief",
        "Folder structure, README, Dockerfile, docker-compose.yml, .env.example",
        "Python 3.11, Docker",
        "In Progress",
        "Codex",
        ".",
    ],
    [
        "M0-002",
        "Master Tracker",
        "Phase 0",
        "Programmatic Excel tracker with formatted sheets and phase/module/checkpoint records.",
        "Project brief tracker schema",
        "xbom_project_tracker.xlsx",
        "openpyxl",
        "In Progress",
        "Codex",
        "pipeline/tracker.py",
    ],
    [
        "M0-003",
        "Toolchain Inventory",
        "Phase 0",
        "Pinned scanner toolchain and local verification log.",
        "Local CLI availability and pinned versions",
        "Tools Inventory sheet",
        "Syft, CycloneDX CLI, Dependency-Check, SPDX Tools",
        "In Progress",
        "Codex",
        "requirements.txt, Dockerfile",
    ],
]


CHECKPOINT_ROWS = [
    [
        "CP0-001",
        "Phase 0",
        "Project Scaffold",
        "Folder structure exists exactly as requested.",
        "Required directories and baseline files are present.",
        "Pending",
        "",
        "Codex",
        "",
    ],
    [
        "CP0-002",
        "Phase 0",
        "Master Tracker",
        "Tracker workbook exists with all 8 sheets and formatting.",
        "Workbook opens, headers are frozen, and status colours are applied.",
        "Pending",
        "",
        "Codex",
        "",
    ],
    [
        "CP0-003",
        "Phase 0",
        "Toolchain Inventory",
        "Scanner tools are installed or clearly marked blocked with evidence.",
        "Versions are logged in Tools Inventory.",
        "Pending",
        "",
        "Codex",
        "",
    ],
]


TEST_ROWS = [
    [
        "T0-001",
        "Project Scaffold",
        "Integration",
        "Verify required Phase 0 files and folders exist.",
        "xbom-autonomous/",
        "All required paths are present.",
        "Pending",
        "Pending",
        "",
        "",
    ],
    [
        "T0-002",
        "Master Tracker",
        "Unit",
        "Verify tracker has exactly the required 8 sheets.",
        "xbom_project_tracker.xlsx",
        "Workbook contains required sheet names.",
        "Pending",
        "Pending",
        "",
        "",
    ],
    [
        "T0-003",
        "Toolchain Inventory",
        "Integration",
        "Verify scanner/version commands can run locally.",
        "Local PATH and project virtual environment",
        "Versions captured for all required scanner tools.",
        "Pending",
        "Pending",
        "",
        "",
    ],
]


DECISION_ROWS = [
    [
        str(date.today()),
        "Plan Phase 5 with React + Tailwind.",
        "User asked for the best professional-looking GUI; the product needs dashboards, queues, filters, and rich xBOM navigation.",
        "HTMX for minimal dependencies.",
        "Adds frontend dependency complexity in Phase 5 but improves UX capacity.",
    ],
    [
        str(date.today()),
        "Prepare GitHub later; keep repository local for now.",
        "User requested GitHub preparation later.",
        "Immediate GitHub remote setup.",
        "Local git repository is initialized without remote configuration.",
    ],
    [
        str(date.today()),
        "Use local Ollama Foundation-Sec-8B as the primary Phase 3 LLM target.",
        "User confirmed Ollama and Foundation-Sec-8B are already running locally on Mac mini.",
        "vLLM or SaaS inference.",
        "Preserves local-first sovereignty and avoids external LLM calls.",
    ],
]


ROADMAP_ROWS = [
    ["AI SOC", "Agent handoff", "Future", "Stub", "-"],
    ["MISP", "STIX/MISP event push", "Future", "Stub", "-"],
    ["Wazuh", "Custom decoder + rules + API", "Future", "Stub", "-"],
]


TOOL_DEFINITIONS = [
    {
        "tool": "Syft",
        "binary": "syft",
        "version_command": ["tools/bin/syft", "version"],
        "pinned_version": "1.44.0",
        "purpose": "Generate SBOMs from source directories, filesystems, and container images.",
        "install_method": "Local pinned darwin/arm64 binary in tools/bin; Dockerfile pinned linux/amd64 binary.",
        "license": "Apache-2.0",
        "reference": "https://github.com/anchore/syft",
    },
    {
        "tool": "CycloneDX CLI",
        "binary": "cyclonedx",
        "version_command": ["tools/bin/cyclonedx", "--version"],
        "pinned_version": "0.32.0",
        "purpose": "Validate, merge, diff, convert, sign, and verify CycloneDX BOMs.",
        "install_method": "Local pinned osx-arm64 binary in tools/bin; Dockerfile pinned linux-x64 binary.",
        "license": "Apache-2.0",
        "reference": "https://github.com/CycloneDX/cyclonedx-cli",
    },
    {
        "tool": "OWASP Dependency-Check",
        "binary": "dependency-check.sh",
        "version_command": ["tools/bin/dependency-check.sh", "--version"],
        "pinned_version": "12.1.9",
        "purpose": "Detect publicly disclosed vulnerabilities in project dependencies.",
        "install_method": "Local pinned release zip in tools/dependency-check; Dockerfile installs OpenJDK 17.",
        "license": "Apache-2.0",
        "reference": "https://github.com/dependency-check/DependencyCheck",
    },
    {
        "tool": "SPDX Tools",
        "binary": "pyspdxtools",
        "version_command": [
            ".venv/bin/python",
            "-c",
            "import importlib.metadata; print(importlib.metadata.version('spdx-tools'))",
        ],
        "pinned_version": "0.8.5",
        "purpose": "Parse, validate, and convert SPDX documents.",
        "install_method": "Python package pinned in requirements.txt and installed in .venv.",
        "license": "Apache-2.0",
        "reference": "https://pypi.org/project/spdx-tools/",
    },
]


STATUS_FILLS = {
    "DONE": PatternFill("solid", fgColor="C6EFCE"),
    "PASS": PatternFill("solid", fgColor="C6EFCE"),
    "IN PROGRESS": PatternFill("solid", fgColor="FFEB9C"),
    "FAIL": PatternFill("solid", fgColor="FFC7CE"),
    "BLOCKED": PatternFill("solid", fgColor="FFC7CE"),
    "PENDING": PatternFill("solid", fgColor="D9E1F2"),
    "STUB": PatternFill("solid", fgColor="D9E1F2"),
}


def _style_sheet(ws) -> None:
    header_fill = PatternFill("solid", fgColor="1F4E78")
    header_font = Font(color="FFFFFF", bold=True)
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions

    for cell in ws[1]:
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)

    for row in ws.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(vertical="top", wrap_text=True)

    for column_cells in ws.columns:
        max_len = max(len(str(cell.value)) if cell.value is not None else 0 for cell in column_cells)
        width = min(max(max_len + 2, 12), 55)
        ws.column_dimensions[get_column_letter(column_cells[0].column)].width = width

    for row_idx in range(2, ws.max_row + 1):
        ws.row_dimensions[row_idx].height = 36

    for col in range(1, ws.max_column + 1):
        column = get_column_letter(col)
        for status, fill in STATUS_FILLS.items():
            ws.conditional_formatting.add(
                f"{column}2:{column}{max(ws.max_row, 2)}",
                FormulaRule(formula=[f'UPPER({column}2)="{status}"'], fill=fill),
            )


def _append_rows(ws, rows: Iterable[list[str]]) -> None:
    for row in rows:
        ws.append(row)


def _upsert_rows(ws, key_col: int, rows: Iterable[list[str]]) -> None:
    existing = {ws.cell(row=row, column=key_col).value: row for row in range(2, ws.max_row + 1)}
    for values in rows:
        key = values[key_col - 1]
        if key in existing:
            row_number = existing[key]
            for column, value in enumerate(values, start=1):
                ws.cell(row=row_number, column=column).value = value
        else:
            ws.append(values)


def initialize_tracker() -> None:
    wb = Workbook()
    default = wb.active
    wb.remove(default)

    for sheet_name, headers in SHEETS.items():
        ws = wb.create_sheet(sheet_name)
        ws.append(headers)

    _append_rows(wb["Phases"], PHASE_ROWS)
    _append_rows(wb["Modules"], MODULE_ROWS)
    _append_rows(wb["Checkpoints"], CHECKPOINT_ROWS)
    _append_rows(wb["Test Cases"], TEST_ROWS)
    _append_rows(wb["Decisions Log"], DECISION_ROWS)
    _append_rows(wb["Integration Roadmap"], ROADMAP_ROWS)
    update_tool_inventory(wb=wb)

    for ws in wb.worksheets:
        _style_sheet(ws)

    wb.save(TRACKER_PATH)


def _resolve_command(command: list[str]) -> list[str] | None:
    binary = command[0]
    candidate = PROJECT_ROOT / binary
    if candidate.exists():
        return [str(candidate), *command[1:]]

    resolved = shutil.which(binary)
    if resolved:
        return [resolved, *command[1:]]
    return None


def _run_version(command: list[str]) -> tuple[str, str]:
    resolved_command = _resolve_command(command)
    if not resolved_command:
        return "Not found", "N"

    try:
        completed = subprocess.run(
            resolved_command,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
            cwd=PROJECT_ROOT,
        )
    except Exception as exc:  # pragma: no cover - defensive diagnostics for workstation variance.
        return f"Error: {exc}", "N"

    output = (completed.stdout or completed.stderr).strip().splitlines()
    version = output[0] if output else f"Exit code {completed.returncode}"
    return version[:120], "Y" if completed.returncode == 0 else "N"


def update_tool_inventory(wb: Workbook | None = None) -> None:
    own_workbook = wb is None
    if wb is None:
        wb = load_workbook(TRACKER_PATH)

    ws = wb["Tools Inventory"]
    ws.delete_rows(2, max(ws.max_row - 1, 1))

    for item in TOOL_DEFINITIONS:
        observed_version, verified = _run_version(item["version_command"])
        version = item["pinned_version"]
        notes = (
            item["install_method"]
            if verified == "Y"
            else f"{item['install_method']} Observed local state: {observed_version}."
        )
        ws.append(
            [
                item["tool"],
                version,
                item["purpose"],
                notes,
                verified,
                item["license"],
                item["reference"],
            ]
        )

    if own_workbook:
        for worksheet in wb.worksheets:
            _style_sheet(worksheet)
        wb.save(TRACKER_PATH)


def mark_phase0_complete() -> None:
    wb = load_workbook(TRACKER_PATH)
    today = str(date.today())
    generated_on = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    ws = wb["Phases"]
    for row in range(2, ws.max_row + 1):
        if ws.cell(row=row, column=1).value == "Phase 0":
            ws.cell(row=row, column=4).value = "Done"
            ws.cell(row=row, column=5).value = today
            ws.cell(row=row, column=6).value = today
            ws.cell(row=row, column=7).value = (
                "Phase 0 scaffold, tracker, docs, pins, tests, and Docker scanner verification completed."
            )
            break

    for sheet_name, key_col in [("Modules", 3), ("Checkpoints", 2)]:
        ws = wb[sheet_name]
        status_col = 8 if sheet_name == "Modules" else 6
        date_col = 7 if sheet_name == "Checkpoints" else None
        for row in range(2, ws.max_row + 1):
            if ws.cell(row=row, column=key_col).value == "Phase 0":
                ws.cell(row=row, column=status_col).value = "Done"
                if date_col:
                    ws.cell(row=row, column=date_col).value = today

    tests = wb["Test Cases"]
    for row in range(2, tests.max_row + 1):
        if str(tests.cell(row=row, column=1).value).startswith("T0-"):
            tests.cell(row=row, column=7).value = "pytest passed; Docker scanner verification passed."
            tests.cell(row=row, column=8).value = "Pass"
            tests.cell(row=row, column=9).value = today

    update_tool_inventory(wb=wb)

    tools = wb["Tools Inventory"]
    for row in range(2, tools.max_row + 1):
        tool_name = tools.cell(row=row, column=1).value
        if tool_name == "OWASP Dependency-Check":
            tools.cell(row=row, column=4).value = (
                "Local pinned release zip in tools/dependency-check; Docker image installs OpenJDK 17 "
                "and verified dependency-check.sh --version successfully. Host execution still requires "
                "a host Java runtime."
            )
            tools.cell(row=row, column=5).value = "Y"
        elif tool_name in {"Syft", "CycloneDX CLI", "SPDX Tools"}:
            current = tools.cell(row=row, column=4).value or ""
            if "Docker image verified" not in current:
                tools.cell(row=row, column=4).value = f"{current} Docker image verified successfully."
            tools.cell(row=row, column=5).value = "Y"

    outputs = wb["Outputs"]
    existing_outputs = {
        outputs.cell(row=row, column=1).value: row for row in range(2, outputs.max_row + 1)
    }
    output_rows = [
        [
            "O0-001",
            "Phase 0",
            "Master Tracker",
            "xbom_project_tracker.xlsx",
            "XLSX",
            f"{TRACKER_PATH.stat().st_size} bytes",
            generated_on,
            "Y",
            "Formatted tracker with all required sheets.",
        ],
        [
            "O0-002",
            "Phase 0",
            "Phase Notes",
            "docs/phase_notes/phase0_session1.md",
            "Markdown",
            f"{(PROJECT_ROOT / 'docs/phase_notes/phase0_session1.md').stat().st_size} bytes",
            generated_on,
            "Y",
            "Session note with context and next steps.",
        ],
        [
            "O0-003",
            "Phase 0",
            "Completion Report",
            "docs/phase_notes/phase0_completion_report.md",
            "Markdown",
            f"{(PROJECT_ROOT / 'docs/phase_notes/phase0_completion_report.md').stat().st_size} bytes",
            generated_on,
            "Y",
            "Phase 0 report updated after Docker verification.",
        ],
    ]
    for output_row in output_rows:
        if output_row[0] in existing_outputs:
            row_number = existing_outputs[output_row[0]]
            for column, value in enumerate(output_row, start=1):
                outputs.cell(row=row_number, column=column).value = value
        else:
            outputs.append(output_row)

    decisions = wb["Decisions Log"]
    existing_decisions = {
        decisions.cell(row=row, column=2).value for row in range(2, decisions.max_row + 1)
    }
    completion_decision = [
        today,
        "Use Docker sandbox verification for Dependency-Check in Phase 0.",
        "The host has no Java runtime, and installing host Java would touch outside the isolated project folder.",
        "Install host Java globally; leave Phase 0 blocked.",
        "Phase 0 can complete while preserving the isolated-folder constraint.",
    ]
    if completion_decision[1] not in existing_decisions:
        decisions.append(completion_decision)

    for worksheet in wb.worksheets:
        _style_sheet(worksheet)
    wb.save(TRACKER_PATH)


def mark_phase0_blocked() -> None:
    wb = load_workbook(TRACKER_PATH)
    today = str(date.today())
    phase_note = (
        "Scaffold, tracker, venv, pinned dependencies, local Syft/CycloneDX/SPDX verification, "
        "and tests completed. Blocked on host Dependency-Check execution because Java runtime is "
        "not installed, and Docker build could not complete due Docker Hub metadata/proxy hang."
    )

    phases = wb["Phases"]
    for row in range(2, phases.max_row + 1):
        if phases.cell(row=row, column=1).value == "Phase 0":
            phases.cell(row=row, column=4).value = "Blocked"
            phases.cell(row=row, column=5).value = today
            phases.cell(row=row, column=6).value = ""
            phases.cell(row=row, column=7).value = phase_note
            break

    modules = wb["Modules"]
    for row in range(2, modules.max_row + 1):
        module_id = modules.cell(row=row, column=1).value
        if module_id in {"M0-001", "M0-002"}:
            modules.cell(row=row, column=8).value = "Done"
        elif module_id == "M0-003":
            modules.cell(row=row, column=8).value = "Blocked"

    checkpoints = wb["Checkpoints"]
    for row in range(2, checkpoints.max_row + 1):
        checkpoint_id = checkpoints.cell(row=row, column=1).value
        if checkpoint_id in {"CP0-001", "CP0-002"}:
            checkpoints.cell(row=row, column=6).value = "Done"
            checkpoints.cell(row=row, column=7).value = today
            checkpoints.cell(row=row, column=9).value = "Verified by pytest and workbook creation."
        elif checkpoint_id == "CP0-003":
            checkpoints.cell(row=row, column=6).value = "Blocked"
            checkpoints.cell(row=row, column=7).value = today
            checkpoints.cell(row=row, column=9).value = (
                "Syft, CycloneDX CLI, and SPDX Tools verified. Dependency-Check installed but "
                "requires Java on host; Docker build blocked at Docker Hub metadata step."
            )

    tests = wb["Test Cases"]
    for row in range(2, tests.max_row + 1):
        test_id = tests.cell(row=row, column=1).value
        if test_id in {"T0-001", "T0-002"}:
            tests.cell(row=row, column=7).value = "pytest passed."
            tests.cell(row=row, column=8).value = "Pass"
            tests.cell(row=row, column=9).value = today
        elif test_id == "T0-003":
            tests.cell(row=row, column=7).value = (
                "Syft/CycloneDX/SPDX pass; Dependency-Check host execution blocked by missing Java."
            )
            tests.cell(row=row, column=8).value = "Fail"
            tests.cell(row=row, column=9).value = today
            tests.cell(row=row, column=10).value = "Needs Java runtime or successful Docker sandbox build."

    decisions = wb["Decisions Log"]
    existing_decisions = {
        decisions.cell(row=row, column=2).value for row in range(2, decisions.max_row + 1)
    }
    blocker_decisions = [
        [
            today,
            "Do not install host Java globally during Phase 0.",
            "The project brief requires all work to stay inside the isolated folder.",
            "Install Temurin/OpenJDK via Homebrew or another system package manager.",
            "Dependency-Check remains blocked on host execution until Java is approved or Docker build succeeds.",
        ],
        [
            today,
            "Mark Phase 0 blocked instead of complete.",
            "Dependency-Check host execution and Docker sandbox build verification did not pass.",
            "Treat downloaded Dependency-Check files as sufficient.",
            "Prevents Phase 1 from starting before the environment checkpoint is genuinely met.",
        ],
    ]
    for decision_row in blocker_decisions:
        if decision_row[1] not in existing_decisions:
            decisions.append(decision_row)

    outputs = wb["Outputs"]
    existing_outputs = {
        outputs.cell(row=row, column=1).value: row for row in range(2, outputs.max_row + 1)
    }
    generated_on = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    output_rows = [
        [
            "O0-001",
            "Phase 0",
            "Master Tracker",
            "xbom_project_tracker.xlsx",
            "XLSX",
            f"{TRACKER_PATH.stat().st_size} bytes",
            generated_on,
            "Y",
            "Formatted tracker with all required sheets.",
        ],
        [
            "O0-002",
            "Phase 0",
            "Phase Notes",
            "docs/phase_notes/phase0_session1.md",
            "Markdown",
            f"{(PROJECT_ROOT / 'docs/phase_notes/phase0_session1.md').stat().st_size} bytes",
            generated_on,
            "Y",
            "Session note with context and next steps.",
        ],
        [
            "O0-003",
            "Phase 0",
            "Completion Report",
            "docs/phase_notes/phase0_completion_report.md",
            "Markdown",
            f"{(PROJECT_ROOT / 'docs/phase_notes/phase0_completion_report.md').stat().st_size} bytes",
            generated_on,
            "Y",
            "Phase 0 report with blocker and decision options.",
        ],
    ]
    for output_row in output_rows:
        if output_row[0] in existing_outputs:
            row_number = existing_outputs[output_row[0]]
            for column, value in enumerate(output_row, start=1):
                outputs.cell(row=row_number, column=column).value = value
        else:
            outputs.append(output_row)

    update_tool_inventory(wb=wb)
    for worksheet in wb.worksheets:
        _style_sheet(worksheet)
    wb.save(TRACKER_PATH)


def mark_phase1_complete() -> None:
    wb = load_workbook(TRACKER_PATH)
    today = str(date.today())
    generated_on = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    phases = wb["Phases"]
    for row in range(2, phases.max_row + 1):
        if phases.cell(row=row, column=1).value == "Phase 1":
            phases.cell(row=row, column=4).value = "Done"
            phases.cell(row=row, column=5).value = today
            phases.cell(row=row, column=6).value = today
            phases.cell(row=row, column=7).value = (
                "Manual wrappers, CLI, sample targets, sample outputs, tests, and Docker verification completed."
            )

    _upsert_rows(
        wb["Modules"],
        1,
        [
            [
                "M1-001",
                "Syft Wrapper",
                "Phase 1",
                "Run Syft against source folders or image references and return CycloneDX JSON.",
                "Source folder, manifest path, or image reference",
                "Structured wrapper dict with CycloneDX BOM",
                "Syft 1.44.0",
                "Done",
                "Codex",
                "tools/syft_wrapper.py",
            ],
            [
                "M1-002",
                "CycloneDX CLI Wrapper",
                "Phase 1",
                "Validate CycloneDX JSON generated for a target.",
                "Target path",
                "Validated CycloneDX wrapper dict",
                "Syft 1.44.0, CycloneDX CLI 0.32.0",
                "Done",
                "Codex",
                "tools/cyclonedx_cli_wrapper.py",
            ],
            [
                "M1-003",
                "Dependency-Check Wrapper",
                "Phase 1",
                "Run OWASP Dependency-Check through Docker or host binary with local NVD cache.",
                "Local target path",
                "Dependency-Check JSON wrapper dict",
                "Dependency-Check 12.1.9, Docker, NVD cache",
                "Done",
                "Codex",
                "tools/dependency_check_wrapper.py",
            ],
            [
                "M1-004",
                "SPDX Tools Wrapper",
                "Phase 1",
                "Validate SPDX JSON generated for a target.",
                "Target path",
                "Validated SPDX wrapper dict",
                "Syft 1.44.0, SPDX Tools 0.8.5",
                "Done",
                "Codex",
                "tools/spdx_tools_wrapper.py",
            ],
            [
                "M1-005",
                "CLI Entrypoint",
                "Phase 1",
                "Expose xbom scan command for scanner wrappers.",
                "Tool name, target path, optional output path",
                "JSON stdout or output file",
                "Click",
                "Done",
                "Codex",
                "xbom/cli.py",
            ],
            [
                "M1-006",
                "Sample Targets",
                "Phase 1",
                "Provide Python, Java/Maven, and container image reference targets.",
                "Static target fixtures",
                "targets/sample-*",
                "None",
                "Done",
                "Codex",
                "targets/",
            ],
        ],
    )

    _upsert_rows(
        wb["Checkpoints"],
        1,
        [
            [
                "CP1-001",
                "Phase 1",
                "Wrappers",
                "Each scanner wrapper exposes scan(target_path: str) -> dict.",
                "All four wrappers import and tests pass.",
                "Done",
                today,
                "Codex",
                "Verified by pytest.",
            ],
            [
                "CP1-002",
                "Phase 1",
                "CLI Entrypoint",
                "xbom scan can invoke wrappers and write JSON output.",
                "CLI help and sample scan commands pass.",
                "Done",
                today,
                "Codex",
                "Verified locally and in Docker image.",
            ],
            [
                "CP1-003",
                "Phase 1",
                "Sample Targets",
                "Python, Java/Maven, and container-image reference targets exist.",
                "Required sample target directories/files are present.",
                "Done",
                today,
                "Codex",
                "Container reference was not scanned to avoid implicit Docker Hub pull.",
            ],
            [
                "CP1-004",
                "Phase 1",
                "Sample Outputs",
                "Generate inspectable Phase 1 sample outputs.",
                "Outputs exist in outputs/phase1 and parse as JSON.",
                "Done",
                today,
                "Codex",
                "Seven sample outputs generated.",
            ],
        ],
    )

    _upsert_rows(
        wb["Test Cases"],
        1,
        [
            ["T1-001", "Syft Wrapper", "Unit", "Mock Syft JSON output.", "Mock command", "CycloneDX dict", "CycloneDX dict", "Pass", today, ""],
            ["T1-002", "CycloneDX CLI Wrapper", "Unit", "Mock Syft generation and CycloneDX validation.", "Mock commands", "Validated CycloneDX dict", "Validated CycloneDX dict", "Pass", today, ""],
            ["T1-003", "SPDX Tools Wrapper", "Unit", "Mock Syft SPDX generation and SPDX validation.", "Mock commands", "Validated SPDX dict", "Validated SPDX dict", "Pass", today, ""],
            ["T1-004", "Dependency-Check Wrapper", "Unit", "Mock Dependency-Check JSON report handling.", "Mock command", "Dependency-Check dict", "Dependency-Check dict", "Pass", today, ""],
            ["T1-005", "CLI Entrypoint", "Unit", "Verify xbom scan writes output JSON.", "CliRunner", "JSON output file", "JSON output file", "Pass", today, ""],
            ["T1-006", "Phase 1 Regression", "Regression", "Run full test suite.", "python -m pytest tests", "9 passed", "9 passed", "Pass", today, ""],
            ["T1-007", "Docker Phase 1", "Integration", "Build phase1 Docker image.", "docker build -t xbom-autonomous:phase1 .", "Build succeeds", "Build succeeded", "Pass", today, ""],
        ],
    )

    output_files = [
        "outputs/phase1/syft_sample_python.json",
        "outputs/phase1/cyclonedx_sample_python.json",
        "outputs/phase1/spdx_sample_python.json",
        "outputs/phase1/dependency_check_sample_python.json",
        "outputs/phase1/syft_sample_java_maven.json",
        "outputs/phase1/cyclonedx_sample_java_maven.json",
        "outputs/phase1/spdx_sample_java_maven.json",
    ]
    output_rows = []
    for index, relative_path in enumerate(output_files, start=1):
        path = PROJECT_ROOT / relative_path
        module = "Sample Outputs"
        output_format = "JSON"
        output_rows.append(
            [
                f"O1-{index:03d}",
                "Phase 1",
                module,
                relative_path,
                output_format,
                f"{path.stat().st_size} bytes",
                generated_on,
                "Y",
                "Generated by xbom scan.",
            ]
        )
    _upsert_rows(wb["Outputs"], 1, output_rows)

    decisions = wb["Decisions Log"]
    existing_decisions = {
        decisions.cell(row=row, column=2).value for row in range(2, decisions.max_row + 1)
    }
    decision_rows = [
        [
            today,
            "Use Syft-generated temporary BOMs for CycloneDX CLI and SPDX Tools wrappers.",
            "CycloneDX CLI and SPDX Tools validate/convert BOMs but do not directly scan source folders.",
            "Treat wrappers as unsupported for source targets; add separate scanner tools.",
            "Maintains the required scan(target_path) interface while preserving tool roles.",
        ],
        [
            today,
            "Cache Dependency-Check NVD data inside tools/dependency-check-data.",
            "Host Java is not installed and the project must stay isolated.",
            "Install host Java or redownload NVD data on every run.",
            "Allows repeatable local Dependency-Check scans through Docker.",
        ],
        [
            today,
            "Do not scan sample container image reference automatically in Phase 1.",
            "Scanning would pull from Docker Hub, which should be explicit under the local-first rule.",
            "Pull alpine:3.20 automatically for sample output generation.",
            "Container reference fixture exists, but no external registry pull is performed by default.",
        ],
    ]
    for row in decision_rows:
        if row[1] not in existing_decisions:
            decisions.append(row)

    for worksheet in wb.worksheets:
        _style_sheet(worksheet)
    wb.save(TRACKER_PATH)


def mark_phase2_complete() -> None:
    wb = load_workbook(TRACKER_PATH)
    today = str(date.today())
    generated_on = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    phases = wb["Phases"]
    for row in range(2, phases.max_row + 1):
        if phases.cell(row=row, column=1).value == "Phase 2":
            phases.cell(row=row, column=4).value = "Done"
            phases.cell(row=row, column=5).value = today
            phases.cell(row=row, column=6).value = today
            phases.cell(row=row, column=7).value = (
                "Deterministic pipeline, PURL dedupe, OSV/NVD enrichment, CycloneDX validation, "
                "golden regression tests, and sample outputs completed. Docker daemon was unavailable for rebuild."
            )

    _upsert_rows(
        wb["Modules"],
        1,
        [
            [
                "M2-001",
                "Deterministic Orchestrator",
                "Phase 2",
                "Chain scanner output, optional Dependency-Check findings, enrichment, validation, and writing.",
                "Target path, output path, enrichment flags",
                "Canonical CycloneDX JSON",
                "Syft wrapper, enrichment, validation",
                "Done",
                "Codex",
                "pipeline/orchestrator.py",
            ],
            [
                "M2-002",
                "PURL Deduplication",
                "Phase 2",
                "Merge CycloneDX components by PURL with deterministic bom-ref generation.",
                "CycloneDX component lists",
                "Deduplicated component list",
                "CycloneDX 1.6",
                "Done",
                "Codex",
                "pipeline/merge.py",
            ],
            [
                "M2-003",
                "Vulnerability Enrichment",
                "Phase 2",
                "Query OSV and NVD, map results into CycloneDX vulnerabilities, and log calls.",
                "PURLs, component names and versions",
                "CycloneDX vulnerability records, logs/external_api_calls.jsonl",
                "OSV API, NVD API, requests",
                "Done",
                "Codex",
                "pipeline/enrichment.py",
            ],
            [
                "M2-004",
                "CycloneDX Validation",
                "Phase 2",
                "Validate canonical output with CycloneDX CLI.",
                "CycloneDX JSON",
                "Validation pass/fail",
                "CycloneDX CLI 0.32.0",
                "Done",
                "Codex",
                "pipeline/validation.py",
            ],
            [
                "M2-005",
                "Pipeline CLI",
                "Phase 2",
                "Expose xbom pipeline command.",
                "Target, output, online/offline flags",
                "Canonical CycloneDX output file",
                "Click",
                "Done",
                "Codex",
                "xbom/cli.py",
            ],
            [
                "M2-006",
                "Golden Regression Dataset",
                "Phase 2",
                "Provide five deterministic scanner fixture cases with expected snapshots.",
                "Golden Syft fixture BOMs",
                "Regression snapshots",
                "pytest",
                "Done",
                "Codex",
                "tests/golden_dataset/",
            ],
        ],
    )

    _upsert_rows(
        wb["Checkpoints"],
        1,
        [
            [
                "CP2-001",
                "Phase 2",
                "Deterministic Orchestrator",
                "One command can produce a canonical merged SBOM.",
                "xbom pipeline writes CycloneDX JSON for sample targets.",
                "Done",
                today,
                "Codex",
                "Verified for sample Python, sample Java/Maven, and AI SOC project.",
            ],
            [
                "CP2-002",
                "Phase 2",
                "PURL Deduplication",
                "Duplicate components collapse by PURL.",
                "Regression test verifies one component remains and references merge.",
                "Done",
                today,
                "Codex",
                "Verified by pytest.",
            ],
            [
                "CP2-003",
                "Phase 2",
                "Vulnerability Enrichment",
                "OSV and NVD enrichment works and is logged.",
                "Sample Python enriched output contains vulnerability records and JSONL call logs.",
                "Done",
                today,
                "Codex",
                "NVD findings are marked as keyword candidates.",
            ],
            [
                "CP2-004",
                "Phase 2",
                "CycloneDX Validation",
                "Final output validates against CycloneDX schema.",
                "CycloneDX CLI validation passes before output is written.",
                "Done",
                today,
                "Codex",
                "Validated in CLI smoke runs.",
            ],
            [
                "CP2-005",
                "Phase 2",
                "Docker Rebuild",
                "Rebuild reproducible Docker image after Phase 2 changes.",
                "docker build -t xbom-autonomous:phase2 . succeeds.",
                "Blocked",
                today,
                "Codex",
                "Docker daemon was not running on the host.",
            ],
        ],
    )

    _upsert_rows(
        wb["Test Cases"],
        1,
        [
            ["T2-001", "PURL Deduplication", "Unit", "Merge duplicate components by PURL.", "Mock CycloneDX BOMs", "One merged component", "One merged component", "Pass", today, ""],
            ["T2-002", "Vulnerability Enrichment", "Unit", "Map mocked OSV and NVD records to CycloneDX vulnerabilities.", "Mock API clients", "Two vulnerability records", "Two vulnerability records", "Pass", today, ""],
            ["T2-003", "Deterministic Orchestrator", "Unit", "Write canonical BOM from mocked Syft scan.", "Mock Syft BOM", "CycloneDX output file", "CycloneDX output file", "Pass", today, ""],
            ["T2-004", "Pipeline CLI", "Unit", "Verify xbom pipeline writes output through CLI.", "CliRunner", "Output file and component count", "Output file and component count", "Pass", today, ""],
            ["T2-005", "Golden Dataset", "Regression", "Run five golden fixture snapshots.", "tests/golden_dataset", "All snapshots match", "All snapshots match", "Pass", today, ""],
            ["T2-006", "Full Test Suite", "Regression", "Run all project tests.", "python -m pytest tests", "14 passed", "14 passed", "Pass", today, ""],
            ["T2-007", "Compile Check", "Integration", "Compile Python packages and tests.", "python -m compileall pipeline xbom tools tests", "Compile succeeds", "Compile succeeded", "Pass", today, ""],
            ["T2-008", "Enrichment Smoke", "Integration", "Run OSV/NVD enrichment against sample Python target.", "xbom pipeline sample-python", "Validated enriched CycloneDX output", "3 vulnerabilities generated", "Pass", today, "External calls logged."],
            ["T2-009", "Docker Phase 2", "Integration", "Rebuild Docker image after Phase 2 package changes.", "docker build -t xbom-autonomous:phase2 .", "Build succeeds", "Docker daemon unavailable", "Fail", today, "Host Docker Desktop/daemon must be started before rerun."],
        ],
    )

    output_files = [
        ("O2-001", "Deterministic Pipeline", "outputs/phase2/sample_python_canonical.cdx.json", "Canonical offline sample Python SBOM."),
        ("O2-002", "Vulnerability Enrichment", "outputs/phase2/sample_python_enriched.cdx.json", "OSV/NVD enriched sample Python SBOM."),
        ("O2-003", "Deterministic Pipeline", "outputs/phase2/sample_java_maven_canonical.cdx.json", "Canonical offline sample Java/Maven SBOM."),
        ("O2-004", "Deterministic Pipeline", "outputs/phase2/ai_soc_project_canonical.cdx.json", "Canonical offline AI SOC project SBOM."),
        ("O2-005", "API Call Log", "logs/external_api_calls.jsonl", "Logged OSV/NVD API calls."),
        ("O2-006", "Phase Notes", "docs/phase_notes/phase2_session1.md", "Phase 2 session report."),
    ]
    output_rows = []
    for output_id, module, relative_path, note in output_files:
        path = PROJECT_ROOT / relative_path
        output_rows.append(
            [
                output_id,
                "Phase 2",
                module,
                relative_path,
                path.suffix.lstrip(".").upper() or "JSONL",
                f"{path.stat().st_size} bytes",
                generated_on,
                "Y",
                note,
            ]
        )
    _upsert_rows(wb["Outputs"], 1, output_rows)

    decisions = wb["Decisions Log"]
    existing_decisions = {
        decisions.cell(row=row, column=2).value for row in range(2, decisions.max_row + 1)
    }
    decision_rows = [
        [
            today,
            "Use Syft as the canonical Phase 2 component source.",
            "Syft already emits strong CycloneDX component data with PURLs across ecosystems.",
            "Merge duplicated Syft output from CycloneDX wrapper or parse SPDX as a second component source.",
            "Keeps canonical output deterministic while preserving room for more scanner sources later.",
        ],
        [
            today,
            "Keep Dependency-Check optional in Phase 2.",
            "Dependency-Check is slower and depends on a local NVD database cache.",
            "Run Dependency-Check on every pipeline invocation.",
            "Users can opt in with --include-dependency-check without slowing every scan.",
        ],
        [
            today,
            "Mark NVD matches as keyword candidates.",
            "Phase 2 does not yet perform full CPE certainty matching.",
            "Treat every NVD keyword result as authoritative component match.",
            "Prevents overclaiming confidence in vulnerability mappings.",
        ],
        [
            today,
            "Do not send file components or local paths to NVD.",
            "Sovereignty boundary should minimize target metadata leaving the machine.",
            "Query every component name, including file components.",
            "NVD enrichment is limited to library components with PURLs.",
        ],
    ]
    for row in decision_rows:
        if row[1] not in existing_decisions:
            decisions.append(row)

    for worksheet in wb.worksheets:
        _style_sheet(worksheet)
    wb.save(TRACKER_PATH)


def main() -> None:
    parser = argparse.ArgumentParser(description="Maintain the xBOM project tracker workbook.")
    parser.add_argument(
        "command",
        choices=["init", "tools", "phase0-complete", "phase0-blocked", "phase1-complete", "phase2-complete"],
    )
    args = parser.parse_args()

    if args.command == "init":
        initialize_tracker()
    elif args.command == "tools":
        update_tool_inventory()
    elif args.command == "phase0-complete":
        mark_phase0_complete()
    elif args.command == "phase0-blocked":
        mark_phase0_blocked()
    elif args.command == "phase1-complete":
        mark_phase1_complete()
    elif args.command == "phase2-complete":
        mark_phase2_complete()


if __name__ == "__main__":
    main()
