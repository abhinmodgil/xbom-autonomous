from __future__ import annotations

import json
import subprocess
from pathlib import Path

from click.testing import CliRunner

from tools import cyclonedx_cli_wrapper, dependency_check_wrapper, spdx_tools_wrapper, syft_wrapper
from xbom.cli import main


CYCLONEDX_BOM = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}
SPDX_BOM = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "sample", "documentNamespace": "https://example.local/spdx"}
DEPCHECK_REPORT = {"projectInfo": {"name": "xbom-autonomous"}, "dependencies": []}


def completed(stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=["tool"], returncode=0, stdout=stdout, stderr=stderr)


def test_syft_wrapper_returns_cyclonedx_dict(monkeypatch) -> None:
    monkeypatch.setattr(syft_wrapper, "resolve_binary", lambda name: name)
    monkeypatch.setattr(syft_wrapper, "resolve_target", lambda target: "dir:/target")
    monkeypatch.setattr(syft_wrapper, "run_command", lambda command: completed(json.dumps(CYCLONEDX_BOM)))

    result = syft_wrapper.scan("target")

    assert result["tool"] == "syft"
    assert result["format"] == "cyclonedx-json"
    assert result["bom"]["bomFormat"] == "CycloneDX"


def test_cyclonedx_wrapper_validates_syft_bom(monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_run(command: list[str]) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        if command[0] == "syft":
            return completed(json.dumps(CYCLONEDX_BOM))
        return completed("valid")

    monkeypatch.setattr(cyclonedx_cli_wrapper, "resolve_binary", lambda name: name)
    monkeypatch.setattr(cyclonedx_cli_wrapper, "resolve_target", lambda target: "dir:/target")
    monkeypatch.setattr(cyclonedx_cli_wrapper, "run_command", fake_run)

    result = cyclonedx_cli_wrapper.scan("target")

    assert result["tool"] == "cyclonedx-cli"
    assert result["format"] == "cyclonedx-json"
    assert calls[1][1] == "validate"


def test_spdx_wrapper_validates_syft_spdx(monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_run(command: list[str]) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        if command[0] == "syft":
            return completed(json.dumps(SPDX_BOM))
        return completed("")

    monkeypatch.setattr(spdx_tools_wrapper, "resolve_binary", lambda name: name)
    monkeypatch.setattr(spdx_tools_wrapper, "resolve_target", lambda target: "dir:/target")
    monkeypatch.setattr(spdx_tools_wrapper, "run_command", fake_run)

    result = spdx_tools_wrapper.scan("target")

    assert result["tool"] == "spdx-tools"
    assert result["format"] == "spdx-json"
    assert calls[1][0] == "pyspdxtools"


def test_dependency_check_wrapper_reads_json_report(tmp_path, monkeypatch) -> None:
    target = tmp_path / "target"
    target.mkdir()

    def fake_run(command: list[str], timeout: int = 1800) -> subprocess.CompletedProcess[str]:
        output_dir = Path(command[command.index("--out") + 1])
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "dependency-check-report.json").write_text(json.dumps(DEPCHECK_REPORT), encoding="utf-8")
        return completed("done")

    monkeypatch.setattr(dependency_check_wrapper, "docker_available", lambda: False)
    monkeypatch.setattr(dependency_check_wrapper, "resolve_binary", lambda name: name)
    monkeypatch.setattr(dependency_check_wrapper, "run_command", fake_run)

    result = dependency_check_wrapper.scan(str(target))

    assert result["tool"] == "dependency-check"
    assert result["format"] == "dependency-check-json"
    assert result["report"]["projectInfo"]["name"] == "xbom-autonomous"


def test_cli_scan_writes_output(tmp_path, monkeypatch) -> None:
    output = tmp_path / "scan.json"
    monkeypatch.setitem(
        __import__("xbom.cli").cli.SCANNERS,
        "syft",
        lambda target: {"tool": "syft", "target": target, "format": "cyclonedx-json", "bom": CYCLONEDX_BOM},
    )

    result = CliRunner().invoke(main, ["scan", "--tool", "syft", "--target", "sample", "--output", str(output)])

    assert result.exit_code == 0
    assert json.loads(output.read_text(encoding="utf-8"))["tool"] == "syft"
