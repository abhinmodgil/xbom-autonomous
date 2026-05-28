from __future__ import annotations

import json
import subprocess
from pathlib import Path

from pipeline.ecosystem import detect_ecosystems
from pipeline.orchestrator import run_pipeline
from tools.npm_wrapper import scan as npm_scan


def test_detect_ecosystems_identifies_npm_project(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"name":"demo"}', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")

    result = detect_ecosystems(str(tmp_path))

    assert result.primary == "npm"
    assert "npm-sbom" in result.recommended_scanners
    assert result.evidence["npm"] == ["package-lock.json", "package.json"]


def test_npm_wrapper_converts_audit_to_cyclonedx(monkeypatch, tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"name":"demo"}', encoding="utf-8")
    sbom = {
        "bomFormat": "CycloneDX",
        "components": [{"type": "library", "name": "postcss", "version": "8.5.9", "purl": "pkg:npm/postcss@8.5.9"}],
    }
    audit = {
        "vulnerabilities": {
            "postcss": {
                "name": "postcss",
                "severity": "moderate",
                "range": "<8.5.10",
                "fixAvailable": True,
                "via": [
                    {
                        "source": 1117015,
                        "title": "PostCSS XSS",
                        "url": "https://github.com/advisories/GHSA-qx2v-qp2m-jg93",
                        "severity": "moderate",
                        "range": "<8.5.10",
                        "cvss": {"score": 6.1},
                    }
                ],
            }
        }
    }
    dry_run = {
        "change": [
            {
                "from": {"name": "postcss", "version": "8.5.9"},
                "to": {"name": "postcss", "version": "8.5.15"},
            }
        ]
    }

    def fake_run(command, **kwargs):
        if command[:2] == ["npm", "sbom"]:
            return subprocess.CompletedProcess(command, 0, json.dumps(sbom), "")
        if command[:2] == ["npm", "audit"] and "fix" not in command:
            return subprocess.CompletedProcess(command, 1, json.dumps(audit), "")
        if command[:3] == ["npm", "audit", "fix"]:
            return subprocess.CompletedProcess(command, 1, "change postcss\n" + json.dumps(dry_run), "")
        raise AssertionError(command)

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = npm_scan(str(tmp_path))

    vulnerability = result["bom"]["vulnerabilities"][0]
    assert vulnerability["id"] == "GHSA-qx2v-qp2m-jg93"
    assert vulnerability["ratings"][0]["severity"] == "medium"
    assert {"name": "xbom:fixed-version", "value": "8.5.15"} in vulnerability["properties"]


def test_orchestrator_uses_npm_scanner_for_npm_project(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"name":"demo"}', encoding="utf-8")
    output = tmp_path / "out.cdx.json"

    def fake_syft(target: str) -> dict:
        return {"bom": {"components": [{"type": "library", "name": "demo", "version": "1.0.0"}]}}

    def fake_npm(target: str) -> dict:
        return {
            "bom": {
                "components": [{"type": "library", "name": "postcss", "version": "8.5.9", "purl": "pkg:npm/postcss@8.5.9"}],
                "vulnerabilities": [{"id": "GHSA-qx2v-qp2m-jg93", "affects": [{"ref": "pkg:npm/postcss@8.5.9"}]}],
            }
        }

    result = run_pipeline(
        str(tmp_path),
        output,
        enrich=False,
        validate=False,
        operational=False,
        syft_scan=fake_syft,
        npm_scan=fake_npm,
    )

    properties = result["metadata"]["properties"]
    assert {"name": "xbom:ecosystem-primary", "value": "npm"} in properties
    assert any(component.get("purl") == "pkg:npm/postcss@8.5.9" for component in result["components"])
    assert result["vulnerabilities"][0]["id"] == "GHSA-qx2v-qp2m-jg93"
