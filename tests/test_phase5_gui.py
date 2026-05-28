from __future__ import annotations

import json

from fastapi.testclient import TestClient

import gui.app as gui_app
from gui.app import app


def test_gui_index_loads() -> None:
    client = TestClient(app)
    response = client.get("/")

    assert response.status_code == 200
    assert "Autonomous xBOM" in response.text


def test_gui_status_and_scans_load() -> None:
    client = TestClient(app)

    assert client.get("/api/status").status_code == 200
    scans = client.get("/api/scans")
    assert scans.status_code == 200
    assert "items" in scans.json()


def test_gui_targets_endpoint_loads_presets() -> None:
    client = TestClient(app)

    response = client.get("/api/targets")

    assert response.status_code == 200
    assert response.json()["items"]


def test_gui_threat_intel_loads_cached_sources() -> None:
    client = TestClient(app)

    response = client.get("/api/threat-intel")

    assert response.status_code == 200
    payload = response.json()
    assert "nvd" in payload
    assert "cert_in" in payload


def test_gui_cert_in_threat_intel_endpoint_loads() -> None:
    client = TestClient(app)

    response = client.get("/api/threat-intel/cert-in")

    assert response.status_code == 200
    assert "cert_in" in response.json()


def test_gui_rejects_viewing_non_output_file() -> None:
    client = TestClient(app)

    response = client.get("/api/xbom", params={"path": "README.md"})

    assert response.status_code == 400


def test_gui_impact_endpoint_compares_loaded_xbom(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(gui_app, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(gui_app, "fetch_epss_scores", lambda cves, online=False: {})
    monkeypatch.setattr(gui_app, "load_kev_catalog", lambda online=False: set())
    output = tmp_path / "outputs" / "demo.cdx.json"
    output.parent.mkdir()
    output.write_text(
        json.dumps(
            {
                "components": [
                    {
                        "bom-ref": "pkg:pypi/demo@1.0.0",
                        "type": "library",
                        "name": "demo",
                        "version": "1.0.0",
                        "purl": "pkg:pypi/demo@1.0.0",
                        "externalReferences": [{"type": "vcs", "url": "https://github.com/example/demo"}],
                    }
                ],
                "vulnerabilities": [
                    {
                        "id": "CVE-2026-0001",
                        "source": {"name": "OSV"},
                        "affects": [{"ref": "pkg:pypi/demo@1.0.0"}],
                        "properties": [{"name": "xbom:enrichment-source", "value": "OSV"}],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    client = TestClient(app)

    response = client.get("/api/xbom/impact", params={"path": "outputs/demo.cdx.json"})

    assert response.status_code == 200
    payload = response.json()
    assert payload["summary"]["affected_component_count"] == 1
    assert payload["findings"][0]["component_name"] == "demo"
    assert payload["findings"][0]["component_repo"] == "github.com/example/demo"
    assert payload["findings"][0]["scorecard"]["status"] == "unavailable"


def test_gui_impact_endpoint_adds_epss_and_kev_for_cve_alias(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(gui_app, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(
        gui_app,
        "fetch_epss_scores",
        lambda cves, online=False: {"CVE-2026-0001": {"epss": 0.75, "percentile": 0.98}},
    )
    monkeypatch.setattr(gui_app, "load_kev_catalog", lambda online=False: {"CVE-2026-0001"})
    output = tmp_path / "outputs" / "demo.cdx.json"
    output.parent.mkdir()
    output.write_text(
        json.dumps(
            {
                "components": [
                    {
                        "bom-ref": "pkg:npm/demo@1.0.0",
                        "type": "library",
                        "name": "demo",
                        "version": "1.0.0",
                        "purl": "pkg:npm/demo@1.0.0",
                    }
                ],
                "vulnerabilities": [
                    {
                        "id": "GHSA-demo-demo-demo",
                        "source": {"name": "OSV"},
                        "affects": [{"ref": "pkg:npm/demo@1.0.0"}],
                        "properties": [
                            {"name": "xbom:enrichment-source", "value": "OSV"},
                            {"name": "xbom:cve-alias", "value": "CVE-2026-0001"},
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    client = TestClient(app)

    response = client.get("/api/xbom/impact", params={"path": "outputs/demo.cdx.json"})

    assert response.status_code == 200
    finding = response.json()["findings"][0]
    assert finding["cve_id"] == "CVE-2026-0001"
    assert finding["epss_score"] == 0.75
    assert finding["epss_percentile"] == 0.98
    assert finding["kev_listed"] is True
    assert finding["priority"] == "Immediate"


def test_gui_patch_advice_endpoint_uses_single_finding(monkeypatch) -> None:
    monkeypatch.setattr(
        gui_app,
        "explain_patch_for_finding",
        lambda finding, use_llm=False: {
            "plain_english": f"{finding['id']} affects {finding['component_name']}.",
            "why_affected": "Mapped in xBOM.",
            "patch_recommendation": finding["patch_recommendation"],
            "suggested_commands": finding["suggested_patch_commands"],
            "validation_steps": ["Regenerate xBOM."],
            "rollback_notes": "Restore lockfile.",
            "confidence": finding["confidence"],
            "sources_used": finding["sources"],
        },
    )
    client = TestClient(app)

    response = client.post(
        "/api/xbom/impact/explain",
        json={
            "finding": {
                "id": "GHSA-0000-0000",
                "component_name": "demo",
                "patch_recommendation": "Upgrade demo.",
                "suggested_patch_commands": ["pip install demo"],
                "confidence": "confirmed",
                "sources": ["OSV"],
            }
        },
    )

    assert response.status_code == 200
    assert response.json()["patch_recommendation"] == "Upgrade demo."
