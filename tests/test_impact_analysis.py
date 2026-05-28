from __future__ import annotations

from pipeline.impact_analysis import analyse_bom_impact


def test_impact_analysis_summarises_mapped_vulnerabilities() -> None:
    bom = {
        "components": [
            {
                "bom-ref": "pkg:pypi/demo@1.0.0",
                "type": "library",
                "name": "demo",
                "version": "1.0.0",
                "purl": "pkg:pypi/demo@1.0.0",
            }
        ],
        "vulnerabilities": [
            {
                "id": "CVE-2026-0001",
                "source": {"name": "NVD", "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-0001"},
                "description": "Demo vulnerability",
                "ratings": [{"severity": "high", "score": 8.1}],
                "affects": [{"ref": "pkg:pypi/demo@1.0.0"}],
                "properties": [
                    {"name": "xbom:enrichment-source", "value": "NVD"},
                    {"name": "xbom:nvd-match-type", "value": "keyword-candidate"},
                    {"name": "xbom:fixed-version", "value": "1.0.1"},
                    {"name": "xbom:cert-in-id", "value": "CIVN-2026-0001"},
                    {"name": "xbom:cert-in-title", "value": "Demo advisory"},
                ],
            }
        ],
    }

    result = analyse_bom_impact(
        bom,
        cert_in_notes=[
            {
                "id": "CIVN-2026-0001",
                "title": "Demo advisory",
                "source": "CERT-In",
                "cves": ["CVE-2026-0001"],
                "url": "https://www.cert-in.org.in/",
            }
        ],
    )

    assert result["summary"]["affected_component_count"] == 1
    assert result["summary"]["finding_count"] == 1
    assert result["summary"]["cert_in_match_count"] == 1
    assert result["findings"][0]["component_name"] == "demo"
    assert result["findings"][0]["confidence"] == "candidate"
    assert result["findings"][0]["priority"] == "High"
    assert result["findings"][0]["fixed_versions"] == ["1.0.1"]
    assert result["findings"][0]["suggested_patch_commands"] == ['pip install --upgrade "demo>=1.0.1"']


def test_impact_analysis_recommends_npm_update_without_exact_fixed_version() -> None:
    bom = {
        "components": [
            {
                "bom-ref": "pkg:postcss",
                "type": "library",
                "name": "postcss",
                "version": "8.5.9",
                "purl": "pkg:npm/postcss@8.5.9",
            }
        ],
        "vulnerabilities": [
            {
                "id": "GHSA-qx2v-qp2m-jg93",
                "affects": [{"ref": "pkg:postcss"}],
                "properties": [{"name": "xbom:fix-package", "value": "postcss"}],
            }
        ],
    }

    result = analyse_bom_impact(bom)

    assert result["findings"][0]["patch_recommendation"].startswith("Update postcss")
    assert result["findings"][0]["suggested_patch_commands"] == ["npm update postcss"]
