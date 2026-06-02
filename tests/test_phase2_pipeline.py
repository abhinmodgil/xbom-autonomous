from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from click.testing import CliRunner

from pipeline.cert_in import (
    annotate_vulnerabilities_with_cert_in,
    load_cert_in_advisories,
    parse_cert_in_advisory_html,
)
from pipeline.enrichment import enrich_bom
from pipeline.merge import merge_cyclonedx_boms
from pipeline.orchestrator import run_pipeline
from xbom import cli


FIXED_TIME = datetime(2026, 5, 27, 10, 0, tzinfo=timezone.utc)
GOLDEN_ROOT = Path(__file__).parent / "golden_dataset"


def _snapshot(bom: dict) -> dict:
    return {
        "component_count": len(bom.get("components", [])),
        "purls": sorted(component["purl"] for component in bom.get("components", []) if component.get("purl")),
    }


def test_merge_deduplicates_components_by_purl() -> None:
    first = {
        "components": [
            {"type": "library", "name": "react", "version": "18.3.1", "purl": "pkg:npm/react@18.3.1"}
        ]
    }
    second = {
        "components": [
            {
                "type": "library",
                "name": "react",
                "version": "18.3.1",
                "purl": "pkg:npm/react@18.3.1",
                "externalReferences": [{"type": "website", "url": "https://react.dev"}],
            }
        ]
    }

    bom = merge_cyclonedx_boms([("syft", first), ("other", second)], "target", generated_at=FIXED_TIME)

    assert len(bom["components"]) == 1
    assert bom["components"][0]["externalReferences"][0]["url"] == "https://react.dev"
    assert bom["components"][0]["bom-ref"].startswith("pkg:")


def test_merge_rewrites_vulnerability_refs_to_merged_component_refs() -> None:
    bom = merge_cyclonedx_boms(
        [
            (
                "npm",
                {
                    "components": [
                        {
                            "bom-ref": "postcss@8.5.9",
                            "type": "library",
                            "name": "postcss",
                            "version": "8.5.9",
                            "purl": "pkg:npm/postcss@8.5.9",
                        }
                    ],
                    "vulnerabilities": [
                        {"id": "GHSA-qx2v-qp2m-jg93", "affects": [{"ref": "postcss@8.5.9"}]}
                    ],
                },
            )
        ],
        "target",
        generated_at=FIXED_TIME,
    )

    assert bom["vulnerabilities"][0]["affects"][0]["ref"] == bom["components"][0]["bom-ref"]


def test_enrichment_maps_osv_and_nvd_to_cyclonedx_vulnerabilities() -> None:
    bom = merge_cyclonedx_boms(
        [
            (
                "syft",
                {
                    "components": [
                        {"type": "library", "name": "demo", "version": "1.0.0", "purl": "pkg:npm/demo@1.0.0"}
                    ]
                },
            )
        ],
        "target",
        generated_at=FIXED_TIME,
    )

    class FakeOSV:
        def query_purls(self, purls: list[str]) -> dict:
            return {
                purls[0]: [
                    {
                        "id": "GHSA-0000-0000",
                        "summary": "demo vuln",
                        "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]}],
                    }
                ]
            }

    class FakeNVD:
        def query_component(self, name: str, version: str | None) -> list[dict]:
            return [{"cve": {"id": "CVE-2026-0001", "descriptions": [{"lang": "en", "value": "demo cve"}]}}]

    enriched = enrich_bom(bom, osv_client=FakeOSV(), nvd_client=FakeNVD())

    assert {item["id"] for item in enriched["vulnerabilities"]} == {"GHSA-0000-0000", "CVE-2026-0001"}
    assert enriched["vulnerabilities"][0]["affects"][0]["ref"]
    osv_finding = next(item for item in enriched["vulnerabilities"] if item["id"] == "GHSA-0000-0000")
    assert {"name": "xbom:fixed-version", "value": "1.0.1"} in osv_finding["properties"]


def test_enrichment_logs_nvd_error_without_failing() -> None:
    bom = merge_cyclonedx_boms(
        [
            (
                "syft",
                {
                    "components": [
                        {"type": "library", "name": "demo", "version": "1.0.0", "purl": "pkg:npm/demo@1.0.0"}
                    ]
                },
            )
        ],
        "target",
        generated_at=FIXED_TIME,
    )

    class FakeNVD:
        def query_component(self, name: str, version: str | None) -> list[dict]:
            raise RuntimeError("rate limited")

    enriched = enrich_bom(bom, use_osv=False, use_nvd=True, nvd_client=FakeNVD())

    properties = enriched["metadata"]["properties"]
    assert any(prop["name"] == "xbom:enrichment-error" and "rate limited" in prop["value"] for prop in properties)


def test_cert_in_parser_and_cve_correlation() -> None:
    html = """
    <html><body>
    CERT-In Vulnerability Note CIVN-2026-0001
    Multiple Vulnerabilities in Demo Product
    Original Issue Date: May 27, 2026
    Severity Rating: HIGH
    CVE Name CVE-2026-0001
    </body></html>
    """
    advisory = parse_cert_in_advisory_html(html, "https://www.cert-in.org.in/s2cMainServlet?VLCODE=CIVN-2026-0001")
    vulnerabilities = [{"id": "CVE-2026-0001", "affects": [{"ref": "pkg:demo"}]}]

    annotated = annotate_vulnerabilities_with_cert_in(vulnerabilities, [advisory])

    properties = annotated[0]["properties"]
    assert {"name": "xbom:cert-in-id", "value": "CIVN-2026-0001"} in properties
    assert {"name": "xbom:cert-in-severity", "value": "HIGH"} in properties
    assert annotated[0]["references"][0]["source"]["name"] == "CERT-In"


def test_orchestrator_writes_canonical_bom(tmp_path) -> None:
    output = tmp_path / "merged.json"
    source_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"type": "library", "name": "click", "version": "8.1.8", "purl": "pkg:pypi/click@8.1.8"}],
    }

    result = run_pipeline(
        "target",
        output,
        enrich=False,
        validate=False,
        operational=False,
        generated_at=FIXED_TIME,
        syft_scan=lambda target: {"bom": source_bom},
    )

    assert output.exists()
    assert result["bomFormat"] == "CycloneDX"
    assert json.loads(output.read_text(encoding="utf-8"))["components"][0]["purl"] == "pkg:pypi/click@8.1.8"


def test_orchestrator_applies_cert_in_advisory_cache(tmp_path) -> None:
    advisory_cache = tmp_path / "cert_in.json"
    advisory_cache.write_text(
        json.dumps(
            {
                "advisories": [
                    {
                        "cert_in_id": "CIVN-2026-0002",
                        "title": "Demo advisory",
                        "severity": "MEDIUM",
                        "cves": ["CVE-2026-2222"],
                        "source_url": "https://www.cert-in.org.in/s2cMainServlet?VLCODE=CIVN-2026-0002",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    source_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"type": "library", "name": "demo", "version": "1.0.0", "purl": "pkg:npm/demo@1.0.0"}],
        "vulnerabilities": [{"id": "CVE-2026-2222", "affects": [{"ref": "pkg:npm/demo@1.0.0"}]}],
    }

    result = run_pipeline(
        "target",
        enrich=True,
        use_osv=False,
        use_nvd=False,
        validate=False,
        cert_in_advisory_file=advisory_cache,
        generated_at=FIXED_TIME,
        syft_scan=lambda target: {"bom": source_bom},
    )

    assert {"name": "xbom:cert-in-id", "value": "CIVN-2026-0002"} in result["vulnerabilities"][0]["properties"]


def test_cli_pipeline_writes_output(tmp_path, monkeypatch) -> None:
    output = tmp_path / "pipeline.json"

    def fake_pipeline(*args, **kwargs) -> dict:
        output.write_text(json.dumps({"components": [], "vulnerabilities": []}), encoding="utf-8")
        return {"components": [], "vulnerabilities": []}

    monkeypatch.setattr(cli, "run_pipeline", fake_pipeline)
    result = CliRunner().invoke(cli.main, ["pipeline", "--target", "target", "--output", str(output), "--offline"])

    assert result.exit_code == 0
    assert "components=0 vulnerabilities=0" in result.output


def test_golden_dataset_regression_snapshots() -> None:
    cases = sorted(path for path in GOLDEN_ROOT.iterdir() if path.is_dir())
    assert len(cases) >= 5

    for case in cases:
        source_bom = json.loads((case / "syft_bom.json").read_text(encoding="utf-8"))
        expected = json.loads((case / "expected.json").read_text(encoding="utf-8"))
        result = run_pipeline(
            str(case),
            enrich=False,
            validate=False,
            generated_at=FIXED_TIME,
            syft_scan=lambda target, bom=source_bom: {"bom": bom},
        )

        assert _snapshot(result) == expected


def test_cert_in_golden_cache_loads() -> None:
    advisories = load_cert_in_advisories(GOLDEN_ROOT / "cert_in_advisories.json")

    assert advisories[0].cert_in_id == "CIVN-2026-0001"
    assert advisories[0].cves == ["CVE-2023-35154"]
