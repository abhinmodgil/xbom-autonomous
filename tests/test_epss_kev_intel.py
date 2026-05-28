from __future__ import annotations

from pathlib import Path

from pipeline.cert_in import CERTInAdvisory, annotate_vulnerabilities_with_cert_in
from pipeline.epss import fetch_epss_scores
from pipeline.impact_analysis import analyse_bom_impact
from pipeline.kev import load_kev_catalog


class _EPSSResponse:
    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return {
            "data": [
                {
                    "cve": "CVE-2021-44228",
                    "epss": "0.94321",
                    "percentile": "0.99999",
                }
            ]
        }


class _EPSSSession:
    def __init__(self) -> None:
        self.params: list[dict[str, str]] = []

    def get(self, url: str, params: dict[str, str], timeout: int) -> _EPSSResponse:
        self.params.append(params)
        return _EPSSResponse()


class _KEVResponse:
    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return {"vulnerabilities": [{"cveID": "CVE-2021-44228"}]}


class _KEVSession:
    def __init__(self) -> None:
        self.urls: list[str] = []

    def get(self, url: str, headers: dict[str, str], timeout: int) -> _KEVResponse:
        self.urls.append(url)
        return _KEVResponse()


def test_epss_fetch_uses_first_org_cve_parameter(tmp_path: Path) -> None:
    session = _EPSSSession()

    scores = fetch_epss_scores(
        ["CVE-2021-44228"],
        cache_path=tmp_path / "epss_cache.json",
        online=True,
        session=session,  # type: ignore[arg-type]
    )

    assert session.params == [{"cve": "CVE-2021-44228"}]
    assert scores["CVE-2021-44228"]["epss"] == 0.94321
    assert scores["CVE-2021-44228"]["percentile"] == 0.99999


def test_kev_catalog_refresh_reads_cve_set(tmp_path: Path) -> None:
    kev_set = load_kev_catalog(
        cache_path=tmp_path / "kev_catalog.json",
        online=True,
        session=_KEVSession(),  # type: ignore[arg-type]
    )

    assert kev_set == {"CVE-2021-44228"}


def test_cert_in_annotation_matches_osv_cve_alias() -> None:
    vulnerabilities = [
        {
            "id": "GHSA-demo-demo-demo",
            "properties": [{"name": "xbom:cve-alias", "value": "CVE-2026-0001"}],
        }
    ]

    annotated = annotate_vulnerabilities_with_cert_in(
        vulnerabilities,
        [
            CERTInAdvisory(
                cert_in_id="CIVN-2026-0001",
                title="Demo advisory",
                severity="HIGH",
                cves=["CVE-2026-0001"],
                source_url="https://www.cert-in.org.in/",
            )
        ],
    )

    properties = annotated[0]["properties"]
    assert {"name": "xbom:cert-in-id", "value": "CIVN-2026-0001"} in properties
    assert {"name": "xbom:enrichment-source", "value": "CERT-In"} in properties


def test_impact_analysis_prioritises_alias_with_epss_kev_and_cert_in() -> None:
    bom = {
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
                "source": {"name": "OSV", "url": "https://osv.dev/vulnerability/GHSA-demo-demo-demo"},
                "ratings": [{"severity": "medium", "score": 5.5}],
                "affects": [{"ref": "pkg:npm/demo@1.0.0"}],
                "properties": [
                    {"name": "xbom:enrichment-source", "value": "OSV"},
                    {"name": "xbom:cve-alias", "value": "CVE-2026-0001"},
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
                "cves": ["CVE-2026-0001"],
                "url": "https://www.cert-in.org.in/",
            }
        ],
        epss_scores={"CVE-2026-0001": {"epss": 0.8, "percentile": 0.99}},
        kev_set={"CVE-2026-0001"},
    )

    finding = result["findings"][0]
    assert finding["cve_id"] == "CVE-2026-0001"
    assert finding["epss_score"] == 0.8
    assert finding["kev_listed"] is True
    assert finding["priority"] == "Immediate"
    assert finding["cert_in"][0]["id"] == "CIVN-2026-0001"
