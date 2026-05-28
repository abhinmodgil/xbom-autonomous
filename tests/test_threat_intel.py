from __future__ import annotations

from pipeline.threat_intel import dashboard_cert_in_intel, dashboard_threat_intel, latest_nvd_vulnerabilities, parse_cert_in_year_notes


class FakeResponse:
    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2026-0001",
                        "published": "2026-05-28T00:00:00.000",
                        "lastModified": "2026-05-28T01:00:00.000",
                        "descriptions": [{"lang": "en", "value": "Demo vulnerability"}],
                        "metrics": {
                            "cvssMetricV31": [
                                {"cvssData": {"baseSeverity": "HIGH", "baseScore": 8.1}}
                            ]
                        },
                    }
                }
            ]
        }


class FakeSession:
    def get(self, url: str, **kwargs) -> FakeResponse:
        self.url = url
        self.kwargs = kwargs
        return FakeResponse()


def test_latest_nvd_vulnerabilities_normalises_response() -> None:
    session = FakeSession()

    items = latest_nvd_vulnerabilities(session=session)

    assert items[0]["id"] == "CVE-2026-0001"
    assert items[0]["severity"] == "HIGH"
    assert "pubStartDate" in session.kwargs["params"]


def test_dashboard_threat_intel_offline_uses_cache_only() -> None:
    payload = dashboard_threat_intel(online=False)

    assert payload["online"] is False
    assert payload["nvd"] == []
    assert payload["cert_in"]


def test_parse_cert_in_year_notes_extracts_multiple_notes() -> None:
    html = """
    <a href="/s2cMainServlet?pageid=PUBVLNOTES01&VLCODE=CIVN-2026-0273"><span>CERT-In Vulnerability Note CIVN-2026-0273</span></a>
    <span class="DateContent"> &nbsp;(May       27, 2026) </span>
    <span style="padding-left:15px">Multiple Vulnerabilities in Microsoft Products</span>
    <a href="/s2cMainServlet?pageid=PUBVLNOTES01&VLCODE=CIVN-2026-0272"><span>CERT-In Vulnerability Note CIVN-2026-0272</span></a>
    <span class="DateContent"> &nbsp;(May       27, 2026) </span>
    <span style="padding-left:15px">Multiple Vulnerabilities in Google Chrome for Desktop</span>
    """

    notes = parse_cert_in_year_notes(html, year=2026)

    assert [note["id"] for note in notes] == ["CIVN-2026-0273", "CIVN-2026-0272"]
    assert notes[0]["title"] == "Multiple Vulnerabilities in Microsoft Products"


def test_dashboard_cert_in_offline_uses_cache() -> None:
    payload = dashboard_cert_in_intel(online=False)

    assert payload["cert_in"]
