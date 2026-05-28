from __future__ import annotations

from integrations.ai_soc_handoff import AISOCClient, build_handoff_payload
from integrations.misp_connector import MISPConnector
from integrations.wazuh_connector import WazuhConnector


class FakeResponse:
    content = b"{}"

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return {"ok": True}


class FakeSession:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def post(self, url: str, **kwargs) -> FakeResponse:
        self.calls.append({"url": url, **kwargs})
        return FakeResponse()


def test_ai_soc_client_pushes_when_configured() -> None:
    session = FakeSession()
    client = AISOCClient(url="https://ai-soc.local/handoff", token="token", session=session)
    result = client.push_handoff(build_handoff_payload("trace", {"components": [{}]}))

    assert result == {"ok": True}
    assert session.calls[0]["headers"]["Authorization"] == "Bearer token"


def test_misp_connector_builds_and_pushes_event() -> None:
    session = FakeSession()
    client = MISPConnector(url="https://misp.local", api_key="key", session=session)
    event = client.build_event({"components": [{}], "vulnerabilities": [{}]})
    result = client.push_event(event)

    assert result == {"ok": True}
    assert session.calls[0]["url"] == "https://misp.local/events/add"
    assert event["Event"]["Attribute"][0]["value"] == "components=1 vulnerabilities=1"


def test_wazuh_connector_builds_and_pushes_event() -> None:
    session = FakeSession()
    client = WazuhConnector(url="https://wazuh.local", token="token", session=session)
    event = client.build_event({"trace_id": "trace"})
    result = client.push_event(event)

    assert result == {"ok": True}
    assert session.calls[0]["url"] == "https://wazuh.local/manager/logs"
    assert "xbom" in event["rule"]["groups"]


def test_integrations_raise_when_unconfigured() -> None:
    for client, method, payload in [
        (AISOCClient(url="", token=""), "push_handoff", {}),
        (MISPConnector(url="", api_key=""), "push_event", {}),
        (WazuhConnector(url="", token=""), "push_event", {}),
    ]:
        try:
            getattr(client, method)(payload)
        except RuntimeError as exc:
            assert "not configured" in str(exc)
        else:
            raise AssertionError("Expected unconfigured integration to fail closed.")
