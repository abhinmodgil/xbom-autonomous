from __future__ import annotations

import json

from integrations.ai_soc_handoff import build_handoff_payload
from integrations.misp_connector import MISPConnector
from integrations.wazuh_connector import WazuhConnector
from pipeline.alerting import build_siem_alert, write_alert
from pipeline.attestation import create_in_toto_attestation
from pipeline.observability import JsonLogger, new_trace_id
from pipeline.orchestrator import run_pipeline
from pipeline.report_export import export_scan_report
from pipeline.retry import with_retries
from pipeline.scheduler import run_interval
from pipeline.storage import VersionedStorage
from pipeline.watcher import changed_files, snapshot_tree


def test_json_logger_writes_trace_event(tmp_path) -> None:
    log_path = tmp_path / "events.jsonl"
    trace_id = new_trace_id()
    JsonLogger(log_path).log("scan.started", trace_id, target="sample")

    record = json.loads(log_path.read_text(encoding="utf-8"))
    assert record["trace_id"] == trace_id
    assert record["event"] == "scan.started"


def test_versioned_storage_records_output(tmp_path) -> None:
    output = tmp_path / "bom.json"
    output.write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")
    storage = VersionedStorage(tmp_path / "storage.sqlite")

    record = storage.record_output("trace", "target", output)

    assert record["sha256"]
    assert storage.list_outputs()[0]["target"] == "target"


def test_in_toto_attestation_records_subject_digest(tmp_path) -> None:
    subject = tmp_path / "bom.json"
    subject.write_text("{}", encoding="utf-8")
    statement = create_in_toto_attestation(subject, tmp_path / "attestation.json", {"trace_id": "trace"})

    assert statement["_type"] == "https://in-toto.io/Statement/v1"
    assert statement["subject"][0]["digest"]["sha256"]


def test_alert_and_integration_stubs(tmp_path) -> None:
    alert = build_siem_alert("trace", "high", "Finding", {"count": 1})
    alert_path = write_alert(alert, tmp_path / "alerts.jsonl")

    assert json.loads(alert_path.read_text(encoding="utf-8"))["severity"] == "HIGH"
    assert MISPConnector().build_event({"components": [{}]})["Event"]["Attribute"][0]["value"] == "components=1 vulnerabilities=0"
    assert WazuhConnector().build_event(alert)["alert"] == alert
    assert build_handoff_payload("trace", {"xbomClassification": [{}]})["classification_count"] == 1


def test_scheduler_runs_bounded_iterations() -> None:
    calls: list[str] = []
    run_interval(lambda: calls.append("run"), interval_seconds=0, iterations=2)

    assert calls == ["run", "run"]


def test_watcher_detects_file_changes(tmp_path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    before = snapshot_tree(target)
    (target / "file.txt").write_text("hello", encoding="utf-8")
    after = snapshot_tree(target)

    assert changed_files(before, after) == ["file.txt"]


def test_retry_policy_succeeds_after_transient_failure() -> None:
    calls = {"count": 0}

    def operation() -> str:
        calls["count"] += 1
        if calls["count"] == 1:
            raise RuntimeError("transient")
        return "ok"

    assert with_retries(operation, attempts=2, delay_seconds=0) == "ok"


def test_pipeline_operational_side_effects(tmp_path, monkeypatch) -> None:
    output = tmp_path / "bom.json"
    monkeypatch.setattr("pipeline.orchestrator.VersionedStorage", lambda: VersionedStorage(tmp_path / "storage.sqlite"))
    monkeypatch.setattr("pipeline.orchestrator.JsonLogger", lambda: JsonLogger(tmp_path / "events.jsonl"))
    monkeypatch.setattr("pipeline.orchestrator.write_alert", lambda alert: write_alert(alert, tmp_path / "alerts.jsonl"))
    report_calls = []
    monkeypatch.setattr(
        "pipeline.orchestrator.export_scan_report",
        lambda *args, **kwargs: report_calls.append((args, kwargs))
        or type("Report", (), {"to_dict": lambda self: {"markdown_path": "report.md", "summary_path": "summary.json", "pushed": False, "push_status": "test"}})(),
    )

    bom = run_pipeline(
        "target",
        output,
        enrich=False,
        validate=False,
        trace_id="trace",
        syft_scan=lambda target: {
            "bom": {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [{"type": "library", "name": "demo", "version": "1.0.0", "purl": "pkg:npm/demo@1.0.0"}],
                "vulnerabilities": [{"id": "CVE-2026-0001", "affects": [{"ref": "pkg:npm/demo@1.0.0"}]}],
            }
        },
    )

    assert output.exists()
    assert output.with_suffix(output.suffix + ".intoto.json").exists()
    assert "xbom:trace-id" in {prop["name"] for prop in bom["metadata"]["properties"]}
    assert (tmp_path / "storage.sqlite").exists()
    assert (tmp_path / "events.jsonl").exists()
    assert (tmp_path / "alerts.jsonl").exists()
    assert report_calls


def test_scan_report_export_writes_markdown_and_summary(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("XBOM_REPORT_AUTO_PUSH", "0")
    output = tmp_path / "bom.json"
    output.write_text("{}", encoding="utf-8")
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"type": "library", "name": "demo", "version": "1.0.0", "purl": "pkg:npm/demo@1.0.0"},
            {"type": "file", "name": "/private/path/to/requirements.txt"},
        ],
        "vulnerabilities": [
            {
                "id": "CVE-2026-0001",
                "source": {"name": "OSV"},
                "ratings": [{"severity": "high"}],
                "affects": [{"ref": "pkg:npm/demo@1.0.0"}],
            }
        ],
    }

    result = export_scan_report(
        bom,
        target_path="/tmp/demo-project",
        output_path=output,
        trace_id="trace-12345678",
        reports_dir=tmp_path / "reports",
    )

    assert result.markdown_path.exists()
    assert result.summary_path.exists()
    summary = json.loads(result.summary_path.read_text(encoding="utf-8"))
    assert summary["target"] == "demo-project"
    assert summary["component_count"] == 2
    assert summary["top_components"][0]["name"] == "demo"
    assert summary["top_components"][1]["name"] == "requirements.txt"
    assert summary["vulnerability_count"] == 1
    assert summary["severity_counts"]["high"] == 1
    assert result.pushed is False
