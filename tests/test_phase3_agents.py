from __future__ import annotations

from agent.context import compact_component, compact_report_context
from agent.evaluator import evaluate_classifier, load_labelled_components
from agent.classifier_agent import classify_component
from agent.ollama_client import OllamaClient, _parse_json_object
from agent.patch_advisor_agent import explain_patch_for_finding
from agent.prioritiser_agent import prioritise_vulnerability
from agent.reporter_agent import generate_report
from agent.supervisor import run_agent_layer


class FakeClient:
    def __init__(self, responses: list[dict]) -> None:
        self.responses = responses

    def generate_json(self, system_prompt: str, user_prompt: str) -> dict:
        return self.responses.pop(0)


def test_ollama_client_rejects_non_local_url() -> None:
    try:
        OllamaClient(base_url="https://example.com")
    except ValueError as exc:
        assert "localhost" in str(exc)
    else:
        raise AssertionError("Expected non-local Ollama URL to be rejected.")


def test_ollama_json_parser_extracts_wrapped_object() -> None:
    parsed = _parse_json_object('Here is the result: {"bucket":"SBOM","confidence":0.8}')

    assert parsed == {"bucket": "SBOM", "confidence": 0.8}


def test_compact_component_removes_local_paths_and_keeps_package_signal() -> None:
    compact = compact_component(
        {
            "bom-ref": "pkg:react",
            "type": "library",
            "name": "/Users/person/project/node_modules/react/index.js",
            "version": "18.3.1",
            "purl": "pkg:npm/react@18.3.1",
            "properties": [
                {"name": "syft:location:0:path", "value": "/Users/person/project/package-lock.json"},
                {"name": "syft:package:language", "value": "javascript"},
                {"name": "syft:package:type", "value": "npm"},
            ],
        }
    )

    rendered = str(compact)
    assert "/Users/person" not in rendered
    assert compact["name"] == "index.js"
    assert compact["properties"]["syft:package:language"] == "javascript"
    assert compact["properties"]["syft:package:type"] == "npm"


def test_compact_report_context_summarises_instead_of_embedding_full_bom() -> None:
    summary = compact_report_context(
        {
            "components": [{"name": str(index), "purl": f"pkg:npm/demo{index}@1.0.0"} for index in range(20)],
            "vulnerabilities": [{"id": "CVE-2026-0001"}],
            "xbomClassification": [{"bucket": "SBOM"}, {"bucket": "AIBOM"}],
            "xbomPrioritisation": [{"priority": "high"}],
        }
    )

    assert summary["component_count"] == 20
    assert len(summary["sample_components"]) == 10
    assert summary["classification_counts"] == {"SBOM": 1, "AIBOM": 1}


def test_classifier_agent_normalises_bucket_and_confidence() -> None:
    result = classify_component(
        {"bom-ref": "pkg:demo", "name": "openssl"},
        client=FakeClient([{"bucket": "CBOM", "confidence": 1.4, "rationale": "crypto library"}]),
    )

    assert result["bucket"] == "CBOM"
    assert result["confidence"] == 0.85


def test_classifier_agent_uses_policy_before_llm_for_high_signal_bucket() -> None:
    result = classify_component(
        {"bom-ref": "pkg:liboqs", "name": "liboqs", "purl": "pkg:generic/liboqs@0.10.1"},
        client=FakeClient([{"bucket": "SBOM", "confidence": 0.1, "rationale": "wrong"}]),
    )

    assert result["bucket"] == "QBOM"
    assert result["confidence"] == 0.85


def test_classifier_agent_uses_heuristic_fallback_for_malformed_model_output() -> None:
    result = classify_component(
        {"bom-ref": "pkg:react", "name": "react", "purl": "pkg:npm/react@18.3.1"},
        client=FakeClient([{"component": {"name": "react"}}]),
    )

    assert result["bucket"] == "SBOM"
    assert result["confidence"] == 0.55
    assert "heuristic fallback" in result["rationale"]


def test_classifier_agent_normalises_zero_confidence_with_rationale() -> None:
    result = classify_component(
        {"bom-ref": "pkg:react", "name": "react", "purl": "pkg:npm/react@18.3.1"},
        client=FakeClient([{"bucket": "SBOM", "confidence": 0.0, "rationale": "ordinary npm library"}]),
    )

    assert result["confidence"] == 0.5
    assert "non-positive confidence" in result["rationale"]


def test_prioritiser_agent_normalises_priority_and_score() -> None:
    result = prioritise_vulnerability(
        {"id": "CVE-2026-0001"},
        client=FakeClient([{"priority": "urgent", "score": 150, "rationale": "bad input"}]),
    )

    assert result["priority"] == "medium"
    assert result["score"] == 100.0


def test_reporter_agent_returns_report_shape() -> None:
    report = generate_report(
        {"components": []},
        client=FakeClient(
            [
                {
                    "executive_summary": "No critical findings.",
                    "top_risks": [],
                    "recommended_actions": ["Continue monitoring."],
                }
            ]
        ),
    )

    assert report["executive_summary"] == "No critical findings."
    assert report["recommended_actions"] == ["Continue monitoring."]


def test_patch_advisor_agent_returns_single_finding_guidance() -> None:
    advice = explain_patch_for_finding(
        {
            "id": "GHSA-0000-0000",
            "component_name": "demo",
            "component_version": "1.0.0",
            "fixed_versions": ["1.0.1"],
            "patch_recommendation": "Upgrade demo to a fixed version: 1.0.1.",
            "suggested_patch_commands": ['pip install --upgrade "demo>=1.0.1"'],
            "sources": ["OSV"],
            "confidence": "confirmed",
        },
        client=FakeClient(
            [
                {
                    "plain_english": "Demo has a known vulnerability.",
                    "why_affected": "The xBOM maps the finding to demo.",
                    "patch_recommendation": "Upgrade demo to 1.0.1.",
                    "suggested_commands": ['pip install --upgrade "demo>=1.0.1"'],
                    "validation_steps": ["Run tests.", "Regenerate xBOM."],
                    "rollback_notes": "Restore the old lockfile if tests fail.",
                    "confidence": "confirmed",
                    "sources_used": ["OSV"],
                }
            ]
        ),
    )

    assert advice["patch_recommendation"] == "Upgrade demo to 1.0.1."
    assert advice["suggested_commands"] == ['pip install --upgrade "demo>=1.0.1"']


def test_patch_advisor_agent_skips_llm_for_candidate_match() -> None:
    advice = explain_patch_for_finding(
        {
            "id": "CVE-2026-0001",
            "component_name": "demo",
            "patch_recommendation": "Review advisory.",
            "confidence": "candidate",
            "sources": ["NVD"],
        },
        client=FakeClient([{"plain_english": "should not be used"}]),
    )

    assert "not a confirmed" in advice["plain_english"]
    assert "model_skipped" in advice


def test_patch_advisor_agent_can_skip_llm_for_fast_ui_response() -> None:
    advice = explain_patch_for_finding(
        {
            "id": "GHSA-0000-0000",
            "component_name": "demo",
            "patch_recommendation": "Upgrade demo.",
            "confidence": "confirmed",
            "sources": ["OSV"],
        },
        client=FakeClient([{"plain_english": "should not be used"}]),
        use_llm=False,
    )

    assert advice["patch_recommendation"] == "Upgrade demo."
    assert "Local LLM not requested" in advice["model_skipped"]


def test_supervisor_runs_three_worker_roles() -> None:
    client = FakeClient(
        [
            {"bucket": "SBOM", "confidence": 0.9, "rationale": "ordinary package"},
            {"priority": "high", "score": 80, "rationale": "known CVE"},
            {
                "executive_summary": "One high priority issue.",
                "top_risks": ["CVE-2026-0001"],
                "recommended_actions": ["Patch demo."],
            },
        ]
    )

    result = run_agent_layer(
        {
            "components": [{"bom-ref": "pkg:demo", "name": "demo"}],
            "vulnerabilities": [{"id": "CVE-2026-0001", "affects": [{"ref": "pkg:demo"}]}],
        },
        client=client,
    )

    assert result["xbomClassification"][0]["bucket"] == "SBOM"
    assert result["xbomPrioritisation"][0]["priority"] == "high"
    assert result["xbomReport"]["top_risks"] == ["CVE-2026-0001"]


def test_phase3_labelled_dataset_has_50_components() -> None:
    items = load_labelled_components("tests/golden_dataset/phase3_labelled_components.json")

    assert len(items) == 50
    assert {item["expected_bucket"] for item in items} == {"SBOM", "AIBOM", "CBOM", "QBOM", "HBOM"}


def test_classifier_evaluator_computes_accuracy() -> None:
    items = [
        {"id": "one", "expected_bucket": "SBOM", "component": {"name": "react"}},
        {"id": "two", "expected_bucket": "CBOM", "component": {"name": "openssl"}},
    ]
    client = FakeClient(
        [
            {"bucket": "SBOM", "confidence": 0.8, "rationale": "ordinary library"},
            {"bucket": "CBOM", "confidence": 0.9, "rationale": "crypto library"},
        ]
    )

    evaluation = evaluate_classifier(items, client=client)

    assert evaluation["accuracy"] == 1.0
    assert evaluation["passed_target"] is True
