from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agent.classifier_agent import JsonClient, classify_component


def load_labelled_components(path: str | Path) -> list[dict[str, Any]]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    items = payload.get("items", [])
    if not isinstance(items, list):
        raise ValueError("Labelled component dataset must contain an items list.")
    return items


def evaluate_classifier(items: list[dict[str, Any]], client: JsonClient | None = None) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    correct = 0
    for item in items:
        expected = item["expected_bucket"]
        classification = classify_component(item["component"], client=client)
        actual = classification["bucket"]
        passed = actual == expected
        correct += int(passed)
        results.append(
            {
                "id": item["id"],
                "expected_bucket": expected,
                "actual_bucket": actual,
                "passed": passed,
                "classification": classification,
                "component": item["component"],
            }
        )

    total = len(items)
    accuracy = correct / total if total else 0.0
    return {
        "total": total,
        "correct": correct,
        "accuracy": accuracy,
        "passed_target": accuracy >= 0.9,
        "results": results,
    }


def write_evaluation_report(evaluation: dict[str, Any], output_path: str | Path, summary_path: str | Path) -> None:
    output = Path(output_path)
    summary = Path(summary_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    summary.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(evaluation, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    lines = [
        "# Phase 3 Classifier Accuracy Evaluation",
        "",
        f"Total: {evaluation['total']}",
        f"Correct: {evaluation['correct']}",
        f"Accuracy: {evaluation['accuracy']:.2%}",
        f"Passed >=90% target: {'yes' if evaluation['passed_target'] else 'no'}",
        "",
        "## Results",
    ]
    for item in evaluation["results"]:
        marker = "PASS" if item["passed"] else "FAIL"
        component = item["component"]
        lines.append(
            f"- {marker} {item['id']}: {component.get('name')} expected "
            f"{item['expected_bucket']} got {item['actual_bucket']}"
        )
    summary.write_text("\n".join(lines) + "\n", encoding="utf-8")
