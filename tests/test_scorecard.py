from __future__ import annotations

from pipeline.scorecard import normalise_github_repo, normalise_scorecard_payload, repo_from_component, scorecard_risk


def test_scorecard_extracts_github_repo_from_component_references() -> None:
    component = {
        "externalReferences": [
            {"type": "distribution", "url": "https://registry.npmjs.org/vite/-/vite-5.4.21.tgz"},
            {"type": "vcs", "url": "git+https://github.com/vitejs/vite.git"},
        ]
    }

    assert repo_from_component(component) == "github.com/vitejs/vite"
    assert normalise_github_repo("https://github.com/postcss/postcss/issues") == "github.com/postcss/postcss"


def test_scorecard_normalises_score_and_risk() -> None:
    payload = {
        "date": "2026-05-25",
        "score": 7,
        "checks": [
            {"name": "Maintained", "score": 10, "reason": "active"},
            {"name": "Branch-Protection", "score": 3, "reason": "weak protection"},
        ],
    }

    result = normalise_scorecard_payload(payload, "github.com/vitejs/vite")

    assert result["score"] == 7.0
    assert result["risk"] == "Low"
    assert result["checks"]["Maintained"] == 10
    assert result["weak_signals"][0]["name"] == "Branch-Protection"
    assert scorecard_risk(4.9) == "High"
