from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import requests

from pipeline.enrichment import ExternalCallLogger
from tools.common import PROJECT_ROOT


SCORECARD_API_ROOT = "https://api.scorecard.dev/projects/"
DEFAULT_CACHE_PATH = PROJECT_ROOT / "outputs" / "scorecard_cache.json"
GITHUB_REPO_PATTERN = re.compile(r"github\.com[:/](?P<owner>[^/\s]+?)/(?P<repo>[^/\s?#]+)", re.IGNORECASE)


def enrich_findings_with_scorecard(
    findings: list[dict[str, Any]],
    components: list[dict[str, Any]],
    *,
    online: bool = False,
    cache_path: Path = DEFAULT_CACHE_PATH,
    client: "ScorecardClient | None" = None,
) -> list[dict[str, Any]]:
    repo_by_ref = _repo_by_component_ref(components)
    scorecard_client = client or ScorecardClient(cache_path=cache_path)
    enriched: list[dict[str, Any]] = []
    for finding in findings:
        item = dict(finding)
        repo = repo_by_ref.get(item.get("component_ref", "")) or item.get("component_repo", "")
        item["component_repo"] = repo
        item["scorecard"] = scorecard_client.get_scorecard(repo, online=online) if repo else unavailable_scorecard("repo-not-found")
        enriched.append(item)
    return enriched


def repo_from_component(component: dict[str, Any]) -> str:
    for reference in component.get("externalReferences", []) or []:
        url = str(reference.get("url", ""))
        repo = normalise_github_repo(url)
        if repo:
            return repo
    return ""


def normalise_github_repo(url: str) -> str:
    cleaned = url.removeprefix("git+").removesuffix(".git")
    match = GITHUB_REPO_PATTERN.search(cleaned)
    if not match:
        return ""
    owner = match.group("owner").removesuffix(".git")
    repo = match.group("repo").removesuffix(".git")
    for suffix in ["/issues", "/pulls", "/releases", "/actions"]:
        if repo.endswith(suffix):
            repo = repo[: -len(suffix)]
    repo = repo.split("/", 1)[0]
    return f"github.com/{owner}/{repo}"


class ScorecardClient:
    def __init__(
        self,
        cache_path: Path = DEFAULT_CACHE_PATH,
        session: requests.Session | None = None,
        timeout: int = 30,
    ) -> None:
        self.cache_path = cache_path
        self.session = session or requests.Session()
        self.timeout = timeout

    def get_scorecard(self, repo: str, *, online: bool = False) -> dict[str, Any]:
        if not repo:
            return unavailable_scorecard("repo-not-found")
        cache = self._load_cache()
        if repo in cache and not online:
            return cache[repo]

        if online:
            result = self._fetch(repo)
            cache[repo] = result
            self._save_cache(cache)
            return result

        return unavailable_scorecard("not-fetched", repo=repo)

    def _fetch(self, repo: str) -> dict[str, Any]:
        if shutil.which("scorecard"):
            return self._run_cli(repo)
        return self._fetch_api(repo)

    def _run_cli(self, repo: str) -> dict[str, Any]:
        completed = subprocess.run(
            ["scorecard", f"--repo={repo}", "--format=json"],
            check=True,
            capture_output=True,
            text=True,
            timeout=self.timeout,
        )
        return normalise_scorecard_payload(json.loads(completed.stdout), repo)

    def _fetch_api(self, repo: str) -> dict[str, Any]:
        url = SCORECARD_API_ROOT + repo
        ExternalCallLogger().log("OpenSSF Scorecard", "GET", url, {"purpose": "scorecard-dashboard", "repo": repo})
        response = self.session.get(url, timeout=self.timeout)
        response.raise_for_status()
        return normalise_scorecard_payload(response.json(), repo)

    def _load_cache(self) -> dict[str, dict[str, Any]]:
        if not self.cache_path.exists():
            return {}
        try:
            raw = json.loads(self.cache_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {}
        return raw if isinstance(raw, dict) else {}

    def _save_cache(self, cache: dict[str, dict[str, Any]]) -> None:
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_path.write_text(json.dumps(cache, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def normalise_scorecard_payload(payload: dict[str, Any], repo: str) -> dict[str, Any]:
    score = payload.get("score")
    checks = payload.get("checks", []) or []
    weak_signals = [
        {
            "name": str(check.get("name", "")),
            "score": check.get("score"),
            "reason": str(check.get("reason", "")),
        }
        for check in checks
        if isinstance(check, dict) and isinstance(check.get("score"), int | float) and check["score"] < 5
    ]
    return {
        "status": "available",
        "repo": repo,
        "score": float(score) if isinstance(score, int | float) else None,
        "risk": scorecard_risk(score),
        "date": str(payload.get("date", "")),
        "weak_signals": weak_signals[:5],
        "checks": _selected_checks(checks),
    }


def unavailable_scorecard(reason: str, *, repo: str = "") -> dict[str, Any]:
    return {
        "status": "unavailable",
        "repo": repo,
        "score": None,
        "risk": "Unknown",
        "date": "",
        "weak_signals": [],
        "checks": {},
        "reason": reason,
    }


def scorecard_risk(score: Any) -> str:
    if not isinstance(score, int | float):
        return "Unknown"
    if score >= 7:
        return "Low"
    if score >= 5:
        return "Medium"
    return "High"


def _repo_by_component_ref(components: list[dict[str, Any]]) -> dict[str, str]:
    mapped: dict[str, str] = {}
    for component in components:
        repo = repo_from_component(component)
        if not repo:
            continue
        for ref in [component.get("bom-ref"), component.get("purl")]:
            if ref:
                mapped[str(ref)] = repo
    return mapped


def _selected_checks(checks: list[dict[str, Any]]) -> dict[str, Any]:
    names = {"Maintained", "Security-Policy", "Branch-Protection", "Signed-Releases", "Token-Permissions"}
    selected: dict[str, Any] = {}
    for check in checks:
        name = str(check.get("name", ""))
        if name in names:
            selected[name] = check.get("score")
    return selected
