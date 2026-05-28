from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

from pipeline.enrichment import ExternalCallLogger
from tools.common import PROJECT_ROOT


EPSS_API = "https://api.first.org/data/v1/epss"
EPSS_CACHE_PATH = PROJECT_ROOT / "outputs" / "epss_cache.json"
BATCH_SIZE = 30  # FIRST.org recommends ≤30 CVEs per request


def fetch_epss_scores(
    cve_ids: list[str],
    *,
    cache_path: Path = EPSS_CACHE_PATH,
    online: bool = True,
    session: requests.Session | None = None,
) -> dict[str, dict[str, Any]]:
    """Return {CVE-ID: {epss, percentile}} for every requested CVE.

    Strategy:
    - Cache is checked first (keyed by upper-case CVE ID).
    - Only CVEs missing from cache are queried from FIRST.org when online=True.
    - On any network error the function degrades gracefully and returns
      {epss: None, percentile: None} for any unfetched CVE.
    """
    normalised = [cve.upper() for cve in cve_ids if cve]
    unique = list(dict.fromkeys(normalised))  # deduplicate, preserve order

    cache = _load_cache(cache_path)
    missing = [cve for cve in unique if cve not in cache]

    if missing and online:
        fetched = _fetch_batched(missing, session or requests.Session())
        cache.update(fetched)
        _save_cache(cache_path, cache)

    empty: dict[str, Any] = {"epss": None, "percentile": None}
    return {cve: cache.get(cve, empty) for cve in unique}


def _fetch_batched(
    cve_ids: list[str],
    session: requests.Session,
) -> dict[str, dict[str, Any]]:
    """Query FIRST.org EPSS API in batches of BATCH_SIZE."""
    results: dict[str, dict[str, Any]] = {}
    logger = ExternalCallLogger()

    for i in range(0, len(cve_ids), BATCH_SIZE):
        batch = cve_ids[i : i + BATCH_SIZE]
        # FIRST.org documents the batch lookup parameter as `cve`, with
        # comma-separated CVE IDs. Using `cves` returns no scores.
        params = {"cve": ",".join(batch)}
        logger.log("EPSS", "GET", EPSS_API, {"cve_count": len(batch)})
        try:
            response = session.get(EPSS_API, params=params, timeout=30)
            response.raise_for_status()
            for item in response.json().get("data", []):
                cve = str(item.get("cve", "")).upper()
                if not cve:
                    continue
                try:
                    epss_val = float(item["epss"]) if item.get("epss") is not None else None
                    pct_val = float(item["percentile"]) if item.get("percentile") is not None else None
                except (TypeError, ValueError):
                    epss_val = None
                    pct_val = None
                results[cve] = {
                    "epss": epss_val,
                    "percentile": pct_val,
                    "fetched_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
                }
        except Exception:
            # Graceful degradation — EPSS enrichment must never block the pipeline.
            pass

    return results


def _load_cache(path: Path) -> dict[str, dict[str, Any]]:
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}


def _save_cache(path: Path, cache: dict[str, dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cache, indent=2, sort_keys=True) + "\n", encoding="utf-8")
