from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import requests

from pipeline.enrichment import ExternalCallLogger
from tools.common import PROJECT_ROOT


KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# Secondary mirror — used automatically if the primary URL fails.
KEV_URL_FALLBACK = "https://raw.githubusercontent.com/cisagov/known-exploited-vulnerabilities/main/known_exploited_vulnerabilities.json"
KEV_CACHE_PATH = PROJECT_ROOT / "outputs" / "kev_catalog.json"

# CISA's CDN rejects requests that look like scripts/bots without a User-Agent.
_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (compatible; xBOM-security-scanner/1.0; "
        "+https://github.com/xbom-autonomous)"
    ),
    "Accept": "application/json, */*",
}


def load_kev_catalog(
    *,
    cache_path: Path = KEV_CACHE_PATH,
    online: bool = False,
    session: requests.Session | None = None,
) -> set[str]:
    """Return the set of CVE IDs listed in the CISA Known Exploited Vulnerabilities catalog.

    When online=True the remote catalog is refreshed and persisted locally.
    When online=False (default) the local cache is used.  If no cache exists
    and online=False an empty set is returned so the pipeline never blocks.
    """
    if online:
        _refresh_kev_catalog(cache_path, session or requests.Session())

    return _read_kev_cache(cache_path)


def is_kev(cve_id: str, kev_set: set[str]) -> bool:
    """Return True when cve_id appears in the CISA KEV set."""
    return bool(cve_id) and str(cve_id).upper() in kev_set


def kev_entry_count(cache_path: Path = KEV_CACHE_PATH) -> int:
    """Return the number of entries in the local KEV cache (0 if not yet downloaded)."""
    return len(_read_kev_cache(cache_path))


def _refresh_kev_catalog(cache_path: Path, session: requests.Session) -> None:
    """Download the KEV catalog, trying the primary CISA URL then a GitHub mirror."""
    logger = ExternalCallLogger()
    last_exc: Exception | None = None

    for url in (KEV_URL, KEV_URL_FALLBACK):
        logger.log("CISA-KEV", "GET", url, {"purpose": "kev-catalog-refresh"})
        try:
            response = session.get(url, headers=_HEADERS, timeout=60)
            response.raise_for_status()
            data: dict = response.json()
            # Validate we got actual KEV data before writing the cache.
            if not isinstance(data.get("vulnerabilities"), list):
                raise ValueError(f"Unexpected KEV payload structure from {url}")
            data["_cached_at"] = (
                datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            )
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            cache_path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            return  # success — stop trying
        except Exception as exc:
            last_exc = exc
            continue  # try fallback

    raise RuntimeError(
        f"KEV catalog download failed from all sources. Last error: {last_exc}"
    ) from last_exc


def _read_kev_cache(cache_path: Path) -> set[str]:
    if not cache_path.exists():
        return set()
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        return {
            str(entry["cveID"]).upper()
            for entry in data.get("vulnerabilities", [])
            if entry.get("cveID")
        }
    except (json.JSONDecodeError, KeyError, OSError):
        return set()
