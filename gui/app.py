from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Security
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.security import APIKeyHeader
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from agent.patch_advisor_agent import explain_patch_for_finding
from pipeline.cert_in import load_cert_in_advisories
from pipeline.enrichment import enrich_bom
from pipeline.epss import fetch_epss_scores
from pipeline.impact_analysis import analyse_bom_impact
from pipeline.kev import kev_entry_count, load_kev_catalog
from pipeline.orchestrator import run_pipeline
from pipeline.scorecard import enrich_findings_with_scorecard
from pipeline.storage import VersionedStorage
from pipeline.threat_intel import cached_cert_in_advisories, dashboard_cert_in_intel, dashboard_threat_intel, latest_cert_in_vulnerability_notes
from tools.common import PROJECT_ROOT


logger = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).resolve().parent / "static"

load_dotenv(PROJECT_ROOT / ".env")

# ---------------------------------------------------------------------------
# API-key authentication
# ---------------------------------------------------------------------------

_API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)
_XBOM_API_KEY: str = os.getenv("XBOM_API_KEY", "")

if not _XBOM_API_KEY:
    logger.warning(
        "XBOM_API_KEY is not set. All mutating API endpoints are unprotected. "
        "Set XBOM_API_KEY in your .env file before exposing this service."
    )


async def _verify_api_key(key: str | None = Security(_API_KEY_HEADER)) -> None:
    """Reject requests that do not carry the correct API key (when configured)."""
    if not _XBOM_API_KEY:
        return  # No key configured → open (dev mode only)
    if key != _XBOM_API_KEY:
        raise HTTPException(status_code=403, detail="Invalid or missing API key.")


# ---------------------------------------------------------------------------
# Scan-target whitelist
# ---------------------------------------------------------------------------

def _allowed_scan_roots() -> list[Path]:
    """Return the list of directories that are permitted as scan targets.

    Reads XBOM_SCAN_ROOTS (colon-separated absolute paths).  When the env var
    is not set, only the project's own *targets/* directory is allowed.
    """
    raw = os.getenv("XBOM_SCAN_ROOTS", "")
    if raw.strip():
        return [Path(p.strip()).resolve() for p in raw.split(":") if p.strip()]
    return [(PROJECT_ROOT / "targets").resolve()]


def _validate_scan_target(target: str) -> Path:
    """Resolve *target* and verify it sits inside an allowed scan root."""
    candidate = Path(target)
    if not candidate.is_absolute():
        candidate = PROJECT_ROOT / candidate
    try:
        resolved = candidate.resolve()
    except OSError as exc:
        raise HTTPException(status_code=400, detail=f"Cannot resolve scan target path: {exc}") from exc

    for root in _allowed_scan_roots():
        try:
            resolved.relative_to(root)
            return resolved
        except ValueError:
            continue

    raise HTTPException(
        status_code=400,
        detail=(
            f"Scan target '{target}' is outside the allowed scan roots. "
            "Set XBOM_SCAN_ROOTS in .env to permit additional directories."
        ),
    )


# ---------------------------------------------------------------------------
# App & middleware
# ---------------------------------------------------------------------------

app = FastAPI(title="Autonomous xBOM GUI", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"http://(localhost|127\.0\.0\.1)(:\d+)?",
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

class ScanRequest(BaseModel):
    target: str = Field(min_length=1)
    offline: bool = True
    include_dependency_check: bool = False


class ScanResponse(BaseModel):
    output_path: str
    component_count: int
    vulnerability_count: int
    impact_summary: dict[str, Any] | None = None


class PatchAdviceRequest(BaseModel):
    finding: dict[str, Any]
    use_llm: bool = False


# ---------------------------------------------------------------------------
# Public endpoints (no auth required)
# ---------------------------------------------------------------------------

@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/status")
def status() -> dict[str, Any]:
    return {
        "phase": "Phase 5",
        "project_root": str(PROJECT_ROOT),
        "storage_records": len(VersionedStorage().list_outputs()),
        "kev_entry_count": kev_entry_count(),
        "api_key_configured": bool(_XBOM_API_KEY),
    }


@app.get("/api/scans")
def scans() -> dict[str, Any]:
    return {"items": _visible_scan_outputs()}


@app.get("/api/targets")
def targets() -> dict[str, Any]:
    return {"items": _target_presets()}


# ---------------------------------------------------------------------------
# Protected endpoints
# ---------------------------------------------------------------------------

@app.post("/api/scan", response_model=ScanResponse, dependencies=[Depends(_verify_api_key)])
def trigger_scan(request: ScanRequest) -> ScanResponse:
    _validate_scan_target(request.target)
    output_dir = PROJECT_ROOT / "outputs" / "phase5"
    output_dir.mkdir(parents=True, exist_ok=True)
    safe_name = _safe_output_name(request.target)
    output_path = output_dir / f"{safe_name}.cdx.json"
    bom = run_pipeline(
        request.target,
        output_path,
        enrich=not request.offline,
        use_osv=not request.offline,
        use_nvd=not request.offline,
        include_dependency_check=request.include_dependency_check,
        validate=True,
        operational=True,
    )

    # Always run impact analysis with fresh intelligence after every scan.
    # EPSS is fetched online so the cache is warm for every CVE in this scan.
    # KEV uses the local cache (refresh manually via /api/intel/kev/refresh or
    # the "↓ KEV Catalog" button — it doesn't change frequently enough to
    # warrant a download on every scan).
    impact_summary: dict[str, Any] | None = None
    try:
        cve_ids = _extract_cve_ids(bom)
        epss_scores = fetch_epss_scores(cve_ids, online=True)
        kev_set = load_kev_catalog(online=False)
        cert_in_notes = cached_cert_in_advisories(limit=100)
        impact = analyse_bom_impact(
            bom,
            cert_in_notes=cert_in_notes,
            epss_scores=epss_scores,
            kev_set=kev_set,
        )
        impact_summary = impact["summary"]
    except Exception as exc:
        logger.warning("Post-scan impact analysis failed: %s", exc)

    return ScanResponse(
        output_path=str(output_path),
        component_count=len(bom.get("components", []) or []),
        vulnerability_count=len(bom.get("vulnerabilities", []) or []),
        impact_summary=impact_summary,
    )


@app.get("/api/xbom")
def xbom(path: str) -> dict[str, Any]:
    return _load_bom(path)


@app.get("/api/xbom/impact")
def xbom_impact(
    path: str,
    online: bool = False,
    cert_in_online: bool = False,
    scorecard_online: bool = False,
    epss_online: bool = False,
    kev_online: bool = False,
) -> dict[str, Any]:
    bom = _load_bom(path)
    cert_in_notes = cached_cert_in_advisories(limit=100)
    errors: list[str] = []

    if online:
        try:
            bom = enrich_bom(
                bom,
                use_osv=True,
                use_nvd=True,
                cert_in_advisories=_load_cert_in_advisories_from_cache(),
            )
        except Exception as exc:
            errors.append(f"OSV/NVD refresh failed; showing existing xBOM findings: {exc}")

    if cert_in_online:
        try:
            cert_in_notes = latest_cert_in_vulnerability_notes(year=2026, limit=50)
        except Exception as exc:
            errors.append(f"CERT-In live note fetch failed; showing cached CERT-In context: {exc}")

    # --- EPSS enrichment ---
    epss_scores: dict[str, dict[str, Any]] = {}
    try:
        cve_ids = _extract_cve_ids(bom)
        epss_scores = fetch_epss_scores(cve_ids, online=epss_online)
    except Exception as exc:
        errors.append(f"EPSS fetch failed; findings will not have EPSS scores: {exc}")

    # --- CISA KEV enrichment ---
    kev_set: set[str] = set()
    try:
        kev_set = load_kev_catalog(online=kev_online)
    except Exception as exc:
        errors.append(f"KEV catalog load failed; KEV flags will be absent: {exc}")

    impact = analyse_bom_impact(bom, cert_in_notes=cert_in_notes, epss_scores=epss_scores, kev_set=kev_set)
    impact["findings"] = enrich_findings_with_scorecard(
        impact["findings"],
        bom.get("components", []) or [],
        online=scorecard_online,
    )
    impact["online"] = online
    impact["cert_in_online"] = cert_in_online
    impact["scorecard_online"] = scorecard_online
    impact["epss_online"] = epss_online
    impact["kev_online"] = kev_online
    impact["errors"] = errors
    return impact


@app.post("/api/xbom/impact/explain", dependencies=[Depends(_verify_api_key)])
def explain_xbom_finding(request: PatchAdviceRequest) -> dict[str, Any]:
    return explain_patch_for_finding(request.finding, use_llm=request.use_llm)


@app.get("/api/threat-intel")
def threat_intel(online: bool = False, days: int = 7, limit: int = 20) -> dict[str, Any]:
    return dashboard_threat_intel(online=online, days=days, limit=limit)


@app.get("/api/threat-intel/cert-in")
def cert_in_threat_intel(online: bool = False, year: int = 2026, limit: int = 20) -> dict[str, Any]:
    return dashboard_cert_in_intel(online=online, year=year, limit=limit)


# ---------------------------------------------------------------------------
# KEV intel management endpoints
# ---------------------------------------------------------------------------

@app.get("/api/intel/kev/status")
def kev_status() -> dict[str, Any]:
    """Return the current state of the local KEV catalog cache."""
    from pipeline.kev import KEV_CACHE_PATH
    cache_path = KEV_CACHE_PATH
    if not cache_path.exists():
        return {"cached": False, "entry_count": 0, "cached_at": None}
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        return {
            "cached": True,
            "entry_count": len(data.get("vulnerabilities", [])),
            "cached_at": data.get("_cached_at"),
        }
    except Exception:
        return {"cached": False, "entry_count": 0, "cached_at": None}


@app.post("/api/intel/kev/refresh", dependencies=[Depends(_verify_api_key)])
def kev_refresh() -> dict[str, Any]:
    """Download the latest KEV catalog from CISA and update the local cache."""
    try:
        load_kev_catalog(online=True)
        count = kev_entry_count()
        return {"success": True, "entry_count": count}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"KEV refresh failed: {exc}") from exc


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _extract_cve_ids(bom: dict[str, Any]) -> list[str]:
    """Return all CVE IDs referenced by vulnerabilities in *bom*.

    OSV-sourced entries use GHSA/GO advisory IDs as their primary ``id``, but
    store the underlying CVE as an ``xbom:cve-alias`` property.  EPSS and KEV
    only understand CVE IDs, so we collect both:

    * direct CVE-prefixed IDs (NVD entries)
    * ``xbom:cve-alias`` property values (OSV entries mapped via aliases)
    """
    seen: set[str] = set()
    ids: list[str] = []

    for vuln in (bom.get("vulnerabilities") or []):
        if not isinstance(vuln, dict):
            continue
        primary = str(vuln.get("id") or "").upper()
        if primary.startswith("CVE-") and primary not in seen:
            seen.add(primary)
            ids.append(primary)
        for prop in (vuln.get("properties") or []):
            if not isinstance(prop, dict):
                continue
            if prop.get("name") == "xbom:cve-alias":
                alias = str(prop.get("value") or "").upper()
                if alias.startswith("CVE-") and alias not in seen:
                    seen.add(alias)
                    ids.append(alias)
    return ids


def _load_bom(path: str) -> dict[str, Any]:
    target = _resolve_output_path(path)
    try:
        return json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"Output is not valid JSON: {exc}") from exc


def _resolve_output_path(path: str) -> Path:
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = PROJECT_ROOT / candidate
    candidate = candidate.resolve()
    outputs_root = (PROJECT_ROOT / "outputs").resolve()
    if outputs_root not in candidate.parents and candidate != outputs_root:
        raise HTTPException(status_code=400, detail="Only files under outputs/ can be viewed.")
    if not candidate.exists() or not candidate.is_file():
        raise HTTPException(status_code=404, detail="Output file not found.")
    return candidate


def _visible_scan_outputs() -> list[dict[str, Any]]:
    visible: list[dict[str, Any]] = []
    outputs_root = (PROJECT_ROOT / "outputs").resolve()
    for row in VersionedStorage().list_outputs():
        candidate = Path(row["output_path"])
        if not candidate.is_absolute():
            candidate = PROJECT_ROOT / candidate
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if not resolved.exists() or not resolved.is_file():
            continue
        if outputs_root not in resolved.parents and resolved != outputs_root:
            continue
        item = dict(row)
        item["output_path"] = str(resolved.relative_to(PROJECT_ROOT))
        visible.append(item)
    return visible


def _target_presets() -> list[dict[str, str]]:
    presets: list[dict[str, str]] = []
    targets_root = PROJECT_ROOT / "targets"
    for path in sorted(targets_root.glob("sample-*")):
        if path.exists():
            presets.append({"label": path.name.replace("sample-", "Sample "), "path": str(path.relative_to(PROJECT_ROOT))})

    seen = {item["path"] for item in presets}
    for row in _visible_scan_outputs():
        target = row["target"]
        if target not in seen:
            presets.append({"label": f"Previous: {Path(target).name or target}", "path": target})
            seen.add(target)
    return presets


def _load_cert_in_advisories_from_cache() -> list[Any]:
    advisories = []
    for candidate in [
        PROJECT_ROOT / "outputs" / "cert_in_advisories.json",
        PROJECT_ROOT / "tests" / "golden_dataset" / "cert_in_advisories.json",
    ]:
        if candidate.exists():
            advisories.extend(load_cert_in_advisories(candidate))
    return advisories


def _safe_output_name(target: str) -> str:
    name = Path(target).name or "scan"
    cleaned = "".join(char if char.isalnum() or char in {"-", "_", "."} else "-" for char in name)
    return cleaned.strip("-") or "scan"
