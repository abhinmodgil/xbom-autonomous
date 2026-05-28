# Phase 2 Session 1 - Deterministic Pipeline

Date: 2026-05-27

## What Was Done Last

Phase 1 completed scanner wrappers, the `xbom scan` CLI, sample targets, sample
outputs, tests, Docker verification, and a successful AI SOC project SBOM scan.

## What Was Done This Session

- Added `pipeline/orchestrator.py` for the Phase 2 pipeline.
- Added `pipeline/merge.py` for deterministic CycloneDX merging and PURL-based deduplication.
- Added `pipeline/enrichment.py` for OSV and NVD vulnerability enrichment with JSONL API-call logging.
- Added `pipeline/cert_in.py` for CERT-In advisory parsing, local cache loading, explicit URL fetches, and CVE correlation.
- Added `pipeline/validation.py` to validate final CycloneDX JSON with CycloneDX CLI.
- Added `xbom pipeline --target <path> --output <path>`.
- Added five golden regression fixtures in `tests/golden_dataset/`.
- Generated Phase 2 outputs in `outputs/phase2/`.

## Test / Verification

- `python -m pytest tests` passed with 14 tests.
- `python -m compileall pipeline xbom tools tests` passed.
- `xbom pipeline --offline` generated and validated canonical SBOMs for:
  - `targets/sample-python`
  - `targets/sample-java-maven`
  - a local AI SOC project path outside this repository
- Online enrichment against OSV and NVD generated `outputs/phase2/sample_python_enriched.cdx.json` with 3 vulnerability records.
- CERT-In cache correlation generated `outputs/phase2/sample_python_cert_in_enriched.cdx.json` and annotated `CVE-2023-35154` with CERT-In metadata.
- External OSV/NVD calls were logged to `logs/external_api_calls.jsonl`.

## Decisions / Notes

- Syft remains the canonical component source in Phase 2. Dependency-Check is optional through `--include-dependency-check` because it is heavier and depends on the local NVD cache.
- NVD results are marked with `xbom:nvd-match-type=keyword-candidate` because Phase 2 does not yet perform full CPE certainty matching.
- NVD enrichment now queries only library components with PURLs to avoid sending local filesystem paths.
- CERT-In integration uses a local advisory cache or explicitly supplied advisory URLs. It does not crawl the CERT-In website.
- An earlier smoke run logged one file-component NVD query before this guard was added. The audit log was retained rather than hidden.
- Docker Phase 2 build could not be verified because Docker Desktop/daemon was not running.

## Blocked / Needs Decision

- Docker verification needs Docker Desktop running before it can be rerun.

## Next

Stop here and wait for user confirmation before beginning Phase 3.
