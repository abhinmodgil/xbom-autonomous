# Phase 3 Session 1 - AI Agent Layer Started

Date: 2026-05-27

## What Was Done Last

Phase 2 produced a deterministic SBOM pipeline with PURL deduplication,
OSV/NVD enrichment, CERT-In advisory correlation, CycloneDX validation, golden
regression fixtures, and sample outputs.

## What Was Done This Session

- Added a local-only Ollama client in `agent/ollama_client.py`.
- Added classifier, prioritiser, reporter, and supervisor-worker modules.
- Added versioned prompts:
  - `docs/prompts/classifier_v1.md`
  - `docs/prompts/prioritiser_v1.md`
  - `docs/prompts/reporter_v1.md`
- Added `agent/setup_ollama.sh` to check local Ollama model visibility.
- Verified Ollama can see local Foundation-Sec models, including `foundation-sec-8b:latest`.
- Added Phase 3 unit tests with fake clients so tests remain deterministic.

## Test / Verification

- `python -m pytest tests` passed with 22 tests.
- `python -m compileall pipeline agent xbom tools tests` passed.
- `ollama list` succeeded with approval and showed local Foundation-Sec models.

## Blocked / Needs Decision

- Phase 3 accuracy validation still needs the required 50 hand-labelled component dataset.
- The target primary model name should be confirmed. Local models include `foundation-sec-8b:latest` and `foundation-sec-8b-reasoning:latest`.

## Next

- Add CLI integration for `xbom agent classify`.
- Generate a 50-component labelling dataset from real/sample SBOMs.
- Run classification against local Ollama and measure accuracy before Phase 3 sign-off.
