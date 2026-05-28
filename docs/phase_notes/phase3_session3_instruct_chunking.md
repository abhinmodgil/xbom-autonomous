# Phase 3 Session 3 - Instruct Model Chunking

Date: 2026-05-27

## What Was Done Last

The first AI SOC live smoke test reached local Ollama but exposed two issues:
large/noisy prompts caused timeouts, and the model sometimes echoed input or
returned weak classifier schema fields.

## What Was Done This Session

- Switched the default Phase 3 model to `foundation-sec-8b-instruct:latest`.
- Added `agent/context.py` to compact model inputs for 8B/4096-context operation.
- Reduced component prompts to package-relevant fields only.
- Removed verbose Syft metadata and local path-shaped names from model prompts.
- Changed reporter input from full xBOM to a compact summary.
- Added confidence normalization for valid model rationales with non-positive confidence.
- Reinstalled the editable package so `agent` is included in package metadata.

## AI SOC Test Result

- Ran a six-component chunked smoke test using `foundation-sec-8b-instruct:latest`.
- Ran a full 15-component AI SOC classification pass using chunked per-component prompts.
- Result: 15 components classified, 0 errors.
- All 15 components were classified as `SBOM`.
- Reporter generated an executive summary from the compact xBOM summary.

## Outputs

- `outputs/phase3/ai_soc_project_instruct_single_probe.json`
- `outputs/phase3/ai_soc_project_instruct_chunked_smoke.json`
- `outputs/phase3/ai_soc_project_instruct_chunked_smoke_summary.md`
- `outputs/phase3/ai_soc_project_instruct_full_agent_xbom.json`
- `outputs/phase3/ai_soc_project_instruct_full_summary.md`

## Test / Verification

- `python -m pytest tests` passed with 27 tests.
- `python -m compileall pipeline agent xbom tools tests` passed.

## Assessment

The chunking strategy is working for the local 8B instruct model. Phase 3 is
still not complete because the required 50-component labelled accuracy test has
not been performed yet.

## Next

- Create the 50-component labelled dataset.
- Run classifier accuracy measurement against `foundation-sec-8b-instruct:latest`.
- Tune prompts/rules until classification accuracy reaches >=90%.
