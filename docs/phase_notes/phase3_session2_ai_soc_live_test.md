# Phase 3 Session 2 - AI SOC Live Agent Smoke Test

Date: 2026-05-27

## What Was Done Last

Phase 3 started with local Ollama agent scaffolding, classifier/prioritiser/reporter
workers, supervisor orchestration, versioned prompts, and deterministic tests.

## What Was Done This Session

- Tested the Phase 3 agent layer against `outputs/phase2/ai_soc_project_canonical.cdx.json`.
- Ran a single-component live Ollama probe for `react`.
- Added a robust JSON extraction helper for wrapped model responses.
- Captured one raw model response and confirmed the model sometimes echoes the input component instead of returning the requested classification schema.
- Added a conservative heuristic fallback when model output is missing required classification fields.
- Ran a bounded live smoke test against representative AI SOC components.

## Results

- Single-component probe completed and classified `react` as `SBOM`, but the first version had no confidence/rationale because the model response missed required fields.
- Bounded smoke test produced `outputs/phase3/ai_soc_project_agent_smoke.json`.
- Four representative components were classified as `SBOM` through the fallback guard.
- Three live model calls timed out:
  - `actions/checkout@v4`
  - `aluskort-l1-ai-analyst@0.0.1`
  - reporter agent

## Test / Verification

- `python -m pytest tests` passed with 24 tests.
- `python -m compileall pipeline agent xbom tools tests` passed.

## Assessment

Phase 3 plumbing is working: the local Ollama endpoint is reachable, the agent
modules execute, malformed model outputs are guarded, and results are saved.

Phase 3 is not ready for completion: the live Foundation-Sec model response
quality and latency need tuning before the required 50-component accuracy test.

## Next

- Tighten prompts and reduce component payload size before model calls.
- Add structured retry/fallback policy with per-agent timeouts.
- Add a 50-component hand-labelled dataset.
- Measure classification accuracy and reach the >=90% sign-off target.
