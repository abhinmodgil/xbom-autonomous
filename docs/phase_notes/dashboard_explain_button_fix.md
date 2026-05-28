# Dashboard Explain Button Fix

Date: 2026-05-28

## Issue

The `Explain` button appeared stuck on `Generating local LLM patch guidance...`
when Ollama was slow or disconnected.

## Fix

- Changed `/api/xbom/impact/explain` to return deterministic patch guidance by
  default.
- Added `Use local LLM for Explain` checkbox for explicit slower model-backed
  explanations.
- Kept local LLM support available without making the button depend on model
  responsiveness.

## Verification

- In-app browser verified `Explain` now returns immediate guidance for the
  Aluskort `esbuild` finding.
- Browser output includes:
  - Plain English
  - Why affected
  - Patch recommendation
  - Suggested command
  - Validation steps
  - Rollback note
- `python -m pytest tests` passed with 66 tests.
- `python -m compileall gui pipeline agent tools integrations tests xbom`
  passed.
