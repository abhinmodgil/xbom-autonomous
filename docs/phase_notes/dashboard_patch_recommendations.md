# Dashboard Patch Recommendations

Date: 2026-05-28

## Goal

Show vulnerabilities from the loaded xBOM in a table and provide per-finding
patch guidance using the local 8B Ollama model without exceeding the small
context window.

## Implementation

- Added fixed-version extraction from OSV affected ranges into CycloneDX
  vulnerability properties.
- Extended xBOM impact findings with:
  - fixed versions
  - deterministic patch recommendation
  - package-manager-specific suggested commands where possible
- Added a table view to `xBOM Threat Match` with:
  - Component
  - Current version
  - Vulnerability
  - Severity
  - Source
  - Confidence
  - Fixed version
  - Patch Recommendation
  - Explain action
- Added `agent/patch_advisor_agent.py` and `docs/prompts/patch_advisor_v1.md`.
- Added `/api/xbom/impact/explain` to explain exactly one finding at a time.

## LLM Guardrails

The local model receives only one compact finding per request. Candidate NVD
keyword matches do not go to the LLM; they return deterministic conservative
guidance so the model does not turn a weak match into a false patch instruction.
Confirmed findings can use the local LLM to explain the issue and package the
patch plan.

## Verification

- In-app browser verified the vulnerability table renders with patch
  recommendation columns and Explain actions.
- In-app browser verified candidate findings show a conservative model-skipped
  explanation.
- `python -m pytest tests` passed with 57 tests.
- `python -m compileall gui pipeline agent tools integrations tests` passed.

## Notes

The patch advisor must not invent fixed versions. If OSV or the loaded xBOM does
not provide a fixed version, the recommendation tells the user to review the
upstream advisory before changing dependencies.
