# Dashboard OpenSSF Scorecard

Date: 2026-05-28

## Goal

Add OpenSSF Scorecard supply-chain posture to the vulnerability table so patch
decisions include both vulnerability evidence and upstream project health.

## Implementation

- Added `pipeline/scorecard.py`.
- Extracts GitHub repositories from CycloneDX external references.
- Uses a local `scorecard` CLI if installed.
- Falls back to the official OpenSSF Scorecard REST API only when the user
  explicitly enables `Fetch OpenSSF Scorecard`.
- Caches results in `outputs/scorecard_cache.json`.
- Added table columns:
  - OpenSSF Score
  - Supply Risk
- Added weak-signal display for low-scoring checks.

## Aluskort Verification

With `Fetch OpenSSF Scorecard` enabled for the Aluskort native npm SBOM:

| Component | Repo | Score | Risk |
| --- | --- | ---: | --- |
| `esbuild` | `github.com/evanw/esbuild` | `4.2/10` | High |
| `postcss` | `github.com/postcss/postcss` | `6.2/10` | Medium |
| `vite` | `github.com/vitejs/vite` | `7.0/10` | Low |

## Verification

- In-app browser verified table headers include `OpenSSF Score` and
  `Supply Risk`.
- In-app browser verified Aluskort table renders 3 rows with Scorecard values.
- `python -m pytest tests` passed with 59 tests.
- `python -m compileall gui pipeline agent tools integrations tests` passed.

## Notes

OpenSSF Scorecard is supply-chain posture context, not proof that a component is
vulnerable. It should be used to prioritise governance and dependency risk
alongside OSV/NVD/CERT-In evidence.
