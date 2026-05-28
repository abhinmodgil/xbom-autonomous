# Aluskort L1 AI Analyst Scan

Date: 2026-05-28

## Target

Local AI SOC project path outside this repository.

## Commands Run

- `xbom pipeline` with OSV/NVD enrichment against the target folder.
- `npm sbom --sbom-format cyclonedx` for a native npm dependency graph.
- OSV enrichment against the native npm CycloneDX SBOM.
- `npm audit --json` and `npm audit fix --dry-run --json` for npm advisory and
  fixability cross-checking.

## Results

- Pipeline xBOM: `outputs/phase5/aluskort_l1_ai_analyst_20260528.cdx.json`
  - 15 components
  - 56 OSV vulnerability records
  - Findings concentrated in Go components embedded in `esbuild`
- Native npm SBOM: `outputs/phase5/aluskort_l1_ai_analyst_npm_sbom_20260528.cdx.json`
  - 129 components
- OSV-enriched npm SBOM:
  `outputs/phase5/aluskort_l1_ai_analyst_npm_osv_enriched_20260528.cdx.json`
  - 3 OSV findings
- npm audit:
  `outputs/phase5/aluskort_l1_ai_analyst_npm_audit_20260528.json`
  - 3 moderate findings: `vite`, `esbuild`, `postcss`

## Actionable Findings

| Package | Current | Finding | Severity | Source | Recommendation |
| --- | --- | --- | --- | --- | --- |
| `vite` | `5.4.21` | `GHSA-4w7w-66w2-5vf9` | Moderate | npm audit / OSV | Upgrade Vite. npm reports fixed target `vite@8.0.14`, a semver-major change. |
| `esbuild` | `0.21.5` | `GHSA-67mh-4wv8-2f99` | Moderate | npm audit / OSV | Upgrade via Vite. npm reports `vite@8.0.14` fixes the vulnerable transitive `esbuild`. |
| `postcss` | `8.5.9` | `GHSA-qx2v-qp2m-jg93` | Moderate | npm audit / OSV | Upgrade `postcss`; dry-run selected `postcss@8.5.15`. |

## Scanner Note

For this npm/Vite project, the Syft pipeline surfaced embedded Go components
from `node_modules/esbuild/bin/esbuild`, but did not provide the full npm
lockfile dependency graph. The native npm CycloneDX SBOM provided the more
complete JavaScript dependency inventory and should be integrated into the
pipeline for npm targets.

## Verification

- Generated xBOM and npm SBOM files parse as JSON.
- OSV enrichment found the same 3 npm advisories as `npm audit`.
- `npm audit fix --dry-run --json` confirmed non-destructive fix guidance.
