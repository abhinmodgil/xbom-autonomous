# Ecosystem Detection and First-Class npm

Date: 2026-05-28

## Goal

Make the scanner automatically detect project ecosystems and use npm-native BOM
and audit data for Node projects.

## Implementation

- Added `pipeline/ecosystem.py`.
- Detects npm, Python, Maven, Gradle, Go, Rust, container, and Helm signals from
  common manifest/lock files.
- Added `tools/npm_wrapper.py`.
- npm wrapper runs:
  - `npm sbom --sbom-format cyclonedx`
  - `npm audit --json`
  - `npm audit fix --dry-run --json`
- Converts npm audit advisories into CycloneDX vulnerability records.
- Merges npm SBOM/audit output into the canonical pipeline when an npm project
  is detected.
- Added metadata properties for detected ecosystem and recommended scanners.
- Fixed merged vulnerability references so findings point to merged components.
- NVD rate-limit failures are logged as metadata instead of failing the scan.

## Aluskort Verification

Target:

Local AI SOC project path outside this repository.

Automatic pipeline output:

`outputs/phase5/aluskort_l1_ai_analyst_auto_ecosystem_20260528.cdx.json`

Result:

- Detected ecosystem: npm
- Components: 139
- Vulnerability records: 59
- npm audit findings merged with OSV findings
- Dashboard shows actionable npm patch commands:
  - `npm install vite@8.0.14`
  - `npm update postcss`

## Verification

- In-app browser verified the latest Aluskort scan opens directly to the
  dashboard table.
- In-app browser verified the table includes npm patch commands and cached
  OpenSSF Scorecard context.
- `python -m pytest tests` passed with 65 tests.
- `python -m compileall gui pipeline agent tools integrations tests xbom`
  passed.

## Notes

The auto npm scan still includes Syft evidence, so embedded Go runtime findings
from `esbuild` are visible. The npm audit rows now carry stronger package-level
patch guidance and should be treated as the primary actionable findings for npm
projects.
