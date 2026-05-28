# Dashboard Advisory Links

Date: 2026-05-28

## Issue

The vulnerability table showed IDs such as `GHSA-67mh-4wv8-2f99`, but users
could not click through to confirm the original advisory.

## Fix

- Made vulnerability IDs clickable when the xBOM finding has a source URL.
- Links open in a new tab with `rel="noreferrer"`.
- Bumped frontend asset version to force fresh JavaScript loading.

## Verification

- In-app browser verified the first Aluskort vulnerability links to:
  `https://github.com/advisories/GHSA-67mh-4wv8-2f99`
- In-app browser verified 50 visible vulnerability rows have advisory links.
- `python -m pytest tests` passed with 66 tests.
- `python -m compileall gui pipeline agent tools integrations tests xbom`
  passed.

## Data Sources

- Component data comes from Syft and ecosystem-specific SBOM generators such as
  `npm sbom`.
- Vulnerability data comes from OSV, npm audit, NVD, and CERT-In where enabled.
- Patch recommendations are deterministic transformations of fixed-version and
  fix-package evidence; the LLM only explains when explicitly requested.
