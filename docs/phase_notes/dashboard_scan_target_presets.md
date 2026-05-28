# Dashboard Scan Target Presets

Date: 2026-05-28

## Issue

The scan page accepted a target string, but it was not obvious how to select a
folder or what the `Offline mode` and `Dependency-Check` options meant.

## Fix

- Added `/api/targets` to expose safe scan target presets from local sample
  targets and previous visible scans.
- Added target preset buttons to the Scan page.
- Kept the paste-path workflow for arbitrary local project folders, manifests,
  and container reference files.
- Added inline explanations for:
  - `Offline mode`
  - `Dependency-Check`

## Decision

Browsers do not expose arbitrary absolute local folder paths from a folder
picker for security reasons. The dashboard now supports known target presets
plus explicit paste-path entry. A future upload flow can accept zipped folders
or repository URLs if the user wants browser-only source submission.

## Verification

- `GET /api/targets` returns local sample and previous scan targets.
- In-app browser verified that clicking `Sample python` fills the target input.
- In-app browser verified the offline and Dependency-Check explanations render.
- `python -m pytest tests` passed with 52 tests.
- `python -m compileall gui pipeline agent tools integrations tests` passed.
