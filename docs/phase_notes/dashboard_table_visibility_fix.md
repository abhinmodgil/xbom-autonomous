# Dashboard Table Visibility Fix

Date: 2026-05-28

## Issue

The Aluskort vulnerability table was generated, but clicking `Open` from Recent
Scans navigated to the xBOM Viewer. This made the user see component details
instead of the dashboard threat-match table.

## Fix

- Changed Recent Scans `Open` behavior to load the selected xBOM and keep the
  user on the Dashboard.
- Bumped the frontend asset version so the browser loads the latest JavaScript.

## Verification

- In-app browser verified Aluskort opens directly to the Dashboard.
- In-app browser verified the table renders with 3 rows and headers:
  Component, Current, Vulnerability, Severity, Source, Confidence, Fixed,
  Patch Recommendation, Action.
- `python -m pytest tests` passed with 57 tests.
- `python -m compileall gui pipeline agent tools integrations tests` passed.
