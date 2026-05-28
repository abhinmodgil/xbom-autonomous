# Dashboard Recent Scans and Intelligence Fix

Date: 2026-05-28

## Issue

Recent Scans appeared not to open because the storage database contained test
records pointing to temporary files outside `outputs/`. The GUI correctly
refused to open those paths, but the user experience was unclear.

## Fix

- Filtered `/api/scans` to show only existing files under project `outputs/`.
- Added an error message when an xBOM file cannot be opened.
- Recent Scan `Open` now switches to the xBOM Viewer after loading.
- Added asset cache-busting to force the browser to load the latest dashboard JS/CSS.

## Vulnerability Intelligence

- Added `pipeline/threat_intel.py`.
- Added `/api/threat-intel`.
- Dashboard now shows cached CERT-In advisories by default.
- Dashboard can explicitly fetch live NVD latest CVEs when `Fetch live NVD` is enabled.
- NVD calls are logged through the existing external API logger.

## Verification

- In-app browser verified Recent Scans opens the xBOM Viewer.
- In-app browser verified live NVD CVEs render in the dashboard.
- `python -m pytest tests` passed with 48 tests.
- `python -m compileall pipeline agent integrations gui xbom tools tests` passed.

## Notes

- NVD latest vulnerabilities use the official NVD CVE API 2.0.
- CERT-In does not currently have a stable NVD-style public API in this project,
  so the dashboard uses the local advisory cache or explicitly imported CERT-In
  advisory URLs. Broad scraping is intentionally avoided.
