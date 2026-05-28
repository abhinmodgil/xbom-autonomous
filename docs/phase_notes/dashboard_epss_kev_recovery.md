# Dashboard EPSS/KEV Recovery

Date: 2026-05-28

## What Was Fixed

- Corrected the FIRST.org EPSS request parameter from `cves` to the documented `cve` parameter.
- Added regression tests proving EPSS batch lookup now sends the right request and parses score/percentile values.
- Verified CISA KEV refresh downloads and caches the catalog locally.
- Added CERT-In alias matching so advisories can match OSV/GHSA records that carry `xbom:cve-alias` CVE properties.
- Added impact-analysis tests for CVE aliases, EPSS score display fields, KEV prioritisation, and CERT-In matching.
- Loaded `.env` in the FastAPI dashboard so `XBOM_API_KEY` and `XBOM_SCAN_ROOTS` can actually be used by local deployments.
- Added a local ignored `.env` that allows the known Aluskort scan target from the GUI while keeping the scan whitelist narrow.

## Verification

- `python -m pytest tests/test_epss_kev_intel.py tests/test_impact_analysis.py tests/test_phase5_gui.py` passed.
- `python -m pytest tests` passed: 71 tests.
- `python -m compileall pipeline gui xbom tests` passed.
- Live EPSS sanity check returned a score for `CVE-2021-44228`.
- Local KEV cache contains 1,606 entries and includes `CVE-2021-44228`.
- Dashboard on `http://127.0.0.1:8765/` shows KEV cache status and the EPSS/KEV controls.

## Notes

The current Aluskort npm advisories remain GHSA-only in OSV/npm audit and do not expose CVE aliases. EPSS and KEV only score CVE IDs, so blank EPSS/KEV cells for those GHSA-only rows are correct rather than a failure.
