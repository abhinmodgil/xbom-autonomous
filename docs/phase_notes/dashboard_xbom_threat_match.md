# Dashboard xBOM Threat Match

Date: 2026-05-28

## Goal

Show which vulnerabilities from OSV, NVD, and CERT-In actually affect the
currently loaded xBOM, instead of showing only general latest advisory feeds.

## Implementation

- Added `pipeline/impact_analysis.py` to summarise mapped xBOM vulnerabilities
  by component, source, severity, confidence, priority, and CERT-In match.
- Added `/api/xbom/impact` for dashboard comparison.
- Added a dashboard `xBOM Threat Match` panel with:
  - affected component count
  - matched finding count
  - CERT-In match count
  - optional live OSV/NVD refresh against the loaded xBOM
  - optional live CERT-In note refresh
- Kept generic NVD/CERT-In latest feeds separate from affected-in-this-xBOM
  findings.

## Matching Model

- `confirmed`: vulnerability record includes an affected component reference
  from OSV, Dependency-Check, or another xBOM source.
- `candidate`: NVD keyword match mapped to a component; useful but requires
  review because NVD keyword search can produce product-name false positives.
- `CERT-In exact-cve`: CERT-In advisory references the same CVE.
- `CERT-In weak-title`: CERT-In note title appears related to a component name.

## Verification

- `GET /api/xbom/impact` returns impact summaries for loaded output files.
- In-app browser verified empty-state comparison for the existing sample xBOM.
- In-app browser verified live OSV/NVD comparison shows 2 affected components
  and 3 findings for the sample xBOM.
- `python -m pytest tests` passed with 54 tests.
- `python -m compileall gui pipeline agent tools integrations tests` passed.

## Notes

The live refresh path performs explicit calls to authoritative vulnerability
sources and logs those calls. Default comparison is local-only and uses the
vulnerabilities already present in the loaded xBOM.
