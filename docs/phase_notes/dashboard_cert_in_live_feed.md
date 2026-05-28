# Dashboard CERT-In Live Feed

Date: 2026-05-28

## Issue

The dashboard showed only one CERT-In item because it was reading only the local
sample advisory cache.

## Fix

- Added parsing for the official CERT-In yearly vulnerability notes page:
  `https://www.cert-in.org.in/s2cMainServlet?pageid=VLNLIST02&year=2026`
- Added `/api/threat-intel/cert-in`.
- Split dashboard intelligence into separate panels:
  - NVD Latest CVEs
  - CERT-In 2026 Vulnerability Notes
- Added independent live toggles and refresh buttons for each source.

## Verification

- Live CERT-In 2026 fetch returned recent notes such as:
  - `CIVN-2026-0273` Multiple Vulnerabilities in Microsoft Products
  - `CIVN-2026-0272` Multiple Vulnerabilities in Google Chrome for Desktop
  - `CIVN-2026-0271` Privilege Escalation Vulnerability in LiteSpeed cPanel Plugin
- In-app browser verified CERT-In panel renders many 2026 notes.
- `python -m pytest tests` passed with 51 tests.
- `python -m compileall pipeline agent integrations gui xbom tools tests` passed.

## Notes

CERT-In live fetching is explicit via the dashboard toggle. This avoids silent
external calls while still letting the user fetch the official CERT-In 2026
vulnerability note list on demand.
