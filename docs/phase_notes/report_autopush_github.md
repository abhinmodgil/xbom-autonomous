# Scan Report Auto-Push

Date: 2026-06-02

## What Was Done

- Added a scan report exporter that writes Markdown and JSON summaries under `reports/`.
- Wired operational pipeline scans to create a report after the xBOM is written, stored, attested, and logged.
- Added optional GitHub auto-push controlled by `.env`:
  - `XBOM_REPORT_AUTO_PUSH=1`
  - `XBOM_REPORT_GIT_REMOTE=origin`
  - `XBOM_REPORT_GIT_BRANCH=main`
- Updated README and `.env.example` with report and auto-push instructions.
- Added `reports/.gitkeep` so the report folder exists in fresh clones.

## Verification

- Focused reporting/pipeline tests passed.
- Full test suite passed with 72 tests.
- Compile check passed for pipeline, tests, CLI, and GUI modules.

## Notes

- Auto-push commits only generated files under `reports/`.
- Raw full xBOM files remain under ignored `outputs/`.
- The local `.env` on this machine enables report auto-push for future scans; `.env.example` keeps auto-push disabled by default for new users.
