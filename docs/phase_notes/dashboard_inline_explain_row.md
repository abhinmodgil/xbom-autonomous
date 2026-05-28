# Dashboard Inline Explain Row

Date: 2026-05-28

## Issue

The `Explain` result appeared below the entire vulnerability table, so users had
to scroll down and it looked like the button did not work.

## Fix

- Added an inline expandable explanation row directly below the clicked
  vulnerability row.
- Kept the lower patch advice panel as a fallback copy.
- Bumped frontend asset version to force fresh JavaScript loading.

## Verification

- In-app browser verified clicking `Explain` creates one `.advice-row` directly
  under the selected vulnerability.
- Inline row includes:
  - Plain English
  - Why affected
  - Patch recommendation
  - Suggested command
  - Validation steps
  - Rollback note
- `python -m pytest tests` passed with 66 tests.
- `python -m compileall gui pipeline agent tools integrations tests xbom`
  passed.
