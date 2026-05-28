# Private Testing Baseline

Date: 2026-05-28

## Baseline

The project is sealed for private tester feedback at commit `6584e5c` before the
next development cycle begins.

## Tester Path

- Clone the private repository.
- Create a virtual environment and install pinned dependencies.
- Copy `.env.example` to `.env`.
- Set `XBOM_SCAN_ROOTS` to the local folders allowed for scanning.
- Leave `XBOM_API_KEY` blank for localhost-only testing, or set a generated key
  when exposing the dashboard beyond the local machine.
- Run `python -m pytest tests`.
- Start the dashboard with `uvicorn gui.app:app --host 127.0.0.1 --port 8765`.
- Run a scan and review the xBOM Threat Match table.

## Freeze Notes

- No scope changes are planned while tester feedback is collected.
- Next work should start after feedback is reviewed and prioritised.
