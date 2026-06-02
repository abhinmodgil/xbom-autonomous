# Autonomous xBOM

Autonomous xBOM is a local-first security inventory and vulnerability
prioritisation system. It scans software projects and container references,
generates a CycloneDX-based xBOM, enriches findings with threat intelligence,
and presents the results in a local dashboard.

## What It Generates

The system produces a combined xBOM view:

- SBOM: software packages, versions, PURLs, dependencies, and licenses
- AIBOM: AI model, prompt, and local LLM context when available
- CBOM: cryptography-related inventory when detectable
- QBOM: quality and supply-chain risk context such as OpenSSF Scorecard
- HBOM: host/runtime/container context where available

The machine-readable output is CycloneDX JSON. The dashboard gives a human
view with vulnerability, EPSS, KEV, CERT-In, NVD/OSV, npm audit, Scorecard, and
patch recommendation columns.

## Current Status

Implemented phases:

- Phase 0: environment, tracker, Dockerfile, scanner inventory
- Phase 1: scanner wrappers and CLI
- Phase 2: deterministic pipeline, merge, enrichment, validation
- Phase 3: local Ollama agent layer for classification, prioritisation, reports
- Phase 4: scheduling, watcher, storage, attestation, alerting, observability
- Phase 5: local web dashboard

The master delivery tracker is included as `xbom_project_tracker.xlsx`.

## Security Boundary

This is a local-first tool.

- Source code and generated BOMs stay on the machine.
- LLM explanations use local Ollama only.
- External calls are limited to authoritative vulnerability and intelligence
  sources when explicitly enabled: OSV, NVD/NIST, CERT-In, FIRST EPSS, CISA KEV,
  and OpenSSF Scorecard.
- External calls are logged under `logs/`.
- Do not expose the dashboard outside localhost unless `XBOM_API_KEY` is set.

## Requirements

Recommended:

- Python 3.11
- Git
- Docker Desktop, optional but recommended
- Node/npm, only needed for npm project scanning
- Ollama, optional for local LLM explanations

Scanner versions are pinned in the Dockerfile:

- Syft 1.44.0
- CycloneDX CLI 0.32.0
- OWASP Dependency-Check 12.1.9
- SPDX Tools 0.8.5

Python dependencies are pinned in `requirements.txt`.

## Quick Start

Clone the private repository:

```bash
git clone <PRIVATE_REPO_URL>
cd xbom-autonomous
```

Create the Python environment:

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip==25.0.1
python -m pip install -r requirements.txt
python -m pip install -e . --no-build-isolation
```

Create your local config:

```bash
cp .env.example .env
```

Edit `.env` before scanning real projects:

```bash
XBOM_SCAN_ROOTS=/absolute/path/to/projects:/another/allowed/root
XBOM_API_KEY=
XBOM_REPORTS_DIR=reports
XBOM_REPORT_AUTO_PUSH=0
XBOM_REPORT_GIT_REMOTE=origin
XBOM_REPORT_GIT_BRANCH=main
XBOM_OLLAMA_BASE_URL=http://127.0.0.1:11434
XBOM_OLLAMA_MODEL=foundation-sec-8b-instruct:latest
```

`XBOM_SCAN_ROOTS` is important. The dashboard and API will only scan paths under
the directories listed there.

### Dashboard API Key

`XBOM_API_KEY` is a local API guard for this xBOM dashboard. It is not an
OpenAI, GitHub, Ollama, NVD, or CERT-In key.

Leave it blank when running only on your own machine at `127.0.0.1`:

```bash
XBOM_API_KEY=
```

Set it when the dashboard is reachable by anyone else on the network, or when
you want protected API actions to require a shared secret. Protected actions
include starting scans, refreshing the CISA KEV catalog, and requesting patch
explanations.

Generate a strong value:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Then add it to `.env`:

```bash
XBOM_API_KEY=<paste-generated-value-here>
```

When this value is set, API clients must send it in the `X-API-Key` header.
For simple local dashboard testing, keep it blank until API-key entry is wired
into the browser UI.

### Scan Reports And GitHub Push

Every operational pipeline scan writes a separate report under `reports/`.
Reports are saved as:

- Markdown: human-readable scan summary
- JSON: machine-readable scan summary

The report contains the target label, trace ID, component count, vulnerability
count, severity counts, source counts, top components, and top vulnerabilities.
The raw full xBOM remains under `outputs/`, which is ignored by Git.

Automatic GitHub push is off by default:

```bash
XBOM_REPORT_AUTO_PUSH=0
```

To automatically commit and push generated reports after each scan, set:

```bash
XBOM_REPORT_AUTO_PUSH=1
XBOM_REPORT_GIT_REMOTE=origin
XBOM_REPORT_GIT_BRANCH=main
```

When enabled, the system runs a Git commit containing only the newly generated
files under `reports/`, then pushes them to the configured remote and branch.
Use this only for a private repository or another repository where sharing
dependency and vulnerability summaries is acceptable.

## Run The Dashboard

Start the local dashboard:

```bash
uvicorn gui.app:app --host 127.0.0.1 --port 8765
```

Open:

```text
http://127.0.0.1:8765
```

From the dashboard you can:

- run a scan against an allowed local path
- open recent scans
- view components and vulnerabilities
- compare the xBOM with OSV, NVD, CERT-In, EPSS, KEV, npm audit, and Scorecard
- click Explain for a per-vulnerability patch recommendation

## Run A CLI Scan

Offline scan using local scanners and local caches:

```bash
xbom pipeline \
  --target /absolute/path/to/project \
  --output outputs/my_project.cdx.json \
  --offline
```

Online enrichment scan using OSV/NVD:

```bash
xbom pipeline \
  --target /absolute/path/to/project \
  --output outputs/my_project_enriched.cdx.json
```

Refresh CISA KEV cache:

```bash
xbom refresh-intel kev
```

Run a single scanner wrapper:

```bash
xbom scan --tool syft --target ./targets/sample-python --output outputs/syft_sample.json
```

Available tools:

- `syft`
- `cyclonedx`
- `spdx`
- `dependency-check`

## Docker

Build the reproducible sandbox:

```bash
docker build -t xbom-autonomous:latest .
```

Run with mounted local folders:

```bash
docker run --rm -it \
  -v "$PWD/outputs:/workspace/outputs" \
  -v "$PWD/logs:/workspace/logs" \
  -v "/absolute/path/to/projects:/scan:ro" \
  xbom-autonomous:latest
```

Inside the container:

```bash
xbom pipeline --target /scan/my-project --output outputs/my-project.cdx.json --offline
```

## Local LLM Setup

The project expects Ollama on localhost:

```bash
ollama list
```

Recommended model:

```text
foundation-sec-8b-instruct:latest
```

The 8B model is used in small, per-finding chunks. The dashboard Explain button
does deterministic patch guidance by default, and calls the local LLM only when
the LLM checkbox is enabled.

## Threat Intelligence Sources

The xBOM table can correlate vulnerabilities against:

- OSV.dev for package-native advisories
- NVD/NIST for CVE and CVSS context
- CERT-In 2026 vulnerability notes
- FIRST EPSS for exploitation probability
- CISA KEV for known exploited vulnerabilities
- npm audit for npm lockfile-aware findings
- OpenSSF Scorecard for repository supply-chain posture

EPSS and KEV work only when a vulnerability has a CVE ID. GHSA-only or GO-only
advisories without CVE aliases will intentionally show blank EPSS/KEV fields.

## Tests

Run the full suite:

```bash
python -m pytest tests
```

Current expected result:

```text
71 passed
```

## Repository Hygiene

These are intentionally not committed:

- `.env`
- generated outputs
- logs
- scanner downloads and caches
- virtual environments
- local runtime databases

Use `.env.example` as the template for new machines.

## Start Using The System

For a new machine or user:

1. Clone the repository.
2. Create and activate the Python virtual environment.
3. Install the pinned dependencies and editable CLI package.
4. Copy `.env.example` to `.env`.
5. Set `XBOM_SCAN_ROOTS` to the local folders that are allowed to be scanned.
6. Run `python -m pytest tests` to verify the installation.
7. Start the dashboard on `127.0.0.1:8765`.
8. Run a scan from the dashboard or CLI and review the xBOM Threat Match table.

The system runs locally. Source code, generated BOMs, and LLM analysis remain on
the user's machine unless external enrichment is explicitly enabled.

## Important Notes

This tool helps with security inventory and prioritisation, but it does not
replace human review. Always verify high-impact patch recommendations against
the original advisory, package release notes, and your application tests before
deploying to production.
