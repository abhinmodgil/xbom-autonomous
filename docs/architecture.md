# Architecture

## Goals

The system will ingest local software targets and emit a signed, classified,
prioritised xBOM using standard formats and pluggable interfaces.

## Operating Principles

- Local-first execution: scan targets remain on the machine.
- Reproducible environment: Python dependencies and scanner versions are pinned.
- Standard formats: CycloneDX and SPDX are first-class exchange formats.
- Pluggable integrations: AI SOC, MISP, and Wazuh are connector boundaries, not
  hardcoded paths through the pipeline.
- Phased delivery: each phase is independently documented and verified.

## Phase Architecture

Phase 0 creates the reproducible sandbox, tracker, and documentation baseline.

Phase 1 wraps individual scanners behind `scan(target_path: str) -> dict`.

Phase 2 chains scanner outputs, deduplicates components by PURL, enriches
vulnerabilities through OSV/NVD, correlates CERT-In advisories by CVE when a
local advisory cache or specific CERT-In URL is provided, and emits canonical
CycloneDX JSON validated by CycloneDX CLI.

Phase 3 adds local Ollama-backed agents for xBOM classification,
vulnerability prioritisation, and report generation.

Phase 4 adds scheduling, watchers, versioned storage, signing, alerting,
structured logs, retries, timeouts, and integration stubs.

Phase 5 adds the professional web GUI. React + Tailwind is the planned frontend
choice because the dashboard, queue, filtering, and viewer interactions will be
more maintainable than with a minimal HTML-only approach.

## Data Flow

```text
target -> scanners -> raw BOMs -> normaliser -> merger -> enrichment
      -> classifier -> prioritiser -> xBOM -> signing -> reports/connectors
```

## External Calls

External network calls are disallowed by default. Phase 2 may call OSV.dev and
NVD for vulnerability enrichment. Calls must be configurable, logged, and
disabled when offline mode is enabled. The Phase 2 NVD client only queries
library components with PURLs so local file paths are not sent to external
services. CERT-In support is advisory correlation, not broad crawling: the
pipeline consumes a local advisory cache or explicitly supplied public
CERT-In advisory URLs.
