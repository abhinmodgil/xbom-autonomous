# Phase 1 Session 1

Date: 2026-05-27

## Starting Point

Phase 0 was complete. Docker image verification passed for Syft, CycloneDX CLI,
Dependency-Check, SPDX Tools, and the `xbom` CLI was added during Phase 1.

## Completed

- Added Python wrappers in `tools/`:
  - `syft_wrapper.py`
  - `cyclonedx_cli_wrapper.py`
  - `dependency_check_wrapper.py`
  - `spdx_tools_wrapper.py`
- Added common execution helpers in `tools/common.py`.
- Added `xbom` CLI package with `xbom scan --tool ... --target ...`.
- Added sample targets:
  - `targets/sample-python`
  - `targets/sample-java-maven`
  - `targets/sample-container-image`
- Generated sample outputs in `outputs/phase1/` for Python and Java/Maven
  targets.
- Added Phase 1 unit tests for every wrapper and the CLI.
- Added local Dependency-Check data cache support at
  `tools/dependency-check-data/`.
- Patched Dockerfile so `xbom` is installed and verified inside the image.

## Design Decisions

- CycloneDX CLI and SPDX Tools are validators/converters, not direct source
  scanners. Their wrappers generate temporary BOMs with Syft, then validate
  those BOMs using the requested tool.
- Dependency-Check uses Docker by default on this macOS host because host Java is
  not installed. Its NVD database cache is stored inside the project folder.
- Dependency-Check disables non-authoritative audit sources by default:
  OSS Index, npm audit, Yarn audit, and pnpm audit.
- The container image reference target was created but not scanned in this
  session to avoid an implicit Docker Hub pull under the local-first rule.

## Tested

- `python -m pytest tests` passed: 9 tests.
- `xbom --help` passed locally.
- `docker build -t xbom-autonomous:phase1 .` passed.
- Sample outputs generated:
  - `syft_sample_python.json`
  - `cyclonedx_sample_python.json`
  - `spdx_sample_python.json`
  - `dependency_check_sample_python.json`
  - `syft_sample_java_maven.json`
  - `cyclonedx_sample_java_maven.json`
  - `spdx_sample_java_maven.json`

## Residual Notes

- Dependency-Check requires `XBOM_DEPENDENCY_CHECK_UPDATE=1` to refresh from NVD.
- Container image scanning should be explicitly approved because it may pull from
  an external registry.

## Next

Phase 1 is ready for user review. Do not proceed to Phase 2 until the user
confirms advancement.
