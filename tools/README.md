# Scanner Tools

Phase 0 installs local scanner artifacts here for workstation verification:

- `tools/bin/syft`
- `tools/bin/cyclonedx`
- `tools/dependency-check/dependency-check/bin/dependency-check.sh`

These binary artifacts are intentionally ignored by git. Reproducible versions
are pinned in the Dockerfile and logged in `xbom_project_tracker.xlsx`.

Phase 1 will add Python wrapper modules in this directory.
