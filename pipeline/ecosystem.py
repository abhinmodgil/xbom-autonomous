from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class EcosystemDetection:
    primary: str
    detected: list[str]
    evidence: dict[str, list[str]]
    recommended_scanners: list[str]

    def to_dict(self) -> dict[str, object]:
        return {
            "primary": self.primary,
            "detected": self.detected,
            "evidence": self.evidence,
            "recommended_scanners": self.recommended_scanners,
        }


ECOSYSTEM_FILES = {
    "npm": ["package-lock.json", "npm-shrinkwrap.json", "package.json"],
    "python": ["requirements.txt", "pyproject.toml", "poetry.lock", "Pipfile.lock"],
    "maven": ["pom.xml"],
    "gradle": ["build.gradle", "build.gradle.kts", "gradle.lockfile"],
    "go": ["go.mod", "go.sum"],
    "rust": ["Cargo.toml", "Cargo.lock"],
    "container": ["Dockerfile", "Containerfile"],
    "helm": ["Chart.yaml"],
}


SCANNER_RECOMMENDATIONS = {
    "npm": ["npm-sbom", "npm-audit", "syft"],
    "python": ["cyclonedx-py", "pip-audit", "syft"],
    "maven": ["cyclonedx-maven", "dependency-check", "syft"],
    "gradle": ["cyclonedx-gradle", "dependency-check", "syft"],
    "go": ["govulncheck", "syft"],
    "rust": ["cargo-audit", "syft"],
    "container": ["syft", "trivy", "grype"],
    "helm": ["syft"],
    "unknown": ["syft"],
}


def detect_ecosystems(target_path: str) -> EcosystemDetection:
    target = Path(target_path).expanduser()
    if not target.exists() or not target.is_dir():
        return EcosystemDetection("unknown", [], {}, SCANNER_RECOMMENDATIONS["unknown"])

    evidence: dict[str, list[str]] = {}
    for ecosystem, file_names in ECOSYSTEM_FILES.items():
        matches = [name for name in file_names if (target / name).exists()]
        if matches:
            evidence[ecosystem] = matches

    detected = sorted(evidence, key=_ecosystem_priority)
    primary = detected[0] if detected else "unknown"
    scanners: list[str] = []
    for ecosystem in detected or ["unknown"]:
        for scanner in SCANNER_RECOMMENDATIONS[ecosystem]:
            if scanner not in scanners:
                scanners.append(scanner)
    return EcosystemDetection(primary, detected, evidence, scanners)


def _ecosystem_priority(ecosystem: str) -> int:
    order = ["npm", "python", "maven", "gradle", "go", "rust", "container", "helm"]
    return order.index(ecosystem) if ecosystem in order else len(order)
