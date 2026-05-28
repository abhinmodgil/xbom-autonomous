from __future__ import annotations

import json
from typing import Any, Protocol

from agent.context import compact_component
from agent.ollama_client import OllamaClient
from agent.prompts import load_prompt


XBOM_BUCKETS = {"SBOM", "AIBOM", "CBOM", "QBOM", "HBOM"}


class JsonClient(Protocol):
    def generate_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        ...


def classify_component(component: dict[str, Any], client: JsonClient | None = None) -> dict[str, Any]:
    policy = _policy_classification(component)
    if policy:
        return policy

    model_client = client or OllamaClient()
    prompt_component = compact_component(component)
    try:
        response = model_client.generate_json(
            load_prompt("classifier_v1.md"),
            json.dumps({"component": prompt_component}, sort_keys=True),
        )
    except Exception as exc:
        return _heuristic_classification(component, f"model call failed: {exc}")
    if not _has_required_response(response):
        return _heuristic_classification(component, "model response missed required classification fields")

    bucket = str(response.get("bucket", "SBOM")).upper()
    if bucket not in XBOM_BUCKETS:
        return _heuristic_classification(component, f"model returned invalid bucket: {bucket}")
    rationale = str(response.get("rationale", ""))
    confidence, confidence_note = _normalise_confidence(response.get("confidence", 0.0), rationale)
    return {
        "component_ref": component.get("bom-ref") or component.get("purl") or component.get("name", ""),
        "bucket": bucket,
        "confidence": confidence,
        "rationale": f"{rationale} {confidence_note}".strip(),
    }


def _has_required_response(response: dict[str, Any]) -> bool:
    return {"bucket", "confidence", "rationale"}.issubset(response)


def _heuristic_classification(component: dict[str, Any], reason: str) -> dict[str, Any]:
    bucket = _bucket_from_signals(component) or "SBOM"

    return {
        "component_ref": component.get("bom-ref") or component.get("purl") or component.get("name", ""),
        "bucket": bucket,
        "confidence": 0.55,
        "rationale": f"Conservative heuristic fallback because {reason}.",
    }


def _policy_classification(component: dict[str, Any]) -> dict[str, Any] | None:
    bucket = _bucket_from_signals(component)
    if not bucket or bucket == "SBOM":
        return None
    return {
        "component_ref": component.get("bom-ref") or component.get("purl") or component.get("name", ""),
        "bucket": bucket,
        "confidence": 0.85,
        "rationale": f"Deterministic high-signal {bucket} classification before local LLM call.",
    }


def _bucket_from_signals(component: dict[str, Any]) -> str | None:
    text = " ".join(
        str(value).lower()
        for value in [component.get("name", ""), component.get("purl", ""), component.get("type", "")]
    )
    if any(term in text for term in ["kyber", "dilithium", "sphincs", "post-quantum", "quantum", "liboqs", "oqs", "pqcrypto", "falcon", "ml-kem", "ml-dsa"]):
        return "QBOM"
    if any(term in text for term in ["firmware", "driver", "hardware", "microcode", "bootloader", "u-boot", "uefi", "coreboot", "trusted-firmware"]):
        return "HBOM"
    if any(term in text for term in ["openssl", "crypto", "tls", "ssl", "bcrypt", "jose", "jwt", "libsodium", "sodium", "bouncycastle", "mbedtls", "boringssl", "cryptography"]):
        return "CBOM"
    if any(term in text for term in ["tensorflow", "torch", "transformers", "ollama", "llama", "onnx", "embedding", "langchain", "chromadb", "whisper"]):
        return "AIBOM"
    return None


def _normalise_confidence(raw_confidence: Any, rationale: str) -> tuple[float, str]:
    try:
        confidence = float(raw_confidence)
    except (TypeError, ValueError):
        return 0.5, "Confidence normalised because model returned a non-numeric value."

    if confidence <= 0.0 and rationale.strip():
        return 0.5, "Confidence normalised because model returned non-positive confidence with a valid rationale."
    return max(0.0, min(confidence, 1.0)), ""
