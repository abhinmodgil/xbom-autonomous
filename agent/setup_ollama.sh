#!/usr/bin/env bash
set -euo pipefail

MODEL="${XBOM_OLLAMA_MODEL:-foundation-sec-8b-instruct:latest}"

if ! command -v ollama >/dev/null 2>&1; then
  echo "ollama is not installed or not on PATH" >&2
  exit 1
fi

ollama list
echo "Using local Ollama model: ${MODEL}"
echo "If the model is not listed, pull or create it locally before Phase 3 validation."
