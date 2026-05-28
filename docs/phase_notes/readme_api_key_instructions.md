# README API Key Instructions

Date: 2026-05-28

## What Was Done

- Added README guidance explaining `XBOM_API_KEY`.
- Clarified that it is a local dashboard/API guard, not an OpenAI, GitHub, Ollama, NVD, or CERT-In key.
- Documented when to leave it blank, when to set it, how to generate it, and that clients must send `X-API-Key` when configured.

## Verification

- Reviewed the README section to ensure local-only testing remains simple while network-exposed usage is clearly protected.
