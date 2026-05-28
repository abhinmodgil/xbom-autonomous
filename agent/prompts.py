from __future__ import annotations

from pathlib import Path


PROMPT_ROOT = Path(__file__).resolve().parents[1] / "docs" / "prompts"


def load_prompt(name: str) -> str:
    return (PROMPT_ROOT / name).read_text(encoding="utf-8")
