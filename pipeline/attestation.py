from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def create_in_toto_attestation(subject_path: str | Path, output_path: str | Path, predicate: dict[str, Any]) -> dict[str, Any]:
    subject = Path(subject_path)
    digest = hashlib.sha256(subject.read_bytes()).hexdigest()
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": subject.name, "digest": {"sha256": digest}}],
        "predicateType": "https://xbom.local/attestation/phase4/v1",
        "predicate": {
            "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            **predicate,
        },
    }
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(statement, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return statement
