from __future__ import annotations

import hashlib
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from tools.common import PROJECT_ROOT


SCHEMA = """
CREATE TABLE IF NOT EXISTS scan_outputs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    trace_id TEXT NOT NULL,
    target TEXT NOT NULL,
    output_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    generated_at TEXT NOT NULL
);
"""


class VersionedStorage:
    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or PROJECT_ROOT / "outputs" / "xbom_storage.sqlite"
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(SCHEMA)

    def record_output(self, trace_id: str, target: str, output_path: str | Path) -> dict[str, str]:
        path = Path(output_path)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        generated_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scan_outputs (trace_id, target, output_path, sha256, generated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (trace_id, target, str(path), digest, generated_at),
            )
        return {"trace_id": trace_id, "target": target, "output_path": str(path), "sha256": digest, "generated_at": generated_at}

    def list_outputs(self) -> list[dict[str, str]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT trace_id, target, output_path, sha256, generated_at FROM scan_outputs ORDER BY id"
            ).fetchall()
        return [dict(row) for row in rows]

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn
