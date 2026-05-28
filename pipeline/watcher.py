from __future__ import annotations

from pathlib import Path


def snapshot_tree(root: str | Path) -> dict[str, float]:
    base = Path(root)
    return {
        str(path.relative_to(base)): path.stat().st_mtime
        for path in base.rglob("*")
        if path.is_file()
    }


def changed_files(before: dict[str, float], after: dict[str, float]) -> list[str]:
    changed: list[str] = []
    for path, mtime in after.items():
        if path not in before or before[path] != mtime:
            changed.append(path)
    for path in before:
        if path not in after:
            changed.append(path)
    return sorted(changed)
