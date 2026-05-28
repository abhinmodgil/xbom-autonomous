from __future__ import annotations

import time
from collections.abc import Callable


def run_interval(task: Callable[[], None], interval_seconds: int, iterations: int | None = None) -> None:
    completed = 0
    while iterations is None or completed < iterations:
        task()
        completed += 1
        if iterations is not None and completed >= iterations:
            break
        time.sleep(interval_seconds)
