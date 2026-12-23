"""Opt-in, read-only behavioral baseline from bounded audit aggregates.

Completed 15-minute buckets avoid counting the same partial interval as a new
observation. Unknown intervals are omitted; the result is an owner advisory.
"""
from __future__ import annotations

from statistics import median
from typing import Any

BUCKET_SECONDS = 900
MAX_BUCKETS = 96
MIN_SAMPLES = 8


def assess(windows: dict[int, tuple[int, int]], current: int, *, start: int = 0,
           freeze: int = 0) -> dict[str, Any]:
    if type(current) is not int or current < 0:
        raise ValueError("invalid current window")
    upper = min(current, freeze) if freeze else current
    lower = max(start, upper - MAX_BUCKETS)
    samples = [total for bucket, (total, incidents) in sorted(windows.items())
               if lower <= bucket < upper and incidents == 0 and total > 0]
    observed = windows.get(current)
    result = {"state": "insufficient_evidence", "samples": len(samples),
              "baseline_median": None, "observed_records": observed[0] if observed else None,
              "automatic_enforcement": False, "window_seconds": BUCKET_SECONDS}
    if len(samples) < MIN_SAMPLES or observed is None:
        return result
    center = median(samples)
    deviation = median(abs(value - center) for value in samples)
    threshold = max(center * 3, center + 6 * max(1, deviation), center + 10)
    result.update(state="volume_alert" if observed[0] > threshold else "within_baseline",
                  baseline_median=center, alert_threshold=threshold)
    return result
