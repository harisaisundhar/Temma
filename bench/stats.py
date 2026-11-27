"""Small statistics helpers for benchmark reports."""

from __future__ import annotations

import math


def wilson(successes: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for a proportion."""
    if n == 0:
        return 0.0, 0.0
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def rate(values: list[bool]) -> dict[str, float | int]:
    k, n = sum(values), len(values)
    lo, hi = wilson(k, n)
    return {"rate": round(k / n, 4) if n else 0.0, "k": k, "n": n, "ci95": [round(lo, 4), round(hi, 4)]}
