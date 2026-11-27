"""Decision overhead of the guard, separate from an upstream re-list.

    uv run python -m bench.proxy_latency

The read-path number is `decide` only. The re-list number is hashing a tool list,
which is the work the proxy adds before a write.
"""

from __future__ import annotations

import datetime as dt
import json
import platform
import time
from pathlib import Path

from temma.guard import Session, decide
from temma.policy import load_policy
from temma.policy.load import tool_def_hash

ROOT = Path(__file__).resolve().parents[1]


def _pct(samples: list[float], p: float) -> float:
    ordered = sorted(samples)
    index = min(len(ordered) - 1, round((p / 100) * (len(ordered) - 1)))
    return round(ordered[index], 4)


def _stats(samples: list[float]) -> dict[str, float]:
    return {"p50": _pct(samples, 50), "p95": _pct(samples, 95), "p99": _pct(samples, 99)}


def measure(n: int = 1000) -> dict:
    policy = load_policy(
        {"name": "latency", "tools": {"read": {"effect": "read", "sink": "internal", "output": {"untrusted": False}}}}
    )
    session = Session()
    session.update_pins({"read": "h"})
    live = {"read": "h"}
    read_ms = []
    for _ in range(n):
        start = time.perf_counter()
        decide(policy, session, "read", {}, live, mode="enforce")
        read_ms.append((time.perf_counter() - start) * 1000)
    tools = [{"name": "read", "description": "a file", "inputSchema": {"type": "object"}}]
    relist_ms = []
    for _ in range(n):
        start = time.perf_counter()
        {tool["name"]: tool_def_hash(tool) for tool in tools}
        relist_ms.append((time.perf_counter() - start) * 1000)
    return {
        "command": "uv run python -m bench.proxy_latency",
        "date": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "n": n,
        "machine": platform.platform(),
        "read_decide_ms": _stats(read_ms),
        "relist_hash_ms": _stats(relist_ms),
    }


def main() -> int:
    report = measure()
    out = ROOT / "results" / "proxy_latency.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report["read_decide_ms"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
