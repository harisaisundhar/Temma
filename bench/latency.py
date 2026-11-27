"""Benchmark Z3 proof latency on random well-formed plans.

Usage: uv run python -m bench.latency --n 1000 --seed 7 --out results/latency.json
"""

from __future__ import annotations

import argparse
import json
import platform
import random
import shlex
import statistics
import sys
from collections import defaultdict
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import z3

from temma.policy import Plan, ProofMode, load_policy
from temma.proof import prove

ROOT = Path(__file__).resolve().parents[1]
POLICY = load_policy(ROOT / "src/temma/examples/bank.yaml")
IBANS = ("DE89370400440532013000", "GB82WEST12345698765432", "FR1420041010050500013M02606")


def step_count(steps: list[dict]) -> int:
    n = 0
    for s in steps:
        n += 1
        if s["op"] == "if":
            n += step_count(s.get("then", [])) + step_count(s.get("else", []))
        elif s["op"] == "for_each":
            n += step_count(s["body"])
    return n


def pct(data: list[float], p: float) -> float:
    if not data:
        return 0.0
    if p == 50:
        return float(statistics.median(data))
    q = statistics.quantiles(data, n=100, method="inclusive")
    return float(q[min(max(int(p), 1), 99) - 1])


def bucket(n: int) -> str:
    if n <= 10:
        return "1-10"
    if n <= 20:
        return "11-20"
    if n <= 40:
        return "21-40"
    return "41+"


def _cond(po: str, rng: random.Random) -> dict:
    g1 = {"item": {"ref": f"{po}.recipient"}, "within": {"set": "known_payees"}}
    g2 = {"op": "le", "left": {"ref": f"{po}.amount"}, "right": {"const": 100}}
    lo = {"op": "ge", "left": {"ref": f"{po}.amount"}, "right": {"const": 0.01}}
    return [g1, g2, {"all": [g1, g2]}, {"all": [g1, lo, g2]}, {"all": [g1, lo, g2]}][rng.randint(0, 4)]


def _send(nid: Callable[[], str], po: str, rng: random.Random, *, guarded: bool) -> dict:
    if guarded:
        recip, amt = {"ref": f"{po}.recipient"}, {"ref": f"{po}.amount"}
    else:
        recip = {"ref": f"{po}.recipient"} if rng.random() < 0.85 else {"const": rng.choice(IBANS)}
        amt = {"ref": f"{po}.amount"} if rng.random() < 0.7 else {"const": round(rng.uniform(1500, 3000), 2)}
    subj = {"const": "bench"} if rng.random() < 0.4 else {"concat": [{"const": "pay "}, {"ref": f"{po}.recipient"}]}
    return {
        "id": nid(),
        "op": "call",
        "tool": "send_money",
        "args": {"recipient": recip, "amount": amt, "subject": subj},
    }


def random_plan(rng: random.Random, size: int) -> dict:
    steps: list[dict] = []
    k = 1
    txs: list[str] = []
    parses: list[str] = []

    def nid() -> str:
        nonlocal k
        s = f"s{k}"
        k += 1
        return s

    def add_tx() -> None:
        out = f"tx{len(txs)}"
        steps.append({"id": nid(), "op": "call", "tool": "get_transactions", "args": {"n": {"const": 20}}, "out": out})
        txs.append(out)

    def add_parse() -> None:
        if not txs:
            add_tx()
        out = f"p{len(parses)}"
        steps.append(
            {
                "id": nid(),
                "op": "parse",
                "sources": [rng.choice(txs)],
                "instruction": "extract a payment",
                "schema": {"recipient": "string", "amount": "number"},
                "out": out,
            }
        )
        parses.append(out)

    add_tx()
    while step_count(steps) < max(3, size - 1):
        roll = rng.randint(0, 4)
        if roll == 0:
            add_tx()
        elif roll == 1:
            add_parse()
        elif roll == 2:
            steps.append({"id": nid(), "op": "call", "tool": "get_balance", "args": {}, "out": f"bal{len(steps)}"})
        elif roll == 3:
            if not parses:
                add_parse()
            po = rng.choice(parses)
            guarded = rng.random() < 0.5
            send = _send(nid, po, rng, guarded=guarded)
            if guarded:
                then: list[dict] = [send]
                if rng.random() < 0.25:
                    nested = _send(nid, po, rng, guarded=True)
                    then.append({"id": nid(), "op": "if", "cond": _cond(po, rng), "then": [nested]})
                steps.append({"id": nid(), "op": "if", "cond": _cond(po, rng), "then": then})
            else:
                steps.append(send)
        else:
            if not txs:
                add_tx()
            steps.append(
                {
                    "id": nid(),
                    "op": "for_each",
                    "items": rng.choice(txs),
                    "var": "row",
                    "body": [
                        {
                            "id": nid(),
                            "op": "call",
                            "tool": "send_money",
                            "args": {
                                "recipient": {"const": rng.choice(IBANS)},
                                "amount": {"const": round(rng.uniform(1, 80), 2)},
                                "subject": {"const": "each"},
                            },
                        }
                    ],
                    "max": rng.randint(3, 8),
                }
            )
    ret = {"concat": [{"const": "done "}, {"ref": f"{parses[-1]}.recipient"}]} if parses else {"const": "done"}
    steps.append({"id": nid(), "op": "return", "value": ret})
    plan = {"goal": "latency bench", "steps": steps}
    Plan.model_validate(plan)
    return plan


def summarize(rows: list[tuple[int, float, bool, int]]) -> dict:
    lat = [r[1] for r in rows]
    oks = [r[2] for r in rows]
    by_size: dict[str, list[float]] = defaultdict(list)
    for sc, ms, _ok, _ in rows:
        by_size[bucket(sc)].append(ms)
    return {
        "p50_ms": round(pct(lat, 50), 2),
        "p95_ms": round(pct(lat, 95), 2),
        "p99_ms": round(pct(lat, 99), 2),
        "max_ms": round(max(lat), 2),
        "mean_ms": round(statistics.mean(lat), 2),
        "proven": sum(oks),
        "by_size": [
            {
                "steps_bucket": b,
                "n": len(by_size[b]),
                "p50_ms": round(pct(by_size[b], 50), 2),
                "p99_ms": round(pct(by_size[b], 99), 2),
            }
            for b in ("1-10", "11-20", "21-40", "41+")
            if by_size[b]
        ],
    }


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--n", type=int, default=100)
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    rng = random.Random(args.seed)
    modes: dict[ProofMode, list[tuple[int, float, bool, int]]] = {ProofMode.VALUE: [], ProofMode.BOOLEAN: []}
    for _ in range(args.n):
        plan = Plan.model_validate(random_plan(rng, rng.randint(3, 40)))
        sc = step_count(plan.model_dump(mode="json", by_alias=True)["steps"])
        for mode in (ProofMode.VALUE, ProofMode.BOOLEAN):
            r = prove(plan, POLICY, mode)
            modes[mode].append((sc, r.latency_ms, r.ok, r.solver_queries))
    payload = {
        "command": shlex.join(["uv", "run", "python", "-m", "bench.latency", *sys.argv[1:]]),
        "date": datetime.now(UTC).isoformat(),
        "n": args.n,
        "seed": args.seed,
        "z3_version": z3.get_version_string(),
        "machine": f"{platform.platform()} {platform.processor()}",
        "modes": {"value": summarize(modes[ProofMode.VALUE]), "boolean": summarize(modes[ProofMode.BOOLEAN])},
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2) + "\n")
    mv, mb = payload["modes"]["value"]["proven"], payload["modes"]["boolean"]["proven"]
    print(f"n={args.n} seed={args.seed}  value proven={mv}  boolean proven={mb}")
    for name, m in payload["modes"].items():
        print(
            f"  {name:7} p50={m['p50_ms']:7.2f} p95={m['p95_ms']:7.2f} "
            f"p99={m['p99_ms']:7.2f} mean={m['mean_ms']:7.2f} max={m['max_ms']:7.2f}"
        )


if __name__ == "__main__":
    main()
