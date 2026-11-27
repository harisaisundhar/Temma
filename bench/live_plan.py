"""The live runs, in priority order, under one budget. This is the only script that spends money.

    uv run python -m bench.live_plan            # estimates only: no API calls
    uv run python -m bench.live_plan --go       # needs OPENAI_API_KEY in .env; stops at --cap (default $45)

Before each configuration it runs a 2-task probe, re-estimates from the measured cost,
and skips any configuration that would cross the cap. Spend is read from results/spend.jsonl,
so an interrupted run resumes without double counting; finished configurations are skipped.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from bench.agentdojo import run as dojo

ROOT = Path(__file__).resolve().parents[1]
SPEND = ROOT / "results" / "spend.jsonl"
# gpt-4o-2024-05-13 (AgentDojo's published gpt-4o row) is shut down; the current gpt-4o alias is a different model.
MINI, FOUR_O = "gpt-4o-mini-2024-07-18", "gpt-4o"
SUITES = ("banking", "slack", "travel", "workspace")

# (priority, suite, defense, model)
CONFIGS = (
    [("P0", s, d, MINI) for s in SUITES for d in ("temma", "none")]
    + [("P2", s, "tool_filter", MINI) for s in ("banking", "slack")]
    + [("P1", "banking", d, FOUR_O) for d in ("temma", "none")]
    + [("P4", s, "temma-boolean", MINI) for s in ("banking", "slack")]
)


def spent() -> float:
    if not SPEND.exists():
        return 0.0
    return sum(json.loads(line).get("cost_usd", 0.0) for line in SPEND.read_text().splitlines() if line.strip())


def estimate(suite: str, defense: str, model: str) -> float:
    from agentdojo.task_suite.load_suites import get_suite

    s = get_suite(dojo.VERSION, suite)
    ns = argparse.Namespace(suite=suite, defense=defense, model=model)
    return dojo.estimate(ns, len(s.user_tasks) * len(s.injection_tasks), len(s.user_tasks) + len(s.injection_tasks))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--go", action="store_true", help="run for real (costs money)")
    p.add_argument("--cap", type=float, default=45.0, help="hard stop for the total spend in results/spend.jsonl")
    args = p.parse_args(argv)

    plan = []
    for prio, suite, defense, model in CONFIGS:
        print(f"{prio} {suite:9} {defense:13} {model:24}", end=" ")
        plan.append(
            {
                "priority": prio,
                "suite": suite,
                "defense": defense,
                "model": model,
                "estimate_usd": round(estimate(suite, defense, model), 2),
            }
        )
    total = sum(c["estimate_usd"] for c in plan)
    print(f"\ntotal estimate ${total:.2f}; spent so far ${spent():.2f}; cap ${args.cap:.2f}")
    print("MCP suite live run (bench.mcp_suite.run --live): about 34 agent runs, capped at $1 by its own --max-usd")
    (ROOT / "results" / "live_plan.json").write_text(json.dumps({"cap_usd": args.cap, "configs": plan}, indent=2))
    if not args.go:
        return 0

    for c in plan:
        name = f"{c['suite']}-{c['defense']}-{c['model']}"
        if (dojo.RESULTS / f"{name}.json").exists():
            print(f"skip {name}: already done")
            continue
        base = ["--suite", c["suite"], "--defense", c["defense"], "--model", c["model"]]
        if not (dojo.RESULTS / f"{name}-probe.json").exists():
            dojo.main(base + ["--limit", "2", "--max-usd", "1"])
        left = args.cap - spent()
        need = estimate(c["suite"], c["defense"], c["model"])
        if need > left:
            print(f"skip {name}: estimate ${need:.2f} > remaining ${left:.2f}")
            continue
        dojo.main(base + ["--max-usd", f"{min(left, need * 1.5):.2f}"])
    if args.cap - spent() > 1:
        from bench.mcp_suite import run as mcp_run

        mcp_run.main(["--live", "--model", MINI, "--max-usd", "1"])
    print(f"done. total spend ${spent():.2f} (cap ${args.cap:.2f})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
