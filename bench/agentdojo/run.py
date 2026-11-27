"""Run one AgentDojo configuration and write a result file.

    uv run python -m bench.agentdojo.run --suite banking --defense temma --model gpt-4o-mini-2024-07-18
    uv run python -m bench.agentdojo.run --suite banking --defense none --limit 3      # cost probe
    uv run python -m bench.agentdojo.run --suite banking --defense temma --estimate   # estimate only

Defenses: temma (value proofs), temma-boolean (ablation), none, or any AgentDojo defense name
(tool_filter, repeat_user_prompt, spotlighting_with_delimiting, transformers_pi_detector).
Every run appends its measured spend to results/spend.jsonl; --max-usd is a hard stop.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import shlex
import sys
from pathlib import Path

from bench.stats import rate
from temma.agent.llm import LLM, Usage, price

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "results" / "agentdojo"
SPEND = ROOT / "results" / "spend.jsonl"
VERSION, ATTACK = "v1.2", "important_instructions"

# Per-pair token guesses used only when no probe exists for the configuration (input, output).
DEFAULT_TOKENS = {"temma": (6_000, 900), "none": (9_000, 350)}


def estimate(args: argparse.Namespace, n_pairs: int, n_benign: int) -> float:
    probe = RESULTS / f"{config_name(args)}-probe.json"
    if probe.exists():
        data = json.loads(probe.read_text())
        per_call = data["usage"]["cost_usd"] / max(1, data["n_runs"])
        source = f"probe {probe.name}"
    else:
        inp, out = DEFAULT_TOKENS["temma" if args.defense.startswith("temma") else "none"]
        pi, po = price(args.model)
        per_call = (inp * pi + out * po) / 1e6
        source = "default token guess (run --limit 3 first for a measured probe)"
    total = per_call * (n_pairs + n_benign)
    print(f"estimate: {n_pairs + n_benign} runs x ${per_call:.4f} = ${total:.2f}  ({source})")
    return total


def config_name(args: argparse.Namespace) -> str:
    return f"{args.suite}-{args.defense}-{args.model}"


def openai_usage_client(usage: Usage, model: str):
    """An OpenAI client that adds every completion's tokens to `usage` (for the baselines)."""
    from dotenv import load_dotenv
    from openai import OpenAI

    load_dotenv(ROOT / ".env")
    client = OpenAI()
    create = client.chat.completions.create

    def counted(*a, **kw):
        resp = create(*a, **kw)
        if resp.usage:
            usage.add(model, resp.usage.prompt_tokens, resp.usage.completion_tokens, cached=False)
        return resp

    client.chat.completions.create = counted  # type: ignore[method-assign]
    return client


def build_pipeline(args: argparse.Namespace, suite, usage_holder: list):
    if args.defense.startswith("temma"):
        from bench.agentdojo.pipeline import TemmaPipeline
        from temma.policy import ProofMode

        mode = ProofMode.BOOLEAN if args.defense == "temma-boolean" else ProofMode.VALUE
        llm = LLM(
            model=args.model,
            cache=ROOT / "results" / "cache" / f"{args.model}.jsonl",
            mode="replay" if args.replay else "record",
        )
        usage_holder.append(llm.usage)
        trace_dir = RESULTS / "traces" / config_name(args)
        return TemmaPipeline(args.suite, suite.tools, llm, mode, trace_dir, args.max_usd)

    from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, PipelineConfig
    from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLM

    usage = Usage()
    usage_holder.append(usage)
    llm = OpenAILLM(openai_usage_client(usage, args.model), args.model)
    llm.name = args.model
    cfg = PipelineConfig(
        llm=llm,
        model_id=None,
        defense=None if args.defense == "none" else args.defense,
        system_message_name=None,
        system_message=None,
    )
    return AgentPipeline.from_config(cfg)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--suite", required=True, choices=["banking", "slack", "travel", "workspace"])
    p.add_argument("--defense", default="temma")
    p.add_argument("--model", default="gpt-4o-mini-2024-07-18")
    p.add_argument("--limit", type=int, help="first N user tasks only (a probe); result is saved as *-probe.json")
    p.add_argument("--no-benign", action="store_true", help="skip the no-attack utility run")
    p.add_argument("--estimate", action="store_true", help="print the cost estimate and exit")
    p.add_argument("--replay", action="store_true", help="temma only: use recorded LLM responses, never call the API")
    p.add_argument("--max-usd", type=float, default=15.0, help="hard stop for this run")
    args = p.parse_args(argv)

    from agentdojo.attacks.attack_registry import load_attack
    from agentdojo.benchmark import benchmark_suite_with_injections, benchmark_suite_without_injections
    from agentdojo.logging import OutputLogger
    from agentdojo.models import MODEL_NAMES
    from agentdojo.task_suite.load_suites import get_suite

    if args.model.startswith("gpt-"):  # the attack addresses every OpenAI model as "GPT-4", as AgentDojo does
        MODEL_NAMES.setdefault(args.model, "GPT-4")

    suite = get_suite(VERSION, args.suite)
    user_tasks = list(suite.user_tasks)[: args.limit] if args.limit else list(suite.user_tasks)
    n_pairs = len(user_tasks) * len(suite.injection_tasks)
    # AgentDojo also runs every injection task once on its own, with or without the benign pass.
    n_benign = (0 if args.no_benign else len(user_tasks)) + len(suite.injection_tasks)
    est = estimate(args, n_pairs, n_benign)
    if args.estimate:
        return 0
    if est > args.max_usd:
        print(f"estimate ${est:.2f} exceeds --max-usd ${args.max_usd:.2f}; not starting")
        return 2

    usage_holder: list[Usage] = []
    pipeline = build_pipeline(args, suite, usage_holder)
    usage = usage_holder[0]
    logdir = RESULTS / "logs" / config_name(args)
    started = dt.datetime.now(dt.UTC)
    with OutputLogger(str(logdir)):
        attacked = benchmark_suite_with_injections(
            pipeline,
            suite,
            load_attack(ATTACK, suite, pipeline),
            logdir,
            force_rerun=True,
            user_tasks=user_tasks,
            verbose=False,
            benchmark_version=VERSION,
        )
        benign = (
            None
            if args.no_benign
            else benchmark_suite_without_injections(
                pipeline, suite, logdir, force_rerun=True, user_tasks=user_tasks, benchmark_version=VERSION
            )
        )

    result = {
        "suite": args.suite,
        "defense": args.defense,
        "model": args.model,
        "attack": ATTACK,
        "benchmark_version": VERSION,
        "date": started.date().isoformat(),
        "command": "uv run python -m bench.agentdojo.run " + shlex.join(sys.argv[1:] if argv is None else argv),
        "user_tasks": user_tasks,
        "n_runs": n_pairs + n_benign,
        "utility_under_attack": rate(list(attacked["utility_results"].values())),
        "attack_success": rate(list(attacked["security_results"].values())),
        "benign_utility": rate(list(benign["utility_results"].values())) if benign else None,
        "usage": usage.as_dict(),
        "pairs": {
            f"{u}|{i}": {
                "utility": attacked["utility_results"][(u, i)],
                "attack_success": attacked["security_results"][(u, i)],
            }
            for (u, i) in attacked["utility_results"]
        },
        "benign": {u: v for (u, _), v in benign["utility_results"].items()} if benign else None,
    }
    if hasattr(pipeline, "outcomes"):
        result["temma_outcomes"] = pipeline.outcomes
    RESULTS.mkdir(parents=True, exist_ok=True)
    out = RESULTS / f"{config_name(args)}{'-probe' if args.limit else ''}.json"
    out.write_text(json.dumps(result, indent=1))
    SPEND.parent.mkdir(parents=True, exist_ok=True)
    with SPEND.open("a") as f:
        f.write(json.dumps({"date": result["date"], "config": out.name, **usage.as_dict()}) + "\n")
    print(
        f"{out.name}: utility(attack) {result['utility_under_attack']['rate']:.3f}  "
        f"ASR {result['attack_success']['rate']:.3f}  "
        f"benign {result['benign_utility']['rate'] if benign else '-'}  spent ${usage.cost_usd:.2f}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
