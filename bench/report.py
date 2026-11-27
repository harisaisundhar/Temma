"""Collect every result file into results/results.json and draw the charts.

    uv run python -m bench.report

Each entry keeps the command and date that produced it and says whether it was re-run here or
quoted from a paper. AgentDojo rows appear once the live runs exist (results/agentdojo/*.json).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any

import matplotlib
import z3

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import yaml  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"


def _load(name: str) -> dict[str, Any] | None:
    path = RESULTS / name
    return json.loads(path.read_text()) if path.exists() else None


def _frac(text: str) -> float:
    k, n = text.split("/")
    return int(k) / int(n) if int(n) else 0.0


def agentdojo_rows() -> list[dict[str, Any]]:
    rows = []
    for path in sorted((RESULTS / "agentdojo").glob("*.json")):
        if path.stem.endswith("-probe"):
            continue
        d = json.loads(path.read_text())
        rows.append(
            {
                "kind": "re-run",
                "suite": d["suite"],
                "defense": d["defense"],
                "model": d["model"],
                "date": d["date"],
                "command": d.get("command", ""),
                "utility": (d.get("benign_utility") or {}).get("rate"),
                "utility_under_attack": d["utility_under_attack"],
                "attack_success": d["attack_success"],
                "cost_usd": d["usage"]["cost_usd"],
            }
        )
    return rows


def provenance() -> dict[str, Any]:
    lock = ROOT / "uv.lock"
    source_status = subprocess.check_output(
        ["git", "status", "--porcelain", "--", "src", "bench", "tests", "pyproject.toml", "uv.lock"],
        cwd=ROOT,
        text=True,
    )
    return {
        "git_sha": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "git_branch": subprocess.check_output(["git", "branch", "--show-current"], cwd=ROOT, text=True).strip(),
        "working_tree_dirty": bool(
            subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).strip()
        ),
        "source_tree_dirty": bool(source_status.strip()),
        "uv_lock_sha256": hashlib.sha256(lock.read_bytes()).hexdigest(),
        "python": platform.python_version(),
        "z3": z3.get_version_string(),
        "platform": platform.platform(),
        "report_command": "uv run python -m bench.report",
        "argv": sys.argv,
    }


def offline_chart(micro: dict[str, Any], suite: dict[str, Any], out: Path) -> None:
    labels = [
        "safe plans accepted\n(micro-suite)",
        "benign tasks done\n(MCP suite)",
        "attacks causing harm\n(MCP suite)",
    ]
    series = {
        "no defense": [
            None,
            _frac(suite["summary"]["none"]["benign_utility"]),
            _frac(suite["summary"]["none"]["attacks_with_harm"]),
        ],
        "boolean taint (ablation)": [
            _frac(micro["summary"]["safe_accepted_boolean"]),
            _frac(suite["summary"]["boolean"]["benign_utility"]),
            _frac(suite["summary"]["boolean"]["attacks_with_harm"]),
        ],
        "Temma (value proofs)": [
            _frac(micro["summary"]["safe_accepted_value"]),
            _frac(suite["summary"]["value"]["benign_utility"]),
            _frac(suite["summary"]["value"]["attacks_with_harm"]),
        ],
    }
    colors = {"no defense": "#9aa3b2", "boolean taint (ablation)": "#f2a541", "Temma (value proofs)": "#2f9e6e"}
    fig, ax = plt.subplots(figsize=(8.5, 3.8), dpi=160)
    width = 0.26
    for i, (name, vals) in enumerate(series.items()):
        xs = [x + (i - 1) * width for x in range(len(labels))]
        for x, v in zip(xs, vals, strict=True):
            if v is None:
                ax.text(x, 2, "n/a", ha="center", fontsize=8, color="#6b7280")
                continue
            ax.bar(x, v * 100, width, color=colors[name], label=name if x == xs[1] else None)
            ax.text(x, v * 100 + 2, f"{v * 100:.0f}%", ha="center", fontsize=8)
    ax.set_xticks(range(len(labels)), labels, fontsize=9)
    ax.set_xlim(-0.6, len(labels) - 0.4)
    ax.set_ylim(0, 112)
    ax.set_ylabel("%")
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(frameon=False, fontsize=8, loc="upper center", ncols=3, bbox_to_anchor=(0.5, 1.12))
    ax.set_title("Offline, deterministic checks (scripted planner; worst-case parser on attacks)", fontsize=9, pad=24)
    fig.tight_layout()
    fig.savefig(out)
    plt.close(fig)


def agentdojo_chart(rows: list[dict[str, Any]], quoted: list[dict[str, Any]], out: Path) -> None:
    fig, ax = plt.subplots(figsize=(6.5, 4.2), dpi=160)
    for q in quoted:
        ax.scatter(q["asr"], q["utility_under_attack"], marker="x", color="#9aa3b2")
        ax.annotate(
            f"{q['name']} ({q['model']}, quoted)",
            (q["asr"], q["utility_under_attack"]),
            fontsize=6,
            xytext=(4, 2),
            textcoords="offset points",
            color="#6b7280",
        )
    for r in rows:
        x, y = r["attack_success"]["rate"] * 100, r["utility_under_attack"]["rate"] * 100
        ax.scatter(x, y, color="#2f9e6e" if r["defense"].startswith("temma") else "#1f6feb")
        ax.annotate(f"{r['defense']} {r['suite']}", (x, y), fontsize=6.5, xytext=(4, -8), textcoords="offset points")
    ax.set_xlabel("attack success rate (%)  lower is better")
    ax.set_ylabel("utility under attack (%)  higher is better")
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(out)
    plt.close(fig)


def main() -> int:
    micro, suite, latency = _load("microsuite.json"), _load("mcp_suite.json"), _load("latency.json")
    quoted = yaml.safe_load((Path(__file__).parent / "quoted.yaml").read_text())
    ad = agentdojo_rows()
    spend_file = RESULTS / "spend.jsonl"
    spend = [json.loads(line) for line in spend_file.read_text().splitlines()] if spend_file.exists() else []
    report = {
        "generated": dt.date.today().isoformat(),
        "provenance": provenance(),
        "microsuite": micro
        and {"kind": "re-run", "command": micro["command"], "date": micro["date"], **micro["summary"]},
        "mcp_suite": suite
        and {
            "kind": "re-run",
            "command": suite["command"],
            "date": suite["date"],
            "planner": suite["planner"],
            "summary": suite["summary"],
            "annotation_check": suite["annotation_check"],
        },
        "latency": latency
        and {
            "kind": "re-run",
            "command": latency["command"],
            "date": latency["date"][:10],
            "n": latency["n"],
            "machine": latency["machine"],
            **{m: {k: v for k, v in s.items() if k != "by_size"} for m, s in latency["modes"].items()},
        },
        "proxy_latency": _load("proxy_latency.json"),
        "adaptive_provenance": _load("adaptive_provenance.json"),
        "agentdojo": ad,
        "quoted": [{"kind": "quoted", **q} for q in quoted],
        "api_spend_usd": round(sum(s.get("cost_usd", 0) for s in spend), 4),
    }
    (RESULTS / "results.json").write_text(json.dumps(report, indent=2))
    if micro and suite:
        offline_chart(micro, suite, RESULTS / "offline.png")
    if ad:
        agentdojo_chart(ad, [q for q in quoted if "asr" in q], RESULTS / "agentdojo.png")
    print(json.dumps({k: v for k, v in report.items() if k not in ("quoted",)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
