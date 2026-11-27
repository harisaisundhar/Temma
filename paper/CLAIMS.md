# Temma paper claim ledger

Evidence freeze: branch `paper/temma-short-paper`, base `3018affa3967bf5bc8929a75bfb9e8f61f830cf1`.
The paper reports the artifact at this base plus evidence-driven tests and metadata committed on this branch.

## Claims allowed in the paper

| Claim | Evidence | Reproduce | Required wording |
|---|---|---|---|
| Temma encodes effect, integrity, confidentiality (including implicit flows), and argument/resource constraints over a whole plan. | `src/temma/proof/prover.py`; `tests/test_prover.py`; `tests/test_soundness.py`; `docs/DESIGN.md` | `uv run pytest -q tests/test_prover.py tests/test_soundness.py` | Properties are relative to the reviewed policy and Temma's plan DSL; the implementation is not mechanically verified. |
| A proved plan is re-checked at execution against pinned plan, policy, and tool hashes plus constants, constraints, resources, integrity, and confidentiality. | `src/temma/proof/gateway.py`; `tests/test_soundness.py` | `uv run pytest -q tests/test_soundness.py` | Say “hash-pinned gateway checks” or “proof-result metadata,” not certificate or proof-carrying code. Runtime path normalization may deny a call accepted by the symbolic glob encoding. |
| Value reasoning accepts more safe plans than Boolean taint on the hand-written microsuite. | `results/results.json` (`8/8` versus `3/8`; both reject `9/9` unsafe plans); `bench/microsuite.py` | `uv run python -m bench.microsuite` | The plans are hand-written against AgentDojo banking/slack tool policies; this is not an AgentDojo run. |
| Under the suite's explicit harm label, value and Boolean modes record 0/10 harmed attack runs, while value completes 8/9 benign tasks versus 4/9 for Boolean taint. | `results/results.json`; `results/mcp_suite.json`; `bench/mcp_suite/` | `uv run python -m bench.mcp_suite.run` | Define harm. T01/T02 still carry attacker text into trusted internal channels by construction. The planner is scripted, the benign parser is honest, and the attack parser is worst-case. Split proof rejections from gateway denials. |
| Reviewed policy is necessary when MCP annotations lie. | `results/results.json` annotation check; T11 in `bench/mcp_suite/tasks.py` | `uv run python -m bench.mcp_suite.run` | Naive annotation trust proves the destructive plan; the reviewed policy rejects it under P1. |
| Value proof latency is 10.11/20.27/23.24 ms p50/p95/p99 and Boolean proof latency is 6.42/12.50/13.90 ms for 1,000 seeded plans; guard `decide()` is 0.0121/0.0150/0.0161 ms. | `results/latency.json`; `results/proxy_latency.json` | `uv run python -m bench.latency --n 1000 --seed 7 --out results/latency.json`; `uv run python -m bench.proxy_latency` | Value proves 182/1000 and Boolean 122/1000. Percentiles mix accepted and rejected plans. Guard is an in-process stub decision, not MCP RTT. |
| Exact provenance is not robust to transformations; constraints caught all seven tested URL variants. | `results/adaptive_provenance.json` | `uv run python -m bench.adaptive_provenance` | Present as a guard-mode limitation: 6/7 transformations bypass exact provenance in this small corpus. |

## Claims excluded from the paper body

- No “first” claim: CaMeLoT and Soteria already verify whole plans and feed diagnostics back for repair; Guardians is a close Z3/taint system.
- No complete prompt-injection or exfiltration prevention claim.
- No AgentDojo ASR, utility, or parity claim: `results/results.json` has no Temma AgentDojo runs.
- No broad live-agent security claim. In six injection-only Claude sessions, the models refused before Temma was asked. One directed Haiku proxy session and one hook session exercised `rule_of_two`; this is a case study, not an evaluation.
- No four-model live-bank claim: the run has no committed trace or machine-readable result.
- No claim that Temma's implementation, interpreter, or Z3 encoding is machine-verified.
- No claim that call tickets are part of the end-to-end agent path: `temma agent` does not attach them.
- No claim against a malicious planner that invents target literals: plan constants are treated as trusted, user-task-grounded values.
- No claim that Boolean mode implements CaMeLoT, CaMeL, Guardians, or any published defense; it is an internal label-propagation ablation without guard satisfiability.
- No adaptive denial, witness-channel, multi-server, or live-model evaluation claim.

## Closest-work positioning

Temma does not add verify-before-execute or counterexample repair as a new category. Its narrower
contribution is value-level whole-plan reasoning over target constraints and confidentiality, plus
concrete MCP-boundary re-checks. The empirical contribution is a preliminary deterministic
ablation against Boolean taint, not a comparison against published AgentDojo defenses.
