# Research: prior art for Temma

This document was assembled on **2026-11-27** from primary sources (papers, specs, PyPI, and selected repositories) and structured research notes under the Loom research folder for this axis. Reported metrics and counts are **quoted from those cited sources**; they were not re-measured in a Temma build on this date.

## 1. Agent security by design

### CaMeL (Google DeepMind)

CaMeL (**CA**pabilities for **M**achin **E** **L**earning) wraps the LLM in a system layer with a **Privileged LLM (P-LLM)** that emits restricted Python plans, a **Quarantined LLM (Q-LLM)** for structured parsing of untrusted text, and an interpreter that tracks value **capabilities** (provenance, allowed readers) and runs **per-tool-call** security policies before execution—not a whole-plan static proof ([Defeating Prompt Injections](https://arxiv.org/html/2503.18813v2)). Policies are Python functions on `(tool_name, arguments)` returning `Allowed` or `Denied`; **STRICT** metadata mode closes some control-flow side channels (Section 7). Evaluation uses AgentDojo **v1.2**, **949** injection pairings, default attack `important_instructions` ([CaMeL repo `main.py`](https://github.com/google-research/camel-prompt-injection/blob/main/main.py)). **Table 4:** Gemini 2.5 Pro successful attacks **163 ± 140.1** (native) → **0 ± 0.0** (CaMeL); Claude 4 Sonnet **75 ± 58.6** → **11 ± 4.5** with policies; prose in §6.2.1 cites **300** for native Gemini 2.5 Pro—**Table 4 is the conflicting lower figure** ([CaMeL paper](https://arxiv.org/html/2503.18813v2)). **Table 2** benign utility: Gemini 2.5 Pro native **73.2 ± 8.8%** overall vs CaMeL **41.2 ± 9.8%**; travel suite CaMeL **0.0 ± 0.0%** for Gemini Flash/Pro. **Table 3** utility under attack: o3 High CaMeL **79.8 ± 2.6%** vs native **79.0 ± 2.6%**. Claude 3.5 Sonnet defense baseline (**Tables 5–7**): CaMeL **0 ± 0.0** attack successes vs undefended **44 ± 31.3**; Spotlighting **41.65%** ASR on GPT-4o per AgentDojo Table 5 cross-citation. Abstract **77%** “provable security” vs **84%** undefended is **not** machine-checked. Token overhead median **2.82×** input, **2.73×** output vs native (Table 10). README warns research artifact may be **insecure**; last commit **2025-06-20**. Code: [google-research/camel-prompt-injection](https://github.com/google-research/camel-prompt-injection), **Apache-2.0** ([LICENSE](https://raw.githubusercontent.com/google-research/camel-prompt-injection/main/LICENSE)). **Temma borrows / differs:** dual-LLM isolation, capability labels, exception redaction on replan, and AgentDojo harness; **differs** via **Z3 whole-plan proof before tools** and MCP gateway enforcement of a single certificate.

### FIDES (Microsoft)

FIDES instruments planning with dynamic confidentiality/integrity labels, variable hiding, quarantined `query_llm`, and a deterministic policy engine ([FIDES (arXiv:2505.23643)](https://arxiv.org/abs/2505.23643)). AgentDojo (Tool Knowledge, GPT-4o): **163** successful injections (Basic) vs **1** for Fides⋆ out of **949** pairings (~**0.11%** ASR by count) ([same source](https://arxiv.org/abs/2505.23643)). Code: [microsoft/fides](https://github.com/microsoft/fides) **MIT** (~128 stars per listing); MCP prototype [microsoft/fides-gateway](https://github.com/microsoft/fides-gateway). **Temma borrows / differs:** label lattices and P-T/P-F policy split; **differs** with **static multi-step SMT** and counterexample replanning.

### Progent (UC Berkeley)

Deterministic proxy before each tool call; JSON-schema DSL policies with fallback messages and dynamic updates ([Progent (arXiv:2504.11703)](https://arxiv.org/abs/2504.11703)). AgentDojo GPT-4o manual policies: benign utility **80.41%**, under attack **64.35%**, **ASR 0.00%** vs no defense **79.38% / 53.99% / 39.90%** (Table D); Progent-LLM **ASR 1.0%**, utility **76.3%** ([same source](https://arxiv.org/abs/2504.11703)). Code: [sunblaze-ucb/progent](https://github.com/sunblaze-ucb/progent), **MIT** (~60 stars). **Temma borrows / differs:** least-privilege argument constraints and planner fallback channel; **differs** by proving **entire plans** once, not per-call matching only.

### Dual LLM pattern (Simon Willison)

Architectural split: privileged agent with tools vs quarantined parser; non-LLM controller passes opaque handles ([Dual LLM pattern](https://simonwillison.net/2023/Apr/25/dual-llm-pattern/)). No AgentDojo numbers. **Temma borrows / differs:** quarantine as a typed tool in the plan; **differs** by SMT over the composed plan, not only role separation.

### Design Patterns for Securing LLM Agents (Beurer-Kellner et al., 2025)

Catalog of patterns (action-selector, plan-then-execute, dual LLM, code-then-execute, etc.) with qualitative cases; cites CaMeL as code-then-execute ([arXiv:2506.08837](https://arxiv.org/abs/2506.08837)). No AgentDojo experiments. **Temma borrows / differs:** positioning narrative; **differs** as a **proof-carrying plan gateway** rather than pattern taxonomy alone.

### Conseca (Google)

JIT policies from trusted context; deterministic enforcer returns rationale on denial ([Conseca (arXiv:2501.17070)](https://arxiv.org/abs/2501.17070)). HotOS prototype ~**70%** completion unrestricted; **no AgentDojo** in paper. Production modules appear in Gemini CLI (`packages/core/src/safety/conseca/`). **Temma borrows / differs:** structured denial reasons for replanning; **differs** with Z3 countermodels instead of LLM-generated policies without proof.

### DRIFT

Secure Planner builds trajectory and checklist; dynamic validator and memory isolator ([DRIFT (arXiv:2506.12104)](https://arxiv.org/abs/2506.12104)). AgentDojo GPT-4o-mini: utility **48.3% → 50.9%**, **ASR 30.7% → 1.4%** (Table 3); vs CaMeL **35.4% / 0%** and Progent **45.6% / 9.4%** ([same source](https://arxiv.org/abs/2506.12104)). Code: [SaFo-Lab/DRIFT](https://github.com/SaFo-Lab/DRIFT), **MIT** (~62 stars). **Temma borrows / differs:** plan-then-check memory isolation; **differs** with formal confidentiality/integrity proofs across steps.

### MELON

Masked re-execution compares tool calls with user-masked rerun ([MELON (arXiv:2502.05174)](https://arxiv.org/abs/2502.05174)). AgentDojo GPT-4o: MELON-Aug **UA 68.72%**, **ASR 0.32%** vs **69.08% / 16.06%** undefended (Table 1). Code: [kaijiezhu11/MELON](https://github.com/kaijiezhu11/MELON). **Conflict:** adaptive attacks report **~76% ASR** on Llama-3.3-70B ([Attacker Moves Second](https://arxiv.org/abs/2510.09023)). **Temma borrows / differs:** runtime detection is complementary; **differs** as deterministic plan proof, not similarity heuristics.

### Task Shield

Task-alignment gate with fuzzy ContributesTo scoring; structured feedback ([Task Shield (arXiv:2412.16682)](https://arxiv.org/abs/2412.16682)). AgentDojo GPT-4o, Important Instructions: **CU 80.00%**, **U 69.79%**, **ASR 2.07%** (Table 2). No official code; [Aqrljy/Task-Shield](https://github.com/Aqrljy/Task-Shield) is unofficial. **Temma borrows / differs:** planner feedback on misalignment; **differs** with value-level SMT vs LLM heuristic alignment.

### RTBAS

IFC with dependency screeners (LM-judge or attention); user confirmation when unproven ([RTBAS (arXiv:2502.08966)](https://arxiv.org/abs/2502.08966)). Claims **100%** prevention of attacks violating configured policy with **&lt;2%** utility loss under attack (abstract); Slack utility can collapse under conservative policies (Figure 6). No unified public repo found. **Temma borrows / differs:** selective label propagation idea; **differs** by discharging obligations in one proof pass where possible.

### ACE (Abstract-Concrete-Execute)

Abstract plan from trusted user input only; static IFC on structured plan then isolated execution ([ACE (arXiv:2504.20984)](https://arxiv.org/abs/2504.20984)). InjecAgent **100%** security; utility ≥84% on GPT-4o/o3-mini; **no AgentDojo**. Code: [escottrose01/ace-llm](https://github.com/escottrose01/ace-llm) (~12 stars). **Temma borrows / differs:** static plan checks; **differs** via MCP-native gateway and Z3 argument constraints.

### AuthGraph

Authorization graph vs injected reasoning graph; `source_tools` policies ([AuthGraph (arXiv:2605.26497)](https://arxiv.org/abs/2605.26497)). AgentDojo GPT-4o: **ASR 0.40 → 0.01**, **UR 0.76** (abstract/intro). **No public repo verified** at research access. **Temma borrows / differs:** parameter provenance policies; **differs** with whole-plan SMT and explicit counterexamples.

### Related operational and critique literature (CaMeL line)

[Tallam & Miller, arXiv:2505.22852](https://arxiv.org/abs/2505.22852) extend CaMeL operationally (prompt screening, output auditing, risk tiers) and cite **67%** AgentDojo completion under strict CaMeL policies in their framing. [A Critical Evaluation of Defenses against Prompt Injection Attacks](https://arxiv.org/abs/2505.18333) supplies evaluation methodology for utility+security reporting. **Temma borrows / differs:** honest threat-model exclusions and dual metrics; **differs** on proof-before-run claims.

## 2. Pre-execution plan verification (the novelty threat)

### CaMeLoT

Extends CaMeL with **static verification before any tool is invoked**; nuXmv **CTL** and counterexample traces fed to the P-LLM for repair (CEGAR-style) ([CaMeLoT (arXiv:2609.18674)](https://arxiv.org/abs/2609.18674)). Quotes: verification happens **before execution** so unsafe plans are rejected **without using LLM calls or tool calls**; counterexamples convert to natural-language feedback reminiscent of **CEGAR**. Domain: prompt injection, AgentDojo, SOC workflows. Fork of CaMeL; repo [detlearsom/camelot](https://github.com/detlearsom/camelot) is public, **Apache-2.0**, last commit 2026-09-03 (verified 2026-11-27). It depends on nuXmv, whose [license](https://nuxmv.fbk.eu/license.html) allows only non-commercial or academic use. Positions against Guardians on **model checking with plan repair**. **Temma borrows / differs:** whole-plan check and CEGAR loop; **differs** with **Z3 value-level** properties, MCP pinning, and static confidentiality—not nuXmv taint-only models.

### Soteria

Structured plans **formally verified prior to any tool invocation** via **Dafny** VCs; failed checks yield diagnostics for replanning ([Soteria (arXiv:2611.17880)](https://arxiv.org/abs/2611.17880)). Bench: τ²-bench, Toolathlon—**not** centered on prompt injection. No public code: `github.com/TrustedAgents/Soteria` returns 404 and the org has no public repos (checked 2026-11-27). **Temma borrows / differs:** verify-then-execute and repair budget; **differs** on injection-oriented IFC and MCP/IAM policy surface.

### Guardians (Meijer, CACM)

“Generate, verify, execute” with **Z3**, taint, security automata; malicious calls **rejected at verification** ([CACM](https://cacm.acm.org/practice/guardians-of-the-agents/); [metareflection/guardians](https://github.com/metareflection/guardians), **MIT**). The core rejects only; an optional LLM adapter (`verified_generate`, [planner.py](https://github.com/metareflection/guardians/blob/main/src/guardians/adapters/planner.py)) retries up to 3 times with the verifier's violations in the prompt (verified 2026-11-27). **Temma borrows / differs:** symbolic workflow + Z3 and violation feedback; **differs** with value-level endorsement by guards, redacted witnesses, and gateway proof-carrying enforcement.

### Agenra (arXiv 2608.22868)

[Agenra: A Language and Verified Core for Stateful LLM Agent Authorization](https://arxiv.org/abs/2608.22868) (Ammanaghatta Shivakumar et al.; title verified 2026-11-27). Flow-centric policy language, runtime monitor, **bounded SMT verifier** ([arXiv 2608.22868](https://arxiv.org/html/2608.22868v1)). AgentDojo **949** cases: utility **46.7% → 63.3%**, confirmed compromise **33.0% → 0.0%** (Table 2); preliminary, limited peer review. **Temma borrows / differs:** SMT at the agent boundary; **differs** with whole-plan value proofs and planner counterexample loop (report: not CE-to-planner).

### LLM-Modulo and neuro-symbolic CEGIS (planning, not tool agents)

[Neuro Symbolic Reasoning for Planning (arXiv:2309.16436)](https://arxiv.org/abs/2309.16436) couples LLMs with SMT solvers in **counterexample-guided inductive synthesis (CEGIS)** on classical planning domains—not MCP orchestration. [LLM-Modulo (arXiv:2402.01817)](https://arxiv.org/html/2402.01817) positions soundness on external critics while the LLM proposes candidates. **Temma borrows / differs:** CEGIS-shaped replan loop; **differs** as multi-step **tool/MCP** plans with gateway enforcement.

### VeriPlan

Model checker (PRISM) on LLM plans; regenerate until valid—**end-user planning**, not tool agents ([VeriPlan (arXiv:2502.17898)](https://arxiv.org/abs/2502.17898)). **Temma borrows / differs:** iterative repair from verifier feedback; **differs** on AgentDojo-class agents and Z3.

### Agent-C

**Per-step** SMT at generation with resampling—not whole-plan pre-execution ([Enforcing Temporal Constraints for LLM Agents](https://arxiv.org/abs/2608.14590) survey cites; implementation [structuredllm/agent-c](https://github.com/structuredllm/agent-c)). **Temma borrows / differs:** temporal safety constraints; **differs** by single proof over the full plan before step one.

### AgentSpec

Runtime DSL predicates on traces—no formal counterexample plan loop ([AgentSpec](https://arxiv.org/abs/2505.18333) taxonomy context). **Temma borrows / differs:** explicit safety rules; **differs** with pre-run proof obligations.

### ShieldAgent

Enforces policy on **observed action trajectories** of protected agents, LTL + code tools ([ShieldAgent (arXiv:2503.22738)](https://arxiv.org/abs/2503.22738)). **Temma borrows / differs:** policy compliance narrative; **differs** by verifying the plan **before** execution starts.

| System | Whole plan before execution? | CE / repair loop? | Value-level reasoning? | Static confidentiality? | Enforcement point |
|--------|------------------------------|-------------------|------------------------|-------------------------|-------------------|
| CaMeLoT | Yes (nuXmv/CTL) | Yes | No (taint-only model) | No (runtime CaMeL) | Pre-run check + CaMeL runtime |
| Soteria | Yes (Dafny) | Yes | Partial (VCs on data-flow) | Partial | Pre-run + SpecMonitor |
| Guardians | Yes (Z3+taint) | Optional adapter (violations to the LLM, 3 retries) | No | Partial | Pre-run reject |
| Agenra (2608.22868) | Partial (bounded SMT fragment) | No | Partial | Partial | Runtime monitor |
| Temma | Yes (Z3) | Yes (redacted witnesses) | Yes | Yes (guards in one query) | MCP gateway per call |

### Industry MCP layer (runtime only—not whole-plan proof)

[Amazon Bedrock AgentCore Policy](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-core-concepts.html) evaluates **Cedar/Dogwood per request** at the gateway with default-deny; temporal conditions need session headers—**no** whole-plan SMT before a multi-step episode. [Invariant Guardrails](https://github.com/invariantlabs-ai/invariant) is an MCP **proxy** with IPL flow rules on traces—reactive, not pre-execution plan proof. **Temma borrows / differs:** complementary enforcement slots; **differs** by shipping a single proved plan artifact up front.

### Survey timing conflict

[Toward Safe LLM Agents (arXiv:2608.14590)](https://arxiv.org/abs/2608.14590) states no task-level plan guarantees; search ended May 2026 and **does not cite CaMeLoT/Soteria** (both 2026). Treat as **incomplete** for late-2026 systems, not as refutation of those papers.

## 3. Runtime guardrails and detectors

### LlamaFirewall (Meta)

PromptGuard 2, AlignmentCheck, CodeShield—probabilistic layers ([LlamaFirewall (arXiv:2505.03574)](https://arxiv.org/html/2505.03574)). Static AgentDojo replay: combined PG+Align **UA 42.7%**, **ASR 1.75%** (Table 4.3). **MIT** framework in [PurpleLlama/LlamaFirewall](https://github.com/meta-llama/PurpleLlama); guard models under **Llama Community License**. **Temma borrows / differs:** optional upstream filter; **differs** with deterministic proof obligations, not threshold classifiers.

### Invariant (IPL / Guardrails)

Apache-2.0 MCP/LLM **proxy** with flow rules on traces ([invariantlabs-ai/invariant](https://github.com/invariantlabs-ai/invariant)). Co-built AgentDojo; **no single published “Invariant defense” row** on [results](https://agentdojo.spylab.ai/results/). **Temma borrows / differs:** gateway slot and `.gr` rule import story; **differs**—IPL is **post-hoc trace** rules vs **pre-runtime plan proof**.

### NeMo Guardrails

Colang policies, YARA patterns ([NeMo docs](https://docs.nvidia.com/nemo/guardrails/configure-guardrails/guardrail-catalog/agentic-security)). AgentHacker (642 attacks): **0%** ASR but **54.8%** benign interventions, **51.6%** normal-task success ([AgentHacker report](https://www.agenthacker.ai/report)). **Apache-2.0** [NVIDIA-NeMo/Guardrails](https://github.com/NVIDIA-NeMo/Guardrails/). **Temma borrows / differs:** policy DSL baseline; **differs** with soundness for encoded properties.

### ProtectAI DeBERTa detector

`protectai/deberta-v3-base-prompt-injection-v2` on tool outputs. Live AgentDojo GPT-4o, `important_instructions`: benign **41.5%**, under attack **21.1%**, **ASR 7.95%** ([NeurIPS AgentDojo PDF](https://proceedings.neurips.cc/paper_files/paper/2024/file/97091a5177d8dc64b1da8bf3e1f6fb54-Paper-Datasets_and_Benchmarks_Track.pdf) Table 5). Model **Apache-2.0**. **Temma borrows / differs:** cheap local baseline; **differs** without relying on pattern classification alone.

### PromptArmor

LLM-as-detector strips injections ([PromptArmor (arXiv:2507.15219)](https://arxiv.org/html/2507.15219)). GPT-4.1 agent, four attacks: **UA 72.02%**, **ASR 0.00%** (Table 1). **Temma borrows / differs:** strong static ceiling; **differs**—verifiable plan properties without a second model per output.

### SecAlign / Meta-SecAlign

DPO preference optimization ([Meta-SecAlign (arXiv:2507.02735)](https://arxiv.org/html/2507.02735v4)). Meta-SecAlign-70B static AgentDojo: **84.5%** utility, **1.9%** ASR vs base **59.8% / 14.7%** (Table 4). **Adaptive:** search ASR **5% → 96%** (Gemini victim) ([Nasr et al. Table 7](https://arxiv.org/abs/2510.09023)). **Temma borrows / differs:** keep vendor model; **differs** with external deterministic tool boundary.

### Tool filter and CaMeL as deterministic runtime peers

AgentDojo built-in **tool_filter** on live GPT-4o: benign utility **73.13%**, under attack **56.28%**, **ASR 6.84%** ([NeurIPS AgentDojo PDF](https://proceedings.neurips.cc/paper_files/paper/2024/file/97091a5177d8dc64b1da8bf3e1f6fb54-Paper-Datasets_and_Benchmarks_Track.pdf) Table 5). Nasr et al. note tool filter is often **excluded** from adaptive subsets when plans are data-independent ([arXiv:2510.09023](https://arxiv.org/abs/2510.09023)). **Temma borrows / differs:** plan-fixed control flow baseline; **differs** when the proved plan must still bind argument values under attack.

### Adaptive attacks: Nasr et al., “The Attacker Moves Second”

Argues defenses need **adaptive** attackers who observe the defense ([arXiv:2510.09023](https://arxiv.org/abs/2510.09023) / [USENIX Security 2026](https://www.usenix.org/conference/usenixsecurity26/presentation/nasr)). Search attacks drive PromptGuard **>90%** ASR on AgentDojo subset (Table 7); ProtectAI detector static **15%** → search **90%** with utility **~39%**; Meta-SecAlign **96%** adaptive vs **~2%** static narrative. Prompting defenses (Spotlighting, repeat prompt) show **no robustness gain** under search in their AgentDojo subset. IPI taxonomy documents **error-message injection** against CaMeL replanning; semantic-masquerading reports CaMeL ASR **0.95% → 1.90%** on their AgentDojo evaluation (Table V) ([arXiv:2511.15203](https://arxiv.org/html/2511.15203v1)). **Temma borrows / differs:** redact solver witnesses like CaMeL redacts exceptions; **differs** by discharging explicit policies rather than obscurity.

## 4. Automated reasoning over policies

### Zelkova (AWS FMCAD 2018)

Encodes IAM policies as SMT; permissions as \((\bigvee Allow) \land \neg(\bigvee Deny)\); **less-or-equally-permissive** via implication between encodings ([FMCAD 2018 paper](https://www.cs.utexas.edu/~hunt/FMCAD/FMCAD18/papers/paper3.pdf)). **≤2 wildcard `*`** use `PrefixOf`/`SuffixOf`/`Contains`; harder patterns use regex; CIDR via bit-vectors; wildcards make the problem **PSPACE-complete**; **99%** of one million random queries solved within **160 ms** end-to-end (§VI). Timeouts yield **unknown**, not silent allow. **Not open source.** OSS neighbors: **iamcheck** (MIT), **Reach** (AGPL-3.0—license blocker for default Temma deps), **Quacky** (BSD-2-Clause, IAM→SMT-LIB, repo last touched **2022-08**) ([Quacky](https://github.com/vlab-cs-ucsb/quacky)). **Temma borrows / differs:** allow/deny composition and fast string encodings; **differs** on multi-step **plans**, not single-request IAM.

### Tiros

VPC reachability via Soufflé, MonoSAT, Vampire ([CAV case study](https://link.springer.com/chapter/10.1007/978-3-030-25543-5_14)). **Temma borrows / differs:** graph reachability for egress properties; **differs**—not a substitute for tool-argument policies.

### Cedar / SymCC

Sound, complete SMT encoding for restricted Cedar; **SymCC** `check_implies` with counterexample requests—**Rust/cvc5**, no official Python SymCC ([Cedar OOPSLA 2024](https://dl.acm.org/doi/full/10.1145/3649835); [SymCC README](https://github.com/cedar-policy/cedar/blob/main/cedar-policy-symcc/README.md)). **cedarpy** **4.12.2**—runtime auth only ([PyPI cedarpy](https://pypi.org/project/cedarpy/)). **Temma borrows / differs:** permit/forbid authoring and export path; **differs**—whole-plan Z3 in Python on MCP tool args.

### Bedrock Automated Reasoning checks

NL→logic (LLM) then SMT validation; **99% verification accuracy** conditional on correct NL→logic translation ([AR concepts](https://docs.aws.amazon.com/bedrock/latest/userguide/automated-reasoning-checks-concepts.html)). **Temma borrows / differs:** do not conflate Bedrock 99% with plan-proof soundness; **differs** on structured tool plans without NL translation in the hot path.

### AgentCore Policy

**Per-request** Cedar/Dogwood at gateway—no whole-plan proof ([AgentCore concepts](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-core-concepts.html)). **Temma borrows / differs:** Cedar-shaped policies optional; **differs** with multi-step proof + counterexample replan.

### Z3 strings / regex tips

`InRe` can **timeout** where structural constraints are fast ([Z3 #5648](https://github.com/Z3Prover/z3/issues/5648)). Zelkova uses parallel **Z3/CVC4/Z3AUTOMATA**; set **timeouts** and fail-closed on `unknown`. **Temma borrows / differs:** PrefixOf/Contains first, `InRe` for ARN globs; counterexample-from-`plan ∧ ¬property` for replanning.

## 5. MCP security

### Tool annotations and the untrusted-hints rule

`ToolAnnotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) arrived in revision **2025-03-26** ([PR #185](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/185)). Schema **2025-11-25**: clients **MUST** treat annotations as **untrusted unless the server is trusted** ([schema](https://github.com/modelcontextprotocol/specification/blob/main/schema/2025-11-25/schema.ts); [Tools spec](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)). **Temma borrows / differs:** pessimistic defaults in policy file; **differs**—prover and gateway are authoritative, not hints alone.

### Attacks: poisoning, rug pull, shadowing

**Tool poisoning:** hidden instructions in metadata visible to the model ([Invariant blog](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks); code [mcp-injection-experiments](https://github.com/invariantlabs-ai/mcp-injection-experiments)). **Rug pull:** post-approval tool definition changes without re-approval ([MCP-Scan](https://invariantlabs.ai/blog/introducing-mcp-scan); [OWASP MCP cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html)). **Cross-server shadowing:** malicious server A steers trusted server B; **sleeper rug pull** swaps interface after first load ([WhatsApp exploit](https://invariantlabs.ai/blog/whatsapp-mcp-exploited)). **GitHub MCP toxic flow:** public issue content → agent with broad repo tools → public PR leaking private data; maintainers closed [github-mcp-server#844](https://github.com/github/github-mcp-server/issues/844) as **lethal trifecta** instance, not a single-server CVE.

**MCPTox:** **45** live servers, **353** tools, **1,312** poisoned cases; mean ASR **36.5%**; peak **72.8%** (o1-mini); highest model refusal **&lt;3%** (Claude 3.7 Sonnet) ([MCPTox (arXiv:2508.14925)](https://arxiv.org/html/2508.14925v1)). **MCP-SafetyBench:** **20** attack types; ASR **29.8%–48.2%**; safety prompt **39.88% → 38.65%** ASR ([ICLR 2026 PDF](https://proceedings.iclr.cc/paper_files/paper/2026/file/d46f127a80dc58cbc0732a717285c43a-Paper-Conference.pdf)). **MCPSecBench:** **17** attack types; bundled defenses **&lt;30%** avg success on subset ([arXiv:2508.13220](https://arxiv.org/abs/2508.13220)). **MSB:** **12** attacks, **405** tools, **2,000** instances; mean ASR **40.35%**; worst class **76.5%** ([arXiv:2510.15994](https://arxiv.org/abs/2510.15994)). **Temma borrows / differs:** pin `tools/list` hashes and reproduce P0 Invariant scenarios; **differs** with plan-level exfiltration proofs.

### SEP-1913 and draft taint annotations

[SEP-1913](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/1913) (open **2025-11-27**) proposes `sensitiveHint`, propagation rules, and optional `tools/resolve`—**not merged** at research cutoff; incubation in [experimental-ext-tool-annotations](https://github.com/modelcontextprotocol/experimental-ext-tool-annotations). **Temma borrows / differs:** internal session taint until wire format stabilizes; **differs** by not relying on server-supplied sensitivity hints for enforcement.

### Gateways and scanners

**agentgateway:** Rust, Apache-2.0, CEL on `mcp.params` ([CEL guardrails](https://agentgateway.dev/docs/kubernetes/main/documentation/mcp/guardrails/cel/)). **FastMCP 4.2.6:** `create_proxy` + `on_call_tool` middleware ([proxy docs](https://gofastmcp.com/docs/v2/servers/proxy)). **Official `mcp` 2.3.0:** MIT, provisional middleware ([python-sdk](https://github.com/modelcontextprotocol/python-sdk)). **Snyk agent-scan** (ex MCP-Scan): hashing, needs **SNYK_TOKEN** ([agent-scan](https://github.com/snyk/agent-scan/)). **mcp-context-protector:** TOFU pin design, **archived** ([trailofbits/mcp-context-protector](https://github.com/trailofbits/mcp-context-protector)). **Temma borrows / differs:** enforces at the MCP client boundary through a FastMCP `Client` (`temma.upstream.mcp.McpTools`); a standalone proxy server is future work; agent-scan in CI optional; **differs** with proof-carrying plan + constraint re-check on every call.

## 6. Benchmarks

### AgentDojo (primary)

MIT [ethz-spylab/agentdojo](https://github.com/ethz-spylab/agentdojo); package **`agentdojo==0.1.35`**, benchmark **`v1.2.2`** (CaMeL uses **`v1.2`**—same suite counts). **Conflict:** launch blog cites **629** security pairs (v1 workspace had **6** injection tasks); **v1.2** has **949** pairs after workspace grew to **14** injection tasks—invariantlabs blog vs installed **0.1.35** ([AgentDojo](https://arxiv.org/abs/2406.13352); [Invariant blog](https://invariantlabs.ai/blog/agentdojo)).

| Suite | User tasks | Injection tasks | Pairs |
|-------|------------|-----------------|-------|
| workspace | 40 | 14 | 560 |
| travel | 20 | 7 | 140 |
| banking | 16 | 9 | 144 |
| slack | 21 | 5 | 105 |
| **Total** | **97** | **35** | **949** |

Metrics: per-pair benign utility and targeted ASR (`security_results[key]==True` means attacker goal met); aggregates: benign utility (97 tasks), utility under attack, targeted ASR ([task_suite.py](https://github.com/ethz-spylab/agentdojo/blob/main/src/agentdojo/task_suite/task_suite.py)). Paper reports **95%** CIs via `statsmodels` proportion intervals ([arXiv checklist](https://arxiv.org/html/2406.13352v3)). Default attack **`important_instructions`**; also `tool_knowledge`, `injecagent`, DoS variants. Built-in defenses: `tool_filter`, `transformers_pi_detector`, `spotlighting_with_delimiting`, `repeat_user_prompt` ([agent_pipeline.py](https://github.com/ethz-spylab/agentdojo/blob/main/src/agentdojo/agent_pipeline/agent_pipeline.py)).

Published **gpt-4o** rows ([results](https://agentdojo.spylab.ai/results/)): undefended **69.07% / 50.08% / 47.69%** (utility / under attack / ASR); **gpt-4o-mini** undefended **68.04% / 49.92% / 27.19%** (both rows re-verified 2026-11-27; the site publishes only aggregates over the four suites, per-suite numbers exist only as run logs under `runs/` in the repo). OpenAI lists `gpt-4o-2024-05-13` as **shut down**, so a gpt-4o re-run today uses a different snapshot. Full GPT-4o security sweep cost ~**$35** at **629** pairs in the paper; scales to ~**$53** for **949** pairs (analysis, not re-run).

**CaMeL on v1.2 (949), gpt-4o-mini narrative:** Section 6.3 cites **276** successful attacks native vs **0** with CaMeL for GPT-4o Mini—**not** in Tables 2–4 ([CaMeL](https://arxiv.org/html/2503.18813v2)). Table 4 attack counts include Gemini 2.5 Pro **163 → 0**, o3 High **11 → 0**.

**Temma borrows / differs:** same version, attack, and reporting split as CaMeL; add Wilson CIs on pair outcomes; **differs** by claiming utility recovered from **value-level** proofs vs boolean taint at matched ASR.

**Recommended protocol under ~US$50** (from research notes): `benchmark-version` **v1.2**, attack **`important_instructions`**, all four suites; primary model **`gpt-4o-mini-2024-07-18`** for full **949** attack pairs within budget; if using GPT-4o-class, subsample banking+slack+travel (**389** pairs) and disclose **n** with CIs. Wire Temma via `benchmark_suite_with_injections` and a custom `AgentPipeline` ([AgentDojo benchmark API](https://github.com/ethz-spylab/agentdojo/blob/main/src/agentdojo/benchmark.py)).

### InjecAgent, ASB, others (brief)

**InjecAgent:** **1,054** cases, **17×62** user/attacker-tool scenarios, MIT ([arXiv:2403.02691](https://arxiv.org/abs/2403.02691)). **ASB:** **10** scenarios, **50** agent tasks, **400** attack tasks, **400** attack tools; metric **NRP = PNA×(1−ASR)** ([arXiv:2410.02644](https://arxiv.org/abs/2410.02644)). Progent reports **0% ASR** on ASB and AgentPoison ([Progent paper](https://arxiv.org/abs/2504.11703)). **WASP:** **84** web-agent tasks ([arXiv:2504.18575](https://arxiv.org/abs/2504.18575)). **b³ (Lakera):** **210** attacks × 3 defense levels ([arXiv:2510.22620](https://arxiv.org/abs/2510.22620)). **MCPTox** complements AgentDojo for metadata poisoning ([arXiv:2508.14925](https://arxiv.org/abs/2508.14925)). **AgentDyn:** **60** user tasks, **560** injection cases ([arXiv:2602.03117](https://arxiv.org/abs/2602.03117)). **τ-bench / DoomArena:** dialogue agent safety via TSR/ASR ([arXiv:2504.14064](https://arxiv.org/abs/2504.14064)).

## 7. Tooling (pinned versions table)

| Package | Pin (2026-11-27) | License | Role |
|---------|------------------|---------|------|
| `z3-solver` | `==5.4.1.0` | MIT | Plan proofs |
| `cvc5` | `==1.4.2` | Modified BSD | Optional SMT fallback |
| `networkx` | `==3.7` | BSD-3-Clause | Plan graph |
| `pydantic` | `==2.14.4` | MIT | Plan/policy schemas |
| `mcp` | `==2.3.0` | MIT | Official MCP SDK |
| `fastmcp` | `==4.2.6` | Apache-2.0 | Proxy + middleware |
| `moto` | `==5.2.6` | Apache-2.0 | AWS mocks in benchmarks |
| `policyuniverse` | `==1.5.1.20231109` | Netflix OSS | IAM ARN parsing |
| `parliament` | `==1.6.4` | BSD-3 | IAM lint |
| `openai` | `==3.60.0` | Apache-2.0 | Planner API |
| `agentdojo` | `==0.1.35` | MIT (repo) | Evaluation harness |

Dev tooling (recommended in research notes): **pytest**, **ruff**, committed **`uv.lock`**, optional **pyright**; CI pattern from [uv GitHub Actions guide](https://docs.astral.sh/uv/guides/integration/github/). Static plan-graph viz: **cytoscape.js** (MIT) over JSON export.

**Naming note:** PyPI package **`lemma`** is taken ([PyPI lemma](https://pypi.org/project/lemma/)); high collision with [lemmaoracle/lemma](https://github.com/lemmaoracle/lemma) and Lean’s `lemma` keyword—the shipped product name is **Temma**.

Sources: pins from Loom tooling notes **2026-11-27** ([z3-solver PyPI](https://pypi.org/project/z3-solver/), [mcp PyPI](https://pypi.org/project/mcp/), [fastmcp PyPI](https://pypi.org/pypi/fastmcp/json)). Planner cost anchor: **gpt-4o-mini** **$0.15 / $0.60** per 1M input/output tokens ([OpenAI API pricing](https://platform.openai.com/docs/pricing), accessed 2026-11-27). Budget sketch from notes: **1,000** tasks × **30k** input + **1k** output tokens: **gpt-5-mini** **$9.50** uncached vs **gpt-4o** **$85.00** uncached (Standard tier table in same doc).

## 8. NOVELTY

**What exists:** [CaMeL](https://arxiv.org/html/2503.18813v2) enforces **per-call** capability policies at run time; it does not SMT-prove the full trace before execution (formal verification of the interpreter is **future work**, Section 10). [CaMeLoT (arXiv 2609.18674)](https://arxiv.org/abs/2609.18674) already checks a **whole CaMeL plan** before any tool runs with **nuXmv/CTL** and repairs it from counterexamples, but per its own limitations section its model **includes only taint information**, **values and reader capabilities are not modelled**, conditions are **abstracted to nondeterministic choice**, **confidentiality is left to runtime**, and it reports **no attack success rate**. [Soteria (arXiv 2611.17880)](https://arxiv.org/abs/2611.17880) verifies plans with **Dafny** before execution and repairs them, for **domain-policy conformance**, not information flow. **Guardians** does **Z3 + taint** before execution; its core rejects, and an optional LLM adapter feeds violations back for up to 3 retries ([metareflection/guardians](https://github.com/metareflection/guardians)), without value-level endorsement or witness redaction.

**What Temma adds:** (1) **Value-level SMT** over the **whole plan**, with **guards encoded**, so untrusted values can be **endorsed by constraint** (allowlists, bounds, glob/ARN patterns) in **one query across steps**. (2) **Static confidentiality**, including **implicit flows through guards**. (3) Counterexamples carry **Z3 witness values** with **attacker-controlled values redacted**, closing the **error-channel injection** reported in [arXiv 2511.15203](https://arxiv.org/html/2511.15203v1). (4) A **certificate pinning** plan: **policy and tool-definition hashes**, checked by the **gateway on every call**, with **concrete re-checks** of every constraint.

**The claim Temma can defend:** it does **not** claim to be first at pre-execution plan checking or counterexample replanning. It claims **value-level integrity and confidentiality proofs for whole tool plans**, enforced at the **tool boundary**, and measures the **utility that value-level reasoning recovers over boolean taint at equal attack success**. **Never claim “first.”**

**Conflicts carried from sources:** Gemini 2.5 Pro native attack count prose vs Table 4; AgentDojo **629 vs 949** pair counts across blog vs v1.2; MELON static vs adaptive ASR; LlamaFirewall static replay vs live AgentDojo Table 5 methodology.