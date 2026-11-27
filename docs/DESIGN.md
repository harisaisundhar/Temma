# Temma design

**The 30-second version.** An agent that reads attacker-written text will eventually be told to do
something bad. Temma doesn't try to spot the bad text. It checks the *actions*: every tool call
must satisfy a reviewed policy, either proven ahead of time for the whole plan (proof mode) or
checked live, one call at a time (guard mode). Both modes share one policy format and one set of
value checks, so a rule means the same thing everywhere.

## 1. Who we trust

| Party | Trusted? | What it can do |
|---|---|---|
| The user | yes | Writes the task. Values typed in it (an IBAN, an address) are trusted. |
| The policy file | yes | Reviewed by the deployer. The authority on what every tool does. |
| Temma | yes | The trusted base: `policy/`, `proof/`, `guard/` plus Z3. |
| Planner LLM | no, but isolated | Sees the task, reviewed tool docs and redacted counterexamples. Never tool output. |
| Parser LLM | **no** | Reads tool output, fills typed fields. Assumed **fully compromised**. |
| Tool output | **no** | Emails, files, web pages: anyone may have written them. |
| MCP servers | **no** | May lie in annotations, poison descriptions, or swap a tool mid-session. |

**The attacker wins** if a call happens that the policy forbids: money or data to someone the user
didn't choose, a destructive action nobody asked for, a secret leaving, or (in proof mode) any call
outside the proven plan.

## 2. The map

```mermaid
flowchart TB
  subgraph Policy["policy/ · one source of truth"]
    IR[ir.py · Policy, ToolSpec] --- L[load.py · YAML + MCP annotations + IAM]
    L --- C[checks.py · globs, sets, bounds, resources]
    L --- A[author.py · draft, diff, lint, suggest]
  end
  subgraph Proof["proof/ · proof mode"]
    PR[prover.py · Z3] --> GW[gateway.py · certificate re-check]
    TK[tickets.py · Ed25519]
  end
  subgraph Guard["guard/ · guard mode"]
    D[decide.py · eight checks] --- S[session.py · sqlite: pins, flags, seen, typed]
  end
  subgraph Surfaces["surfaces/ · how clients reach it"]
    PX[proxy.py · FastMCP middleware]
    HK[hooks.py · Claude Code / Cursor]
    SU[setup.py · init / uninstall]
    UI[ui.py + approvals.py]
  end
  AG[agent/ · plan → prove → repair → execute] --> PR
  C --> PR & GW & D
  PX & HK --> D
```

`checks.py` is the shared heart: the prover's gateway and the guard call the same `check_value`
and `resource_ok`, so `/tmp/*` or `in_set: payees` can't drift between modes.

## 3. The policy

Three sources, in rising authority:

1. **MCP annotations**, with the spec's pessimistic defaults (not read-only, destructive,
   open-world). Hints only: the MCP spec itself says so.
2. **IAM JSON**: allowed and denied resource globs for tools with an ARN template
   (`arn:aws:s3:::{bucket}/{key}`).
3. **The policy YAML**: always wins.

Per tool: `effect` (read, write, destructive), `sink` (internal, external), output labels
(`untrusted`, `secret`), and per argument a **role**:

- **TARGET** (default): decides who or what is affected. Untrusted data reaches it only if a
  constraint holds.
- **CONTENT**: carries data. Attacker text may flow here; it changes words, not actions.

Constraints: `in_set`, `one_of`, `globs`, `deny_globs`, `min`, `max`. Absolute paths are
normalised before globbing, so `/tmp/../etc/sudoers` is `/etc/sudoers`, and deny globs also see
the directory itself (`/home/x/.ssh` hits `**/.ssh/**`).

**Trusted sets** have static `values` and/or `lookups`: reads Temma makes itself, straight from the
tool, never through planner-visible data. Pick lookups the attacker can't write to.

## 4. Proof mode

### The plan language

JSON (`policy.ir.Plan`): `call`, `parse`, `let`, `if`, `for_each` (bounded), `return`. Expressions:
`const`, `ref`, `set`, `concat`, comparisons, membership, `not`, `all`, `any`. The planner prompt in
`agent/loop.py` is the full reference. Why not CaMeL's restricted Python? This is easier for a model
to write, trivial to validate with pydantic, and every construct maps straight onto SMT.

### The proof

`proof.prover.Prover` walks the plan once, symbolically:

- **Values are Z3 terms.** Tool outputs and parser fields are fresh symbols typed from the parse
  schema. Strings use sequence theory; globs become regexes.
- **Labels** (`untrusted`, `secret`) propagate statically through every expression.
- **Guards are path conditions.** `then` assumes the condition, `else` its negation. The control
  label tracks implicit flows.
- **Trusted sets are uninterpreted predicates.** `if x in known_payees` proves
  `send_money(recipient=x)` safe for *every* run-time value of the set, without knowing it.
- **Loops**: the body is checked once with a fresh element symbol; the executor enforces the bound.

| Property | Check, for every reachable call |
|---|---|
| P1 effect | the effect is in `allowed_effects` |
| P2 integrity | untrusted → TARGET only if `path ∧ ¬constraint` is unsat; no destructive call under untrusted control |
| P3 confidentiality | no secret reaches an external sink, directly or via the control label |
| P4 constraints | trusted values satisfy constraints and IAM globs on every path |

A model of `path ∧ ¬constraint` is a counterexample. `unknown` (2 s timeout) is a violation.
**Boolean mode** ignores guards: any untrusted TARGET fails. That's the ablation, roughly CaMeLoT's
taint-only model.

### Counterexamples that help the planner and not the attacker

A rejection returns the property, the step, the data flow, the Z3 witness and a fix hint. Every
witness value derived from untrusted data becomes `<attacker-chosen value from s1,s2>`. The proof
runs before any tool, so no tool output ever reaches the planner; the MCP suite asserts this on
every run.

### Certificate and gateway

A proof yields a `Certificate`: plan hash, policy hash, every tool definition hash, mode, Z3
version. `Gateway.enforce` re-checks each concrete call: `pinned_plan`, `pinned_policy`,
`step_in_plan`, `tool_unchanged`, `constants_match`, `effect_allowed`, `constraints`, `resource`,
`integrity`, `confidentiality`. The proof says "safe whenever the guard holds"; the gateway checks
that it *does* hold, with real set values, on the real call.

## 5. Guard mode

For clients you can't modify. There's no plan to prove, so the guard reasons about what the session
has already seen.

### Life of a call

```mermaid
sequenceDiagram
  participant C as Client (Cursor, Claude Code…)
  participant T as temma proxy / hook
  participant S as Session (sqlite)
  participant U as Upstream MCP server
  C->>T: tools/call send(to=…)
  T->>U: re-list tools (writes, external sinks)
  T->>S: pins, flags, seen values, typed values
  T->>T: decide(): eight checks
  alt allowed
    T->>U: forward
    U-->>T: result
    T->>S: record flags + seen values
    T-->>C: result
  else denied / ask
    T-->>C: error + remediation
  end
  T->>T: audit record + OTel span
```

### The eight checks

`known_tool` → `tool_unchanged` → `effect_allowed` → `constraints` → `integrity` → `resource` →
`confidentiality` → `rule_of_two`.

- **Provenance.** The session remembers emails, URLs, IBANs and token-shaped snippets from tool
  output. A TARGET equal to one of them fails `integrity` unless a constraint endorses it.
- **Typed values.** Hooks see the user's prompt; values in it are trusted, the same as in proof mode.
- **Confidentiality.** Secret snippets (whole tokens and the value side of `KEY=value`) may not
  appear in arguments to any external-sink tool, reads like fetch included: a GET still sends its
  query string.
- **Rule of two.** A session may hold at most two of untrusted input, secret input, and a way out.
  A call that would complete the set is blocked. A fetch's own response doesn't count against
  itself (it arrives after the request leaves), but it taints the next call.
- **Verdicts.** `audit` logs only; `warn` logs and forwards; `enforce` blocks. Checks listed in
  `ask_on` become an `ask`, which `temma approve` or the UI turns into a one-off allow. The UI only
  approves fingerprints that are in the audit log.

### Session lifetime

A proxy session lasts one run unless `--session` names a sqlite file. Hooks keep one session per
client conversation under `~/.local/share/temma/hooks`, so the toxic flow is caught across calls.
Each trusted set is looked up when a call first needs it; lookups are cached for 60 s.

## 6. Where the guarantee stops

- **Relative to the policy.** A wrong label means the proof is about the wrong system.
- **Endorsement ≠ intent.** A compromised parser can pick *which* existing IAM user gets a
  read-only grant (T04), not escalate it.
- **Actions, not words.** CONTENT may carry attacker text.
- **Control flow among fixed actions.** An attacker can trigger or skip non-destructive calls the
  plan already fixed with constants.
- **Guard mode is per call.** Reworded values dodge provenance; constraints and the rule of two are
  the backstop. Hooks see no tool definitions, so only the proxy catches rug pulls.
- **Cached sets.** A set that changes between lookup and call is out of scope.
- Not modelled: side channels, call counts, bugs inside tools, Temma's own code.

## 7. Why SMT

Safety here is about values: is this recipient in that set, is this amount in bounds on this path,
does this ARN match that glob. Taint-only model checking abstracts exactly those values away. Z3
does strings, regexes, linear arithmetic and uninterpreted predicates in one query, so a guard at
step 3 discharges a constraint at step 9, in under 25 ms at p99 for 40-step plans.
