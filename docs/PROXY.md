# Guard mode: what `temma proxy` and the hooks promise

Straight answers on what the guard does, and what it doesn't. These are design decisions, not
bugs waiting for a fix.

## Where it sits

- **`temma proxy`** sits between one MCP client and an upstream server (stdio command, URL, or
  in-process). `--config servers.json` fronts several; tool names get the server prefix
  (`github_create_pull_request`).
- **Hooks** (`temma hook claude|cursor`) run inside Claude Code or Cursor on every MCP call, prompt
  and result. `temma init --hooks` installs them where each client looks.
- **`temma agent`** is proof mode, a different guarantee (see [DESIGN.md](DESIGN.md)).

## What it does

**Modes.** `audit` (default) logs and blocks nothing. `warn` logs violations and forwards anyway.
`enforce` blocks. Checks listed in the policy's `ask_on` turn a block into an `ask` you can approve
once with `temma approve <id>` or `temma ui`.

**Eight checks per call:**

1. `known_tool`: the tool is in the reviewed policy.
2. `tool_unchanged`: its definition hash matches the one pinned at first sight. Writes, destructive
   calls and external sinks re-list first; plain reads may use a definition up to 5 s old.
3. `effect_allowed`: the effect is allowed.
4. `constraints`: sets, bounds, globs. Absolute paths are normalised first (`..` can't escape a glob).
5. `integrity`: a target copied from earlier untrusted or secret output is rejected, unless a
   constraint endorses it or the user typed it in the prompt (hooks only; the proxy never sees
   prompts).
6. `resource`: IAM resource globs.
7. `confidentiality`: text from a secret result can't go to an external sink, and that includes reads
   like a URL fetch, whose arguments still leave the machine.
8. `rule_of_two`: a session holds at most two of {untrusted input, secret input, a way out}. Once it
   has read untrusted text and a secret, nothing more leaves through it, fetches included.

**Sessions.** A proxy session (pins, flags, seen values) lasts one run; pass `--session FILE` to keep
it across restarts. Hooks keep one session per conversation under `~/.local/share/temma/hooks`.

**Audit.** One JSON record per decision in `~/.local/share/temma/audit.jsonl`: one entry per check
(name, pass/fail, evidence), a fingerprint (SHA-256 of tool + redacted args), and a remediation
sentence for failures. Token-shaped values (`sk-`, `ghp_`, `github_pat_`, `AKIA`) and anything under
`token`, `secret`, `password` or `authorization` are stored as `[redacted]`.

**Network.** HTTP listeners bind to `127.0.0.1`. The UI also requires a random token in its URL, and
it only approves fingerprints that appear in the audit log.

## What it doesn't do

- **Read minds.** A value the model rewords isn't a verbatim copy, so provenance misses it.
  Constraints and the rule of two are the backstop.
- **Prove plans.** Guard mode says nothing about future calls beyond the session facts above.
- **Cover non-tool MCP.** Sampling, elicitation, tasks and OAuth token handling pass untouched.
- **Trust-check the server's answers.** Bugs inside a tool, or a tool that lies with an unchanged
  definition, are out of scope.
- **Catch every rug pull.** On stdio the re-list opens a second connection, so a change made only
  inside one live process can slip by. Hooks see no definitions at all; only the proxy pins them.
- **Protect you in `audit` mode.** Audit is a log, not a control.

## Which mode when

Want per-call enforcement and an audit trail in front of an existing client? Guard mode. Need a
guarantee about the whole plan before anything runs? Proof mode. Neither replaces reviewing your
policy and choosing servers you trust.
