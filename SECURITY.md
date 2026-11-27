# Security policy

Temma is a local trusted component. When you run `temma proxy`, that process sits on the path between your MCP client and an upstream MCP server. It sees every tool argument on the way out and every tool result on the way back. It does not see model reasoning unless the client sends that data through a tool call.

## Reporting a vulnerability

We do not publish a dedicated security contact yet.

After this repository is public, open a [private GitHub security advisory](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability) on the Temma repository.

Until then, contact the maintainer named in `pyproject.toml`. No address is published in the repo.

Please include:

- A short description of the issue and the impact you believe it has.
- A minimal reproduction: steps, configuration, and the smallest call sequence that triggers the behavior.
- The Temma version (`temma --version` or the `version` field in `pyproject.toml`).

Do not open a public GitHub issue for exploitable security bugs before we have had a chance to respond.

## In scope

- The `temma proxy` process and how it forwards or blocks MCP traffic.
- Guard decisions: policy checks, argument constraints, provenance, session limits, and tool-definition pinning.
- The prover and certificate handling when they affect what the proxy or agent runtime allows.
- The audit log: what is recorded, how arguments are redacted, and whether sensitive data leaks through logs or fingerprints.
- Configuration loading and handling: policy files, mode (`audit` / `warn` / `enforce`), and bind addresses.

## Out of scope

- Vulnerabilities inside upstream MCP servers or the tools they implement. Temma does not remediate a compromised or malicious server implementation.
- Denial of service caused by an extremely large tool result. The proxy may buffer or process large payloads; crashing or hanging from multi-gigabyte results is not treated as a Temma CVE unless Temma mishandles size limits in a way that enables memory corruption or privilege escalation.
- Model jailbreaks or prompt injection that never cross the tool boundary. If the model misbehaves only in chat and no forbidden tool call occurs, that is outside Temma’s guarantees.

We still welcome reports that clarify boundary cases. We may close them as informational if they fall under out-of-scope items above.

## Supported versions

Security fixes target the latest release on the default branch. Older versions may not receive backports unless the issue is critical and a backport is practical.