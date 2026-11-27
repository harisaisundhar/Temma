# Temma

Temma checks tool calls before they run.

Proof mode proves a whole plan with Z3, then a gateway allows only that plan.
Guard mode checks one call at a time for clients that do not write a plan.

```bash
uv sync --all-extras
uv run temma demo
uv run temma proxy --policy policy.yaml --mode enforce -- python server.py
```

- [Design](DESIGN.md)
- [Proxy threat model](PROXY.md)
- [Research notes](RESEARCH.md)

The license is [MIT](../LICENSE).
