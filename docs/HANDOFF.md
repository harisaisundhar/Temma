# Handoff — 2026-11-27

Public repo: https://github.com/harisaisundhar/Temma
Branch: `main`
Release commit: `8fe8959` (Harisai `<harisaisundhar@gmail.com>`)
License: MIT. Version `0.1.0`, Alpha.

## Install

```bash
uv tool install git+https://github.com/harisaisundhar/Temma.git
temma demo
```

`temma` is the command. The demo needs no API key. It writes `results/traces/demo-attack.html`, `demo-benign.html`, and `demo-rug-pull.html` in the current directory. Starter policies are in `src/temma/packs/`; clone the repo before `temma init`.

## What shipped

Guard mode checks one call at a time (`temma proxy`, hooks). Proof mode proves a whole plan with Z3, then the gateway re-checks each call. The local paper is `paper/temma-paper.pdf`. Allowed claims are in `paper/CLAIMS.md`. It is a mechanism note, not an AgentDojo result.

## Check

```bash
uv run ruff check . && uv run pyright src/temma && uv run pytest -q
```

Last local run: 71 passed, 90.87% coverage. The provenance test records the current git branch. It must not be pinned to `paper/temma-short-paper`.

## Left as limits

The policy can be wrong. Guard mode misses a reworded value. Call tickets are not sent by `temma agent`. The Dockerfile has not been built. No PyPI release.
