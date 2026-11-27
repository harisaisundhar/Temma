# Contributing

```bash
uv sync --all-extras --dev
uv run ruff check .
uv run ruff format --check .
uv run pyright src/temma
uv run pytest -q
```

Those are the commands CI runs. The project is licensed under MIT.
