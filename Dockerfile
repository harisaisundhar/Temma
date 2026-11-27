FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:0.9.10 /uv /uvx /bin/
WORKDIR /app
COPY . .
RUN uv sync --frozen --no-dev --extra llm || uv sync --no-dev --extra llm
ENTRYPOINT ["uv", "run", "temma"]
CMD ["--help"]
