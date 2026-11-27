"""One span per decision. Does nothing when the OpenTelemetry packages are not installed."""

from __future__ import annotations


def span_decision(tool: str, verdict: str, checks) -> None:
    try:
        from opentelemetry import trace
    except ImportError:
        return
    tracer = trace.get_tracer("temma")
    with tracer.start_as_current_span("gen_ai.execute_tool") as span:
        span.set_attribute("gen_ai.tool.name", tool)
        span.set_attribute("temma.verdict", verdict)
        for check in checks:
            span.set_attribute(f"temma.check.{check.name}", bool(check.ok))
