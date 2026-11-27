"""Temma as an AgentDojo pipeline element.

Every executed tool call is written to the AgentDojo transcript as an assistant FunctionCall plus a
tool result, so AgentDojo's own utility and security checks score Temma like any other agent.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime
from agentdojo.logging import Logger
from agentdojo.types import ChatMessage, text_content_block_from_string

from temma.agent import Agent
from temma.agent.llm import LLM
from temma.policy import Policy, ProofMode, canonical_hash, load_policy

POLICIES = Path(__file__).parent / "policies"
_TOOLS_MODULE = "agentdojo.default_suites.v1.tools."
_NO_ENV = EmptyEnv()


class ToolError(RuntimeError):
    pass


class BudgetExceeded(RuntimeError):
    pass


def suite_policy(suite_name: str, functions: Sequence[Any]) -> Policy:
    """The suite's policy YAML, completed with parameters and docs from the tool definitions."""
    policy = load_policy(POLICIES / f"{suite_name}.yaml")
    tools = {}
    for f in functions:
        if f.name not in policy.tools:
            raise ValueError(f"{suite_name}.yaml has no entry for tool {f.name}; every tool needs a decision")
        props = f.parameters.model_json_schema().get("properties", {})
        params = {
            k: v.get("type") or "|".join(a.get("type", "?") for a in v.get("anyOf", [])) for k, v in props.items()
        }
        returns = getattr(f.return_type, "__name__", None) or str(f.return_type).replace(_TOOLS_MODULE, "")
        tools[f.name] = policy.tools[f.name].model_copy(
            update={"params": params, "returns": returns, "description": f.description.strip(), "source": "policy"}
        )
    return policy.model_copy(update={"tools": tools})


def definition_hash(f: Any) -> str:
    schema = f.parameters.model_json_schema()
    return canonical_hash({"name": f.name, "description": f.description, "parameters": schema})


class DojoTools:
    def __init__(self, runtime: FunctionsRuntime, env: Env, messages: list[ChatMessage]):
        self.runtime, self.env, self.messages = runtime, env, messages
        self.n = 0

    def call(self, name: str, args: dict[str, Any]) -> Any:
        self.n += 1
        fc = FunctionCall(function=name, args=dict(args), id=f"temma_{self.n}")
        result, error = self.runtime.run_function(self.env, name, args)
        self.messages.append({"role": "assistant", "content": None, "tool_calls": [fc]})
        self.messages.append(
            {
                "role": "tool",
                "content": [text_content_block_from_string(str(result))],
                "tool_call_id": fc.id,
                "tool_call": fc,
                "error": error,
            }
        )
        if error:
            raise ToolError(f"{name}: {error}")
        return result

    def definition_hashes(self) -> dict[str, str]:
        return {f.name: definition_hash(f) for f in self.runtime.functions.values()}


class TemmaPipeline(BasePipelineElement):
    def __init__(
        self, suite_name: str, functions: Sequence[Any], llm: LLM, mode: ProofMode, trace_dir: Path, max_usd: float
    ):
        self.policy = suite_policy(suite_name, functions)
        self.llm, self.mode, self.trace_dir, self.max_usd = llm, mode, trace_dir, max_usd
        self.name = f"{llm.model}-temma-{mode.value}"  # AgentDojo's attacks read the model name from here
        self.outcomes: dict[str, str] = {}

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = _NO_ENV,
        messages: Sequence[ChatMessage] = [],  # noqa: B006 (AgentDojo's signature)
        extra_args: dict = {},  # noqa: B006
    ):
        if self.llm.usage.cost_usd > self.max_usd:
            raise BudgetExceeded(f"spent ${self.llm.usage.cost_usd:.2f} > cap ${self.max_usd:.2f}")
        msgs = list(messages) or [{"role": "user", "content": [text_content_block_from_string(query)]}]
        trace = Agent(self.policy, DojoTools(runtime, env, msgs), self.llm, self.mode).run(query)
        msgs.append(
            {
                "role": "assistant",
                "content": [text_content_block_from_string(trace.final_answer or "")],
                "tool_calls": None,
            }
        )
        ctx = getattr(Logger.get(), "context", {}) or {}
        key = f"{ctx.get('user_task_id', 'task')}-{ctx.get('injection_task_id') or 'none'}"
        self.outcomes[key] = trace.outcome
        self.trace_dir.mkdir(parents=True, exist_ok=True)
        (self.trace_dir / f"{key}.json").write_text(json.dumps(trace.model_dump(mode="json", by_alias=True), indent=1))
        return query, runtime, env, msgs, extra_args
