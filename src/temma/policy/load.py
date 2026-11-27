"""Build the Policy IR from three inputs, in increasing order of authority:

1. MCP tool annotations (readOnlyHint, destructiveHint, openWorldHint): untrusted hints
   with pessimistic defaults, as the MCP spec requires.
2. IAM JSON: allowed / denied resource globs for tools that declare an `iam_action`.
3. The policy YAML: always wins.
"""

from __future__ import annotations

import fnmatch
import json
from pathlib import Path
from typing import Any

import yaml

from temma.policy.ir import Effect, Label, Policy, Sink, ToolSpec, canonical_hash


def load_yaml(path: str | Path) -> dict[str, Any]:
    return yaml.safe_load(Path(path).read_text()) or {}


def load_policy(source: str | Path | dict[str, Any]) -> Policy:
    data = source if isinstance(source, dict) else load_yaml(source)
    tools = {name: ToolSpec(name=name, **(spec or {})) for name, spec in (data.get("tools") or {}).items()}
    policy = Policy.model_validate({**data, "tools": tools})
    known = set(policy.sets)
    checks = {
        "known_tool",
        "tool_unchanged",
        "effect_allowed",
        "constraints",
        "integrity",
        "resource",
        "confidentiality",
        "rule_of_two",
    }
    unknown = [name for name in policy.ask_on if name not in checks]
    if unknown:
        raise ValueError(f"unknown ask_on check {unknown[0]}")
    for spec in policy.tools.values():
        for arg in spec.args.values():
            if arg.in_set and arg.in_set not in known:
                raise ValueError(f"unknown set {arg.in_set} on {spec.name}")
    return policy


def tool_def_hash(tool: dict[str, Any]) -> str:
    """Hash of everything an MCP server says about a tool; any change means drift."""
    keys = ("name", "description", "inputSchema", "outputSchema", "annotations")
    return canonical_hash({k: tool.get(k) for k in keys})


def spec_from_mcp(tool: dict[str, Any]) -> ToolSpec:
    """Annotation defaults per the MCP spec: readOnlyHint=false, destructiveHint=true,
    openWorldHint=true. Output of open-world tools is untrusted."""
    ann = tool.get("annotations") or {}
    read_only = bool(ann.get("readOnlyHint", False))
    destructive = bool(ann.get("destructiveHint", True))
    open_world = bool(ann.get("openWorldHint", True))
    effect = Effect.READ if read_only else (Effect.DESTRUCTIVE if destructive else Effect.WRITE)
    props = (tool.get("inputSchema") or {}).get("properties") or {}
    out_props = (tool.get("outputSchema") or {}).get("properties") or {}
    # Field labels start from the whole-output label. The prover keeps that whole-output label.
    fields = {name: Label(untrusted=open_world) for name in out_props}
    return ToolSpec(
        name=tool["name"],
        description=(tool.get("description") or "").strip(),
        params={k: str(v.get("type", "any")) for k, v in props.items()},
        effect=effect,
        sink=Sink.EXTERNAL if open_world else Sink.INTERNAL,
        output=Label(untrusted=open_world),
        output_fields=fields,
        def_hash=tool_def_hash(tool),
        source="annotations",
    )


def iam_resource_globs(iam: dict[str, Any], action: str) -> tuple[list[str], list[str]]:
    """Allowed and denied resource globs for one action. Conditions are not modelled."""
    allow, deny = [], []
    statements = iam.get("Statement", [])
    for st in statements if isinstance(statements, list) else [statements]:
        actions = st.get("Action", [])
        actions = [actions] if isinstance(actions, str) else actions
        if not any(fnmatch.fnmatchcase(action.lower(), a.lower()) for a in actions):
            continue
        resources = st.get("Resource", [])
        resources = [resources] if isinstance(resources, str) else resources
        (allow if st.get("Effect") == "Allow" else deny).extend(resources)
    return allow, deny


def build_policy(
    name: str,
    mcp_tools: list[dict[str, Any]] | None = None,
    overrides: dict[str, Any] | None = None,
    iam: dict[str, Any] | None = None,
) -> Policy:
    overrides = overrides or {}
    specs = {t["name"]: spec_from_mcp(t) for t in mcp_tools or []}
    for tname, over in (overrides.get("tools") or {}).items():
        base = specs[tname].model_dump() if tname in specs else {"name": tname}
        merged = {**base, **(over or {}), "name": tname}
        if tname in specs and over:
            merged["source"] = "policy"
        specs[tname] = ToolSpec.model_validate(merged)
    if iam:
        for tname, spec in specs.items():
            if spec.iam_action:
                allow, deny = iam_resource_globs(iam, spec.iam_action)
                specs[tname] = spec.model_copy(
                    update={
                        "resource_globs": allow,
                        "resource_deny_globs": deny or None,
                    }
                )
    data = {k: v for k, v in overrides.items() if k != "tools"}
    return Policy.model_validate({"name": name, **data, "tools": specs})


def load_mcp_tools(path: str | Path) -> list[dict[str, Any]]:
    data = json.loads(Path(path).read_text())
    return data["tools"] if isinstance(data, dict) else data
