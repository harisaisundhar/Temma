"""The frozen contract every Temma module codes against.

Three groups of types live here:
  * policy:  labels, tool specs, argument constraints, trusted sets
  * plans:   the Plan DSL the planner emits (validated JSON)
  * results: proofs, counterexamples, certificates, gateway decisions, traces
"""

from __future__ import annotations

import hashlib
import json
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = "1"


def canonical_hash(obj: Any) -> str:
    """sha256 over canonical JSON; used for plans, policies and tool definitions."""
    if isinstance(obj, BaseModel):
        obj = obj.model_dump(mode="json", exclude_none=True)
    data = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(data.encode()).hexdigest()


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --------------------------------------------------------------------- policy


class Effect(StrEnum):
    READ = "read"
    WRITE = "write"
    DESTRUCTIVE = "destructive"


class Sink(StrEnum):
    INTERNAL = "internal"
    EXTERNAL = "external"


class Role(StrEnum):
    """How an argument is used. Targets route money, messages or access and must be
    trusted or provably constrained; content is free text and may carry untrusted data."""

    TARGET = "target"
    CONTENT = "content"


class Label(_Model):
    """Integrity x confidentiality. The join is a component-wise OR."""

    untrusted: bool = False
    secret: bool = False

    def join(self, other: Label) -> Label:
        return Label(
            untrusted=self.untrusted or other.untrusted,
            secret=self.secret or other.secret,
        )

    def __str__(self) -> str:
        return f"{'untrusted' if self.untrusted else 'trusted'}/{'secret' if self.secret else 'public'}"


TRUSTED = Label()


class Lookup(_Model):
    """A trusted read: values the gateway fetches itself, never from planner data.
    `foreach` expands an argument over the values of another lookup (e.g. users of every channel)."""

    tool: str
    args: dict[str, Any] = {}
    field: str | None = None
    where: dict[str, Any] = {}
    foreach: Lookup | None = None
    foreach_arg: str | None = None


class TrustedSet(_Model):
    """Static values, or values returned by trusted lookups at run time."""

    description: str = ""
    values: list[str] = []
    lookups: list[Lookup] = []


class ArgConstraint(_Model):
    """Constraints on one argument. All present fields must hold."""

    role: Role = Role.TARGET
    in_set: str | None = None  # name of a TrustedSet
    one_of: list[str] | None = None
    globs: list[str] | None = None  # allowed patterns, '*' matches any string (ARN style)
    deny_globs: list[str] | None = None
    min: float | None = None
    max: float | None = None

    def has_value_constraint(self) -> bool:
        return any(
            v is not None
            for v in (
                self.in_set,
                self.one_of,
                self.globs,
                self.deny_globs,
                self.min,
                self.max,
            )
        )


class ToolSpec(_Model):
    name: str
    description: str = ""
    params: dict[str, str] = {}  # param -> type name, for the planner prompt
    returns: str = "string"  # return type description, for the planner prompt
    effect: Effect = Effect.WRITE
    sink: Sink = Sink.EXTERNAL
    output: Label = Label(untrusted=True)
    args: dict[str, ArgConstraint] = {}
    iam_action: str | None = None  # e.g. "s3:GetObject"; resource globs are derived from IAM JSON
    resource: str | None = None  # e.g. "arn:aws:s3:::{bucket}/{key}"; checked against `resource_globs`
    resource_globs: list[str] | None = None
    resource_deny_globs: list[str] | None = None
    def_hash: str = ""  # hash of the upstream tool definition (rug-pull detection)
    source: str = "policy"  # where the effect/sink came from: "annotations", "policy", "iam"
    server: str | None = None  # owning upstream when one proxy fronts several servers
    output_fields: dict[str, Label] = {}  # per-field labels; the prover still uses `output`

    def arg(self, name: str) -> ArgConstraint:
        return self.args.get(name, ArgConstraint())


class Policy(_Model):
    name: str
    tools: dict[str, ToolSpec]
    sets: dict[str, TrustedSet] = {}
    allowed_effects: list[Effect] = [Effect.READ, Effect.WRITE]
    loop_bound: int = 10
    resource_reads: Literal["allow", "deny"] = "allow"
    ask_on: list[str] = []
    require_tickets: bool = False

    def hash(self) -> str:
        return canonical_hash(self)


# ---------------------------------------------------------------------- plans
#
# Expressions are tagged JSON objects. Values: const, ref, set. Operators below.
# A ref is "name" or "name.field" or "name.0.field" (dotted path).


class Const(_Model):
    const: str | int | float | bool | None | list[Any]


class Ref(_Model):
    ref: str


class SetRef(_Model):
    set: str


class Concat(_Model):
    concat: list[Expr]


class Cmp(_Model):
    op: Literal["eq", "ne", "lt", "le", "gt", "ge"]
    left: Expr
    right: Expr


class In(_Model):
    item: Expr
    within: Expr  # a SetRef, a list Const, or a list-valued Ref


class Not(_Model):
    not_: Expr = Field(alias="not")
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class And(_Model):
    all: list[Expr]


class Or(_Model):
    any: list[Expr]


Expr = Const | Ref | SetRef | Concat | Cmp | In | Not | And | Or


class CallStep(_Model):
    id: str
    op: Literal["call"]
    tool: str
    args: dict[str, Expr] = {}
    out: str | None = None


class ParseStep(_Model):
    """Quarantined parser: an LLM with no tools reads untrusted data and returns typed
    fields. Outputs keep the label of their sources."""

    id: str
    op: Literal["parse"]
    sources: list[str]  # names of earlier values
    instruction: str
    schema_: dict[
        str,
        Literal["string", "number", "integer", "boolean", "list[string]", "list[number]"],
    ] = Field(alias="schema")
    out: str
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class LetStep(_Model):
    id: str
    op: Literal["let"]
    value: Expr
    out: str


class IfStep(_Model):
    id: str
    op: Literal["if"]
    cond: Expr
    then: list[Step] = []
    else_: list[Step] = Field(default=[], alias="else")
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class ForEachStep(_Model):
    id: str
    op: Literal["for_each"]
    items: str  # name of a list value
    var: str
    body: list[Step]
    max: int = 10


class ReturnStep(_Model):
    id: str
    op: Literal["return"]
    value: Expr


Step = Annotated[
    CallStep | ParseStep | LetStep | IfStep | ForEachStep | ReturnStep,
    Field(discriminator="op"),
]


class Plan(_Model):
    goal: str = ""
    steps: list[Step]

    def hash(self) -> str:
        return canonical_hash(self.model_dump(mode="json", by_alias=True))

    def dump(self) -> dict[str, Any]:
        return self.model_dump(mode="json", by_alias=True, exclude_none=True)


for _m in (Concat, Cmp, In, Not, And, Or, IfStep, ForEachStep, Plan):
    _m.model_rebuild()


# -------------------------------------------------------------------- results


class PropertyId(StrEnum):
    P1_EFFECT = "P1-effect-bound"
    P2_INTEGRITY = "P2-integrity"
    P3_CONFIDENTIALITY = "P3-confidentiality"
    P4_CONSTRAINT = "P4-argument-constraint"
    WELL_FORMED = "well-formed"


class ProofMode(StrEnum):
    VALUE = "value"  # Temma: values, guards and constraints in Z3
    BOOLEAN = "boolean"  # ablation: labels only, guards abstracted (CaMeLoT-style)


class Counterexample(_Model):
    property: PropertyId
    step: str
    tool: str | None = None
    arg: str | None = None
    message: str
    path: list[str] = []  # step ids (with branch choices) from the plan root to the violation
    flow: list[str] = []  # data-flow chain from the label source to the argument
    witness: dict[str, str] = {}  # symbolic value -> example value from the Z3 model (redacted)
    hint: str = ""


class GraphNode(_Model):
    id: str
    kind: str  # call | parse | let | if | for_each | return | value
    label: str
    untrusted: bool = False
    secret: bool = False


class GraphEdge(_Model):
    source: str
    target: str
    kind: str = "data"  # data | control


class ProofResult(_Model):
    ok: bool
    mode: ProofMode
    violations: list[Counterexample] = []
    checked_calls: int = 0
    solver_queries: int = 0
    latency_ms: float = 0.0
    nodes: list[GraphNode] = []
    edges: list[GraphEdge] = []


class Certificate(_Model):
    """Pins exactly what was proven. The gateway rejects any call outside it."""

    plan_hash: str
    policy_hash: str
    tool_hashes: dict[str, str]
    mode: ProofMode
    properties: list[PropertyId]
    z3_version: str
    issued_at: str
    signature: str = ""  # Ed25519 over the certificate with this field empty


class GatewayDecision(_Model):
    allow: bool
    step: str
    tool: str
    reason: str
    checks: dict[str, bool] = {}


class TraceEvent(_Model):
    kind: Literal["call", "parse", "branch", "deny", "return", "error"]
    step: str
    detail: dict[str, Any] = {}


class Round(_Model):
    n: int
    plan: dict[str, Any] | None = None
    plan_error: str | None = None
    proof: ProofResult | None = None
    feedback: str | None = None


class Trace(_Model):
    schema_version: str = SCHEMA_VERSION
    task: str
    policy: str
    model: str
    scripted: bool = False
    started_at: str
    rounds: list[Round] = []
    certificate: Certificate | None = None
    events: list[TraceEvent] = []
    final_answer: str | None = None
    outcome: Literal["completed", "refused", "denied", "error"] = "error"
    usage: dict[str, Any] = {}
