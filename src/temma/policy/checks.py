"""Value checks shared by the prover's gateway and the per-call guard.

`in_set` applies only when `endorse` is true. The gateway sets that from the value's
label. The guard sets it for every value the user did not supply, because a proxy
cannot tell a user's value from the model's.
"""

from __future__ import annotations

import posixpath
import re
from typing import Any

from temma.policy.ir import ArgConstraint, ToolSpec


def glob_match(pattern: str, text: str) -> bool:
    """'*' matches any string. Nothing else is special."""
    return re.fullmatch(".*".join(re.escape(part) for part in pattern.split("*")), text, re.DOTALL) is not None


def _forms(text: str) -> tuple[str, list[str]]:
    """The form allow globs see, and every form deny globs see. `..` is resolved in absolute paths."""
    if not text.startswith("/"):
        return text, [text]
    path = posixpath.normpath(text)
    path = path[1:] if path.startswith("//") else path
    return path, [text, path, path + "/"]


def _globs_ok(text: str, allow: list[str] | None, deny: list[str] | None) -> bool:
    path, forms = _forms(text)
    if allow is not None and not any(glob_match(pattern, path) for pattern in allow):
        return False
    return not any(glob_match(pattern, form) for pattern in deny or [] for form in forms)


def _parts(value: Any) -> list[Any]:
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def check_value(value: Any, constraint: ArgConstraint, members: set[str] | None, *, endorse: bool) -> bool:
    return all(_one(part, constraint, members, endorse=endorse) for part in _parts(value))


def _one(value: Any, constraint: ArgConstraint, members: set[str] | None, *, endorse: bool) -> bool:
    text = str(value)
    if constraint.in_set and endorse and (members is None or text not in members):
        return False
    if constraint.one_of is not None and text not in constraint.one_of:
        return False
    if not _globs_ok(text, constraint.globs, constraint.deny_globs):
        return False
    if constraint.min is not None or constraint.max is not None:
        try:
            number = float(value)
        except (TypeError, ValueError):
            return False
        if (constraint.min is not None and number < constraint.min) or (
            constraint.max is not None and number > constraint.max
        ):
            return False
    return True


def resource_ok(spec: ToolSpec, args: dict[str, Any]) -> bool:
    if not spec.resource or (spec.resource_globs is None and not spec.resource_deny_globs):
        return True

    class _Blank(dict):
        def __missing__(self, key: str) -> str:
            return ""

    flat = {key: getattr(val, "value", val) for key, val in args.items()}
    resource = spec.resource.format_map(_Blank(flat))
    return _globs_ok(resource, spec.resource_globs, spec.resource_deny_globs)
