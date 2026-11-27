"""Client config install. `init` changes one server entry and leaves the rest of the file alone.

Every file it touches gets a `.temma-bak` copy of the original bytes, or a `.temma-new`
marker if the file did not exist, so `uninstall` can put things back exactly.
Hooks go where each client reads them: `.claude/settings.json` next to Claude Code's
`.mcp.json`, and `hooks.json` next to Cursor's `.cursor/mcp.json`.
"""

from __future__ import annotations

import difflib
import json
from pathlib import Path

CLIENTS = ("claude-code", "cursor", "claude-desktop", "vscode")


def hook_sessions_dir() -> Path:
    """One sqlite file per client conversation lives here, so separate hook calls share state."""
    return Path.home() / ".local" / "share" / "temma" / "hooks"


def _key(client: str) -> str:
    if client not in CLIENTS:
        raise SystemExit(f"unknown client {client}")
    return "servers" if client == "vscode" else "mcpServers"


def proxy_entry(policy: str, mode: str, upstream: dict) -> dict:
    """A server entry that runs `temma proxy` in front of `upstream` (a command or a url)."""
    args = ["proxy", "--policy", policy, "--mode", mode]
    if upstream.get("url"):
        args += ["--url", str(upstream["url"])]
    else:
        args += ["--", str(upstream["command"]), *[str(a) for a in upstream.get("args", [])]]
    entry: dict = {"command": "temma", "args": args}
    if upstream.get("env"):
        entry["env"] = upstream["env"]
    return entry


def snippet(client: str, policy: str, command: list[str], mode: str = "audit") -> dict:
    """What `temma wrap` prints: one server entry under the client's key."""
    upstream = {"command": command[0], "args": command[1:]} if command else {"command": "<server command>"}
    return {_key(client): {"temma": proxy_entry(policy, mode, upstream)}}


def _hook_command(client: str, policy: str, mode: str) -> str:
    which = "claude" if client == "claude-code" else "cursor"
    return f"temma hook {which} --policy {policy} --mode {mode} --session {hook_sessions_dir()}"


def _hooks_file(client: str, mcp_path: Path) -> Path | None:
    if client == "claude-code":
        return mcp_path.parent / ".claude" / "settings.json"
    if client == "cursor":
        return mcp_path.parent / "hooks.json"
    return None


def _merge_hooks(client: str, current: dict, command: str) -> dict:
    data = dict(current)
    hooks = dict(data.get("hooks") or {})
    if client == "claude-code":
        groups = {
            "PreToolUse": {"matcher": "mcp__.*", "hooks": [{"type": "command", "command": command}]},
            "PostToolUse": {"matcher": "mcp__.*", "hooks": [{"type": "command", "command": command}]},
            "UserPromptSubmit": {"hooks": [{"type": "command", "command": command}]},
        }
    else:
        data.setdefault("version", 1)
        groups = {
            "beforeSubmitPrompt": {"command": command},
            "beforeMCPExecution": {"command": command},
            "afterMCPExecution": {"command": command},
        }
    for event, group in groups.items():
        existing = list(hooks.get(event) or [])
        if json.dumps(group) not in {json.dumps(g) for g in existing}:
            existing.append(group)
        hooks[event] = existing
    data["hooks"] = hooks
    return data


def _read(path: Path) -> dict:
    return json.loads(path.read_text()) if path.exists() and path.read_text().strip() else {}


def plan(
    client: str,
    mcp_path: str | Path,
    policy: str,
    *,
    server: str | None = None,
    command: list[str] | None = None,
    mode: str = "audit",
    hooks: bool = False,
) -> dict[Path, str]:
    """New contents for each file `init` would write."""
    path = Path(mcp_path)
    policy = str(Path(policy).resolve())
    config = _read(path)
    servers = dict(config.get(_key(client)) or {})
    if server:
        if server not in servers:
            raise SystemExit(f"{server} is not in {path}; servers there: {', '.join(servers) or 'none'}")
        servers[server] = proxy_entry(policy, mode, servers[server])
    elif command:
        servers["temma"] = proxy_entry(policy, mode, {"command": command[0], "args": command[1:]})
    else:
        raise SystemExit("temma init needs --server NAME or a command after --")
    out = {path: json.dumps({**config, _key(client): servers}, indent=2) + "\n"}
    hook_path = _hooks_file(client, path)
    if hooks and hook_path is not None:
        merged = _merge_hooks(client, _read(hook_path), _hook_command(client, policy, mode))
        out[hook_path] = json.dumps(merged, indent=2) + "\n"
    return out


def diff(client: str, mcp_path: str | Path, policy: str, **kwargs) -> str:
    chunks = []
    for path, new in plan(client, mcp_path, policy, **kwargs).items():
        old = path.read_text() if path.exists() else ""
        chunks += difflib.unified_diff(old.splitlines(True), new.splitlines(True), fromfile=str(path), tofile=str(path))
    return "".join(chunks)


def apply(client: str, mcp_path: str | Path, policy: str, **kwargs) -> list[Path]:
    written = []
    for path, new in plan(client, mcp_path, policy, **kwargs).items():
        path.parent.mkdir(parents=True, exist_ok=True)
        backup, marker = path.with_name(path.name + ".temma-bak"), path.with_name(path.name + ".temma-new")
        if not backup.exists() and not marker.exists():
            if path.exists():
                backup.write_bytes(path.read_bytes())
            else:
                marker.touch()
        path.write_text(new)
        written.append(path)
    return written


def uninstall(client: str, mcp_path: str | Path) -> None:
    path = Path(mcp_path)
    for target in (path, _hooks_file(client, path)):
        if target is None:
            continue
        backup, marker = target.with_name(target.name + ".temma-bak"), target.with_name(target.name + ".temma-new")
        if backup.exists():
            target.write_bytes(backup.read_bytes())
            backup.unlink()
        elif marker.exists():
            target.unlink(missing_ok=True)
            marker.unlink()


def hook_session_path(root: str | Path, event: dict) -> Path:
    sid = str(event.get("session_id") or event.get("conversation_id") or "default")
    safe = "".join(ch for ch in sid if ch.isalnum() or ch in "-_")[:80] or "default"
    return Path(root) / f"{safe}.sqlite"
