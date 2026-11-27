"""Local audit viewer. Binds to 127.0.0.1 and requires a random token in the path."""

from __future__ import annotations

import json
import secrets
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse


def _page(audit: str, approvals: list[dict], token: str) -> str:
    rows = ""
    path = Path(audit)
    if path.exists():
        for line in path.read_text().splitlines()[-200:]:
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            # Audit text comes from tool calls the agent made, so it is attacker-controlled.
            tool = escape(str(row.get("tool", "")))
            verdict = escape(str(row.get("verdict", "")))
            reason = escape(str(row.get("reason", "")))
            prefix = escape(str(row.get("fingerprint", ""))[:12])
            rows += f"<tr><td>{tool}</td><td>{verdict}</td><td>{reason}</td><td><code>{prefix}</code></td></tr>"
    granted = "".join(f"<li>{escape(str(item['id']))} {escape(str(item['tool']))}</li>" for item in approvals)
    return f"""<!doctype html><meta charset="utf-8"><title>temma</title>
<style>
body {{ font: 14px sans-serif; margin: 2rem }}
td, th {{ border-bottom: 1px solid #ddd; padding: .3rem .6rem; text-align: left }}
</style>
<h1>temma</h1>
<h2>approvals</h2><ul>{granted or "<li>none</li>"}</ul>
<h2>decisions</h2>
<table><tr><th>tool</th><th>verdict</th><th>reason</th><th>id</th></tr>{rows}</table>
<form method="post" action="/{token}/approve">
<input name="id" placeholder="fingerprint prefix"><button>approve</button>
</form>
"""


def _logged_tool(audit: str, approval_id: str) -> str | None:
    """The tool of the logged decision whose fingerprint starts with this 12-character id."""
    if len(approval_id) != 12 or not Path(audit).exists():
        return None
    for line in Path(audit).read_text().splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if str(row.get("fingerprint", "")).startswith(approval_id):
            return str(row.get("tool", ""))
    return None


def serve(audit_path: str, approval_path: str, *, port: int = 0) -> ThreadingHTTPServer:
    from temma.surfaces.approvals import Approvals

    token = secrets.token_urlsafe(16)
    store = Approvals(approval_path)

    class Handler(BaseHTTPRequestHandler):
        def _ok(self, body: bytes, content_type: str = "text/html") -> None:
            self.send_response(200)
            self.send_header("content-type", content_type)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if not parsed.path.startswith(f"/{token}"):
                self.send_error(404)
                return
            self._ok(_page(audit_path, store.list(), token).encode())

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if not parsed.path.startswith(f"/{token}"):
                self.send_error(404)
                return
            size = int(self.headers.get("content-length") or 0)
            form = parse_qs(self.rfile.read(size).decode())
            approval_id = (form.get("id") or [""])[0].strip()
            tool = _logged_tool(audit_path, approval_id)
            if tool is None:
                self.send_error(400, "no logged decision has that id")
                return
            store.grant(approval_id, tool=tool)
            self._ok(f"approved {tool}\n".encode(), "text/plain")

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    httpd.token = token  # type: ignore[attr-defined]
    print(f"http://127.0.0.1:{httpd.server_port}/{token}", flush=True)
    return httpd
