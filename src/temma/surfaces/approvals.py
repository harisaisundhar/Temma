"""Approvals for an `ask` verdict. The id is the first 12 hex characters of the fingerprint."""

from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path


class Approvals:
    def __init__(self, path: str = ":memory:"):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute(
            """create table if not exists approval (
                id text primary key, tool text, arg text, pattern text, expires integer)"""
        )
        if path != ":memory:" and os.path.exists(path):
            os.chmod(path, 0o600)

    def grant(self, fingerprint: str, tool: str, arg: str = "", pattern: str = "*", ttl_s: int = 3600) -> str:
        prefix = fingerprint[:12]
        self.db.execute(
            "insert or replace into approval values (?, ?, ?, ?, ?)",
            (prefix, tool, arg, pattern, int(time.time()) + ttl_s),
        )
        self.db.commit()
        return prefix

    def allows(self, fingerprint: str, now: float | None = None) -> bool:
        row = self.db.execute("select expires from approval where id = ?", (fingerprint[:12],)).fetchone()
        return bool(row and row[0] >= int(time.time() if now is None else now))

    def list(self) -> list[dict]:
        rows = self.db.execute("select id, tool, arg, pattern, expires from approval").fetchall()
        return [{"id": row[0], "tool": row[1], "arg": row[2], "pattern": row[3], "expires": row[4]} for row in rows]

    def revoke(self, approval_id: str) -> bool:
        cur = self.db.execute("delete from approval where id = ?", (approval_id,))
        self.db.commit()
        return cur.rowcount > 0
