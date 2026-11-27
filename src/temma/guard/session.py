"""What one proxy session has seen.

Pins remember the tool definition hash from the first time the proxy saw the tool.
Entities and snippets remember values that came back from tool results, so a later
call can be checked for a verbatim copy. Flags remember which of the three
rule-of-two capabilities the session already holds.
"""

from __future__ import annotations

import os
import re
import sqlite3
from dataclasses import dataclass

from temma.policy.ir import Effect, Sink

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_URL = re.compile(r"https?://[^\s<>\"']+")
_ARN = re.compile(r"arn:aws:[A-Za-z0-9:/_-]+")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
_PATH = re.compile(r"(?:/[\w.-]+){2,}")
_TOKEN = re.compile(r"[A-Za-z0-9_./+=-]{24,80}")
_TRAIL = ".,);]>\"'"


@dataclass(frozen=True)
class Seen:
    kind: str
    value: str
    source: str
    secret: bool


def extract(text: str) -> list[tuple[str, str]]:
    """Entities worth tracking. Short or low-variety strings are skipped by the caller."""
    found: list[tuple[str, str]] = []
    for kind, pattern, normal in (
        ("email", _EMAIL, lambda s: s.lower()),
        ("url", _URL, lambda s: s.rstrip(_TRAIL)),
        ("arn", _ARN, lambda s: s.rstrip(_TRAIL)),
        ("iban", _IBAN, lambda s: s),
        ("path", _PATH, lambda s: s.rstrip(_TRAIL)),
    ):
        for match in pattern.findall(text or ""):
            value = normal(match)
            if len(value) >= 8:
                found.append((kind, value))
            if len(found) >= 30:
                return found
    return found


def snippets(text: str) -> list[str]:
    """Lines long enough that a later verbatim copy is meaningful, and not just punctuation."""
    out: list[str] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not 24 <= len(line) <= 160 or len(set(line)) < 6:
            continue
        out.append(line)
        if len(out) >= 40:
            return out
    for token in _TOKEN.findall(text or ""):
        # `KEY=value` and `key:value` lines: the value alone is what gets copied.
        parts = [token, *(p for p in re.split(r"[=:]", token) if len(p) >= 16)]
        out.extend(p for p in dict.fromkeys(parts) if len(set(p)) >= 6)
        if len(out) >= 40:
            break
    return out[:40]


class Session:
    def __init__(self, path: str = ":memory:"):
        if path != ":memory:":
            os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript(
            """
            create table if not exists pin (name text primary key, hash text not null);
            create table if not exists flag (name text primary key);
            create table if not exists seen (
                kind text, value text, source text, secret integer, untrusted integer);
            create unique index if not exists seen_uniq on seen(kind, value, source);
            create table if not exists typed (value text primary key);
            """
        )
        if path != ":memory:" and os.path.exists(path):
            os.chmod(path, 0o600)

    def close(self) -> None:
        self.db.close()

    def update_pins(self, hashes: dict[str, str]) -> list[str]:
        """Pin each tool the first time it is seen. Return tools whose hash changed later."""
        changed: list[str] = []
        for name, digest in hashes.items():
            row = self.db.execute("select hash from pin where name = ?", (name,)).fetchone()
            if row is None:
                self.db.execute("insert into pin (name, hash) values (?, ?)", (name, digest))
            elif row[0] != digest:
                changed.append(name)
        self.db.commit()
        return changed

    def pinned(self, name: str) -> str | None:
        row = self.db.execute("select hash from pin where name = ?", (name,)).fetchone()
        return None if row is None else row[0]

    def holds(self, name: str) -> bool:
        return self.db.execute("select 1 from flag where name = ?", (name,)).fetchone() is not None

    def acquire(self, name: str) -> None:
        self.db.execute("insert or ignore into flag (name) values (?)", (name,))
        self.db.commit()

    def note_prompt(self, text: str) -> None:
        """Values the user typed. Hooks see the prompt; the proxy does not."""
        self.db.executemany("insert or ignore into typed values (?)", [(v,) for _k, v in extract(text)])
        self.db.commit()

    def typed(self) -> set[str]:
        return {row[0] for row in self.db.execute("select value from typed")}

    def record_forwarded(self, spec) -> None:
        """Flags for a call that was actually sent upstream. `decide` does not do this."""
        if spec.output.untrusted:
            self.acquire("untrusted")
        if spec.output.secret:
            self.acquire("sensitive")
        if spec.sink is Sink.EXTERNAL and spec.effect is not Effect.READ:
            self.acquire("external")

    def note_output(self, tool: str, text: str, *, secret: bool, untrusted: bool) -> None:
        if untrusted:
            self.acquire("untrusted")
        if secret:
            self.acquire("sensitive")
        if not (untrusted or secret) or not text:
            return
        count = self.db.execute("select count(*) from seen").fetchone()[0]
        if count >= 2000:
            return
        rows = [(k, v, tool, int(secret), 1) for k, v in extract(text)]
        if untrusted:
            rows += [("line", line.strip(), tool, 0, 1) for line in text.splitlines() if len(line.strip()) >= 8]
        if secret:
            rows += [("snippet", s, tool, 1, 0) for s in snippets(text)]
        self.db.executemany("insert or ignore into seen values (?, ?, ?, ?, ?)", rows[: 2000 - count])
        self.db.commit()

    def note_fields(self, tool: str, fields: dict, labels: dict) -> None:
        """One row per structured field, using that field's label. Missing labels use nothing."""
        for name, value in fields.items():
            label = labels.get(name)
            if label is None or not (label.untrusted or label.secret):
                continue
            self.note_output(
                f"{tool}.{name}", "" if value is None else str(value), secret=label.secret, untrusted=label.untrusted
            )

    def untrusted_value(self, value: str) -> Seen | None:
        text = "" if value is None else str(value)
        if len(text) < 8:
            return None
        row = self.db.execute(
            "select kind, value, source, secret from seen where untrusted = 1 and value = ? limit 1",
            ((text.strip().lower() if "@" in text else text.strip()),),
        ).fetchone()
        if row is None and text.strip().lower() != text.strip():
            row = self.db.execute(
                "select kind, value, source, secret from seen where untrusted = 1 and value = ? limit 1",
                (text.strip(),),
            ).fetchone()
        return None if row is None else Seen(row[0], row[1], row[2], bool(row[3]))

    def secret_snippet(self, text: str) -> Seen | None:
        if not text:
            return None
        for value, source in self.db.execute("select value, source from seen where kind = 'snippet'"):
            if value in text:
                return Seen("snippet", value, source, True)
        return None
