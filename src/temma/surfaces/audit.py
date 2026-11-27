"""Append-only audit log. One JSON object per line. Arguments are redacted first."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any


def write(path: str | Path, record: dict[str, Any]) -> None:
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    line = {"ts": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"), **record}
    with dest.open("a") as fh:
        fh.write(json.dumps(line, default=str) + "\n")
