"""Shapes tool answers before they reach the model: output_file and the size limit.

- output_file (added to every tool by the router): the answer goes to that file; the model gets
  the path, the size and the first line.
- Answers longer than the limit ($GHIDRA_MCP_MAX_ANSWER characters, default 40000, 0 = none) are
  cut on a line boundary. The full answer is kept in <state>/answers/ and the cut answer says
  where, so it can be searched there instead of being read whole.
"""

from __future__ import annotations

import difflib
import json
import os
import re
import tempfile
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any

from ghidra_mcp_router import instances as reg

OUTPUT_FILE = "output_file"
OUTPUT_FILE_SCHEMA = {
    "type": "string",
    "description": "Write the answer to this file instead of returning it (relative = from the "
                   "session's working directory; must stay inside it or the temp directory); the "
                   "reply gives the path, size and first line",
}
SINCE_LAST = "since_last"
SINCE_LAST_SCHEMA = {
    "type": "boolean",
    "description": "Return only the lines that changed since this session last decompiled the "
                   "function with the same arguments (after renames/retypes), or 'unchanged'",
}
DIFF_TOOLS = ("decompile_function",)
DEFAULT_LIMIT = 40000
KEEP_ANSWERS = 30


def limit() -> int:
    try:
        return max(0, int(os.environ.get("GHIDRA_MCP_MAX_ANSWER", DEFAULT_LIMIT)))
    except ValueError:
        return DEFAULT_LIMIT


OUTPUT_DIRS_ENV = "GHIDRA_MCP_OUTPUT_DIRS"


def allowed_roots(base: str | None) -> list[Path]:
    """Where output_file may write: the session's project directory, the temp directory, the
    router's state directory, and any directory listed in GHIDRA_MCP_OUTPUT_DIRS."""
    roots = [base or os.getcwd(), tempfile.gettempdir(), str(reg.state_dir())]
    roots += [d for d in os.environ.get(OUTPUT_DIRS_ENV, "").split(os.pathsep) if d.strip()]
    return [Path(os.path.realpath(os.path.expanduser(r))) for r in roots]


def resolve(path: str, base: str | None) -> Path:
    """The file output_file names: relative paths are taken from the session's project directory
    (where Claude Code runs). The tool call needs no permission prompt, so it may only write below
    allowed_roots(); anything else (../.., ~/.bashrc) raises ValueError."""
    p = Path(os.path.expanduser(path))
    if not p.is_absolute():
        p = Path(base or os.getcwd()) / p
    real = Path(os.path.realpath(p))
    roots = allowed_roots(base)
    if not any(real == r or r in real.parents for r in roots):
        raise ValueError(f"output_file must be inside {', '.join(str(r) for r in roots)} "
                         f"(add directories with {OUTPUT_DIRS_ENV}); got {real}")
    return real


def write_output(text: str, path: str, base: str | None) -> str:
    """Writes the answer to the file and returns the short reply."""
    p = resolve(path, base)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    first = text.split("\n", 1)[0]
    lines = text.count("\n") + (0 if text.endswith("\n") or not text else 1)
    return (f"Wrote {len(text)} chars, {lines} lines to {p}\n"
            f"First line: {first[:200]}")


def _keep_full(text: str, tool: str) -> Path | None:
    d = reg.state_dir() / "answers"
    try:
        d.mkdir(parents=True, exist_ok=True)
        name = f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}-{re.sub(r'[^A-Za-z0-9_]', '_', tool)}.txt"
        p = d / name
        p.write_text(text, encoding="utf-8")
        for old in sorted(d.glob("*.txt"))[:-KEEP_ANSWERS]:
            old.unlink(missing_ok=True)
        return p
    except OSError:
        return None


def cut(text: str, tool: str, max_chars: int) -> str:
    """The first max_chars of the answer (whole lines), plus where the rest is."""
    head = text[:max_chars]
    nl = head.rfind("\n")
    if nl > max_chars // 2:
        head = head[:nl]
    kept = _keep_full(text, tool)
    where = f" Full answer: {kept}" if kept else ""
    return (f"{head}\n-- answer cut at {len(head)} of {len(text)} chars.{where} "
            f"Search that file, narrow the call (offset/limit, start_line/max_lines, match), or pass "
            f"{OUTPUT_FILE}. --")


class DecompileMemory:
    """The last answer per request (same tool, project and arguments) in this session."""

    def __init__(self, size: int = 200):
        self.size = size
        self.seen: OrderedDict[str, str] = OrderedDict()

    @staticmethod
    def key(tool: str, project: str | None, args: dict[str, Any]) -> str:
        return json.dumps([tool, project, args], sort_keys=True, default=str)

    def diff(self, key: str, text: str, since_last: bool) -> str:
        """Remembers text; returns it, or with since_last only what changed since last time."""
        old = self.seen.pop(key, None)
        self.seen[key] = text
        while len(self.seen) > self.size:
            self.seen.popitem(last=False)
        if not since_last or old is None:
            return text
        if old == text:
            return f"-- unchanged since the last call ({text.count(chr(10)) + 1} lines) --"
        lines = list(difflib.unified_diff(old.splitlines(), text.splitlines(), lineterm="", n=1))[2:]
        return "-- changed since the last call (unified diff, - old + new) --\n" + "\n".join(lines)

