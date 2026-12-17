"""The last known reverse-engineering progress per project, for the session-start hook.

project_progress answers (passing through the router, and taken by ghidra-ctl close) are kept per
program in <state>/progress/<project>-<hash>.json. digest() makes one short line per program, so
a new session learns where the work stands without calling Ghidra.
"""

from __future__ import annotations

import hashlib
import re
import time
from pathlib import Path
from typing import Any

from ghidra_mcp_router import instances as reg

HEADER = re.compile(r"^(/.*) \(([^()]*)\)$")


def _file(gpr: str) -> Path:
    c = reg.canonical(gpr)
    return reg.state_dir() / "progress" / f"{Path(c).stem}-{hashlib.sha1(c.encode()).hexdigest()[:10]}.json"


def blocks(text: str) -> dict[str, str]:
    """project_progress text -> {program path: its lines}."""
    out: dict[str, str] = {}
    cur = None
    for line in text.splitlines():
        m = HEADER.match(line)
        if m:
            cur = m.group(1)
            out[cur] = line
        elif cur and line.startswith("  "):
            out[cur] += "\n" + line
    return out


def record(gpr: str | None, text: str) -> None:
    """Merges a project_progress answer into the project's snapshot. Never raises."""
    if not gpr or not text:
        return
    try:
        found = blocks(text)
        if not found:
            return
        f = _file(gpr)
        data = reg.read_json(f) or {}
        programs = data.get("programs") if isinstance(data.get("programs"), dict) else {}
        now = time.strftime("%Y-%m-%d %H:%M")
        for path, block in found.items():
            programs[path] = {"t": now, "text": block}
        f.parent.mkdir(parents=True, exist_ok=True)
        reg.write_json(f, {"gpr": reg.canonical(gpr), "programs": programs})
    except (OSError, ValueError):
        pass


def load(gpr: str) -> dict[str, dict[str, Any]]:
    data = reg.read_json(_file(gpr)) or {}
    programs = data.get("programs")
    return programs if isinstance(programs, dict) else {}


def _num(pattern: str, text: str) -> str | None:
    m = re.search(pattern, text)
    return m.group(1) if m else None


def digest(path: str, block: str) -> str:
    """One line: name, functions, % named / with signatures / commented, orphan code, findings."""
    parts = []
    total = _num(r"functions: (\d+)", block)
    if total is not None:
        parts.append(f"{total} functions")
    for label, pat in (("named", r"named \d+ \((\d+)%\)"), ("signatures", r"signatures set \d+ \((\d+)%\)"),
                       ("commented", r"commented \d+ \((\d+)%\)")):
        v = _num(pat, block)
        if v is not None:
            parts.append(f"{v}% {label}")
    orphans = _num(r"code outside functions: (\d+) instructions", block)
    if orphans:
        parts.append(f"{orphans} instructions outside functions")
    findings = _num(r"findings (\d+)", block)
    if findings and findings != "0":
        parts.append(f"{findings} findings")
    return f"{path.rsplit('/', 1)[-1]}: " + ", ".join(parts)
