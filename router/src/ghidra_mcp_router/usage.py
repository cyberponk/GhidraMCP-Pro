"""Usage counters for MCP tools and ghidra-ctl commands, to find what is never used.

Every call appends one JSON line to <state>/usage/usage-YYYY-MM.jsonl (appends of one short line
are safe with several routers running at once). Recorded: time, kind ("tool" or "ctl"), name,
ok, size of the answer in characters (what the model has to read; "f" = the full size when
output_file or the size limit made it smaller), duration, project name and the names (not
values) of the arguments passed. `ghidra-ctl usage` sums them up.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Iterable

from ghidra_mcp_router import instances as reg

DISABLE_ENV = "GHIDRA_MCP_USAGE"  # "0" turns recording off


def usage_dir() -> Path:
    return reg.state_dir() / "usage"


def record(kind: str, name: str, ok: bool, chars: int = 0, ms: int = 0,
           args: Iterable[str] = (), project: str | None = None, full: int | None = None) -> None:
    """Appends one event. Never raises: counting must not break a tool call."""
    if os.environ.get(DISABLE_ENV) == "0":
        return
    event: dict[str, Any] = {"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "k": kind, "n": name,
                             "ok": ok, "c": chars, "ms": ms}
    keys = sorted(a for a in args if a != "program")
    if keys:
        event["a"] = keys
    if project:
        event["p"] = project
    if full is not None:
        event["f"] = full  # size before output_file / the size limit
    try:
        d = usage_dir()
        d.mkdir(parents=True, exist_ok=True)
        line = json.dumps(event, separators=(",", ":")) + "\n"
        with open(d / f"usage-{time.strftime('%Y-%m')}.jsonl", "a", encoding="utf-8") as f:
            f.write(line)
    except OSError:
        pass


def events(days: int | None = None) -> list[dict[str, Any]]:
    cutoff = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(time.time() - days * 86400)) if days else ""
    out = []
    for f in sorted(usage_dir().glob("usage-*.jsonl")):
        try:
            lines = f.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for line in lines:
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if isinstance(e, dict) and e.get("t", "") >= cutoff:
                out.append(e)
    return out


def summarize(evts: list[dict[str, Any]], known_tools: Iterable[str] = ()) -> dict[str, Any]:
    """Per kind and name: calls, errors, characters returned, last use, argument names used."""
    stats: dict[str, dict[str, dict[str, Any]]] = {"tool": {}, "ctl": {}}
    for e in evts:
        s = stats.setdefault(e.get("k", "tool"), {}).setdefault(e.get("n", "?"), {
            "calls": 0, "errors": 0, "chars": 0, "last": "", "args": {}})
        s["calls"] += 1
        s["errors"] += 0 if e.get("ok", True) else 1
        s["chars"] += int(e.get("c") or 0)
        s["last"] = max(s["last"], e.get("t", ""))
        for a in e.get("a") or []:
            s["args"][a] = s["args"].get(a, 0) + 1
    unused = sorted(set(known_tools) - set(stats["tool"]))
    first = min((e.get("t", "") for e in evts), default=None)
    return {"since": first, "events": len(evts), "stats": stats, "unused_tools": unused}


def report(summary: dict[str, Any]) -> str:
    if not summary["events"]:
        return f"No usage recorded yet (counting into {usage_dir()})."
    lines = [f"Usage since {summary['since']} ({summary['events']} calls). chars = characters "
             f"returned (~4 per token)."]
    for kind, title in (("tool", "MCP tools"), ("ctl", "ghidra-ctl commands")):
        rows = sorted(summary["stats"].get(kind, {}).items(), key=lambda kv: -kv[1]["calls"])
        if not rows:
            continue
        lines.append(f"\n{title}:")
        lines.append(f"  {'name':<28}{'calls':>7}{'errors':>7}{'avg chars':>10}{'total chars':>12}  last used")
        for name, s in rows:
            avg = s["chars"] // s["calls"] if s["calls"] else 0
            lines.append(f"  {name:<28}{s['calls']:>7}{s['errors']:>7}{avg:>10}{s['chars']:>12}  {s['last'][:10]}")
    if summary["unused_tools"]:
        lines.append(f"\nNever used ({len(summary['unused_tools'])}): " + ", ".join(summary["unused_tools"]))
    return "\n".join(lines)
