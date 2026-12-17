"""Tool profile: advertise only the tools that are actually used, to save tokens in every session.

The profile lives in <state>/tool-profile.json: {"enabled": bool, "keep": [...] (from usage),
"pinned": [...] and "hide": [...] (your own choices, kept when apply rebuilds keep), "made": time,
"from": description}. When it is enabled the router lists keep + pinned + CORE + the router's own
tools, minus hide (CORE is never hidden), and leaves the rest out of tools/list; the server instructions
name the hidden ones, and a call to a hidden tool by name still goes through. Nothing in the
plugin changes: `ghidra-ctl profile off` (or GHIDRA_MCP_PROFILE=off) lists every tool again.

`ghidra-ctl profile suggest` builds the keep list from the usage log (see usage.py): every tool
called at least --min-calls times in the last --days days, plus CORE.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Iterable

from ghidra_mcp_router import instances as reg
from ghidra_mcp_router import usage

DISABLE_ENV = "GHIDRA_MCP_PROFILE"  # "off" lists every tool whatever the profile says

# Never hidden: finding your way, reading code, saving.
CORE = frozenset({
    "get_program_info", "get_server_info", "list_open_programs", "list_project_files", "open_program",
    "save_program", "list_functions", "get_function", "function_summary", "decompile_function",
    "decompile_batch", "disassemble_function", "get_xrefs_to", "get_callers", "get_callees",
    "list_strings", "list_symbols", "rename_function", "set_comment", "project_progress",
})

# Below this much usage data a suggestion is a guess: apply needs --thin-data-ok.
MIN_DAYS = 14
MIN_TOOL_CALLS = 200


def profile_file() -> Path:
    return reg.state_dir() / "tool-profile.json"


def load() -> dict[str, Any]:
    data = reg.read_json(profile_file())
    return data if isinstance(data, dict) else {}


def save(data: dict[str, Any]) -> None:
    path = profile_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def active() -> dict[str, Any] | None:
    """The profile when it is in force, else None."""
    if os.environ.get(DISABLE_ENV, "").lower() in ("off", "0", "none"):
        return None
    data = load()
    return data if data.get("enabled") and isinstance(data.get("keep"), list) else None


def hidden(names: Iterable[str], always: Iterable[str] = ()) -> set[str]:
    """Which of these tool names the active profile leaves out of the list."""
    p = active()
    if p is None:
        return set()
    keep = set(p.get("keep") or []) | set(p.get("pinned") or []) | CORE | set(always)
    keep -= set(p.get("hide") or []) - CORE - set(always)
    return {n for n in names if n not in keep}


def instructions_note(names: Iterable[str], always: Iterable[str] = ()) -> str:
    """A line for the server instructions naming the hidden tools, or ''."""
    gone = sorted(hidden(names, always))
    if not gone:
        return ""
    return (f"\nA tool profile leaves {len(gone)} rarely used tools out of the list; they still work "
            f"when called by name: {', '.join(gone)}. (`{reg.ctl_command()} profile off` lists them.)\n")


def suggest(known: Iterable[str], days: int = 28, min_calls: int = 1) -> dict[str, Any]:
    """keep/hide lists from the usage log, with how much data they rest on."""
    evts = [e for e in usage.events(days) if e.get("k") == "tool"]
    calls: dict[str, int] = {}
    for e in evts:
        calls[e.get("n", "?")] = calls.get(e.get("n", "?"), 0) + 1
    known = sorted(set(known))
    used = {n for n, c in calls.items() if c >= min_calls}
    keep = sorted((used | CORE) & set(known)) if known else sorted(used | CORE)
    hide = [n for n in known if n not in keep]
    first = min((e.get("t", "") for e in evts), default=None)
    span = 0.0
    if first:
        try:
            span = (time.time() - time.mktime(time.strptime(first, "%Y-%m-%dT%H:%M:%S"))) / 86400
        except ValueError:
            span = 0.0
    return {"days": days, "min_calls": min_calls, "tool_calls": len(evts), "since": first,
            "span_days": round(span, 1), "keep": keep, "hide": hide, "calls": calls,
            "thin": span < MIN_DAYS or len(evts) < MIN_TOOL_CALLS}


def describe(s: dict[str, Any]) -> str:
    lines = [f"Usage data: {s['tool_calls']} tool calls over {s['span_days']} days"
             f" (since {s['since'] or '-'}; window {s['days']} days, keep = called >= {s['min_calls']}x or core)."]
    if s["thin"]:
        lines.append(f"Too little data for a reliable profile (want >= {MIN_DAYS} days and "
                     f">= {MIN_TOOL_CALLS} tool calls): apply needs --thin-data-ok.")
    lines.append(f"keep ({len(s['keep'])}): " + ", ".join(
        f"{n} {s['calls'][n]}x" if n in s["calls"] else n for n in s["keep"]))
    lines.append(f"hide ({len(s['hide'])}): " + (", ".join(s["hide"]) or "-"))
    return "\n".join(lines)


def status(known: Iterable[str]) -> str:
    data = load()
    if not data:
        return f"No tool profile: every tool is listed. ({profile_file()})"
    gone = hidden(known) if data.get("enabled") else set()
    state = "ON" if data.get("enabled") else "OFF"
    if data.get("enabled") and os.environ.get(DISABLE_ENV, "").lower() in ("off", "0", "none"):
        state = f"ON in the file but {DISABLE_ENV}=off here"
    lines = [f"Tool profile {state} (made {data.get('made', '?')} from {data.get('from', '?')}; {profile_file()})",
             f"keep: {len(data.get('keep') or [])} tools from usage + core; "
             f"pinned: {', '.join(data.get('pinned') or []) or '-'}; hidden by hand: {', '.join(data.get('hide') or []) or '-'}"]
    if gone:
        lines.append(f"hidden now ({len(gone)}): {', '.join(sorted(gone))}")
    lines.append("New sessions see the change; running ones at their next tool list.")
    return "\n".join(lines)
