"""Registry of running Ghidra GUI instances and of which Claude session uses which project.

Layout under the state directory ($GHIDRA_MCP_STATE_DIR, else $XDG_STATE_HOME/ghidra-mcp, else
~/.local/state/ghidra-mcp):

    instances/port-<port>.json   written by the GhidraMCP-Pro plugin: pid, port, project, gpr,
                                 version, protocol ("mcp" for this plugin; entries without it belong
                                 to other plugins and are ignored here)
    sessions/<session-id>.json   written by ghidra-ctl / the MCP server: projects a session uses
    pins.json                    Ghidra version and mode (headless/gui) per project (.gpr path)
    logs/                        Ghidra stdout/stderr per launch

Only the standard library is used, so ghidra-ctl and the hooks start quickly. Works on Linux and
Windows (the plugin and these tools share one state directory; on Windows it is
%USERPROFILE%/.local/state/ghidra-mcp unless GHIDRA_MCP_STATE_DIR or XDG_STATE_HOME is set).
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PROJECT_HEADER = "X-Ghidra-Project"
PROTOCOL = "mcp"
IS_WINDOWS = os.name == "nt"


def ctl_command(argv0: str | None = None) -> str:
    """Name of the ghidra-ctl that belongs to this installation, for text that tells a user or an
    agent what to run. `pipx install --suffix=-next` renames both commands, and the plain name may
    then belong to another tool, so the suffix is taken from the running command's own name
    (sys.argv[0]): ghidra-mcp-next or ghidra-ctl-next -> ghidra-ctl-next. Anything else (python -m,
    pytest) gives ghidra-ctl."""
    if argv0 is None:
        argv0 = sys.argv[0] if sys.argv else ""
    name = re.split(r"[\\/]", argv0)[-1]
    m = re.fullmatch(r"ghidra-(?:mcp|ctl)(.*?)(?:\.exe|-script\.pyw?)?", name, re.IGNORECASE)
    return "ghidra-ctl" + m.group(1) if m else "ghidra-ctl"


def state_dir() -> Path:
    override = os.environ.get("GHIDRA_MCP_STATE_DIR")
    if override:
        return Path(override)
    xdg = os.environ.get("XDG_STATE_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "state"
    return base / "ghidra-mcp"


def instances_dir() -> Path:
    return state_dir() / "instances"


def sessions_dir() -> Path:
    return state_dir() / "sessions"


def from_msys(path: str) -> str:
    """'/c/Users/x' (Git Bash, which Claude Code uses on Windows) -> 'C:\\Users\\x'."""
    m = re.match(r"^/([A-Za-z])(/.*)?$", path)
    if not m:
        return path
    return m.group(1).upper() + ":" + (m.group(2) or "/").replace("/", "\\")


def canonical(path: str | os.PathLike[str]) -> str:
    """Absolute path with links resolved. On Windows also the on-disk letter case (realpath asks
    the file system), which is what the plugin reports, so the two compare equal."""
    p = str(path)
    if IS_WINDOWS:
        p = from_msys(p)
    return os.path.realpath(os.path.expanduser(p))


def path_key(path: str | os.PathLike[str] | None, windows: bool = IS_WINDOWS) -> str:
    """Comparison key for paths: case-insensitive on Windows."""
    if not path:
        return ""
    p = canonical(path)
    return p.lower().replace("/", "\\") if windows else p


def same_path(a: str | None, b: str | None) -> bool:
    return bool(a) and bool(b) and path_key(a) == path_key(b)


def read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix="." + path.name, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    for attempt in range(20):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:  # Windows: the target is open in another process for a moment
            if attempt == 19:
                os.unlink(tmp)
                raise
            time.sleep(0.05)


def _pid_alive_windows(pid: int) -> bool:
    # os.kill(pid, 0) must not be used on Windows: it calls TerminateProcess and kills the process.
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel32.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    STILL_ACTIVE = 259
    ERROR_ACCESS_DENIED = 5
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return ctypes.get_last_error() == ERROR_ACCESS_DENIED  # exists, but not ours to query
    try:
        code = wintypes.DWORD()
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
            return True
        return code.value == STILL_ACTIVE
    finally:
        kernel32.CloseHandle(handle)


def pid_alive(pid: int | None) -> bool:
    if not pid:
        return False
    if IS_WINDOWS:
        return _pid_alive_windows(int(pid))
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


# ---- HTTP to a backend ------------------------------------------------------------------------

_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class CallError(Exception):
    def __init__(self, code: str, message: str, status: int | None = None, data: Any = None):
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message
        self.status = status
        self.data = data


def call(
    port: int,
    method: str,
    endpoint: str,
    params: dict[str, Any] | None = None,
    gpr: str | None = None,
    timeout: float = 10.0,
) -> Any:
    """Calls a /control endpoint of a GhidraMCP plugin on 127.0.0.1 and returns `data`, or raises
    CallError. `endpoint` is e.g. "control/health"."""
    params = {k: str(v) for k, v in (params or {}).items() if v is not None}
    url = f"http://127.0.0.1:{port}/{endpoint.lstrip('/')}"
    data = None
    if method == "GET" and params:
        url += "?" + urllib.parse.urlencode(params)
    elif method == "POST":
        data = urllib.parse.urlencode(params).encode()
    req = urllib.request.Request(url, data=data, method=method)
    if gpr:
        req.add_header(PROJECT_HEADER, gpr)
    status = None
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            body = resp.read()
            status = resp.status
    except urllib.error.HTTPError as e:
        body = e.read()
        status = e.code
    except (urllib.error.URLError, OSError) as e:
        raise CallError("BACKEND_UNAVAILABLE", f"127.0.0.1:{port} not reachable ({e})") from e
    try:
        parsed = json.loads(body)
    except ValueError:
        raise CallError("BAD_RESPONSE", f"non-JSON reply from 127.0.0.1:{port}", status) from None
    if not parsed.get("success"):
        err = parsed.get("error") or {}
        raise CallError(err.get("code", "UNKNOWN_ERROR"), err.get("message", "unknown error"),
                        status, parsed.get("data"))
    return parsed.get("data")


def mcp_post(port: int, payload: dict[str, Any], gpr: str | None, timeout: float,
             path: str = "/mcp") -> dict[str, Any]:
    """Sends one JSON-RPC message to a plugin's MCP endpoint and returns the JSON-RPC reply.

    Transport-level refusals (503 NOT_READY, 409 WRONG_PROJECT, 403) come back as JSON-RPC
    errors too; an unreachable port raises CallError("BACKEND_UNAVAILABLE")."""
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=json.dumps(payload).encode(),
        method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    if gpr:
        req.add_header(PROJECT_HEADER, gpr)
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            body = resp.read()
    except urllib.error.HTTPError as e:
        body = e.read()
        try:
            return json.loads(body)
        except ValueError:
            raise CallError("HTTP_" + str(e.code), body.decode(errors="replace")[:200], e.code) from None
    except (urllib.error.URLError, OSError) as e:
        raise CallError("BACKEND_UNAVAILABLE", f"127.0.0.1:{port} not reachable ({e})") from e
    try:
        return json.loads(body)
    except ValueError:
        raise CallError("BAD_RESPONSE", f"non-JSON reply from 127.0.0.1:{port}") from None


def mcp_tool(port: int, name: str, arguments: dict[str, Any], gpr: str | None,
             timeout: float = 120) -> str:
    """Calls one MCP tool and returns its text; raises CallError on any error."""
    reply = mcp_post(port, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                            "params": {"name": name, "arguments": arguments}}, gpr, timeout)
    if "error" in reply:
        err = reply["error"]
        raise CallError("MCP_ERROR", str(err.get("message", err)))
    result = reply.get("result") or {}
    text = "\n".join(c.get("text", "") for c in result.get("content", []) if c.get("type") == "text")
    if result.get("isError"):
        raise CallError("TOOL_ERROR", text)
    return text


# ---- Instances --------------------------------------------------------------------------------


@dataclass
class Instance:
    port: int
    pid: int | None
    gpr: str | None
    project: str | None
    project_dir: str | None
    ghidra_version: str | None
    install_dir: str | None
    file: Path | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"

    @property
    def mode(self) -> str:
        return "headless" if self.raw.get("headless") else "gui"

    def describe(self) -> str:
        return (
            f"{self.project or '?'} ({self.gpr or '?'}) on port {self.port}, "
            f"Ghidra {self.ghidra_version or '?'} {self.mode}, pid {self.pid or '?'}"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "project": self.project,
            "gpr": self.gpr,
            "port": self.port,
            "pid": self.pid,
            "ghidra_version": self.ghidra_version,
            "mode": self.mode,
        }


def _from_file(path: Path) -> Instance | None:
    d = read_json(path)
    if not isinstance(d, dict) or "port" not in d or d.get("protocol") != PROTOCOL:
        return None  # not written by this plugin
    return Instance(
        port=int(d["port"]),
        pid=d.get("pid"),
        gpr=canonical(d["gpr"]) if d.get("gpr") else None,
        project=d.get("project"),
        project_dir=d.get("project_dir"),
        ghidra_version=d.get("ghidra_version"),
        install_dir=d.get("install_dir"),
        file=path,
        raw=d,
    )


def list_instances(clean: bool = True) -> list[Instance]:
    """Live instances of this plugin, dropping registry files of processes that are gone.

    Files without a "protocol" (written by other plugins) are left alone."""
    out = []
    d = instances_dir()
    if not d.is_dir():
        return out
    for path in sorted(d.glob("port-*.json")):
        raw = read_json(path)
        if isinstance(raw, dict) and raw.get("protocol") != PROTOCOL:
            continue
        inst = _from_file(path)
        if inst is not None and pid_alive(inst.pid):
            out.append(inst)
        elif clean:
            try:
                path.unlink()
            except OSError:
                pass
    return out


def find_instance(gpr: str) -> Instance | None:
    for inst in list_instances():
        if same_path(inst.gpr, gpr):
            return inst
    return None


def gpr_of(project_dir: str | None, project: str | None) -> str | None:
    if not project_dir or not project:
        return None
    return canonical(os.path.join(project_dir, project + ".gpr"))


# ---- Sessions ---------------------------------------------------------------------------------


def current_session_id() -> str | None:
    return os.environ.get("CLAUDE_CODE_SESSION_ID") or None


def _session_file(session_id: str) -> Path:
    safe = "".join(c for c in session_id if c.isalnum() or c in "-_")
    return sessions_dir() / f"{safe}.json"


def load_session(session_id: str | None) -> dict[str, Any]:
    if not session_id:
        return {}
    d = read_json(_session_file(session_id))
    return d if isinstance(d, dict) else {}


def bind_session(
    session_id: str | None,
    gpr: str,
    claude_pid: int | str | None = None,
    cwd: str | None = None,
) -> None:
    """Makes `gpr` the current project of the session (and remembers it for save/close)."""
    if not session_id:
        return
    gpr = canonical(gpr)
    data = load_session(session_id)
    projects = [p for p in data.get("projects", []) if not same_path(p, gpr)] + [gpr]
    data.update(
        {
            "session_id": session_id,
            "current": gpr,
            "projects": projects,
            "updated": time.time(),
        }
    )
    pid = claude_pid or os.environ.get("CLAUDE_PID")
    if pid:
        data["claude_pid"] = int(pid)
    if cwd:
        data["cwd"] = cwd
    write_json(_session_file(session_id), data)


def unbind_project_everywhere(gpr: str) -> None:
    for path in sessions_dir().glob("*.json") if sessions_dir().is_dir() else []:
        d = read_json(path)
        if not isinstance(d, dict) or not any(same_path(p, gpr) for p in d.get("projects", [])):
            continue
        d["projects"] = [p for p in d["projects"] if not same_path(p, gpr)]
        if same_path(d.get("current"), gpr):
            d["current"] = d["projects"][-1] if d["projects"] else None
        write_json(path, d)


def remove_session(session_id: str) -> None:
    try:
        _session_file(session_id).unlink()
    except OSError:
        pass


def session_alive(data: dict[str, Any]) -> bool:
    if data.get("claude_pid"):
        return pid_alive(data["claude_pid"])
    return time.time() - float(data.get("updated", 0)) < 12 * 3600


def claude_processes() -> set[int] | None:
    """PIDs of running Claude Code processes (named "claude"), or None when they cannot be listed."""
    pids: set[int] = set()
    try:
        if IS_WINDOWS:
            import csv
            import subprocess

            out = subprocess.run(["tasklist", "/FO", "CSV", "/NH", "/FI", "IMAGENAME eq claude.exe"],
                                 capture_output=True, text=True, timeout=20).stdout
            for row in csv.reader(out.splitlines()):
                if len(row) > 1 and row[0].lower() == "claude.exe" and row[1].isdigit():
                    pids.add(int(row[1]))
        elif Path("/proc/self/comm").exists():
            for d in Path("/proc").iterdir():
                if d.name.isdigit():
                    try:
                        if (d / "comm").read_text().strip() == "claude":
                            pids.add(int(d.name))
                    except OSError:
                        pass
        else:
            import subprocess

            out = subprocess.run(["ps", "-Ao", "pid=,comm="], capture_output=True, text=True,
                                 timeout=20).stdout
            for line in out.splitlines():
                pid, _, comm = line.strip().partition(" ")
                if pid.isdigit() and os.path.basename(comm.strip()) == "claude":
                    pids.add(int(pid))
    except Exception:
        return None
    return pids


def ancestor_pids(pid: int | None = None) -> list[int]:
    """This process's parent chain (Linux /proc only; empty elsewhere)."""
    out: list[int] = []
    pid = pid or os.getpid()
    while pid and pid > 1 and len(out) < 64:
        try:
            stat = Path(f"/proc/{pid}/stat").read_text()
            pid = int(stat.rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            break
        out.append(pid)
    return out


def other_claude_sessions(self_pid: int | str | None) -> list[str]:
    """Running Claude Code processes other than `self_pid` (the one whose session is ending).

    Counts every process named "claude" and every recorded session whose Claude is alive. When the
    processes cannot be listed the answer is "unknown", which callers treat as "still in use"."""
    exclude = {int(self_pid)} if self_pid else set()
    found: set[int] = set()
    procs = claude_processes()
    if procs is None:
        return ["unknown (cannot list processes)"]
    found |= procs
    for path in sessions_dir().glob("*.json") if sessions_dir().is_dir() else []:
        d = read_json(path)
        if isinstance(d, dict) and d.get("claude_pid") and pid_alive(d["claude_pid"]):
            found.add(int(d["claude_pid"]))
    return [f"pid {p}" for p in sorted(found - exclude)]


def other_sessions_using(gpr: str, except_session: str | None) -> list[str]:
    users = []
    for path in sessions_dir().glob("*.json") if sessions_dir().is_dir() else []:
        d = read_json(path)
        if not isinstance(d, dict) or d.get("session_id") == except_session:
            continue
        if any(same_path(p, gpr) for p in d.get("projects", [])) and session_alive(d):
            users.append(d.get("session_id", path.stem))
    return users


# ---- Version pins -----------------------------------------------------------------------------


def _pins_file() -> Path:
    return state_dir() / "pins.json"


def get_pin_entry(gpr: str) -> dict[str, Any]:
    """The project's choices: {"ghidra_version", "pinned", "declined_upgrade", "mode"} (each optional)."""
    d = read_json(_pins_file()) or {}
    for key, entry in d.items():
        if same_path(key, gpr) and isinstance(entry, dict):
            return entry
    return {}


def get_pin(gpr: str) -> str | None:
    return get_pin_entry(gpr).get("ghidra_version")


def _update_pin(gpr: str, change) -> None:
    """Applies change(entry) to the project's entry in pins.json (dropped when left empty)."""
    d = read_json(_pins_file()) or {}
    entry: dict[str, Any] = {}
    for other in [k for k in d if same_path(k, gpr)]:
        old = d.pop(other)
        if isinstance(old, dict):
            entry.update(old)
    change(entry)
    if entry:
        d[canonical(gpr)] = entry
    write_json(_pins_file(), d)


def set_pin(gpr: str, version: str | None, declined: str | None = None) -> None:
    """Remembers the version chosen for a project (None forgets it). declined: the newer version
    the user chose not to upgrade to (not asked again until an even newer one is installed)."""
    def change(entry: dict[str, Any]) -> None:
        for k in ("ghidra_version", "pinned", "declined_upgrade"):
            entry.pop(k, None)
        if version is not None:
            entry.update(ghidra_version=version, pinned=time.strftime("%Y-%m-%d %H:%M:%S"))
            if declined:
                entry["declined_upgrade"] = declined
    _update_pin(gpr, change)


MODES = ("headless", "gui")


def get_mode(gpr: str) -> str | None:
    """How the project's Ghidra runs when started: "headless" or "gui" (None: not chosen yet)."""
    mode = get_pin_entry(gpr).get("mode")
    return mode if mode in MODES else None


def set_mode(gpr: str, mode: str) -> None:
    _update_pin(gpr, lambda entry: entry.update(mode=mode))


def path_under(child: str, parent: str) -> bool:
    child, parent = path_key(child), path_key(parent)
    sep = "\\" if IS_WINDOWS else os.sep
    return child == parent or child.startswith(parent.rstrip(sep) + sep)
