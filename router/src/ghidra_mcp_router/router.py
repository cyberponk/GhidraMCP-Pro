"""ghidra-mcp: an MCP server (stdio) that forwards every request to the Ghidra of this session.

Several Ghidra processes (one project each) can run at once, each serving MCP on its own port
(see instances.py). Claude Code starts one ghidra-mcp per session; this process picks the target:

1. the project bound to the session (ghidra-ctl open, or the select_ghidra_project tool);
2. otherwise the only running instance whose project lies under the session's working directory
   (it then becomes bound);
3. otherwise nothing: calls fail with a message that says how to bind.

Requests carry the project's .gpr path in X-Ghidra-Project, and the plugin refuses them (409) if
it has another project open, so a reused port can never land a call in the wrong project.

The tool list is the target's (whatever the installed plugin offers) plus two local tools,
list_ghidra_instances and select_ghidra_project. When no Ghidra is reachable yet, the last list
seen is served from a cache, and clients get notifications/tools/list_changed when it changes.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any

import mcp.types as types
from mcp.server.lowlevel import NotificationOptions, Server
from mcp.server.models import InitializationOptions
from mcp.server.stdio import stdio_server

from ghidra_mcp_router import __version__
from ghidra_mcp_router import answers
from ghidra_mcp_router import instances as reg
from ghidra_mcp_router import progress
from ghidra_mcp_router import profile
from ghidra_mcp_router import usage

log = logging.getLogger("ghidra_mcp_router")

CALL_TIMEOUT = float(os.environ.get("GHIDRA_MCP_CALL_TIMEOUT", 600))

INSTRUCTIONS = """\
Ghidra reverse-engineering tools for the Ghidra project bound to this session. Program-scoped
tools take an optional 'program' (name or project path from list_open_programs); empty means the
current program. Addresses are hex strings such as "0x401000". List tools are paginated.

Several Ghidra instances (one per project) can run at once. This session only reaches its own
project: run `{ctl} open <project.gpr>` (shell) to start/attach Ghidra and bind it, or call
select_ghidra_project for one that is already running; list_ghidra_instances shows what runs.
Call save_program (all=true) when you finish changing things.
"""


def server_instructions() -> str:
    """INSTRUCTIONS naming the ghidra-ctl of this installation (see instances.ctl_command), and the
    tools a tool profile leaves out of the list (see profile.py)."""
    names = [t.get("name") for t in load_cached_tools() if isinstance(t, dict) and t.get("name")]
    return INSTRUCTIONS.format(ctl=reg.ctl_command()) + profile.instructions_note(names, LOCAL_NAMES)


LOCAL_TOOLS = [
    types.Tool(
        name="list_ghidra_instances",
        description="List the running Ghidra instances (project, .gpr path, port, Ghidra version) "
        "and which one this session is bound to.",
        inputSchema={"type": "object", "properties": {}},
        annotations=types.ToolAnnotations(readOnlyHint=True, openWorldHint=False),
    ),
    types.Tool(
        name="select_ghidra_project",
        description="Bind this session to a running Ghidra instance, by .gpr path, project "
        "directory or project name. All later tool calls go to that project only.",
        inputSchema={
            "type": "object",
            "properties": {"project": {"type": "string", "description": ".gpr path, project "
                                       "directory or project name"}},
            "required": ["project"],
        },
        annotations=types.ToolAnnotations(readOnlyHint=False, destructiveHint=False,
                                          openWorldHint=False),
    ),
]
LOCAL_NAMES = {t.name for t in LOCAL_TOOLS}


class RouteError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code


class Router:
    """Chooses the Ghidra instance for one Claude session (see module docstring)."""

    def __init__(self, session_id: str | None = None, cwd: str | None = None):
        self.session_id = session_id if session_id is not None else reg.current_session_id()
        self.cwd = cwd or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
        self._bound: str | None = None  # used when there is no session id

    def bound_gpr(self) -> str | None:
        if self.session_id:
            return reg.load_session(self.session_id).get("current")
        return self._bound

    def bind(self, gpr: str) -> None:
        gpr = reg.canonical(gpr)
        self._bound = gpr
        reg.bind_session(self.session_id, gpr, cwd=self.cwd)

    def resolve(self) -> reg.Instance:
        running = reg.list_instances()
        bound = self.bound_gpr()
        if bound:
            for inst in running:
                if reg.same_path(inst.gpr, bound):
                    return inst
            raise RouteError("NOT_RUNNING", f"Ghidra is not running for this session's project "
                             f"{bound}. Start it with: {reg.ctl_command()} open {bound}")
        mine = [i for i in running if i.gpr and reg.path_under(i.gpr, self.cwd)]
        if len(mine) == 1:
            self.bind(mine[0].gpr)  # type: ignore[arg-type]
            return mine[0]
        listing = "; ".join(i.describe() for i in running) or "none"
        if mine:
            raise RouteError("AMBIGUOUS_PROJECT", f"Several Ghidra projects under {self.cwd} are "
                             f"running: {listing}. Call select_ghidra_project with the one to use.")
        raise RouteError("NO_PROJECT_BOUND", "No Ghidra project is bound to this session. Run "
                         f"{reg.ctl_command()} open <project.gpr> or call select_ghidra_project. "
                         f"Running instances (other sessions' projects): {listing}")

    def select(self, project: str) -> reg.Instance:
        running = reg.list_instances()
        matches = [i for i in running if reg.same_path(i.gpr, project) or i.project == project
                   or reg.same_path(i.project_dir, project)]
        if len(matches) != 1:
            listing = "; ".join(i.describe() for i in running) or "none"
            what = "No running" if not matches else "More than one"
            raise RouteError("NOT_FOUND", f"{what} Ghidra instance matches {project!r}. Running: "
                             f"{listing}. To start one: {reg.ctl_command()} open <project.gpr>")
        self.bind(matches[0].gpr)  # type: ignore[arg-type]
        return matches[0]

    # ---- forwarding ---------------------------------------------------------------------------

    def forward(self, method: str, params: dict[str, Any] | None = None,
                timeout: float = CALL_TIMEOUT) -> dict[str, Any]:
        """JSON-RPC `method` on the target; returns `result`, raises RouteError on errors."""
        inst = self.resolve()
        payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
        try:
            reply = reg.mcp_post(inst.port, payload, inst.gpr, timeout)
        except reg.CallError as e:
            raise RouteError("NOT_RUNNING" if e.code == "BACKEND_UNAVAILABLE" else e.code,
                             f"{inst.describe()}: {e.message}") from e
        if "error" in reply:
            err = reply["error"] or {}
            msg = str(err.get("message", err))
            code = (err.get("data") or {}).get("code") if isinstance(err.get("data"), dict) else None
            raise RouteError(code or "GHIDRA_ERROR", msg)
        return reply.get("result") or {}


# ---- tool list cache ------------------------------------------------------------------------


WATCH_SECONDS = float(os.environ.get("GHIDRA_MCP_WATCH_SECONDS", "3"))


def _cache_file():
    return reg.state_dir() / "tool-cache.json"


def load_cached_tools() -> list[dict[str, Any]]:
    d = reg.read_json(_cache_file())
    return d.get("tools", []) if isinstance(d, dict) else []


def save_cached_tools(tools: list[dict[str, Any]]) -> None:
    try:
        reg.write_json(_cache_file(), {"tools": tools})
    except OSError:
        pass


# ---- MCP server -----------------------------------------------------------------------------


def build_server(router: Router) -> Server:
    server: Server = Server("ghidra-mcp", version=__version__,
                            instructions=server_instructions())
    # names: what the client was last given; live: whether that came from a running Ghidra (not
    # the cache); gpr: the project it came from; session: the client session, to notify it later.
    advertised: dict[str, Any] = {"names": None, "live": False, "gpr": None, "session": None,
                                  "watch": None}
    fetched: dict[str, Any] = {"live": False}

    def remote_tools() -> list[dict[str, Any]]:
        try:
            tools = router.forward("tools/list", timeout=30).get("tools", [])
        except RouteError as e:
            log.info("tools/list from cache (%s)", e)
            fetched["live"] = False
            return load_cached_tools()
        fetched["live"] = bool(tools)
        if tools:
            save_cached_tools(tools)
        return tools

    def all_tools() -> list[types.Tool]:
        out = list(LOCAL_TOOLS)
        for t in remote_tools():
            if t.get("name") in LOCAL_NAMES:
                continue
            try:
                schema = dict(t.get("inputSchema") or {"type": "object"})
                schema["properties"] = {**(schema.get("properties") or {}),
                                        answers.OUTPUT_FILE: answers.OUTPUT_FILE_SCHEMA}
                if t.get("name") in answers.DIFF_TOOLS:
                    schema["properties"][answers.SINCE_LAST] = answers.SINCE_LAST_SCHEMA
                out.append(types.Tool.model_validate({**t, "inputSchema": schema}))
            except Exception as e:  # a malformed definition must not hide every other tool
                log.warning("skipping tool %s: %s", t.get("name"), e)
        gone = profile.hidden([t.name for t in out], LOCAL_NAMES)
        return [t for t in out if t.name not in gone] if gone else out

    def current_gpr() -> str | None:
        try:
            return router.bound_gpr()
        except Exception:
            return None

    async def notify_if_changed(tools: list[types.Tool], session: Any = None) -> None:
        names = sorted(t.name for t in tools)
        if advertised["names"] is not None and names != advertised["names"]:
            try:
                target = session or server.request_context.session
                await target.send_tool_list_changed()
            except Exception as e:
                log.debug("could not send tools/list_changed: %s", e)
        advertised["names"] = names
        advertised["live"] = fetched["live"]
        advertised["gpr"] = current_gpr()

    async def refresh_if_rebound(session: Any = None) -> None:
        """The project can be bound from the shell (ghidra-ctl open/load) without the router
        hearing of it, and the list may have come from a cache an older plugin wrote. When the
        binding differs from the one the list came from, or the list was not live, list again
        and tell the client if the tools changed."""
        gpr = await asyncio.to_thread(current_gpr)
        if advertised["names"] is None or (advertised["live"] and gpr == advertised["gpr"]):
            return
        tools = await asyncio.to_thread(all_tools)
        if fetched["live"] or gpr != advertised["gpr"]:
            await notify_if_changed(tools, session)

    async def watch_binding() -> None:
        """While the list the client holds is not live, look every few seconds for a project to
        come up (a shell bind), so the tools appear without waiting for the next tool call."""
        try:
            while not advertised["live"]:
                await asyncio.sleep(WATCH_SECONDS)
                if advertised["session"] is None:
                    continue
                gpr = await asyncio.to_thread(current_gpr)
                running = gpr is not None and any(
                    reg.same_path(i.gpr, gpr) for i in await asyncio.to_thread(reg.list_instances))
                if running:
                    await refresh_if_rebound(advertised["session"])
        except asyncio.CancelledError:
            pass
        except Exception as e:  # never let the watcher take the server down
            log.debug("binding watcher stopped: %s", e)
        finally:
            advertised["watch"] = None

    @server.list_tools()
    async def list_tools(req: types.ListToolsRequest) -> list[types.Tool]:
        tools = await asyncio.to_thread(all_tools)
        if req is None:
            # The mcp library lists tools for itself (req None) to refresh its schema cache while
            # serving a tools/call; the client holds the old list, so tell it when it changed.
            await notify_if_changed(tools)
            return tools
        advertised["names"] = sorted(t.name for t in tools)
        advertised["live"] = fetched["live"]
        advertised["gpr"] = await asyncio.to_thread(current_gpr)
        try:
            advertised["session"] = server.request_context.session
        except Exception:
            pass
        if not advertised["live"] and advertised["watch"] is None:
            advertised["watch"] = asyncio.get_running_loop().create_task(watch_binding())
        return tools

    def text_result(text: str, is_error: bool = False) -> types.CallToolResult:
        return types.CallToolResult(content=[types.TextContent(type="text", text=text)],
                                    isError=is_error)

    def local_call(name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        if name == "list_ghidra_instances":
            bound = router.bound_gpr()
            data = {"bound_project": bound,
                    "instances": [dict(i.to_dict(), bound=reg.same_path(i.gpr, bound))
                                  for i in reg.list_instances()]}
            return text_result(json.dumps(data, indent=1))
        inst = router.select(str(arguments.get("project", "")))
        return text_result(f"Bound to {inst.describe()}")

    def count(name: str, arguments: dict[str, Any], result: types.CallToolResult, ms: int,
              full: int) -> None:
        chars = sum(len(c.text) for c in result.content if isinstance(c, types.TextContent))
        try:
            bound = router.bound_gpr()
        except Exception:
            bound = None
        usage.record("tool", name, not result.isError, chars, ms, arguments.keys(),
                     Path(bound).stem if bound else None, full=full if full != chars else None)

    async def dispatch(name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        try:
            if name in LOCAL_NAMES:
                result = await asyncio.to_thread(local_call, name, arguments)
                if name == "select_ghidra_project":
                    await notify_if_changed(await asyncio.to_thread(all_tools))
                return result
            await refresh_if_rebound()
            raw = await asyncio.to_thread(
                router.forward, "tools/call", {"name": name, "arguments": arguments})
            return types.CallToolResult.model_validate(raw)
        except RouteError as e:
            return text_result(str(e), is_error=True)

    memory = answers.DecompileMemory()

    def keep_progress(result: types.CallToolResult) -> None:
        """Snapshot for the session-start hook (see progress.py)."""
        try:
            gpr = router.resolve().gpr
        except Exception:
            return
        progress.record(gpr, "\n".join(c.text for c in result.content
                                       if isinstance(c, types.TextContent)))

    def shape(name: str, args: dict[str, Any], result: types.CallToolResult, out_file: Any,
              since_last: bool) -> tuple[types.CallToolResult, int]:
        """since_last, output_file and the size limit; returns the result and the full size."""
        if not all(isinstance(c, types.TextContent) for c in result.content):
            return result, 0
        text = "\n".join(c.text for c in result.content)
        if name in answers.DIFF_TOOLS and not result.isError:
            try:
                bound = router.bound_gpr()
            except Exception:
                bound = None
            diffed = memory.diff(memory.key(name, bound, args), text, since_last)
            if diffed is not text:
                result = text_result(diffed)
                text = diffed
        if out_file and not result.isError:
            try:
                return text_result(answers.write_output(text, str(out_file), router.cwd)), len(text)
            except (OSError, ValueError) as e:
                return text_result(f"Could not write {out_file}: {e}", is_error=True), len(text)
        max_chars = answers.limit()
        if max_chars and len(text) > max_chars:
            return text_result(answers.cut(text, name, max_chars), result.isError), len(text)
        return result, len(text)

    @server.call_tool(validate_input=False)
    async def call_tool(name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        start = time.monotonic()
        args = dict(arguments or {})
        out_file = args.pop(answers.OUTPUT_FILE, None)
        since_last = bool(args.pop(answers.SINCE_LAST, False))
        result = await dispatch(name, args)
        if name == "project_progress" and not result.isError:
            await asyncio.to_thread(keep_progress, result)
        result, full = await asyncio.to_thread(shape, name, args, result, out_file, since_last)
        await asyncio.to_thread(count, name, arguments or {}, result,
                                int((time.monotonic() - start) * 1000), full)
        return result

    @server.list_prompts()
    async def list_prompts() -> list[types.Prompt]:
        try:
            raw = await asyncio.to_thread(router.forward, "prompts/list", None, 30)
        except RouteError:
            return []
        return [types.Prompt.model_validate(p) for p in raw.get("prompts", [])]

    @server.get_prompt()
    async def get_prompt(name: str, arguments: dict[str, str] | None) -> types.GetPromptResult:
        raw = await asyncio.to_thread(
            router.forward, "prompts/get", {"name": name, "arguments": arguments or {}})
        return types.GetPromptResult.model_validate(raw)

    return server


async def serve(router: Router) -> None:
    server = build_server(router)
    options = InitializationOptions(
        server_name="ghidra-mcp",
        server_version=__version__,
        capabilities=server.get_capabilities(
            notification_options=NotificationOptions(tools_changed=True),
            experimental_capabilities={},
        ),
        instructions=server_instructions(),
    )
    async with stdio_server() as (read, write):
        await server.run(read, write, options)


def main(argv: list[str] | None = None) -> None:
    ctl = reg.ctl_command()
    p = argparse.ArgumentParser(prog=ctl.replace("ghidra-ctl", "ghidra-mcp", 1),
                                description=__doc__.replace("ghidra-ctl", ctl),
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--cwd", help="working directory used to find the session's project")
    p.add_argument("-v", "--verbose", action="store_true")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING,
                        stream=sys.stderr, format="ghidra-mcp: %(message)s")
    asyncio.run(serve(Router(cwd=args.cwd)))


if __name__ == "__main__":
    main()
