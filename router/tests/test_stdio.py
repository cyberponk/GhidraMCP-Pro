"""The real ghidra-mcp process over stdio, talking to a fake plugin."""

from __future__ import annotations

import asyncio
import json
import os
import sys

from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client

from ghidra_mcp_router import instances, usage


async def _session(env, fn):
    params = StdioServerParameters(command=sys.executable,
                                   args=["-m", "ghidra_mcp_router.router"], env=env)
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            return await fn(s)


def _env(state, session, cwd):
    env = dict(os.environ)
    env.update(GHIDRA_MCP_STATE_DIR=str(state / "state"), CLAUDE_CODE_SESSION_ID=session,
               CLAUDE_PROJECT_DIR=str(cwd), PYTHONPATH=os.pathsep.join(sys.path))
    return env


def test_tools_are_forwarded_and_local_tools_win(plugin, state):
    async def run(s):
        names = [t.name for t in (await s.list_tools()).tools]
        res = await s.call_tool("decompile_function", {"address": "0x42"})
        bad = await s.call_tool("boom", {})
        inst = await s.call_tool("list_ghidra_instances", {})
        return names, res, bad, inst

    names, res, bad, inst = asyncio.run(_session(_env(state, "st1", state / "P"), run))
    assert names.count("select_ghidra_project") == 1  # local tool shadows the remote one
    assert "decompile_function" in names and "list_ghidra_instances" in names
    assert res.content[0].text == 'decompile_function {"address": "0x42"}' and not res.isError
    assert bad.isError
    assert '"bound": true' in inst.content[0].text
    # every call is counted: name, ok, size of the answer, argument names (no values)
    summary = usage.summarize(_events(state))
    tools = summary["stats"]["tool"]
    assert tools["decompile_function"]["calls"] == 1 and tools["decompile_function"]["errors"] == 0
    assert tools["decompile_function"]["chars"] == len(res.content[0].text)
    assert tools["decompile_function"]["args"] == {"address": 1}
    assert tools["boom"]["errors"] == 1 and tools["list_ghidra_instances"]["calls"] == 1


def _events(state):
    old = os.environ.get("GHIDRA_MCP_STATE_DIR")
    os.environ["GHIDRA_MCP_STATE_DIR"] = str(state / "state")
    try:
        return usage.events()
    finally:
        if old is None:
            os.environ.pop("GHIDRA_MCP_STATE_DIR")
        else:
            os.environ["GHIDRA_MCP_STATE_DIR"] = old


def test_unbound_session_gets_cached_tools_and_a_clear_error(plugin, state, tmp_path_factory):
    elsewhere = tmp_path_factory.mktemp("elsewhere")
    # first a bound session fills the tool cache
    asyncio.run(_session(_env(state, "st2", state / "P"), lambda s: s.list_tools()))

    async def run(s):
        names = [t.name for t in (await s.list_tools()).tools]
        res = await s.call_tool("decompile_function", {"address": "0x42"})
        return names, res

    names, res = asyncio.run(_session(_env(state, "st3", elsewhere), run))
    assert "decompile_function" in names
    assert res.isError and "NO_PROJECT_BOUND" in res.content[0].text


def test_output_file_and_answer_limit(plugin, state):
    env = _env(state, "st3", state / "P")
    env["GHIDRA_MCP_MAX_ANSWER"] = "1000"

    async def run(s):
        tools = {t.name: t for t in (await s.list_tools()).tools}
        to_file = await s.call_tool("decompile_function", {"address": "0x42", "output_file": "out/f.c"})
        big = await s.call_tool("big", {})
        big_file = await s.call_tool("big", {"output_file": str(state / "big.txt")})
        return tools, to_file, big, big_file

    tools, to_file, big, big_file = asyncio.run(_session(env, run))
    assert "output_file" in tools["decompile_function"].inputSchema["properties"]
    assert "output_file" not in tools["list_ghidra_instances"].inputSchema.get("properties", {})
    written = state / "P" / "out" / "f.c"  # relative to the project directory
    assert to_file.content[0].text.startswith(f"Wrote 38 chars, 1 lines to {written}")
    assert written.read_text() == 'decompile_function {"address": "0x42"}'  # output_file not forwarded
    text = big.content[0].text
    assert len(text) < 1300 and text.startswith("line 0\nline 1\n")
    assert "-- answer cut at" in text and "of 48890 chars. Full answer: " in text
    kept = text.split("Full answer: ")[1].split(" Search")[0]
    assert open(kept).read().count("\n") == 5000
    assert big_file.content[0].text.startswith("Wrote 48890 chars, 5000 lines to ")
    events = {e["n"] + str(e.get("a")): e for e in _events(state)}
    assert events["big['output_file']"]["f"] == 48890 and events["big['output_file']"]["c"] < 200


def test_since_last_on_decompile_function(plugin, state):
    async def run(s):
        tools = {t.name: t for t in (await s.list_tools()).tools}
        first = await s.call_tool("decompile_function", {"address": "0x42", "since_last": True})
        again = await s.call_tool("decompile_function", {"address": "0x42", "since_last": True})
        return tools, first, again

    tools, first, again = asyncio.run(_session(_env(state, "st4", state / "P"), run))
    assert "since_last" in tools["decompile_function"].inputSchema["properties"]
    assert first.content[0].text == 'decompile_function {"address": "0x42"}'  # since_last not forwarded
    assert again.content[0].text == "-- unchanged since the last call (1 lines) --"



def test_project_progress_is_kept_for_the_next_session(plugin, state):
    from ghidra_mcp_router import progress

    async def run(s):
        return await s.call_tool("project_progress", {})

    env = _env(state, "st5", state / "P")
    asyncio.run(_session(env, run))
    os.environ["GHIDRA_MCP_STATE_DIR"] = env["GHIDRA_MCP_STATE_DIR"]  # same state as the router
    snap = progress.load(plugin.gpr)
    assert list(snap) == ["/fw.bin"] and "named 10 (25%)" in snap["/fw.bin"]["text"]


def test_tool_profile_hides_unused_tools_but_they_still_work(plugin, state):
    from ghidra_mcp_router import profile
    os.environ["GHIDRA_MCP_STATE_DIR"] = str(state / "state")
    try:
        profile.save({"enabled": True, "keep": [], "hide": []})
    finally:
        os.environ.pop("GHIDRA_MCP_STATE_DIR")

    async def run(s):
        names = [t.name for t in (await s.list_tools()).tools]
        res = await s.call_tool("rare_tool", {})
        return names, res, s

    env = _env(state, "pr1", state / "P")
    names, res, _ = asyncio.run(_session(env, run))
    assert "rare_tool" not in names  # not kept, not core
    assert "decompile_function" in names and "list_ghidra_instances" in names  # core / router's own
    assert res.content[0].text.startswith("rare_tool") and not res.isError  # still callable

    async def instructions(s):
        return [t.name for t in (await s.list_tools()).tools]

    names = asyncio.run(_session({**env, "GHIDRA_MCP_PROFILE": "off"}, instructions))
    assert "rare_tool" in names


async def _session_notified(env, fn):
    """Like _session, but also collects the server's notifications."""
    seen: list = []

    async def handler(msg):
        if not isinstance(msg, Exception):
            seen.append(getattr(getattr(msg, "root", msg), "method", None))

    params = StdioServerParameters(command=sys.executable,
                                   args=["-m", "ghidra_mcp_router.router"], env=env)
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w, message_handler=handler) as s:
            await s.initialize()
            return await fn(s, seen)


def _stale_cache(state):
    d = state / "state"
    d.mkdir(parents=True, exist_ok=True)
    (d / "tool-cache.json").write_text(json.dumps({"tools": [
        {"name": "old_tool", "description": "from an older plugin", "inputSchema": {"type": "object"}}]}))


def test_shell_bind_refreshes_a_stale_cached_list_on_the_next_call(plugin, state, tmp_path_factory):
    """Issue 2026-12-08-router-stale-tool-cache: unbound start, then ghidra-ctl open binds."""
    _stale_cache(state)
    env = _env(state, "st9", tmp_path_factory.mktemp("elsewhere"))
    env["GHIDRA_MCP_WATCH_SECONDS"] = "600"  # only the call path here

    async def run(s, seen):
        before = [t.name for t in (await s.list_tools()).tools]
        os.environ["GHIDRA_MCP_STATE_DIR"] = str(state / "state")
        instances.bind_session("st9", str(state / "P" / "P.gpr"))  # what ghidra-ctl open does
        # a raw tools/call: ClientSession.call_tool would first re-list tools on its own
        res = await s.send_request(types.ClientRequest(types.CallToolRequest(
            params=types.CallToolRequestParams(name="decompile_function", arguments={"address": "0x42"}))),
            types.CallToolResult)
        await asyncio.sleep(0.2)
        after = [t.name for t in (await s.list_tools()).tools]
        return before, res, after, list(seen)

    before, res, after, seen = asyncio.run(_session_notified(env, run))
    assert "old_tool" in before and "decompile_function" not in before
    assert not res.isError
    assert "notifications/tools/list_changed" in seen
    assert "decompile_function" in after and "old_tool" not in after


def test_shell_bind_is_noticed_without_a_call(plugin, state, tmp_path_factory):
    _stale_cache(state)
    env = _env(state, "st10", tmp_path_factory.mktemp("elsewhere"))
    env["GHIDRA_MCP_WATCH_SECONDS"] = "0.2"

    async def run(s, seen):
        await s.list_tools()
        os.environ["GHIDRA_MCP_STATE_DIR"] = str(state / "state")
        instances.bind_session("st10", str(state / "P" / "P.gpr"))
        for _ in range(50):
            if "notifications/tools/list_changed" in seen:
                break
            await asyncio.sleep(0.1)
        return list(seen)

    assert "notifications/tools/list_changed" in asyncio.run(_session_notified(env, run))


def test_output_file_stays_inside_allowed_directories(plugin, state):
    env = _env(state, "st11", state / "P")
    home_file = os.path.expanduser("~/ghidra-mcp-should-not-exist.txt")

    async def run(s):
        up = await s.call_tool("decompile_function", {"address": "0x42", "output_file": "../" * 30 + "x.txt"})
        home = await s.call_tool("decompile_function", {"address": "0x42", "output_file": home_file})
        return up, home

    up, home = asyncio.run(_session(env, run))
    assert up.isError and "must be inside" in up.content[0].text
    assert home.isError and not os.path.exists(home_file)
