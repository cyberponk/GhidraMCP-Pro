"""Session routing across parallel Ghidra instances (no Ghidra needed)."""

from __future__ import annotations

import os
import sys

import pytest

from conftest import make_instance
from ghidra_mcp_router import instances
from ghidra_mcp_router.router import RouteError, Router, server_instructions


def test_stale_entries_are_dropped(state):
    make_instance(state, "Dead", 8095, pid=2**22 + 12345)
    assert instances.list_instances() == []
    assert not (instances.instances_dir() / "port-8095.json").exists()


def test_entries_of_the_older_plugin_are_ignored_and_kept(state):
    make_instance(state, "Old", 8096, protocol=None)
    assert instances.list_instances() == []
    assert (instances.instances_dir() / "port-8096.json").exists()


def test_bound_session_routes_to_its_project(state):
    a = make_instance(state, "A", 8090)
    make_instance(state, "B", 8091)
    instances.bind_session("s1", a)
    assert Router(session_id="s1", cwd=str(state)).resolve().port == 8090


def test_unbound_session_uses_project_under_cwd_and_binds(state):
    make_instance(state, "A", 8090)
    b = make_instance(state, "B", 8091)
    r = Router(session_id="s2", cwd=str(state / "B"))
    assert r.resolve().port == 8091
    assert instances.load_session("s2")["current"] == b


def test_unrelated_session_is_refused(state, tmp_path_factory):
    make_instance(state, "A", 8090)
    with pytest.raises(RouteError) as e:
        Router(session_id="s3", cwd=str(tmp_path_factory.mktemp("elsewhere"))).resolve()
    assert e.value.code == "NO_PROJECT_BOUND"


def test_two_projects_under_cwd_is_ambiguous(state):
    make_instance(state, "A", 8090)
    make_instance(state, "B", 8091)
    with pytest.raises(RouteError) as e:
        Router(session_id="s9", cwd=str(state)).resolve()
    assert e.value.code == "AMBIGUOUS_PROJECT"


def test_bound_project_not_running(state):
    instances.bind_session("s4", str(state / "Gone" / "Gone.gpr"))
    with pytest.raises(RouteError) as e:
        Router(session_id="s4", cwd=str(state)).resolve()
    assert e.value.code == "NOT_RUNNING"


def test_select_by_name(state):
    make_instance(state, "A", 8090)
    make_instance(state, "B", 8091)
    r = Router(session_id="s6", cwd=str(state))
    assert r.select("B").port == 8091
    assert r.resolve().port == 8091


def test_other_sessions_using(state):
    a = make_instance(state, "A", 8090)
    instances.bind_session("s7", a, claude_pid=os.getpid())
    instances.bind_session("s8", a, claude_pid=os.getpid())
    assert instances.other_sessions_using(a, "s7") == ["s8"]
    instances.unbind_project_everywhere(a)
    assert instances.other_sessions_using(a, "s7") == []


def test_forward_sends_project_header(plugin, state):
    r = Router(session_id="s10", cwd=str(state / "P"))
    out = r.forward("tools/call", {"name": "decompile_function", "arguments": {"address": "0x10"}})
    assert out["content"][0]["text"].startswith("decompile_function")


def test_wrong_project_is_refused_by_the_plugin(plugin, state):
    # the registry says port X serves Q, but the process there has P open (e.g. a reused port)
    q = make_instance(state, "Q", plugin.port)
    instances.bind_session("s11", q)
    with pytest.raises(RouteError) as e:
        Router(session_id="s11", cwd=str(state)).forward("tools/list")
    assert e.value.code == "WRONG_PROJECT"


def test_not_ready_is_reported(plugin, state):
    plugin.ready = False
    with pytest.raises(RouteError) as e:
        Router(session_id="s12", cwd=str(state / "P")).forward("tools/list")
    assert e.value.code == "NOT_READY"


def test_unreachable_port_is_not_running(state):
    a = make_instance(state, "A", 1)  # nothing listens on port 1
    instances.bind_session("s13", a)
    with pytest.raises(RouteError) as e:
        Router(session_id="s13", cwd=str(state)).forward("tools/list")
    assert e.value.code == "NOT_RUNNING"


@pytest.mark.parametrize("argv0, want", [
    ("/home/u/.local/bin/ghidra-mcp-next", "ghidra-ctl-next"),  # pipx install --suffix=-next
    ("/home/u/.local/bin/ghidra-ctl-next", "ghidra-ctl-next"),
    ("ghidra-mcp", "ghidra-ctl"),
    (r"C:\Users\u\.local\bin\ghidra-mcp-next.exe", "ghidra-ctl-next"),
    (r"C:\Users\u\.local\bin\ghidra-ctl.exe", "ghidra-ctl"),
    ("/venv/lib/ghidra_mcp_router/router.py", "ghidra-ctl"),  # python -m
    ("/venv/bin/pytest", "ghidra-ctl"),
    ("", "ghidra-ctl"),
])
def test_ctl_command_follows_the_installed_name(argv0, want):
    assert instances.ctl_command(argv0) == want


def test_instructions_and_errors_name_this_installations_ctl(state, monkeypatch, tmp_path_factory):
    # installed with a suffix, plain "ghidra-ctl" may be another tool (the older stack's)
    monkeypatch.setattr(sys, "argv", ["/home/u/.local/bin/ghidra-mcp-next"])
    assert "run `ghidra-ctl-next open <project.gpr>`" in server_instructions()
    with pytest.raises(RouteError) as e:
        Router(session_id="s14", cwd=str(tmp_path_factory.mktemp("elsewhere"))).resolve()
    assert "Run ghidra-ctl-next open <project.gpr>" in str(e.value)
    with pytest.raises(RouteError) as e:
        Router(session_id="s15", cwd=str(state)).select("Nope")
    assert "To start one: ghidra-ctl-next open" in str(e.value)
    instances.bind_session("s16", str(state / "Gone" / "Gone.gpr"))
    with pytest.raises(RouteError) as e:
        Router(session_id="s16", cwd=str(state)).resolve()
    assert "Start it with: ghidra-ctl-next open" in str(e.value)


def test_decompile_memory_returns_only_changes():
    from ghidra_mcp_router.answers import DecompileMemory
    m = DecompileMemory(size=2)
    k = m.key("decompile_function", "/p/P.gpr", {"address": "0x10"})
    first = "int f(int a) {\n  return a + 1;\n}"
    assert m.diff(k, first, since_last=True) is first  # nothing seen yet: full text
    assert m.diff(k, first, since_last=True) == "-- unchanged since the last call (3 lines) --"
    changed = "int f(int count) {\n  return count + 1;\n}"
    out = m.diff(k, changed, since_last=True)
    assert out.startswith("-- changed since the last call")
    assert "-int f(int a) {" in out and "+int f(int count) {" in out and "+  return count + 1;" in out
    assert m.diff(k, changed, since_last=False) is changed  # without since_last: full text, remembered
    for i in range(3):  # bounded
        m.diff(m.key("decompile_function", None, {"address": str(i)}), "x", False)
    assert len(m.seen) == 2
