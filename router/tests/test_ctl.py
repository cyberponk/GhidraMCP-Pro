"""ghidra-ctl against a fake plugin (no Ghidra needed)."""

from __future__ import annotations

import json
import os
import sys
import zipfile
from pathlib import Path

from ghidra_mcp_router import ctl, instances


def test_save_instance_reports_saved_then_unchanged(plugin):
    inst = instances.list_instances()[0]
    ok, msg = ctl.save_instance(inst)
    assert ok and "/fw.bin=saved" in msg
    ok, msg = ctl.save_instance(inst)
    assert ok and "/fw.bin=unchanged" in msg


def test_hook_stop_saves_only_the_sessions_projects(plugin, state, capsys):
    rc = ctl.hook_stop({"session_id": "nobody"})
    assert rc == 0 and plugin.dirty == ["/fw.bin"]
    instances.bind_session("s1", plugin.gpr)
    assert ctl.hook_stop({"session_id": "s1"}) == 0
    assert plugin.dirty == []
    assert capsys.readouterr().out == ""  # no systemMessage when all went well


def test_current_program_and_programs_endpoint(plugin):
    inst = instances.list_instances()[0]
    health = instances.call(inst.port, "GET", "control/health", gpr=inst.gpr)
    assert ctl.current_program(health) == "/fw.bin"
    assert instances.call(inst.port, "GET", "control/programs", gpr=inst.gpr) == ["/fw.bin", "/lib/libc.so"]


def test_extension_flavor(tmp_path, monkeypatch):
    monkeypatch.setattr(ctl, "SETTINGS_ROOT", tmp_path)
    assert ctl.extension_flavor("9.9") is None
    other = tmp_path / "ghidra_9.9_PUBLIC" / "Extensions" / "GhidraMCP" / "lib"
    other.mkdir(parents=True)
    with zipfile.ZipFile(other / "GhidraMCP.jar", "w") as z:
        z.writestr("com/example/GhidraMCPPlugin.class", b"")
    assert ctl.extension_flavor("9.9") == "other"
    lib = ctl.extension_dir("9.9") / "lib"
    lib.mkdir(parents=True)
    with zipfile.ZipFile(lib / "GhidraMCP-Pro.jar", "w") as z:
        z.writestr("com/example/Unrelated.class", b"")
    assert ctl.extension_flavor("9.9") == "other"
    with zipfile.ZipFile(lib / "GhidraMCP-Pro.jar", "w") as z:
        z.writestr(ctl.EXTENSION_MARKER, b"")
    assert ctl.extension_flavor("9.9") == "native"


def test_pin_is_recorded_only_after_a_successful_launch(state, monkeypatch):
    gpr = str(state / "X.gpr")
    _versions(monkeypatch, {"12.1.4": 32, "12.2": 33})
    assert ctl.choose_version(gpr, "12.1.4", False) == ("12.1.4", "12.1.4")
    assert instances.get_pin(gpr) is None  # nothing recorded before Ghidra really started
    ctl.record_pin(gpr, "12.1.4")  # an older version than the newest = upgrade declined
    assert instances.get_pin_entry(gpr)["declined_upgrade"] == "12.2"
    ctl.record_pin(gpr, "12.2")
    entry = instances.get_pin_entry(gpr)
    assert entry["ghidra_version"] == "12.2" and "declined_upgrade" not in entry


# ---- version choice ---------------------------------------------------------------------------


def _versions(monkeypatch, formats, stored=None):
    """Installed versions with their program formats; stored = the project's format."""
    monkeypatch.setattr(ctl, "DEFAULT_VERSION", None)
    monkeypatch.setattr(ctl, "installed_versions", lambda: {v: None for v in formats})
    monkeypatch.setattr(ctl, "install_dir", lambda v: None)
    monkeypatch.setattr(ctl, "program_db_version", lambda v: formats.get(v))
    monkeypatch.setattr(ctl, "project_db_version", lambda gpr: stored)


def test_new_or_up_to_date_projects_use_the_newest_version(state, monkeypatch):
    gpr = str(state / "X.gpr")
    _versions(monkeypatch, {"12.1.4": 32, "12.2": 33}, stored=None)
    assert ctl.choose_version(gpr, None, False) == ("12.2", None)
    _versions(monkeypatch, {"12.1.4": 32, "12.2": 33}, stored=33)
    assert ctl.choose_version(gpr, None, False) == ("12.2", None)
    instances.set_pin(gpr, "12.1.4", declined="12.2")  # files were upgraded meanwhile: newest
    assert ctl.choose_version(gpr, None, False) == ("12.2", None)


def test_old_format_project_needs_a_decision(state, monkeypatch):
    gpr = str(state / "X.gpr")
    _versions(monkeypatch, {"12.1.4": 32, "12.2": 33}, stored=32)
    try:
        ctl.choose_version(gpr, None, False, interactive=False)
        raise AssertionError("no decision asked")
    except ctl.CtlError as e:
        assert e.code == ctl.UPGRADE_DECISION
        assert "--ghidra 12.2 (upgrade)" in str(e) and "--ghidra 12.1.4 (keep 12.1.4" in str(e)
    monkeypatch.setattr("builtins.input", lambda prompt: "u")
    assert ctl.choose_version(gpr, None, False, interactive=True) == ("12.2", "12.2")
    monkeypatch.setattr("builtins.input", lambda prompt: "keep")
    assert ctl.choose_version(gpr, None, False, interactive=True) == ("12.1.4", "12.1.4")


def test_declined_upgrade_is_not_asked_again_until_a_newer_ghidra(state, monkeypatch):
    gpr = str(state / "X.gpr")
    _versions(monkeypatch, {"12.1.4": 32, "12.2": 33}, stored=32)
    instances.set_pin(gpr, "12.1.4", declined="12.2")
    assert ctl.choose_version(gpr, None, False, interactive=False) == ("12.1.4", None)
    instances.set_pin(gpr, "12.2")  # chose the upgrade, files not saved yet
    assert ctl.choose_version(gpr, None, False, interactive=False) == ("12.2", None)
    instances.set_pin(gpr, "12.1.4", declined="12.2")
    _versions(monkeypatch, {"12.1.4": 32, "12.2": 33, "12.3": 34}, stored=32)
    try:
        ctl.choose_version(gpr, None, False, interactive=False)
        raise AssertionError("no decision asked")
    except ctl.CtlError as e:
        assert e.code == ctl.UPGRADE_DECISION and "--ghidra 12.3 (upgrade)" in str(e)


def test_requested_version_must_read_the_files(state, monkeypatch):
    gpr = str(state / "X.gpr")
    _versions(monkeypatch, {"12.1.4": 32, "12.2": 33}, stored=33)
    try:
        ctl.choose_version(gpr, "12.1.4", False)
        raise AssertionError("downgrade allowed")
    except ctl.CtlError as e:
        assert e.code == 4 and "reads up to 32" in str(e)
    _versions(monkeypatch, {"12.1.4": 32, "12.2": 33}, stored=32)
    instances.set_pin(gpr, "12.2")  # opened with 12.2 but never saved: 12.1.4 still reads it
    assert ctl.choose_version(gpr, "12.1.4", False) == ("12.1.4", "12.1.4")


def _class_file(field: str, value: int) -> bytes:
    """A minimal class with `static final int <field> = <value>` and a long constant before it."""
    import struct
    pool = [b"\x01" + struct.pack(">H", 1) + b"X", b"\x07" + struct.pack(">H", 1),
            b"\x05" + struct.pack(">q", 7),  # long: takes two slots (#3, #4)
            b"\x01" + struct.pack(">H", len(field)) + field.encode(), b"\x01" + struct.pack(">H", 1) + b"I",
            b"\x01" + struct.pack(">H", 13) + b"ConstantValue", b"\x03" + struct.pack(">i", value)]
    out = b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, 65, 9) + b"".join(pool)
    out += struct.pack(">HHHH", 0x21, 2, 0, 0)  # access, this, super, no interfaces
    out += struct.pack(">HHHHH", 1, 0x18, 5, 6, 1) + struct.pack(">HIH", 7, 2, 8)
    return out + struct.pack(">HH", 0, 0)


def test_class_constant_parser():
    data = _class_file("DB_VERSION", 33)
    assert ctl._class_int_constant(data, "DB_VERSION") == 33
    assert ctl._class_int_constant(data, "OTHER") is None


def test_program_format_of_installed_ghidra():
    """Against the real Ghidra installs when present (12.1.4 writes 32, 12.2 writes 33)."""
    import pytest
    found = {v: ctl.program_db_version(v) for v in ctl.installed_versions()}
    if not found:
        pytest.skip("no Ghidra installed")
    assert all(isinstance(v, int) and v > 20 for v in found.values()), found
    if "12.1.4" in found and "12.2" in found:
        assert (found["12.1.4"], found["12.2"]) == (32, 33)


def _program(rep, number, gbfs, content="Program"):
    d = rep / "idata" / "00"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{number}.prp").write_text(
        f'<FILE_INFO><BASIC_INFO><STATE NAME="CONTENT_TYPE" TYPE="string" VALUE="{content}" />'
        f'</BASIC_INFO></FILE_INFO>')
    db = d / f"~{number}.db"
    db.mkdir()
    for n, fmt in gbfs.items():
        record = b"\x00\x00\x00\x0aDB Version\x00\x00\x00" + bytes([len(str(fmt))]) + str(fmt).encode()
        (db / f"db.{n}.gbf").write_bytes(b"\x00" * 100 + record + b"\x00\x00\x00\x10Compiler" + b"\x00" * 50)


def test_project_format_is_read_from_the_newest_buffer_file(tmp_path):
    gpr = tmp_path / "P.gpr"
    gpr.touch()
    assert ctl.project_db_version(str(gpr)) is None  # new project
    rep = tmp_path / "P.rep"
    _program(rep, "00000000", {3: 33, 4: 32})  # db.4 is the current file
    _program(rep, "00000001", {2: 32})
    _program(rep, "00000002", {1: 99}, content="DataTypeArchive")  # not a program
    assert ctl.project_db_version(str(gpr)) == 32
    _program(rep, "00000003", {7: 33})
    assert ctl.project_db_version(str(gpr)) == 33


# ---- usage counters ---------------------------------------------------------------------------


def test_ctl_commands_are_counted_but_not_hooks(state, monkeypatch, capsys):
    from ghidra_mcp_router import usage
    import io
    monkeypatch.setattr(ctl, "installed_versions", lambda: {})
    monkeypatch.setattr(sys, "stdin", io.StringIO("{}"))
    for argv in (["status"], ["hook", "stop"]):
        try:
            ctl.main(argv)
        except SystemExit:
            pass
    stats = usage.summarize(usage.events())["stats"]
    assert stats["ctl"]["status"]["calls"] == 1 and "hook" not in stats["ctl"]
    usage.record("tool", "decompile_function", True, 120, 5, ["address", "program"], "P")
    usage.record("tool", "decompile_function", False, 30, 5, ["name"])
    summary = usage.summarize(usage.events(), ["decompile_function", "list_strings"])
    d = summary["stats"]["tool"]["decompile_function"]
    assert (d["calls"], d["errors"], d["chars"], d["args"]) == (2, 1, 150, {"address": 1, "name": 1})
    assert summary["unused_tools"] == ["list_strings"]
    capsys.readouterr()
    try:
        ctl.main(["usage"])
    except SystemExit:
        pass
    out = capsys.readouterr().out
    assert "decompile_function" in out and "status" in out


def test_install_extension_refuses_to_replace_another_plugin(tmp_path, monkeypatch, capsys):
    import pytest
    monkeypatch.setattr(ctl, "SETTINGS_ROOT", tmp_path)
    monkeypatch.setattr(ctl, "install_dir", lambda v: tmp_path)
    lib = tmp_path / "ghidra_9.9_PUBLIC" / "Extensions" / "GhidraMCP" / "lib"
    lib.mkdir(parents=True)
    with zipfile.ZipFile(lib / "GhidraMCP.jar", "w") as z:
        z.writestr("com/example/GhidraMCPPlugin.class", b"")
    args = ctl.build_parser().parse_args(["install-extension", "9.9", str(tmp_path / "none.zip")])
    with pytest.raises(ctl.CtlError) as e:
        ctl.cmd_install_extension(args)
    assert e.value.code == 4 and (lib / "GhidraMCP.jar").exists()


def test_help_and_hints_name_this_installations_ctl(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["/home/u/.local/bin/ghidra-ctl-next"])
    p = ctl.build_parser()
    assert p.prog == "ghidra-ctl-next"
    assert "ghidra-ctl-next open" in p.description and "ghidra-ctl open" not in p.description


def _fake_launch_env(state, monkeypatch):
    seen = {}
    monkeypatch.setattr(ctl, "install_dir", lambda v: state)
    monkeypatch.setattr(ctl, "require_native_extension", lambda v: None)
    monkeypatch.setattr(ctl, "check_memory", lambda *a: None)
    monkeypatch.setattr(ctl, "spawn_detached", lambda cmd, **kw: seen.update(kw["env"], cmd=cmd))
    monkeypatch.setattr(instances, "find_instance", lambda gpr: "inst")
    return seen


def test_ghidra_starts_minimized_unless_asked_to_show(state, monkeypatch):
    seen = _fake_launch_env(state, monkeypatch)
    ctl.launch(str(state / "X.gpr"), "12.2", [], timeout=5)
    assert seen["GHIDRA_MCP_MINIMIZED"] == "1" and seen["GHIDRA_MCP_AUTOLAUNCH"] == "1"
    ctl.launch(str(state / "X.gpr"), "12.2", [], timeout=5, minimized=False)
    assert seen["GHIDRA_MCP_MINIMIZED"] == "0"
    assert ctl.build_parser().parse_args(["open", "--show", "X.gpr"]).show


def test_project_is_backed_up_once_before_an_upgrade(tmp_path, monkeypatch, capsys):
    import zipfile as zf
    gpr = tmp_path / "P.gpr"
    gpr.touch()
    _program(tmp_path / "P.rep", "00000000", {4: 32})
    monkeypatch.setattr(ctl, "program_db_version", lambda v: {"12.1.4": 32, "12.2": 33}.get(v))
    assert ctl.backup_before_upgrade(str(gpr), "12.1.4") is None  # same format: nothing to do
    zip_path = ctl.backup_before_upgrade(str(gpr), "12.2")
    assert zip_path.name.startswith("P-before-ghidra-12.2-") and zip_path.suffix == ".zip"
    names = zf.ZipFile(zip_path).namelist()
    assert "P.gpr" in names and "P.rep/idata/00/~00000000.db/db.4.gbf" in [n.replace("\\", "/") for n in names]
    assert ctl.backup_before_upgrade(str(gpr), "12.2") == zip_path  # only once
    assert len(list(tmp_path.glob("*.zip"))) == 1


def test_heap_follows_project_size_unless_set(tmp_path, monkeypatch):
    for var in ("GHIDRA_GUI_MAXMEM", "GHIDRA_MAXMEM", "GHIDRA_MCP_HEAP"):
        monkeypatch.delenv(var, raising=False)
    gpr = tmp_path / "P.gpr"
    gpr.touch()
    assert ctl.heap_mb(str(gpr)) == ctl.HEAP_MIN_MB  # new project
    (tmp_path / "P.rep").mkdir()
    (tmp_path / "P.rep" / "big.gbf").write_bytes(b"\0" * (100 << 20))
    assert ctl.heap_mb(str(gpr)) == ctl.HEAP_MIN_MB + 400
    (tmp_path / "P.rep" / "huge.gbf").write_bytes(b"\0" * (300 << 20))
    assert ctl.heap_mb(str(gpr)) == ctl.HEAP_MAX_MB
    assert ctl.heap_mb(str(gpr), "2G") == 2048 and ctl.heap_mb(str(gpr), "1536m") == 1536
    assert ctl.heap_mb(str(gpr), "default") is None
    monkeypatch.setenv("GHIDRA_MCP_HEAP", "1G")
    assert ctl.heap_mb(str(gpr)) == 1024
    try:
        ctl.heap_mb(str(gpr), "lots")
        raise AssertionError("bad size accepted")
    except ctl.CtlError:
        pass
    monkeypatch.setenv("GHIDRA_GUI_MAXMEM", "4G")  # the user's own Ghidra setting wins
    assert ctl.heap_mb(str(gpr)) is None


def test_launch_passes_the_heap(state, monkeypatch):
    seen = _fake_launch_env(state, monkeypatch)
    monkeypatch.delenv("GHIDRA_GUI_MAXMEM", raising=False)
    ctl.launch(str(state / "X.gpr"), "12.2", [], timeout=5, heap=1600, mode="gui")
    assert seen["GHIDRA_GUI_MAXMEM"] == "1600M" and seen["cmd"][-1].endswith("X.gpr")
    seen.clear()
    ctl.launch(str(state / "X.gpr"), "12.2", [], timeout=5, heap=1600)  # headless: launch.sh arg
    assert "GHIDRA_GUI_MAXMEM" not in seen
    cmd = seen["cmd"]
    assert cmd[1:5] == ["fg", "jdk", "Ghidra-MCP", "1600M"] and ctl.SERVER_CLASS in cmd
    assert cmd[-2].endswith("X.gpr") and cmd[-1] == seen["GHIDRA_MCP_PORT"]


def test_pins_keep_version_and_mode_apart(state):
    gpr = str(state / "P.gpr")
    assert instances.get_mode(gpr) is None
    instances.set_pin(gpr, "12.1.4", declined="12.2")
    instances.set_mode(gpr, "gui")
    assert instances.get_pin(gpr) == "12.1.4" and instances.get_mode(gpr) == "gui"
    instances.set_pin(gpr, "12.2")
    entry = instances.get_pin_entry(gpr)
    assert entry["mode"] == "gui" and "declined_upgrade" not in entry
    instances.set_pin(gpr, None)
    assert instances.get_pin_entry(gpr) == {"mode": "gui"}


def test_mode_choice(state, monkeypatch):
    gpr = str(state / "P.gpr")
    monkeypatch.delenv("GHIDRA_MCP_MODE", raising=False)
    assert ctl.choose_mode(gpr, None) == "headless"  # existing project, nothing recorded
    monkeypatch.setenv("GHIDRA_MCP_MODE", "gui")
    assert ctl.choose_mode(gpr, None) == "gui"
    monkeypatch.delenv("GHIDRA_MCP_MODE")
    try:
        ctl.choose_mode(gpr, None, new_project=True, interactive=False)
        raise AssertionError("no decision asked for a new project")
    except ctl.CtlError as e:
        assert e.code == ctl.MODE_DECISION and "--headless or --gui" in str(e)
    monkeypatch.setattr("builtins.input", lambda prompt: "g")
    assert ctl.choose_mode(gpr, None, new_project=True, interactive=True) == "gui"
    assert ctl.choose_mode(gpr, "headless", new_project=True) == "headless"
    instances.set_mode(gpr, "gui")
    assert ctl.choose_mode(gpr, None, new_project=True) == "gui"  # recorded: not asked again
    p = ctl.build_parser()
    assert ctl.requested_mode(p.parse_args(["open", "X.gpr"])) is None
    assert ctl.requested_mode(p.parse_args(["open", "--show", "X.gpr"])) == "gui"
    assert ctl.requested_mode(p.parse_args(["load", "--headless", "X.gpr"])) == "headless"
    assert ctl.requested_mode(p.parse_args(["import", "--gui", "X.gpr", "f.bin"])) == "gui"


def test_import_into_a_new_project_asks_for_the_mode_first(state, monkeypatch, capsys):
    _versions(monkeypatch, {"12.2": 33})
    ran = []
    monkeypatch.setattr(ctl.subprocess, "call", lambda cmd, **kw: ran.append(cmd) or 0)
    monkeypatch.setattr(ctl, "check_memory", lambda *a: None)
    monkeypatch.setattr(ctl.sys.stdin, "isatty", lambda: False, raising=False)
    gpr = state / "New.gpr"
    args = ctl.build_parser().parse_args(["import", str(gpr), "fw.bin"])
    try:
        ctl.cmd_import(args)
        raise AssertionError("imported without asking")
    except ctl.CtlError as e:
        assert e.code == ctl.MODE_DECISION and not ran
    args = ctl.build_parser().parse_args(["import", "--gui", str(gpr), "fw.bin"])
    monkeypatch.setattr(ctl, "install_dir", lambda v: state)
    assert ctl.cmd_import(args) == 0 and ran
    assert instances.get_mode(str(gpr)) == "gui"


def test_open_switches_a_running_project_to_the_requested_mode(plugin, state, monkeypatch, capsys):
    gpr = plugin.gpr
    closed, launched = [], []
    monkeypatch.setattr(ctl, "close_instance",
                        lambda inst, force, kill, timeout, unbind=True: closed.append(unbind) or True)
    monkeypatch.setattr(ctl, "choose_version", lambda *a, **k: ("12.2", None))
    monkeypatch.setattr(ctl, "backup_before_upgrade", lambda *a: None)
    monkeypatch.setattr(ctl, "heap_mb", lambda *a: None)
    real = instances.find_instance(gpr)

    def fake_launch(gpr_, version, programs, timeout, ignore, minimized, heap, mode):
        launched.append(mode)
        return real
    monkeypatch.setattr(ctl, "launch", fake_launch)
    # the fake plugin registers as a GUI instance: same mode attaches, the other one restarts
    assert ctl.cmd_open(ctl.build_parser().parse_args(["open", "--no-bind", "--gui", gpr])) == 0
    assert not closed and not launched and instances.get_mode(gpr) == "gui"
    assert ctl.cmd_open(ctl.build_parser().parse_args(["open", "--no-bind", "--headless", gpr])) == 0
    assert closed == [False] and launched == ["headless"] and instances.get_mode(gpr) == "headless"



def test_progress_digest_and_merge(state):
    from conftest import PROGRESS
    from ghidra_mcp_router import progress
    gpr = str(state / "P.gpr")
    progress.record(gpr, PROGRESS)
    progress.record(gpr, PROGRESS.replace("/fw.bin", "/lib/libc.so (x)", 1))  # merged, not replaced
    snap = progress.load(gpr)
    assert sorted(snap) == ["/fw.bin", "/lib/libc.so (x)"]
    assert progress.digest("/fw.bin", snap["/fw.bin"]["text"]) == (
        "fw.bin: 40 functions, 25% named, 10% signatures, 5% commented, "
        "12 instructions outside functions, 2 findings")
    progress.record(gpr, "not a progress answer")
    assert len(progress.load(gpr)) == 2


def test_session_start_report(plugin, state, monkeypatch, capsys):
    from conftest import PROGRESS
    from ghidra_mcp_router import progress
    # a stopped project next to the running one, with a remembered mode/version
    (state / "Q.rep").mkdir()
    (state / "Q.gpr").touch()
    instances.set_pin(str(state / "Q.gpr"), "12.1.4")
    instances.set_mode(str(state / "Q.gpr"), "gui")
    progress.record(plugin.gpr, PROGRESS)
    instances.bind_session("s1", plugin.gpr)
    text = ctl.session_start_report({"cwd": str(state), "session_id": "s1"})
    assert f"{Path('P') / 'P.gpr'}: running, Ghidra 12.2 gui, port" in text and "bound to this session" in text
    assert "Q.gpr: not running (gui, Ghidra 12.1.4)" in text
    assert "fw.bin: 40 functions, 25% named" in text
    assert ctl.session_start_report({"cwd": str(state / "P" / "nothing"), "session_id": "s2"}) == ""
    monkeypatch.setattr(ctl, "read_hook_input", lambda: {"cwd": str(state), "session_id": "s1"})
    assert ctl.cmd_hook(ctl.build_parser().parse_args(["hook", "session-start"])) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["hookSpecificOutput"]["additionalContext"] == text == out["systemMessage"]


def test_close_keeps_a_progress_snapshot(plugin, state, monkeypatch):
    from ghidra_mcp_router import progress
    inst = instances.find_instance(plugin.gpr)
    monkeypatch.setattr(instances, "call", lambda *a, **k: (_ for _ in ()).throw(
        instances.CallError("X", "stop here")))
    assert not ctl.close_instance(inst, False, False, 1)
    assert "/fw.bin" in progress.load(plugin.gpr)


def _rc(argv):
    try:
        ctl.main(argv)
    except SystemExit as e:
        return e.code or 0
    return 0


def _usage_events(state, names_days):
    """Writes tool events: [(name, days_ago), ...]."""
    import time as _t
    d = state / "state" / "usage"
    d.mkdir(parents=True, exist_ok=True)
    with open(d / "usage-test.jsonl", "a") as f:
        for name, ago in names_days:
            t = _t.strftime("%Y-%m-%dT%H:%M:%S", _t.localtime(_t.time() - ago * 86400))
            f.write(json.dumps({"t": t, "k": "tool", "n": name, "ok": True, "c": 10, "ms": 1}) + "\n")


def test_tool_profile_suggest_apply_and_edit(state, capsys):
    from ghidra_mcp_router import profile
    (state / "state").mkdir(parents=True, exist_ok=True)
    (state / "state" / "tool-cache.json").write_text(json.dumps({"tools": [
        {"name": n} for n in ("decompile_function", "rare_tool", "emulate", "apply_svd")]}))
    _usage_events(state, [("emulate", 1), ("emulate", 2)])
    assert _rc(["profile", "suggest"]) == 0
    out = capsys.readouterr().out
    assert "2 tool calls" in out and "Too little data" in out
    assert "keep (2): decompile_function, emulate 2x" in out and "hide (2): apply_svd, rare_tool" in out
    # thin data: apply refuses unless asked
    assert _rc(["profile", "apply"]) != 0
    assert "NOT APPLIED" in "".join(capsys.readouterr())
    assert not profile.load()
    assert _rc(["profile", "apply", "--thin-data-ok"]) == 0
    assert profile.hidden(["decompile_function", "rare_tool", "emulate", "apply_svd"]) == {"rare_tool", "apply_svd"}
    capsys.readouterr()
    assert _rc(["profile", "keep", "apply_svd"]) == 0
    assert profile.hidden(["rare_tool", "apply_svd"]) == {"rare_tool"}
    assert _rc(["profile", "hide", "emulate", "decompile_function"]) == 0
    assert "core tools and stay listed" in capsys.readouterr().out
    assert profile.hidden(["decompile_function", "emulate"]) == {"emulate"}
    assert _rc(["profile", "keep", "nope"]) != 0
    assert _rc(["profile", "off"]) == 0
    assert profile.hidden(["rare_tool"]) == set() and "Tool profile OFF" in capsys.readouterr().out
    assert _rc(["profile", "on"]) == 0
    assert profile.hidden(["rare_tool"]) == {"rare_tool"}
    assert profile.load()["hide"] == ["emulate"]  # the core tool is not stored
    # enough data: no flag needed; your own keep/hide choices survive the rebuild
    _usage_events(state, [("rare_tool", 20)] + [("emulate", 3)] * 200)
    assert _rc(["profile", "apply"]) == 0
    assert profile.load()["keep"] == ["decompile_function", "emulate", "rare_tool"]
    assert profile.hidden(["rare_tool", "apply_svd", "emulate"]) == {"emulate"}
    assert _rc(["profile", "keep", "emulate"]) == 0
    assert profile.hidden(["rare_tool", "apply_svd", "emulate"]) == set()


def _close_spy(monkeypatch):
    closed = []
    monkeypatch.setattr(ctl, "close_instance",
                        lambda inst, force, kill, timeout, unbind=True:
                        closed.append((inst.project, force)) or True)
    return closed


def test_session_end_closes_every_instance_when_no_other_claude_runs(plugin, state, monkeypatch):
    closed = _close_spy(monkeypatch)
    monkeypatch.setattr(instances, "claude_processes", lambda: {111})  # only the ending session
    args = ctl.build_parser().parse_args(
        ["close", "--session", "gone", "--only-unshared", "--all-if-last", "--claude-pid", "111"])
    assert ctl.cmd_close(args) == 0  # no project bound to "gone": still closes the rest
    assert closed == [("P", False)]  # saved first, never forced


def test_session_end_keeps_other_instances_while_claude_runs(plugin, state, monkeypatch, capsys):
    closed = _close_spy(monkeypatch)
    monkeypatch.setattr(instances, "claude_processes", lambda: {111, 222})
    args = ctl.build_parser().parse_args(
        ["close", "--session", "gone", "--all-if-last", "--claude-pid", "111"])
    assert ctl.cmd_close(args) == 0 and closed == []
    assert "pid 222" in capsys.readouterr().out
    monkeypatch.setattr(instances, "claude_processes", lambda: None)  # cannot tell: keep open
    assert ctl.cmd_close(args) == 0 and closed == []


def test_session_end_hook_asks_for_the_last_session_close(state, monkeypatch):
    spawned = []
    monkeypatch.setattr(ctl, "spawn_detached", lambda cmd, **kw: spawned.append(cmd))
    monkeypatch.setenv("CLAUDE_PID", "4242")
    assert ctl.hook_session_end({"session_id": "s1", "reason": "other"}) == 0
    assert "--all-if-last" in spawned[0] and spawned[0][-2:] == ["--claude-pid", "4242"]
    assert ctl.hook_session_end({"session_id": "s1", "reason": "clear"}) == 0 and len(spawned) == 1


def test_session_end_shows_a_ghidra_it_could_not_close(plugin, state, monkeypatch, capsys):
    monkeypatch.setattr(ctl, "close_instance", lambda inst, force, kill, timeout, unbind=True: False)
    monkeypatch.setattr(instances, "claude_processes", lambda: {111})
    notes, shows = [], []
    monkeypatch.setattr(ctl, "notify", lambda title, body: notes.append(title))
    real_call = instances.call

    def call(port, method, path, *a, **kw):
        if path == "control/show":
            shows.append(port)
            return {"headless": False, "shown": 2}
        return real_call(port, method, path, *a, **kw)
    monkeypatch.setattr(instances, "call", call)
    args = ctl.build_parser().parse_args(
        ["close", "--session", "gone", "--all-if-last", "--claude-pid", "111"])
    assert ctl.cmd_close(args) == 1
    assert shows == [plugin.port] and notes == ["Ghidra left open: P"]
    assert "LEFT OPEN  P: its window is shown" in capsys.readouterr().out
    # a plain `ghidra-ctl close` that fails leaves Ghidra alone (the user is right there)
    instances.bind_session("s1", plugin.gpr)
    assert ctl.cmd_close(ctl.build_parser().parse_args(["close", "--session", "s1"])) == 1
    assert len(shows) == 1


def test_session_start_hook_writes_its_log(plugin, state, monkeypatch, capsys):
    log = instances.state_dir() / "logs" / "session-start.log"
    assert ctl.hook_session_start({"cwd": str(state), "session_id": "s1", "source": "startup"}) == 0
    assert ctl.hook_session_start({"cwd": str(state / "P" / "nothing"), "session_id": "s2"}) == 0
    lines = log.read_text().splitlines()
    assert "session s1 (startup)" in lines[0] and lines[0].endswith("reported 1 project(s)")
    assert lines[1].endswith("no Ghidra project here (silent)")
    capsys.readouterr()

    def boom(payload):
        raise RuntimeError("broken registry")
    monkeypatch.setattr(ctl, "session_start_report", boom)
    assert ctl.hook_session_start({"cwd": str(state), "session_id": "s3"}) == 0  # never fails
    assert capsys.readouterr().out == ""
    assert "FAILED" in log.read_text() and "RuntimeError: broken registry" in log.read_text()


def _plugin_zip(path, marker=True):
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(f"{ctl.EXTENSION_NAME}/extension.properties", "name=GhidraMCP-Pro\n")
        z.writestr(f"{ctl.EXTENSION_NAME}/lib/GhidraMCP-Pro.jar", b"")
    return path


def test_install_extension_picks_the_newest_build_and_replaces_other_on_request(
        tmp_path, monkeypatch, capsys):
    import pytest
    monkeypatch.setenv("GHIDRA_MCP_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(ctl, "SETTINGS_ROOT", tmp_path / "settings")
    monkeypatch.setattr(ctl, "install_dir", lambda v: tmp_path)
    builds = tmp_path / "builds"
    builds.mkdir()
    monkeypatch.setattr(ctl, "BUILDS_DIR", builds)
    for v in ("1.9.0", "1.10.0"):
        _plugin_zip(builds / f"GhidraMCP-Pro-{v}-ghidra9.9.zip")
    _plugin_zip(builds / "GhidraMCP-Pro-9.0.0-ghidra9.9.1.zip")  # another Ghidra version
    assert ctl.newest_build("9.9").name == "GhidraMCP-Pro-1.10.0-ghidra9.9.zip"
    other = tmp_path / "settings" / "ghidra_9.9_PUBLIC" / "Extensions" / "GhidraMCP"
    other.mkdir(parents=True)
    args = ctl.build_parser().parse_args(["install-extension", "9.9"])
    with pytest.raises(ctl.CtlError) as e:
        ctl.cmd_install_extension(args)
    assert e.value.code == 4 and other.is_dir()
    args = ctl.build_parser().parse_args(["install-extension", "9.9", "--replace-other"])
    assert ctl.cmd_install_extension(args) == 0
    assert not other.exists()
    assert (ctl.extension_dir("9.9") / "extension.properties").is_file()
    assert "1.10.0" in capsys.readouterr().out


def _install_setup(tmp_path, monkeypatch):
    monkeypatch.setenv("GHIDRA_MCP_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(ctl, "SETTINGS_ROOT", tmp_path / "settings")
    monkeypatch.setattr(ctl, "install_dir", lambda v: tmp_path)
    monkeypatch.setattr(ctl, "BUILDS_DIR", tmp_path / "builds")


def _install(*argv):
    return ctl.cmd_install_extension(ctl.build_parser().parse_args(["install-extension", *argv]))


def test_newest_build_searches_release_folders_and_explains_a_miss(tmp_path, monkeypatch):
    import pytest
    _install_setup(tmp_path, monkeypatch)
    with pytest.raises(ctl.CtlError) as e:
        ctl.newest_build("9.9")
    for hint in (str(tmp_path / "builds"), "does not exist", "install-extension 9.9", "GHIDRA_MCP_BUILDS"):
        assert hint in str(e.value)
    for v in ("1.0.0", "1.0.1"):
        release = tmp_path / "builds" / f"GhidraMCP-Pro-{v}"
        release.mkdir(parents=True)
        _plugin_zip(release / f"GhidraMCP-Pro-{v}-ghidra9.9.zip")
    assert ctl.newest_build("9.9").name == "GhidraMCP-Pro-1.0.1-ghidra9.9.zip"


def test_extension_folder_gets_the_permissions_of_its_parent(tmp_path, monkeypatch):
    """A private staging folder (mkdtemp) made the installed extension unreadable on Windows."""
    import subprocess
    _install_setup(tmp_path, monkeypatch)
    settings = tmp_path / "settings"
    settings.mkdir()
    if ctl.IS_WINDOWS:
        # pytest's own folder is private too: add an entry (Everyone) that a private ACL lacks
        subprocess.run(["icacls", str(settings), "/grant", "*S-1-1-0:(OI)(CI)(RX)"],
                       check=True, capture_output=True)
    assert _install("9.9", str(_plugin_zip(tmp_path / "p.zip"))) == 0
    target = ctl.extension_dir("9.9")
    assert not list(target.parent.parent.glob(".ghidramcp-*"))
    normal = target.parent / "normal"
    normal.mkdir()

    def permissions(folder):
        if not ctl.IS_WINDOWS:
            return folder.stat().st_mode
        out = subprocess.run(["icacls", str(folder)], check=True, capture_output=True).stdout
        return out.replace(os.fsencode(str(folder)), b"").split()
    assert permissions(target) == permissions(normal)


def test_unreadable_extension_is_reported_not_called_missing(tmp_path, monkeypatch):
    import pytest
    _install_setup(tmp_path, monkeypatch)
    target = ctl.extension_dir("9.9")
    target.mkdir(parents=True)
    real = os.scandir

    def scandir(path="."):
        if str(path) == str(target):
            raise PermissionError(13, "Access is denied")
        return real(path)
    monkeypatch.setattr(ctl.os, "scandir", scandir)
    assert ctl.extension_flavor("9.9") == "unreadable"
    zip_path = _plugin_zip(tmp_path / "p.zip")
    for call in (lambda: ctl.require_native_extension("9.9"), lambda: _install("9.9", str(zip_path))):
        with pytest.raises(ctl.CtlError) as e:
            call()
        assert "no access" in str(e.value) and str(target) in str(e.value)
    assert target.is_dir()


def test_install_that_cannot_move_the_old_copy_explains_and_cleans_up(tmp_path, monkeypatch):
    import pytest
    _install_setup(tmp_path, monkeypatch)
    target = ctl.extension_dir("9.9")
    target.mkdir(parents=True)
    real = Path.rename

    def rename(self, to):
        if self == target:
            raise PermissionError(13, "Access is denied")
        return real(self, to)
    monkeypatch.setattr(Path, "rename", rename)
    with pytest.raises(ctl.CtlError) as e:
        _install("9.9", str(_plugin_zip(tmp_path / "p.zip")))
    assert "Access is denied" in str(e.value) and "Nothing new was installed" in str(e.value)
    assert target.is_dir() and not list(target.parent.parent.glob(".ghidramcp-*"))
