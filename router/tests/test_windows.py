"""Windows-specific logic that can be checked on any OS (the Win32 calls themselves can't)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from ghidra_mcp_router import ctl
from ghidra_mcp_router import instances as reg


def test_msys_paths_become_windows_paths():
    assert reg.from_msys("/c/Users/user/proj/A.gpr") == "C:\\Users\\user\\proj\\A.gpr"
    assert reg.from_msys("/d") == "D:\\"
    assert reg.from_msys("C:\\x\\A.gpr") == "C:\\x\\A.gpr"
    assert reg.from_msys("/home/user/A.gpr") == "/home/user/A.gpr"  # not a drive


def test_path_key_is_case_insensitive_on_windows(tmp_path):
    p = tmp_path / "Proj" / "A.gpr"
    assert reg.path_key(str(p), windows=True) == reg.path_key(str(p).upper(), windows=True)
    assert reg.path_key(str(p), windows=False) != reg.path_key(str(p).upper(), windows=False)
    assert reg.path_key(None) == ""


def test_settings_root_per_platform(tmp_path):
    home = tmp_path / "home"
    root = lambda env, windows: ctl.default_settings_root(env, windows=windows, home=home, user="u")
    win = {"APPDATA": "C:\\Users\\user\\AppData\\Roaming"}
    assert root(win, True) == Path(win["APPDATA"]) / "ghidra"
    assert root({}, False) == home / ".config" / "ghidra"
    # XDG_CONFIG_HOME and the settings folder: "ghidra" inside the home folder, else "<user>-ghidra"
    assert root({"XDG_CONFIG_HOME": str(home / "cfg")}, False) == home / "cfg" / "ghidra"
    assert root({"XDG_CONFIG_HOME": str(tmp_path / "cfg")}, False) == tmp_path / "cfg" / "u-ghidra"
    assert root({"XDG_CONFIG_HOME": str(tmp_path / "cfg"), **win}, True) == tmp_path / "cfg" / "u-ghidra"
    both = {"GHIDRA_APP_SETTINGS_DIR": str(tmp_path / "s"), "XDG_CONFIG_HOME": str(home), **win}
    assert root(both, True) == tmp_path / "s" / "u-ghidra"
    assert root({**both, "GHIDRA_APP_SETTINGS_DIR": str(home / "s")}, False) == home / "s" / "ghidra"
    assert root({"GHIDRA_SETTINGS_ROOT": "X", **both}, True) == Path("X")


def test_ghidra_dir_name_matches_ghidra(tmp_path):
    home = tmp_path / "home"
    assert ctl.ghidra_dir_name(home, home, "u", windows=False) == "ghidra"
    assert ctl.ghidra_dir_name(tmp_path / "homework", home, "u", windows=False) == "u-ghidra"
    assert ctl.ghidra_dir_name(tmp_path, home, "DOMAIN\\First Last", windows=False) == "FirstLast-ghidra"
    assert ctl.ghidra_dir_name(Path(str(home).upper()), home, "u", windows=True) == "ghidra"


def test_settings_dir_with_spaces_is_quoted(monkeypatch):
    monkeypatch.setattr(ctl, "APP_SETTINGS_DIR", "C:\\Users\\First Last\\ghidra-settings")
    env = ctl.ghidra_env({"JAVA_TOOL_OPTIONS": "-Xss2m"})
    assert env["JAVA_TOOL_OPTIONS"] == \
        '-Xss2m "-Dapplication.settingsdir=C:\\Users\\First Last\\ghidra-settings"'


def _fake_ghidra(root: Path, version: str, launcher: str) -> None:
    d = root / f"ghidra_{version}_PUBLIC"
    d.mkdir(parents=True)
    (d / launcher).write_text("")


def test_versions_found_by_platform_launcher(tmp_path, monkeypatch):
    _fake_ghidra(tmp_path, "12.2", "ghidraRun.bat")
    _fake_ghidra(tmp_path, "12.1.4", "ghidraRun")
    monkeypatch.setattr(ctl, "TOOLS_DIR", tmp_path)
    monkeypatch.setattr(ctl, "LAUNCHER", "ghidraRun.bat")
    assert list(ctl.installed_versions()) == ["12.2"]
    monkeypatch.setattr(ctl, "LAUNCHER", "ghidraRun")
    assert list(ctl.installed_versions()) == ["12.1.4"]


def test_default_version_is_the_newest_installed(tmp_path, monkeypatch):
    for v in ("12.2", "11.4", "12.1.4"):
        _fake_ghidra(tmp_path, v, ctl.LAUNCHER)
    monkeypatch.setattr(ctl, "TOOLS_DIR", tmp_path)
    monkeypatch.setattr(ctl, "DEFAULT_VERSION", None)
    assert ctl.default_version() == "12.2"


def test_explicit_default_version_is_respected(tmp_path, monkeypatch):
    _fake_ghidra(tmp_path, "12.2", "ghidraRun")
    monkeypatch.setattr(ctl, "TOOLS_DIR", tmp_path)
    monkeypatch.setenv("GHIDRA_DEFAULT_VERSION", "12.1.4")
    monkeypatch.setattr(ctl, "DEFAULT_VERSION", "12.1.4")
    assert ctl.default_version() == "12.1.4"  # install_dir() then reports it missing


def test_windows_never_uses_os_kill_for_liveness(monkeypatch):
    calls = []
    monkeypatch.setattr(reg, "IS_WINDOWS", True)
    monkeypatch.setattr(reg, "_pid_alive_windows", lambda pid: calls.append(pid) or True)
    monkeypatch.setattr(os, "kill", lambda *a: pytest.fail("os.kill would terminate on Windows"))
    assert reg.pid_alive(1234) is True
    assert calls == [1234]


def test_windows_spawn_uses_creation_flags(monkeypatch):
    seen = []

    class FakePopen:
        def __init__(self, cmd, **kw):
            seen.append(kw)
            if len(seen) == 1:
                raise OSError("breakaway not allowed")

    monkeypatch.setattr(ctl, "IS_WINDOWS", True)
    for name, value in (("CREATE_NEW_PROCESS_GROUP", 0x200), ("CREATE_NO_WINDOW", 0x8000000),
                        ("CREATE_BREAKAWAY_FROM_JOB", 0x1000000)):
        monkeypatch.setattr(subprocess, name, value, raising=False)
    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    ctl.spawn_detached(["x.bat"])
    assert seen[0]["creationflags"] & 0x1000000  # first try breaks away from Claude's job
    assert not seen[1]["creationflags"] & 0x1000000  # fallback without
    assert "start_new_session" not in seen[1]


def test_windows_terminate_uses_taskkill(monkeypatch):
    calls = []
    monkeypatch.setattr(ctl, "IS_WINDOWS", True)
    monkeypatch.setattr(subprocess, "call", lambda cmd, **kw: calls.append(cmd) or 0)
    monkeypatch.setattr(os, "kill", lambda *a: pytest.fail("use taskkill on Windows"))
    ctl.terminate(4321)
    assert calls == [["taskkill", "/PID", "4321", "/T", "/F"]]


def test_same_path_uses_the_key(monkeypatch):
    monkeypatch.setattr(reg, "path_key", lambda p, windows=True: str(p).lower() if p else "")
    assert reg.same_path("C:\\P\\A.gpr", "c:\\p\\a.GPR")
    assert not reg.same_path("C:\\P\\A.gpr", None)


def test_batch_launcher_arguments_are_all_quoted(monkeypatch):
    cmd = ["C:\\g\\support\\launch.bat", "", "-Djava.awt.headless=true"]
    monkeypatch.setattr(ctl, "IS_WINDOWS", True)
    assert ctl.script_command(cmd) == '"C:\\g\\support\\launch.bat" "" "-Djava.awt.headless=true"'
    assert ctl.script_command(["python.exe", "a=b"]) == ["python.exe", "a=b"]
    monkeypatch.setattr(ctl, "IS_WINDOWS", False)
    assert ctl.script_command(cmd) == cmd


@pytest.mark.skipif(os.name != "nt", reason="runs a batch file")
def test_batch_file_receives_the_server_command_unsplit(tmp_path):
    """Ghidra's launch.bat reads its arguments with %1 and SHIFT, like this one."""
    home = tmp_path / "ghidra a=b"
    (home / "support").mkdir(parents=True)
    (home / "support" / "launch.bat").write_text(
        "@echo off\n:next\nset ARG=%1\nif not defined ARG exit /b 0\necho [%~1]\nshift\ngoto next\n")
    cmd = ctl.server_command(home, "C:\\p q\\a=b;c,d\\P.gpr", 8090, 1536)
    proc = ctl.spawn_detached(cmd, stdout=subprocess.PIPE, text=True)
    out, _ = proc.communicate(timeout=30)
    assert out.splitlines() == [f"[{a}]" for a in cmd[1:]]
