"""ghidra-ctl: start, attach, save and close per-project Ghidra instances for ghidra-mcp.

Works with the GhidraMCP-Pro Ghidra extension, which serves MCP natively; Ghidra versions without
it are refused.

One Ghidra process per project, each with its own GhidraMCP backend port, so several projects can
be worked on in parallel. Ghidra versions live side by side in ~/tools/ghidra_<ver>_PUBLIC (or in
$GHIDRA_TOOLS_DIR). New projects, and projects whose programs are already in the newest format,
use the newest installed Ghidra. A project in an older format is upgraded only if the user agrees
(a prompt in a terminal, else exit code 6); the answer is remembered for that project.
Ghidra runs headless by default (no window, ready in seconds, less RAM); --gui starts the GUI
(minimized; --show to see it). A new project asks which (prompt, else exit code 7); --gui/--headless
on open switch a running project (saved, restarted) and are remembered for it.
Runs on Linux and Windows.

    ghidra-ctl open   [--ghidra VER] [--headless|--gui] [--all-programs] TARGET [PROGRAM ...]
    ghidra-ctl close  [TARGET ...] [--session ID] [--force] [--kill]
    ghidra-ctl save   [TARGET ...] [--session ID]
    ghidra-ctl status
    ghidra-ctl import [--ghidra VER] [--headless|--gui] TARGET FILE ...
    ghidra-ctl install-extension VER [ZIP]
    ghidra-ctl usage  [--days N] [--json]     (tool and command usage counters)
    ghidra-ctl profile [show|suggest|apply|on|off|keep T..|hide T..]  (list only the tools in use)
    ghidra-ctl hook stop|session-end|session-start   (Claude Code hooks; JSON on stdin)

TARGET is a .gpr file, a directory holding exactly one .gpr, or (for close/save) the name of a
running project. Exit codes: 0 ok | 1 error | 2 timed out waiting for Ghidra |
4 Ghidra version conflict | 5 not enough free RAM to start another Ghidra |
6 upgrade decision needed (the project is in an older Ghidra format: ask the user, then run again
with --ghidra NEWEST to upgrade or --ghidra OLD to keep it) |
7 mode decision needed (a new project: ask the user, then run again with --headless or --gui).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import mmap
import signal
import socket
import struct
import subprocess
import sys
import time
import uuid
import zipfile
from pathlib import Path

from ghidra_mcp_router import instances as reg
from ghidra_mcp_router import progress
from ghidra_mcp_router import profile
from ghidra_mcp_router import usage

IS_WINDOWS = reg.IS_WINDOWS
TOOLS_DIR = Path(reg.canonical(os.environ.get("GHIDRA_TOOLS_DIR") or Path.home() / "tools"))
# Version for new and up-to-date projects: $GHIDRA_DEFAULT_VERSION if set, else the newest
# installed one. See default_version().
DEFAULT_VERSION = os.environ.get("GHIDRA_DEFAULT_VERSION") or None
# Exit code: the project is in an older Ghidra format and the user must choose (see choose_version).
UPGRADE_DECISION = 6
# Optional separate Ghidra settings directory (passed as -Dapplication.settingsdir), so this
# launcher's Ghidra can use its own extensions and preferences next to another setup.
APP_SETTINGS_DIR = os.environ.get("GHIDRA_APP_SETTINGS_DIR") or None
LAUNCHER = "ghidraRun.bat" if IS_WINDOWS else "ghidraRun"
HEADLESS = "analyzeHeadless.bat" if IS_WINDOWS else "analyzeHeadless"
LAUNCH_SCRIPT = "launch.bat" if IS_WINDOWS else "launch.sh"
# The plugin's headless MCP server for one project (GhidraMcpServerLauncher.java).
SERVER_CLASS = "io.github.cyberponk.ghidramcp.GhidraMcpServerLauncher"
# Exit code: a new project is being created and the user must choose headless or GUI.
MODE_DECISION = 7


def java_user() -> tuple[Path, str]:
    """Java's user.home and user.name, which Ghidra uses. On Linux they come from the user
    database, not from $HOME / $USER."""
    if IS_WINDOWS:
        return Path.home(), os.environ.get("USERNAME", "")
    import pwd
    pw = pwd.getpwuid(os.getuid())
    return Path(pw.pw_dir), pw.pw_name


def ghidra_dir_name(base: Path, home: Path, user: str, windows: bool = IS_WINDOWS) -> str:
    """The name of Ghidra's settings folder under `base` (a -Dapplication.settingsdir or
    XDG_CONFIG_HOME folder): "ghidra" when `base` is inside the home folder, otherwise
    "<user>-ghidra", so that users sharing a folder don't collide. Mirrors Ghidra's
    ApplicationUtilities.getUserSpecificDirName and SystemUtilities.getCleanUserName."""
    def canon(p: Path) -> str:
        c = os.path.realpath(p).replace("\\", "/")
        return c.lower() if windows else c
    b, h = canon(base), canon(home).rstrip("/")
    if b == h or b.startswith(h + "/"):
        return "ghidra"
    clean = user.replace(" ", "").rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    return f"{clean}-ghidra"


def default_settings_root(env: dict[str, str] | os._Environ[str] = os.environ,
                          windows: bool = IS_WINDOWS, home: Path | None = None,
                          user: str | None = None) -> Path:
    """Where Ghidra keeps its per-version settings (Extensions/ is installed there), found the way
    Ghidra finds it (ApplicationUtilities.getDefaultUserSettingsDir): -Dapplication.settingsdir
    (GHIDRA_APP_SETTINGS_DIR), then XDG_CONFIG_HOME, then the platform default. A folder given
    by either of the first two holds "<user>-ghidra" instead of "ghidra" when it is outside the
    home folder."""
    if env.get("GHIDRA_SETTINGS_ROOT"):
        return Path(env["GHIDRA_SETTINGS_ROOT"])
    if home is None or user is None:
        java_home, java_name = java_user()
        home = java_home if home is None else home
        user = java_name if user is None else user
    for key in ("GHIDRA_APP_SETTINGS_DIR", "XDG_CONFIG_HOME"):
        if env.get(key):
            base = Path(env[key])
            return base / ghidra_dir_name(base, home, user, windows)
    if windows and env.get("APPDATA"):
        return Path(env["APPDATA"]) / "ghidra"  # Ghidra 11.1+ on Windows
    return home / ".config" / "ghidra"


SETTINGS_ROOT = default_settings_root()
BUILDS_DIR = Path(os.environ.get("GHIDRA_MCP_BUILDS", str(TOOLS_DIR / "GhidraMCP-builds")))
# Extension builds: GhidraMCP-Pro-<plugin version>-ghidra<Ghidra version>.zip
EXTENSION_NAME = "GhidraMCP-Pro"
BUILD_GLOB = EXTENSION_NAME + "-*-ghidra{version}.zip"
EXTENSION_MARKER = "io/github/cyberponk/ghidramcp/McpInstance.class"  # present only in this plugin
# Extension folders of other Ghidra MCP plugins (such as the original GhidraMCP). Loaded next to
# this one, they would compete for the same ports and instance files, so install-extension moves
# them aside only when asked to (--replace-other).
OTHER_EXTENSION_NAMES = ("GhidraMCP",)
PORT_RANGE = range(8090, 8190)  # 8080 stays free for Ghidra started by hand
# Free RAM (MiB) required before starting another Ghidra. Without (enough) swap, running out of RAM
# makes the kernel OOM killer kill a running Ghidra (unsaved work lost), so refuse instead.
GUI_MIN_FREE_MB = int(os.environ.get("GHIDRA_GUI_MIN_FREE_MB", 1500))
HEADLESS_MIN_FREE_MB = int(os.environ.get("GHIDRA_HEADLESS_MIN_FREE_MB", 2500))


class CtlError(Exception):
    def __init__(self, message: str, code: int = 1):
        super().__init__(message)
        self.code = code


def say(*parts: object) -> None:
    print(*parts, flush=True)


# ---- Versions ---------------------------------------------------------------------------------


def version_key(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v))


def installed_versions() -> dict[str, Path]:
    found = {}
    for d in TOOLS_DIR.glob("ghidra_*_PUBLIC"):
        if (d / LAUNCHER).exists():
            found[d.name[len("ghidra_") : -len("_PUBLIC")]] = d
    return dict(sorted(found.items(), key=lambda kv: version_key(kv[0])))


def default_version() -> str:
    """The newest installed Ghidra, unless $GHIDRA_DEFAULT_VERSION names one."""
    if DEFAULT_VERSION:
        return DEFAULT_VERSION
    versions = installed_versions()
    if not versions:
        raise CtlError(f"No Ghidra found in {TOOLS_DIR} (expected ghidra_<version>_PUBLIC)")
    return list(versions)[-1]


def install_dir(version: str) -> Path:
    versions = installed_versions()
    if version not in versions:
        raise CtlError(f"Ghidra {version} is not installed (have: {', '.join(versions) or 'none'})")
    return versions[version]


def extension_dir(version: str) -> Path:
    return settings_dir(version) / "Extensions" / EXTENSION_NAME


def other_extensions(version: str) -> list[Path]:
    """Folders of other Ghidra MCP plugins installed for that version."""
    ext = settings_dir(version) / "Extensions"
    return [ext / n for n in OTHER_EXTENSION_NAMES if (ext / n).is_dir()]


def access_denied(folder: Path) -> bool:
    """True when `folder` exists but this user may not list it."""
    try:
        os.scandir(folder).close()
    except PermissionError:
        return True
    except OSError:
        pass
    return False


def extension_flavor(version: str) -> str | None:
    """"native" (this plugin), "unreadable" (installed, but this user has no access to it),
    "other" (only another Ghidra MCP plugin) or None."""
    if access_denied(extension_dir(version)):
        return "unreadable"
    for jar in sorted((extension_dir(version) / "lib").glob("*.jar")):
        try:
            with zipfile.ZipFile(jar) as z:
                if EXTENSION_MARKER in z.namelist():
                    return "native"
        except (OSError, zipfile.BadZipFile):
            pass
    return "other" if other_extensions(version) else None


def locked_extension_message(version: str) -> str:
    target = extension_dir(version)
    msg = f"This user has no access to the installed extension folder {target}. "
    if IS_WINDOWS:
        return msg + (
            "GhidraMCP-Pro 1.0.0 left it that way when it was installed from an elevated "
            "(administrator) terminal. Restore its normal permissions from an elevated terminal: "
            f'icacls "{target}" /reset /T')
    return msg + "Fix its owner or permissions, or delete it, then install the extension again."


def require_native_extension(version: str) -> None:
    flavor = extension_flavor(version)
    if flavor == "native":
        return
    if flavor == "unreadable":
        raise CtlError(locked_extension_message(version), 4)
    what = "no GhidraMCP-Pro extension" if flavor is None else "another Ghidra MCP plugin"
    raise CtlError(
        f"Ghidra {version} has {what} installed, not the GhidraMCP-Pro extension this ghidra-ctl "
        f"drives. Install it with: {reg.ctl_command()} install-extension {version}"
        + ("" if flavor is None else " --replace-other"),
        4,
    )


# ---- Program database formats ------------------------------------------------------------------
# A program saved by a newer Ghidra cannot be opened by an older one. Ghidra keeps the format
# number in ProgramDB.DB_VERSION (12.1.4 writes 32, 12.2 writes 33) and stores it in every program
# database as the string record "DB Version".

_DB_VERSION_RECORD = re.compile(rb"\x00\x00\x00\x0aDB Version\x00\x00\x00([\x01-\x03])([0-9]{1,3})")


def _class_int_constant(data: bytes, field: str) -> int | None:
    """Value of a `static final int` field from a .class file (its ConstantValue attribute)."""
    pos = 8
    (count,) = struct.unpack_from(">H", data, pos)
    pos += 2
    utf8: dict[int, str] = {}
    ints: dict[int, int] = {}
    i = 1
    while i < count:
        tag = data[pos]
        pos += 1
        if tag == 1:
            (n,) = struct.unpack_from(">H", data, pos)
            utf8[i] = data[pos + 2 : pos + 2 + n].decode("utf-8", "replace")
            pos += 2 + n
        elif tag in (3, 4):
            if tag == 3:
                (ints[i],) = struct.unpack_from(">i", data, pos)
            pos += 4
        elif tag in (5, 6):
            pos += 8
            i += 1  # longs and doubles take two slots
        elif tag in (7, 8, 16, 19, 20):
            pos += 2
        elif tag in (9, 10, 11, 12, 17, 18):
            pos += 4
        elif tag == 15:
            pos += 3
        else:
            return None
        i += 1
    pos += 6  # access flags, this class, super class
    (n,) = struct.unpack_from(">H", data, pos)
    pos += 2 + 2 * n
    (fields,) = struct.unpack_from(">H", data, pos)
    pos += 2
    for _ in range(fields):
        _, name_i, _, attrs = struct.unpack_from(">HHHH", data, pos)
        pos += 8
        for _ in range(attrs):
            attr_name, length = struct.unpack_from(">HI", data, pos)
            pos += 6
            if utf8.get(name_i) == field and utf8.get(attr_name) == "ConstantValue":
                return ints.get(struct.unpack_from(">H", data, pos)[0])
            pos += length
    return None


_db_versions: dict[str, int | None] = {}


def program_db_version(version: str) -> int | None:
    """The program format an installed Ghidra writes, or None when it cannot be read."""
    if version not in _db_versions:
        found = None
        try:
            jar = install_dir(version) / "Ghidra" / "Framework" / "SoftwareModeling" / "lib" / "SoftwareModeling.jar"
            with zipfile.ZipFile(jar) as z:
                found = _class_int_constant(z.read("ghidra/program/database/ProgramDB.class"), "DB_VERSION")
        except (CtlError, OSError, KeyError, zipfile.BadZipFile, struct.error, IndexError):
            found = None
        _db_versions[version] = found
    return _db_versions[version]


def _gbf_db_version(path: Path) -> int | None:
    found = []
    try:
        with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            for match in _DB_VERSION_RECORD.finditer(m):
                length, digits = match.group(1)[0], match.group(2)
                if len(digits) >= length:
                    found.append(int(digits[:length]))
    except (OSError, ValueError):  # unreadable or empty file
        return None
    return max(found) if found else None


def project_db_version(gpr: str) -> int | None:
    """The newest program format stored in the project, or None (new or empty project)."""
    best = None
    rep = Path(gpr).with_suffix(".rep") / "idata"
    if not rep.is_dir():
        return None
    for prp in rep.rglob("*.prp"):
        try:
            if 'VALUE="Program"' not in prp.read_text(encoding="utf-8", errors="replace"):
                continue
        except OSError:
            continue
        gbfs = []
        for f in prp.with_name("~" + prp.stem + ".db").glob("db.*.gbf"):
            m = re.fullmatch(r"db\.(\d+)\.gbf", f.name)
            if m:
                gbfs.append((int(m.group(1)), f))
        if gbfs:
            v = _gbf_db_version(max(gbfs)[1])
            if v is not None and (best is None or v > best):
                best = v
    return best


# ---- Choosing the Ghidra version ---------------------------------------------------------------


def record_pin(gpr: str, chosen: str | None) -> None:
    """Remembers a version chosen for the project, once Ghidra really used it. An older version
    than the newest counts as "do not upgrade", which is not asked again until a newer one."""
    if not chosen:
        return
    newest = default_version()
    reg.set_pin(gpr, chosen, declined=newest if version_key(chosen) < version_key(newest) else None)


def choose_version(gpr: str, requested: str | None, allow_downgrade: bool,
                   interactive: bool | None = None) -> tuple[str, str | None]:
    """Returns (version to start, the user's choice to remember or None).

    New/empty projects and projects already in the newest format: the newest version. A project in
    an older format keeps its remembered choice; else the user decides: a prompt in a terminal,
    otherwise CtlError with UPGRADE_DECISION and what to ask.
    """
    name = Path(gpr).name
    pin = reg.get_pin_entry(gpr)
    pinned = pin.get("ghidra_version")
    stored = project_db_version(gpr)
    if requested:
        install_dir(requested)
        reads = program_db_version(requested)
        if stored and reads and stored > reads and not allow_downgrade:
            raise CtlError(f"{name}: its programs were saved by a newer Ghidra (program format "
                           f"{stored}); Ghidra {requested} reads up to {reads}.", 4)
        if pinned and version_key(requested) < version_key(pinned) and not allow_downgrade \
                and not (stored and reads and stored <= reads):
            raise CtlError(
                f"{gpr} was opened with Ghidra {pinned}; opening it with the older {requested} "
                f"can fail on upgraded files. Use --allow-downgrade to force.",
                4,
            )
        return requested, requested
    newest = default_version()
    newest_format = program_db_version(newest)
    if stored is None or newest_format is None or stored >= newest_format:
        if stored and newest_format and stored > newest_format:
            raise CtlError(f"{name}: its programs were saved by a newer Ghidra (program format "
                           f"{stored}) than any installed one (Ghidra {newest} writes {newest_format}).", 4)
        return newest, None
    # The project is in an older format: the newest Ghidra would upgrade it when saving.
    if pinned == newest:
        return newest, None
    keep = pinned if pinned and program_db_version(pinned) == stored else None
    if keep is None:
        same = [v for v in installed_versions() if program_db_version(v) == stored]
        keep = same[-1] if same else None
    if keep is None:
        say(f"note: {name} is in an older program format ({stored}) than any installed Ghidra "
            f"keeps; Ghidra {newest} will upgrade it when it saves.")
        return newest, None
    if pinned == keep and pin.get("declined_upgrade") == newest:
        say(f"note: {name} stays on Ghidra {keep} (upgrade to {newest} declined earlier; "
            f"--ghidra {newest} upgrades it)")
        return keep, None
    question = (f"{name} is in the Ghidra {keep} format (program format {stored}). Ghidra {newest} is "
                f"installed: opening the project with it upgrades its programs when they are saved, "
                f"and Ghidra {keep} can then no longer open them (back up {Path(gpr).stem}.rep first "
                f"if unsure).")
    if interactive is None:
        interactive = sys.stdin.isatty() and sys.stdout.isatty()
    if interactive:
        say(question)
        try:
            answer = input(f"Upgrade to Ghidra {newest}? [u]pgrade / [k]eep {keep}: ").strip().lower()
        except EOFError:
            answer = ""
        if answer.startswith("u"):
            return newest, newest
        if answer.startswith("k"):
            return keep, keep
    raise CtlError(
        f"{question}\nDECISION NEEDED: ask the user, then run the same command again with "
        f"--ghidra {newest} (upgrade) or --ghidra {keep} (keep {keep}; not asked again until a newer "
        f"Ghidra is installed).",
        UPGRADE_DECISION,
    )


# ---- Headless or GUI ---------------------------------------------------------------------------


def default_mode() -> str:
    """For projects with no choice recorded: $GHIDRA_MCP_MODE (headless or gui), else headless."""
    mode = (os.environ.get("GHIDRA_MCP_MODE") or "headless").strip().lower()
    return mode if mode in reg.MODES else "headless"


def requested_mode(args: argparse.Namespace) -> str | None:
    if getattr(args, "gui", False) or getattr(args, "show", False):
        return "gui"
    if getattr(args, "headless", False):
        return "headless"
    return None


def choose_mode(gpr: str, requested: str | None, new_project: bool = False,
                interactive: bool | None = None) -> str:
    """The mode to start the project's Ghidra in. Explicit choice, else the one recorded for the
    project, else the default; a new project asks the user (prompt, else CtlError MODE_DECISION)."""
    if requested:
        return requested
    recorded = reg.get_mode(gpr)
    if recorded:
        return recorded
    if not new_project:
        return default_mode()
    question = (f"{Path(gpr).name} is a new project. Run its Ghidra headless (no window, ready in "
                f"seconds, less RAM; the default) or with the GUI (CodeBrowser windows, minimized)? "
                f"Either can be switched later with --gui / --headless.")
    if interactive is None:
        interactive = sys.stdin.isatty() and sys.stdout.isatty()
    if interactive:
        say(question)
        try:
            answer = input("[h]eadless / [g]ui (Enter = headless): ").strip().lower()
        except EOFError:
            answer = ""
        return "gui" if answer.startswith("g") else "headless"
    raise CtlError(
        f"{question}\nDECISION NEEDED: ask the user, then run the same command again with "
        f"--headless or --gui (remembered for this project).",
        MODE_DECISION,
    )


def backup_before_upgrade(gpr: str, version: str) -> Path | None:
    """Zips the project (.gpr + .rep) next to it before Ghidra `version` upgrades its programs.
    Once per target version; None when nothing would be upgraded."""
    stored = project_db_version(gpr)
    writes = program_db_version(version)
    if not stored or not writes or writes <= stored:
        return None
    proj = Path(gpr)
    rep_dir = proj.with_suffix(".rep")
    existing = sorted(proj.parent.glob(f"{proj.stem}-before-ghidra-{version}-*.zip"))
    if existing:
        say(f"note: {proj.name} was backed up before the upgrade to Ghidra {version}: {existing[-1]}")
        return existing[-1]
    files = [f for f in sorted(rep_dir.rglob("*")) if f.is_file()]
    size = sum(f.stat().st_size for f in files)
    if shutil.disk_usage(proj.parent).free < size * 1.2 + (64 << 20):
        raise CtlError(f"Not enough free disk space to back up {rep_dir.name} ({size >> 20} MB) before "
                       f"the upgrade to Ghidra {version}. Free some space, or back it up yourself and "
                       f"run again with --no-backup.")
    dest = proj.parent / f"{proj.stem}-before-ghidra-{version}-{time.strftime('%Y%m%d-%H%M%S')}.zip"
    part = dest.with_name(dest.name + ".part")
    with zipfile.ZipFile(part, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as z:
        z.write(proj, proj.name)
        for f in files:
            z.write(f, str(f.relative_to(proj.parent)))
    part.replace(dest)
    say(f"Backed up {proj.name} and {rep_dir.name} ({size >> 20} MB) before the upgrade to "
        f"Ghidra {version}: {dest}")
    return dest


# ---- Targets ----------------------------------------------------------------------------------


def resolve_gpr(target: str, must_exist: bool = True) -> str:
    p = Path(reg.from_msys(target) if IS_WINDOWS else target).expanduser()
    if p.is_dir():
        gprs = sorted(p.glob("*.gpr"))
        if len(gprs) != 1:
            raise CtlError(
                f"Expected exactly one .gpr in {p}, found {len(gprs)}: "
                f"{', '.join(g.name for g in gprs) or 'none'}"
            )
        p = gprs[0]
    if p.suffix.lower() != ".gpr":
        raise CtlError(f"Not a Ghidra project file: {target}")
    if must_exist and not p.is_file():
        raise CtlError(f"No such project: {p}")
    return reg.canonical(p)


def resolve_running(target: str) -> reg.Instance:
    running = reg.list_instances()
    p = Path(reg.from_msys(target) if IS_WINDOWS else target).expanduser()
    if p.suffix.lower() == ".gpr" or p.is_dir():
        try:
            gpr = resolve_gpr(target)
        except CtlError:
            gpr = reg.canonical(p)
        for inst in running:
            if reg.same_path(inst.gpr, gpr) or reg.same_path(inst.project_dir, gpr):
                return inst
    else:
        named = [i for i in running if i.project == target]
        if len(named) == 1:
            return named[0]
    raise CtlError(f"No running Ghidra instance for {target}")


def lock_file(gpr: str) -> Path:
    return Path(gpr).with_suffix(".lock")


def session_targets(session_id: str | None, claude_pid: str | None = None) -> list[str]:
    """Projects bound to the session (or to any session of the same Claude process)."""
    gprs: list[str] = []
    data = reg.load_session(session_id)
    gprs += data.get("projects", [])
    if claude_pid and reg.sessions_dir().is_dir():
        for path in reg.sessions_dir().glob("*.json"):
            d = reg.read_json(path) or {}
            if str(d.get("claude_pid")) == str(claude_pid):
                gprs += d.get("projects", [])
    return list(dict.fromkeys(gprs))


# ---- Launch -----------------------------------------------------------------------------------


def _available_mb_windows() -> int | None:
    import ctypes

    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

    stat = MEMORYSTATUSEX()
    stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
        return None
    return int(stat.ullAvailPhys // (1024 * 1024))


def available_mb() -> int | None:
    if IS_WINDOWS:
        try:
            return _available_mb_windows()
        except (OSError, AttributeError):
            return None
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) // 1024
    except OSError:
        pass
    return None


def ghidra_env(base: dict[str, str]) -> dict[str, str]:
    """Environment for a Ghidra process (GUI or headless) started by this tool."""
    env = dict(base)
    if APP_SETTINGS_DIR:
        opts = env.get("JAVA_TOOL_OPTIONS", "")
        opt = f"-Dapplication.settingsdir={APP_SETTINGS_DIR}"
        if " " in opt:
            opt = f'"{opt}"'
        env["JAVA_TOOL_OPTIONS"] = f"{opts} {opt}".strip()
    return env


def script_command(cmd: list[str]) -> list[str] | str:
    """`cmd` as subprocess needs it to start a Ghidra script. In a Windows batch file an unquoted
    = , or ; separates arguments (-Djava.awt.headless=true would arrive as two), and Python only
    quotes arguments with spaces, so quote every one."""
    if IS_WINDOWS and cmd[0].lower().endswith(".bat"):
        return " ".join(f'"{a}"' for a in cmd)
    return cmd


def spawn_detached(cmd: list[str], **kw) -> subprocess.Popen:
    """Starts a process that outlives this one (and Claude Code's process tree / job object)."""
    if IS_WINDOWS:
        cmd = script_command(cmd)
        flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
        try:
            return subprocess.Popen(cmd, creationflags=flags | subprocess.CREATE_BREAKAWAY_FROM_JOB,
                                    **kw)
        except OSError:  # the job does not allow breakaway
            return subprocess.Popen(cmd, creationflags=flags, **kw)
    return subprocess.Popen(cmd, start_new_session=True, **kw)


def terminate(pid: int) -> None:
    if IS_WINDOWS:
        subprocess.call(["taskkill", "/PID", str(pid), "/T", "/F"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        os.kill(pid, signal.SIGTERM)


HEAP_MIN_MB, HEAP_MAX_MB = 1536, 3072


def heap_mb(gpr: str, requested: str | None = None) -> int | None:
    """Max Java heap (MB) for the project's Ghidra, or None for Ghidra's own default (a quarter
    of the RAM). --heap / $GHIDRA_MCP_HEAP: "auto" (default: 1.5 GB plus 4x the project's .rep
    size, at most 3 GB), "default", or a size such as 2G or 1536M."""
    if os.environ.get("GHIDRA_GUI_MAXMEM") or os.environ.get("GHIDRA_MAXMEM"):
        return None  # set by the user for Ghidra itself
    text = (requested or os.environ.get("GHIDRA_MCP_HEAP") or "auto").strip().lower()
    if text == "default":
        return None
    if text != "auto":
        m = re.fullmatch(r"(\d+)\s*([gm]?)b?", text)
        if not m:
            raise CtlError(f"Invalid heap size '{text}': use auto, default, or e.g. 2G or 1536M")
        return int(m.group(1)) * (1024 if m.group(2) == "g" else 1)
    rep_dir = Path(gpr).with_suffix(".rep")
    size = sum(f.stat().st_size for f in rep_dir.rglob("*") if f.is_file()) >> 20 if rep_dir.is_dir() else 0
    return max(HEAP_MIN_MB, min(HEAP_MAX_MB, HEAP_MIN_MB + 4 * size))


def check_memory(need_mb: int, what: str, ignore: bool) -> None:
    free = available_mb()
    if free is None or free >= need_mb:
        return
    running = "; ".join(i.describe() for i in reg.list_instances()) or "none registered"
    msg = (f"Only {free} MiB RAM available; starting {what} needs about {need_mb} MiB. Running "
           f"short can get a Ghidra killed (unsaved work lost) or make everything crawl. Close one "
           f"first ({reg.ctl_command()} close <project>). Running: {running}")
    if ignore:
        say("warning: " + msg)
        return
    raise CtlError(msg + " (or pass --ignore-memory)", 5)


def pick_port() -> int:
    taken = {i.port for i in reg.list_instances()}
    for port in PORT_RANGE:
        if port in taken:
            continue
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
        return port
    raise CtlError(f"No free port in {PORT_RANGE.start}-{PORT_RANGE.stop - 1}")


def server_command(home: Path, gpr: str, port: int, heap: int | None) -> list[str]:
    """The headless MCP server for one project, started like analyzeHeadless (support/launch)."""
    maxmem = f"{heap}M" if heap else (os.environ.get("GHIDRA_HEADLESS_MAXMEM")
                                      or os.environ.get("GHIDRA_MAXMEM") or "")
    return [str(home / "support" / LAUNCH_SCRIPT), "fg", "jdk", "Ghidra-MCP", maxmem,
            "-Djava.awt.headless=true", SERVER_CLASS, gpr, str(port)]


def log_tail(log: Path, lines: int = 8) -> str:
    """The last lines of a log, without Java stack frames."""
    try:
        text = log.read_text(errors="replace").splitlines()
    except OSError:
        return ""
    return "\n".join([t for t in text if not re.match(r"\s+(at |\.\.\. \d+ more)", t)][-lines:])


def launch(gpr: str, version: str, programs: list[str], timeout: float,
           ignore_memory: bool = False, minimized: bool = True,
           heap: int | None = None, mode: str = "headless") -> reg.Instance:
    home = install_dir(version)
    require_native_extension(version)
    check_memory(GUI_MIN_FREE_MB, f"Ghidra {version}", ignore_memory)
    headless = mode == "headless"
    port = pick_port()
    logs = reg.state_dir() / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    log = logs / f"{Path(gpr).stem}-{version}-{port}.log"
    env = ghidra_env({k: v for k, v in os.environ.items() if not k.startswith("CLAUDE")})
    env.update(
        GHIDRA_MCP_PORT=str(port),
        GHIDRA_MCP_AUTOLAUNCH="1",
        # the plugin minimizes every Ghidra window as it opens (see WindowMinimizer.java)
        GHIDRA_MCP_MINIMIZED="1" if minimized else "0",
    )
    if headless:
        cmd = server_command(home, gpr, port, heap)
    else:
        if heap:
            env["GHIDRA_GUI_MAXMEM"] = f"{heap}M"
        cmd = [str(home / LAUNCHER), gpr]
    # Programs are opened over MCP once the plugin reports ready (see cmd_open), never during
    # tool startup. The GUI plugin registers itself only once the CodeBrowser is up.
    say(f"Launching Ghidra {version} {mode} for {gpr} on port {port}"
        f"{f', heap {heap / 1024:.1f} GB' if heap else ''} (log: {log})")
    with open(log, "w") as out:
        proc = spawn_detached(
            cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=subprocess.STDOUT,
            cwd=str(Path(gpr).parent),
        )
    deadline = time.time() + timeout
    while time.time() < deadline:
        inst = reg.find_instance(gpr)
        if inst:
            return inst
        if headless and proc.poll() is not None:  # the GUI launcher script exits at once
            raise CtlError(f"The headless Ghidra for {gpr} exited (code {proc.returncode}) before "
                           f"GhidraMCP came up. Log {log}, last lines:\n{log_tail(log)}")
        time.sleep(0.5 if headless else 1)
    if headless:
        raise CtlError(f"TIMEOUT: the headless Ghidra did not bring up GhidraMCP for {gpr} within "
                       f"{timeout:.0f}s. Log {log}, last lines:\n{log_tail(log)}", 2)
    where = " (it starts minimized: restore it from the dock or taskbar)" if minimized else ""
    raise CtlError(
        f"TIMEOUT: Ghidra did not bring up GhidraMCP for {gpr} within {timeout:.0f}s.\n"
        f"Look at the Ghidra window{where}: a dialog may be waiting (first start of a Ghidra "
        f"version, project upgrade, locked project). Log: {log}",
        2,
    )


def open_programs(inst: reg.Instance, programs: list[str]) -> bool:
    ok = True
    for p in programs:
        path = "/" + p.lstrip("/")
        try:
            # headless: no CodeBrowser, the program is opened for the MCP tools only
            mode = "background" if inst.mode == "headless" else "tool"
            reg.mcp_tool(inst.port, "open_program", {"path": path, "mode": mode}, inst.gpr,
                         timeout=300)
            say(f"opened  {path}")
        except reg.CallError as e:
            say(f"FAILED  {path}  {e.message}")
            ok = False
    return ok


def current_program(health: dict) -> str:
    progs = health.get("programs") or []
    cur = [p["path"] for p in progs if p.get("current")]
    if cur:
        return cur[0]
    return progs[0]["path"] if progs else "no program open yet"


def cmd_open(args: argparse.Namespace) -> int:
    gpr = resolve_gpr(args.target)
    want = requested_mode(args)
    inst = reg.find_instance(gpr)
    if inst and want and inst.mode != want:
        say(f"{inst.project} runs {inst.mode}; switching it to {want} (saving and closing it first)")
        if not close_instance(inst, force=False, kill=False, timeout=90, unbind=False):
            raise CtlError(f"Could not switch {inst.project} to {want}: it did not close (see above).")
        inst = None
    if inst:
        if args.ghidra and inst.ghidra_version and inst.ghidra_version != args.ghidra:
            raise CtlError(
                f"{gpr} is already open in Ghidra {inst.ghidra_version}, not {args.ghidra}. "
                f"Close it first (ghidra-close {gpr}).",
                4,
            )
        say(f"attached to running instance: {inst.describe()}")
        if want:
            reg.set_mode(gpr, want)
    else:
        version, chosen = choose_version(gpr, args.ghidra, args.allow_downgrade)
        mode = choose_mode(gpr, want)
        if lock_file(gpr).exists():
            say(
                f"warning: {lock_file(gpr).name} exists; the project may be open in a Ghidra that "
                f"GhidraMCP cannot see (or a stale lock after a crash)."
            )
        if not args.no_backup:
            backup_before_upgrade(gpr, version)
        minimized = not args.show and os.environ.get("GHIDRA_MCP_MINIMIZED", "1") != "0"
        inst = launch(gpr, version, list(args.programs), args.timeout, args.ignore_memory,
                      minimized=minimized, heap=heap_mb(gpr, args.heap), mode=mode)
        record_pin(gpr, chosen)
        if want:
            reg.set_mode(gpr, want)
    if not args.no_bind:
        reg.bind_session(reg.current_session_id(), gpr, cwd=os.environ.get("CLAUDE_PROJECT_DIR"))

    programs = list(args.programs)
    if args.all_programs:
        programs = reg.call(inst.port, "GET", "control/programs", gpr=inst.gpr, timeout=30)
    ok = open_programs(inst, programs) if programs else True

    health = reg.call(inst.port, "GET", "control/health", gpr=inst.gpr, timeout=10)
    prog = current_program(health)
    say(f"READY: {inst.project} | Ghidra {inst.ghidra_version} {inst.mode} | port {inst.port} | "
        f"pid {inst.pid} | current program: {prog}")
    if not args.no_bind and reg.current_session_id():
        say("This Claude session is now bound to this project (its ghidra MCP tools go here).")
    return 0 if ok else 1


# ---- Save / close -----------------------------------------------------------------------------


def targets_from(args: argparse.Namespace) -> list[reg.Instance]:
    if args.targets:
        return [resolve_running(t) for t in args.targets]
    sid = args.session or reg.current_session_id()
    gprs = session_targets(sid, getattr(args, "claude_pid", None))
    if not gprs and sid:
        raise CtlError(f"Session {sid} has no Ghidra project bound; name the project to act on.")
    if not gprs:
        raise CtlError("Name the project (TARGET) or pass --session.")
    out = []
    for g in gprs:
        inst = reg.find_instance(g)
        if inst:
            out.append(inst)
    return out


def describe_save(data: dict) -> str:
    parts = [f"{p}=saved" for p in data.get("saved", [])]
    parts += [f"{p}=unchanged" for p in data.get("unchanged", [])]
    parts += [f"{f.get('program')}=FAILED ({f.get('error')})" for f in data.get("failed", [])]
    return ", ".join(parts) or "nothing open"


def save_instance(inst: reg.Instance) -> tuple[bool, str]:
    try:
        data = reg.call(inst.port, "POST", "control/save", gpr=inst.gpr, timeout=120)
    except reg.CallError as e:
        if isinstance(e.data, dict):
            return False, f"{inst.project}: {describe_save(e.data)}"
        return False, f"{inst.project}: save failed: {e}"
    return True, f"{inst.project}: {describe_save(data)}"


def cmd_save(args: argparse.Namespace) -> int:
    insts = targets_from(args)
    rc = 0
    for inst in insts:
        ok, msg = save_instance(inst)
        say(("OK    " if ok else "FAIL  ") + msg)
        rc |= 0 if ok else 1
    if not insts:
        say("No running Ghidra instance for this session.")
    return rc


def close_instance(inst: reg.Instance, force: bool, kill: bool, timeout: float,
                   unbind: bool = True) -> bool:
    try:  # where the work stands, for the next session's start (progress.py)
        progress.record(inst.gpr, reg.mcp_tool(inst.port, "project_progress", {}, inst.gpr,
                                               timeout=60))
    except reg.CallError:
        pass
    try:
        data = reg.call(
            inst.port, "POST", "control/shutdown", {"force": "true" if force else None},
            gpr=inst.gpr, timeout=180,
        )
    except reg.CallError as e:
        detail = f" ({describe_save(e.data)})" if isinstance(e.data, dict) else ""
        say(f"NOT CLOSED  {inst.project}: {e.message}{detail}")
        return False
    say(f"  {describe_save(data)}")
    deadline = time.time() + timeout
    while time.time() < deadline and reg.pid_alive(inst.pid):
        time.sleep(0.5)
    if reg.pid_alive(inst.pid) and kill:
        say(f"{inst.project}: still running after {timeout:.0f}s, terminating it")
        terminate(int(inst.pid))  # type: ignore[arg-type]
        for _ in range(30):
            if not reg.pid_alive(inst.pid):
                break
            time.sleep(0.5)
    if reg.pid_alive(inst.pid):
        say(f"NOT CLOSED  {inst.project}: Ghidra (pid {inst.pid}) is still running; a dialog "
            f"is probably waiting in its window.")
        return False
    if inst.file:
        try:
            inst.file.unlink()
        except OSError:
            pass
    if unbind:
        reg.unbind_project_everywhere(inst.gpr or "")
    say(f"CLOSED  {inst.project} (saved, Ghidra pid {inst.pid} exited)")
    return True


def cmd_close(args: argparse.Namespace) -> int:
    try:
        insts = targets_from(args)
    except CtlError as e:
        if not args.all_if_last:
            raise
        say(str(e))
        insts = []
    if not insts and not args.all_if_last:
        say("No running Ghidra instance to close.")
        return 0
    rc = 0
    for inst in insts:
        if args.only_unshared:
            others = reg.other_sessions_using(inst.gpr or "", args.session)
            if others:
                say(f"SKIP  {inst.project}: still used by session(s) {', '.join(others)}")
                continue
        if not close_instance(inst, args.force, args.kill, args.timeout):
            rc = 1
            if args.all_if_last:  # the session is ending: nobody manages this Ghidra any more
                leave_to_user(inst)
    if args.all_if_last:
        rc |= close_if_last(args)
    return rc


def close_if_last(args: argparse.Namespace) -> int:
    """When no other Claude Code process runs, saves and closes every Ghidra instance left, to
    release its memory. Never forces: an instance that cannot save everything stays open."""
    others = reg.other_claude_sessions(args.claude_pid)
    if others:
        say(f"Other Claude sessions still running ({', '.join(others)}): other Ghidra instances "
            "stay open.")
        return 0
    rest = reg.list_instances()
    if not rest:
        return 0
    say(f"Last Claude session ended: closing {len(rest)} remaining Ghidra instance(s).")
    rc = 0
    for inst in rest:
        if not close_instance(inst, False, False, args.timeout):
            rc = 1
            leave_to_user(inst)
    return rc


def notify(title: str, body: str) -> None:
    """Best-effort desktop notification (Linux notify-send, macOS osascript, Windows msg)."""
    try:
        if IS_WINDOWS:
            subprocess.run(["msg", "*", "/TIME:0", f"{title}: {body}"], timeout=20,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif sys.platform == "darwin":
            subprocess.run(["osascript", "-e", f"display notification {json.dumps(body)} with title "
                            f"{json.dumps(title)}"], timeout=20, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        elif shutil.which("notify-send"):
            subprocess.run(["notify-send", "-u", "critical", "-a", "Ghidra", title, body], timeout=20,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        pass


def leave_to_user(inst: reg.Instance) -> None:
    """A Ghidra that a session-end close left open (something could not be saved, or a dialog is
    waiting) has no Claude session to manage it any more: show its windows and tell the user."""
    shown = 0
    headless = bool(inst.raw.get("headless"))
    try:
        data = reg.call(inst.port, "POST", "control/show", gpr=inst.gpr, timeout=30)
        shown = int(data.get("shown") or 0) if isinstance(data, dict) else 0
        headless = bool(data.get("headless", headless)) if isinstance(data, dict) else headless
    except reg.CallError:
        pass  # an older plugin without control/show, or Ghidra is busy with a dialog
    where = (f"headless, port {inst.port}: save or discard with ghidra-ctl / shutdown_ghidra"
             if headless else "its window is shown: save there, then close Ghidra")
    say(f"LEFT OPEN  {inst.project}: {where}" + (f" ({shown} window(s) shown)" if shown else ""))
    notify(f"Ghidra left open: {inst.project}",
           f"No Claude session manages it any more and it could not save everything ({where}).")


# ---- Status / import / extension --------------------------------------------------------------


def cmd_status(args: argparse.Namespace) -> int:
    running = reg.list_instances()
    data = {
        "installed_versions": {v: str(p) for v, p in installed_versions().items()},
        "extension": {v: extension_flavor(v) for v in installed_versions()},
        "default_version": default_version() if installed_versions() else None,
        "default_mode": default_mode(),
        "program_formats": {v: program_db_version(v) for v in installed_versions()},
        "platform": "windows" if IS_WINDOWS else sys.platform,
        "settings_root": str(SETTINGS_ROOT),
        "instances": [i.to_dict() for i in running],
        "this_session": reg.load_session(reg.current_session_id()) or None,
        "pins": reg.read_json(reg.state_dir() / "pins.json") or {},
    }
    for inst in running:
        try:
            h = reg.call(inst.port, "GET", "control/health", gpr=inst.gpr, timeout=3)
            entry = data["instances"][running.index(inst)]
            entry["ready"] = h.get("ready")
            entry["programs"] = h.get("programs")
            entry["hidden_tools"] = h.get("hidden_tools")
        except reg.CallError as e:
            data["instances"][running.index(inst)]["error"] = str(e)
    say(json.dumps(data, indent=2))
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    gpr = resolve_gpr(args.target, must_exist=False)
    if reg.find_instance(gpr) or lock_file(gpr).exists():
        raise CtlError(f"{Path(gpr).name} is open in Ghidra; close it first (ghidra-close {gpr}).")
    version, chosen = choose_version(gpr, args.ghidra, args.allow_downgrade)
    want = requested_mode(args)
    new_project = not Path(gpr).exists()
    mode = choose_mode(gpr, want, new_project=True) if new_project or want else None
    home = install_dir(version)
    check_memory(HEADLESS_MIN_FREE_MB, "a headless import", args.ignore_memory)
    cmd = [str(home / "support" / HEADLESS), str(Path(gpr).parent), Path(gpr).stem,
           "-import", *args.files]
    say(f"Ghidra {version}: {' '.join(cmd)}")
    rc = subprocess.call(script_command(cmd), env=ghidra_env(dict(os.environ)))
    if rc == 0:
        record_pin(gpr, chosen)
        if mode:
            reg.set_mode(gpr, mode)
            say(f"{Path(gpr).name}: {mode} (open starts it that way; --gui/--headless switches)")
    return rc


def settings_dir(version: str) -> Path:
    return SETTINGS_ROOT / f"ghidra_{version}_PUBLIC"


def newest_build(version: str) -> Path:
    """The newest GhidraMCP-Pro build for that Ghidra version, in BUILDS_DIR itself or in one of
    its release folders (GhidraMCP-Pro-<plugin version>/)."""
    def plugin_version(p: Path) -> tuple[int, ...]:
        m = re.match(re.escape(EXTENSION_NAME) + r"-(.+)-ghidra", p.name)
        return version_key(m.group(1)) if m else ()
    pattern = BUILD_GLOB.format(version=version)
    found = [*BUILDS_DIR.glob(pattern), *BUILDS_DIR.glob(f"{EXTENSION_NAME}-*/{pattern}")]
    builds = sorted(found,
                    key=lambda p: (plugin_version(p), p.stat().st_mtime))
    if not builds:
        missing = "" if BUILDS_DIR.is_dir() else " (that folder does not exist)"
        raise CtlError(
            f"No {EXTENSION_NAME} build for Ghidra {version} in {BUILDS_DIR}{missing}. Name the "
            f"zip: {reg.ctl_command()} install-extension {version} <{pattern}>, or set "
            f"GHIDRA_MCP_BUILDS to the folder that holds the builds.")
    return builds[-1]


def cmd_install_extension(args: argparse.Namespace) -> int:
    version = args.version
    install_dir(version)
    others = other_extensions(version)
    if others and not args.replace_other:
        raise CtlError(
            f"Another Ghidra MCP plugin is installed for Ghidra {version} "
            f"({', '.join(str(d) for d in others)}). It would load next to GhidraMCP-Pro and "
            f"compete for its ports, and other tools may rely on it, so it is left alone. Use a "
            f"separate settings folder (GHIDRA_APP_SETTINGS_DIR) or pass --replace-other to move "
            f"it aside.", 4)
    zip_path = Path(args.zip) if args.zip else newest_build(version)
    ext_root = settings_dir(version) / "Extensions"
    target = extension_dir(version)
    if access_denied(target):
        raise CtlError(locked_extension_message(version))
    ext_root.mkdir(parents=True, exist_ok=True)
    # Not tempfile.mkdtemp: on Windows, newer Pythons give its folder a private ACL that the
    # extension keeps when it is moved into place. Installed from an elevated terminal it then
    # belongs to Administrators, and the user's own Ghidra can't read it.
    staging = ext_root.parent / f".ghidramcp-{uuid.uuid4().hex[:12]}"
    staging.mkdir()
    try:
        with zipfile.ZipFile(zip_path) as z:
            z.extractall(staging)
        new = staging / EXTENSION_NAME
        if not (new / "extension.properties").exists():
            raise CtlError(f"{zip_path} does not contain {EXTENSION_NAME}/extension.properties")
        replace_extension(version, new, others)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    # The router serves tools/list from this cache while no Ghidra runs; after an upgrade it would
    # advertise the old plugin's tools, so drop it (the next live tools/list writes it again).
    try:
        (reg.state_dir() / "tool-cache.json").unlink()
    except FileNotFoundError:
        pass
    say(f"Installed {zip_path.name} into {target}. Running Ghidra {version} instances keep the "
        f"old plugin until they restart.")
    return 0


def replace_extension(version: str, new: Path, others: list[Path]) -> None:
    """Move the installed copy and the `others` aside, then `new` into place."""
    target = extension_dir(version)
    # Move old copies out instead of overwriting files in place: a running Ghidra keeps its
    # already-open jar, and Ghidra must not see two copies of the extension.
    attic = reg.state_dir() / "old-extensions"
    stamp = time.strftime('%Y%m%d-%H%M%S')
    for old in ([target] if target.exists() else []) + others:
        attic.mkdir(parents=True, exist_ok=True)
        try:
            old.rename(attic / f"{old.name}-{version}-{stamp}")
        except PermissionError as e:
            raise CtlError(
                f"Can't move the installed extension {old} aside: {e.strerror or e}. If Ghidra "
                f"{version} is running, close it and try again; otherwise check the folder's "
                f"permissions. Nothing new was installed.") from e
        if old != target:
            say(f"Moved the other plugin {old} to {attic}.")
    new.rename(target)


# ---- Hooks ------------------------------------------------------------------------------------


def read_hook_input() -> dict:
    try:
        return json.loads(sys.stdin.read() or "{}")
    except ValueError:
        return {}


def hook_stop(payload: dict) -> int:
    sid = payload.get("session_id") or reg.current_session_id()
    gprs = session_targets(sid, os.environ.get("CLAUDE_PID"))
    problems = []
    if gprs:
        for g in gprs:
            inst = reg.find_instance(g)
            if inst:
                ok, msg = save_instance(inst)
                if not ok:
                    problems.append(msg)
    if problems:
        print(json.dumps({"systemMessage": "Ghidra autosave problem: " + " | ".join(problems)}))
    return 0


def claude_ancestor() -> int | None:
    """The Claude Code process running this hook, when CLAUDE_PID is not set (Linux only)."""
    procs = reg.claude_processes() or set()
    return next((p for p in reg.ancestor_pids() if p in procs), None)


def hook_session_end(payload: dict) -> int:
    if payload.get("reason") == "clear":
        return 0  # same Claude process continues; keep Ghidra open
    sid = payload.get("session_id") or reg.current_session_id()
    if not sid:
        return 0
    cmd = [sys.executable, "-m", "ghidra_mcp_router.ctl", "close", "--session", sid,
           "--only-unshared", "--forget-session", "--all-if-last"]
    claude_pid = os.environ.get("CLAUDE_PID") or claude_ancestor()
    if claude_pid:
        cmd += ["--claude-pid", str(claude_pid)]
    logs = reg.state_dir() / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    # Detached: Claude Code does not wait long for SessionEnd hooks, and closing (save + exit)
    # can take a while.
    with open(logs / "session-end.log", "a", encoding="utf-8") as out:
        out.write(f"\n== {time.strftime('%Y-%m-%d %H:%M:%S')} session {sid} "
                  f"({payload.get('reason')})\n")
        out.flush()
        spawn_detached(cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
    return 0


def projects_near(cwd: str | None) -> list[str]:
    """.gpr files in the directory and one level below (at most 6)."""
    if not cwd or not Path(cwd).is_dir():
        return []
    found: list[str] = []
    for pattern in ("*.gpr", "*/*.gpr"):
        try:
            found += sorted(reg.canonical(str(p)) for p in Path(cwd).glob(pattern)
                            if p.with_suffix(".rep").is_dir())
        except OSError:
            pass
    return found[:6]


def session_start_report(payload: dict) -> str:
    """What the session-start hook tells the session: the Ghidra projects here, whether they run
    (version, mode, bound to this session) and their last known progress. Empty: nothing here."""
    cwd = payload.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
    sid = payload.get("session_id") or reg.current_session_id()
    bound = session_targets(sid)
    running = [i for i in reg.list_instances() if i.gpr and reg.path_under(i.gpr, cwd)]
    gprs = list(dict.fromkeys(bound + projects_near(cwd) + [i.gpr for i in running if i.gpr]))
    if not gprs:
        return ""
    ctl = reg.ctl_command()
    lines = [f"Ghidra projects (open one with `{ctl} load <gpr>`; `{ctl} status` for details):"]
    for gpr in gprs:
        try:
            shown = os.path.relpath(gpr, cwd)
        except ValueError:  # another drive (Windows)
            shown = gpr
        if shown.startswith(".."):
            shown = gpr
        inst = reg.find_instance(gpr)
        pin = reg.get_pin_entry(gpr)
        if inst:
            state = (f"running, Ghidra {inst.ghidra_version} {inst.mode}, port {inst.port}"
                     + (", bound to this session" if any(reg.same_path(b, gpr) for b in bound)
                        else ""))
        else:
            mode = pin.get("mode") or default_mode()
            version = pin.get("ghidra_version")
            state = f"not running ({mode}{f', Ghidra {version}' if version else ''})"
        lines.append(f"- {shown}: {state}")
        snap = progress.load(gpr)
        if snap:
            when = max(v.get("t", "") for v in snap.values())
            lines.append(f"  progress as of {when}:")
            lines += [f"    {progress.digest(path, v.get('text', ''))}" for path, v in sorted(snap.items())]
    return "\n".join(lines)


def log_session_start(payload: dict, note: str) -> None:
    """One line per session start in logs/session-start.log (kept under ~1 MB)."""
    try:
        logs = reg.state_dir() / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        log = logs / "session-start.log"
        if log.exists() and log.stat().st_size > 1_000_000:
            log.replace(log.with_suffix(".log.1"))
        with open(log, "a", encoding="utf-8") as out:
            out.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} session {payload.get('session_id')} "
                      f"({payload.get('source')}) cwd {payload.get('cwd')}: {note}\n")
    except OSError:
        pass


def hook_session_start(payload: dict) -> int:
    try:
        text = session_start_report(payload)
    except Exception:  # never break session start; keep the reason
        import traceback
        log_session_start(payload, "FAILED\n" + traceback.format_exc().rstrip())
        return 0
    if text:
        print(json.dumps({"systemMessage": text, "hookSpecificOutput": {
            "hookEventName": "SessionStart", "additionalContext": text}}))
        log_session_start(payload, f"reported {sum(l.startswith('- ') for l in text.splitlines())} "
                                   "project(s)")
    else:
        log_session_start(payload, "no Ghidra project here (silent)")
    return 0


HOOKS = {"stop": lambda p: hook_stop(p), "session-end": lambda p: hook_session_end(p),
         "session-start": lambda p: hook_session_start(p)}


def cmd_hook(args: argparse.Namespace) -> int:
    payload = read_hook_input()
    try:
        return HOOKS[args.event](payload)
    except Exception as e:  # a hook must never break the session
        if args.event == "stop":
            print(json.dumps({"systemMessage": f"Ghidra autosave hook error: {e}"}))
        return 0


# ---- CLI --------------------------------------------------------------------------------------


def add_mode_args(o: argparse.ArgumentParser, note: str) -> None:
    m = o.add_mutually_exclusive_group()
    m.add_argument("--headless", action="store_true",
                   help=f"run Ghidra without windows (the default); {note}")
    m.add_argument("--gui", action="store_true", help=f"run the Ghidra GUI (minimized); {note}")


def add_open_args(o: argparse.ArgumentParser) -> None:
    o.add_argument("target")
    o.add_argument("programs", nargs="*", help="project paths to open, e.g. httpd libfoo.so")
    o.add_argument("--ghidra", metavar="VER", help="Ghidra version (default: the newest installed; "
                   "for a project in an older format, the version chosen for it earlier, else ask)")
    o.add_argument("--allow-downgrade", action="store_true")
    o.add_argument("--no-backup", action="store_true",
                   help="do not zip the project before a newer Ghidra upgrades it")
    o.add_argument("--all-programs", action="store_true", help="open every program in the project")
    o.add_argument("--timeout", type=float,
                   default=float(os.environ.get("GHIDRA_OPEN_TIMEOUT", 180)))
    o.add_argument("--no-bind", action="store_true", help="do not bind the Claude session")
    add_mode_args(o, "switches a running project (saved, restarted); remembered for the project")
    o.add_argument("--show", action="store_true",
                   help="GUI with its windows shown (--gui alone: minimized; "
                   "GHIDRA_MCP_MINIMIZED=0 changes that)")
    o.add_argument("--heap", metavar="SIZE",
                   help="max Java heap: auto (by project size, 1.5-3 GB), default (Ghidra's), or e.g. 2G")
    o.add_argument("--ignore-memory", action="store_true",
                   help="start even if free RAM is below the safety limit")


# Options whose use the usage log records for ghidra-ctl commands (names only).
COUNTED_OPTIONS = {"ghidra", "allow_downgrade", "all_programs", "no_bind", "show", "ignore_memory",
                   "force", "kill", "only_unshared", "replace_other", "programs", "files",
                   "no_backup", "heap", "headless", "gui", "thin_data_ok"}


def known_tools() -> list[str]:
    """The plugin's tools as the router last saw them (tool-cache.json)."""
    cache = reg.read_json(reg.state_dir() / "tool-cache.json") or {}
    return [t.get("name") for t in cache.get("tools", []) if isinstance(t, dict) and t.get("name")]


def cmd_profile(args: argparse.Namespace) -> int:
    known = known_tools()
    action = args.action or "show"
    if action == "show":
        say(profile.status(known))
        return 0
    if action in ("suggest", "apply"):
        s = profile.suggest(known, args.days, args.min_calls)
        say(profile.describe(s))
        if action == "suggest":
            say(f"\nApply with: {reg.ctl_command()} profile apply --days {args.days} --min-calls {args.min_calls}"
                + (" --thin-data-ok (better: wait for more data)" if s["thin"] else ""))
            return 0
        if s["thin"] and not args.thin_data_ok:
            raise CtlError("NOT APPLIED: too little usage data (pass --thin-data-ok to apply anyway).")
        old = profile.load()
        profile.save({"enabled": True, "keep": s["keep"], "pinned": old.get("pinned") or [],
                      "hide": old.get("hide") or [], "made": time.strftime("%Y-%m-%d %H:%M"),
                      "from": f"{s['tool_calls']} tool calls over {s['span_days']} days"})
        say(f"\nApplied. Undo: {reg.ctl_command()} profile off")
        say(profile.status(known))
        return 0
    data = profile.load()
    if action in ("on", "off"):
        if not data:
            raise CtlError(f"No tool profile yet: make one with {reg.ctl_command()} profile apply")
        data["enabled"] = action == "on"
    elif action in ("keep", "hide"):
        if not args.tools:
            raise CtlError(f"Name the tools to {action}")
        unknown = [t for t in args.tools if known and t not in known]
        if unknown:
            raise CtlError(f"Unknown tools: {', '.join(unknown)}")
        pinned, hide = set(data.get("pinned") or []), set(data.get("hide") or [])
        if action == "keep":
            pinned |= set(args.tools)
            hide -= set(args.tools)
        else:
            core = set(args.tools) & profile.CORE
            if core:
                say(f"note: {', '.join(sorted(core))} are core tools and stay listed")
            hide |= set(args.tools) - core
            pinned -= set(args.tools)
        data.update({"pinned": sorted(pinned), "hide": sorted(hide)})
        data.setdefault("keep", [])
        data.setdefault("enabled", True)
        data.setdefault("made", time.strftime("%Y-%m-%d %H:%M"))
        data.setdefault("from", "hand-made")
    profile.save(data)
    say(profile.status(known))
    return 0


def cmd_usage(args: argparse.Namespace) -> int:
    summary = usage.summarize(usage.events(args.days), known_tools())
    say(json.dumps(summary, indent=1) if args.json else usage.report(summary))
    return 0


def build_parser() -> argparse.ArgumentParser:
    ctl = reg.ctl_command()
    p = argparse.ArgumentParser(prog=ctl, description=__doc__.replace("ghidra-ctl", ctl),
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    o = sub.add_parser("open", help="start or attach Ghidra for a project and bind this session")
    load = sub.add_parser("load", help="like open, but with no PROGRAM opens every program")
    for parser in (o, load):
        add_open_args(parser)
    o.set_defaults(func=cmd_open)
    load.set_defaults(func=lambda a: cmd_open(argparse.Namespace(
        **{**vars(a), "all_programs": a.all_programs or not a.programs})))

    for name, func, helptext in (("save", cmd_save, "save all changed programs"),
                                 ("close", cmd_close, "save, then exit that project's Ghidra")):
        c = sub.add_parser(name, help=helptext)
        c.add_argument("targets", nargs="*")
        c.add_argument("--session", help="act on the projects bound to this Claude session id")
        c.add_argument("--claude-pid", help=argparse.SUPPRESS)
        c.set_defaults(func=func)
        if name == "close":
            c.add_argument("--force", action="store_true",
                           help="exit even if something could not be saved (discards it)")
            c.add_argument("--kill", action="store_true",
                           help="terminate Ghidra if it has not exited after --timeout")
            c.add_argument("--timeout", type=float, default=90)
            c.add_argument("--only-unshared", action="store_true",
                           help="skip projects another live Claude session still uses")
            c.add_argument("--forget-session", action="store_true", help=argparse.SUPPRESS)
            c.add_argument("--all-if-last", action="store_true",
                           help="then, if no other Claude Code process runs, save and close every "
                                "remaining Ghidra instance too (never forced)")

    s = sub.add_parser("status", help="installed versions, running instances, session binding")
    s.set_defaults(func=cmd_status)

    i = sub.add_parser("import", help="headless import into a project (Ghidra must be closed)")
    i.add_argument("target")
    i.add_argument("files", nargs="+")
    i.add_argument("--ghidra", metavar="VER")
    i.add_argument("--allow-downgrade", action="store_true")
    i.add_argument("--ignore-memory", action="store_true")
    add_mode_args(i, "how open starts the project later (asked for a new project)")
    i.set_defaults(func=cmd_import)

    e = sub.add_parser("install-extension", help="install the GhidraMCP-Pro build for a version")
    e.add_argument("version")
    e.add_argument("zip", nargs="?")
    e.add_argument("--replace-other", action="store_true",
                   help="move aside another Ghidra MCP plugin (Extensions/GhidraMCP) installed for that version")
    e.set_defaults(func=cmd_install_extension)

    u = sub.add_parser("usage", help="how often each MCP tool and command was used")
    u.add_argument("--days", type=int, help="only the last N days")
    u.add_argument("--json", action="store_true", help="machine-readable, with argument names")
    u.set_defaults(func=cmd_usage)

    pr = sub.add_parser("profile", help="list only the MCP tools in use (from the usage log)")
    pr.add_argument("action", nargs="?", choices=["show", "suggest", "apply", "on", "off", "keep", "hide"])
    pr.add_argument("tools", nargs="*", help="tool names for keep / hide")
    pr.add_argument("--days", type=int, default=28, help="usage window for suggest/apply (default 28)")
    pr.add_argument("--min-calls", type=int, default=1, help="calls needed to keep a tool (default 1)")
    pr.add_argument("--thin-data-ok", action="store_true",
                    help=f"apply even with less than {profile.MIN_DAYS} days / {profile.MIN_TOOL_CALLS} calls of data")
    pr.set_defaults(func=cmd_profile)

    h = sub.add_parser("hook", help="Claude Code hook entry points")
    h.add_argument("event", choices=sorted(HOOKS))
    h.set_defaults(func=cmd_hook)
    return p


def main(argv: list[str] | None = None) -> None:
    for stream in (sys.stdout, sys.stderr):  # Windows consoles: never die on a path's characters
        try:
            stream.reconfigure(errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    start = time.monotonic()
    rc = 1
    try:
        rc = args.func(args)
    except CtlError as e:
        say(str(e))
        rc = e.code
    except reg.CallError as e:
        say(f"Ghidra backend error: {e}")
        rc = 1
    except KeyboardInterrupt:
        rc = 130
    finally:
        if getattr(args, "forget_session", False) and args.session:
            reg.remove_session(args.session)
        if args.cmd not in ("hook", "usage"):  # hooks run on every reply: not a choice to count
            usage.record("ctl", args.cmd, rc == 0, 0, int((time.monotonic() - start) * 1000),
                         [k for k, v in vars(args).items() if k in COUNTED_OPTIONS and v])
    sys.exit(rc)


if __name__ == "__main__":
    main()
