# ghidra-ctl and ghidra-mcp

`ghidra-ctl` starts, attaches to, saves and closes one Ghidra per project. `ghidra-mcp` is the MCP
server (stdio) that each agent session starts: it forwards every request to the Ghidra of the
project bound to that session, and adds the tools `list_ghidra_instances` and
`select_ghidra_project`. Both come from the Python package in `router/` and run on Linux and
Windows.

## How it works

```
Claude session ──stdio──► ghidra-mcp ─┬─► Ghidra (project A) 127.0.0.1:8090/mcp
                                      └─► Ghidra (project B) 127.0.0.1:8091/mcp
```

- `ghidra-ctl open <project.gpr>` picks a free port (8090 and up) and starts Ghidra for that
  project with `GHIDRA_MCP_PORT` and `GHIDRA_MCP_AUTOLAUNCH=1`, headless by default (see below).
  - Headless: the plugin's `GhidraMcpServerLauncher` opens the project (no window) and serves
    MCP; programs are opened over MCP without a CodeBrowser. Ready in seconds, ~200 MB of RAM
    instead of ~1 GB.
  - GUI (`--gui`): the plugin's project-window component runs the server and opens the CodeBrowser
    by itself, minimized (`GHIDRA_MCP_MINIMIZED=1`: the plugin minimizes each Ghidra window as it
    first opens; `--show` or `GHIDRA_MCP_MINIMIZED=0` to show them). Until the CodeBrowser is up the
    plugin answers `503 NOT_READY`.
  - Once ready, the plugin writes `~/.local/state/ghidra-mcp/instances/port-N.json` (pid, port,
    project, `.gpr`, `headless`).
- `ghidra-ctl open` also binds the calling Claude session (`CLAUDE_CODE_SESSION_ID`) to the
  project, in `sessions/<id>.json`.
- `ghidra-mcp` routes each request to:
  1. the project bound to the session; otherwise
  2. the only running project under the session's working directory; otherwise
  3. nowhere, and returns an error that says how to bind.

  Every request carries `X-Ghidra-Project: <path.gpr>`. The plugin refuses it with
  `409 WRONG_PROJECT` if it has a different project open.
- Tool list: with no project to ask, `ghidra-mcp` serves the list it last saw
  (`<state>/tool-cache.json`; `ghidra-ctl install-extension` deletes it, as it describes the old
  plugin). When the session gets bound from the shell (`ghidra-ctl open/load`), the router notices
  within a few seconds (`GHIDRA_MCP_WATCH_SECONDS`, default 3), or at the next tool call at the
  latest, and sends `notifications/tools/list_changed` if the live list differs.
- `ghidra-ctl close` saves every open program, then exits that Ghidra (all of its windows) through
  `/control/shutdown`. It refuses if something could not be saved, unless you pass `--force`.

### Headless or GUI

- Headless is the default, also for existing projects (`GHIDRA_MCP_MODE=gui` changes the default).
  Without a GUI the cursor tools (`get_current_address`, `get_current_function`) are hidden.
- `--gui` / `--headless` on `open`/`load` choose the mode and are remembered for the project
  (`pins.json`). Given for a project that runs in the other mode, they switch it: save, exit,
  restart in the requested mode (the session bindings stay). `--show` means GUI, shown.
- Creating a project (`import` into a new `.gpr`) asks headless or GUI: a prompt in a terminal,
  otherwise exit code 7 and what to ask; rerun with `--headless` or `--gui`.

### Versions and memory

- Ghidra versions live side by side in one folder as `ghidra_<ver>_PUBLIC`: `~/tools` by default,
  or `$GHIDRA_TOOLS_DIR`.
- New projects, and projects whose programs are already in the newest format, open with the newest
  installed Ghidra (`GHIDRA_DEFAULT_VERSION` overrides). `ghidra-ctl` reads the program format
  from the project files (`DB Version`: 12.1.4 writes 32, 12.2 writes 33).
- A project in an older format would be upgraded, one way, by the newest Ghidra. `ghidra-ctl`
  asks in a terminal; otherwise it exits with code 6 and says what to ask. The answer
  (`--ghidra VER`) is remembered for that project. Keeping the older version is not asked again
  until an even newer Ghidra is installed.
- `--ghidra` never opens a project with a version too old for its files, and never opens it with
  a version older than the one it was opened with, unless you pass `--allow-downgrade`.
- Before a newer Ghidra upgrades an older-format project, `ghidra-ctl` zips the `.gpr` and `.rep`
  next to it (`<name>-before-ghidra-<ver>-<date>.zip`), once per version. `--no-backup` skips it.
- A free-RAM check refuses to start another Ghidra when memory is short (exit 5).
- Ghidra's Java heap follows the project size: 1.5 GB plus 4x the `.rep` size, at most 3 GB.
  Override it with `--heap 2G` or `GHIDRA_MCP_HEAP` (`default` = Ghidra's own, a quarter of the
  RAM). A `GHIDRA_GUI_MAXMEM` or `GHIDRA_MAXMEM` you set yourself always wins.

### Answer size

- Every tool takes an extra `output_file` argument (added by the router): the answer is written to
  that file, and the reply only gives the path, size and first line. Search the file from the shell
  instead of reading it whole. A relative path starts at the session's working directory
  (`CLAUDE_PROJECT_DIR`). Since this write needs no permission prompt, the file must be inside that
  directory, the temp directory or the router's state directory; add others with
  `GHIDRA_MCP_OUTPUT_DIRS` (separated by `:`, `;` on Windows).
- `decompile_function` also takes `since_last=true` (added by the router): it returns only the
  lines that changed since this session last made the same call, or "unchanged".
- Answers longer than `GHIDRA_MCP_MAX_ANSWER` characters (default 40000; 0 = no limit) are cut on
  a line boundary. The full answer is kept in `<state>/answers/` (last 30), and the cut answer
  names the file.

### Unsafe tools

The plugin hides `run_script`, `write_bytes` and `delete_project_file`, unless either:
- Ghidra's option *GhidraMCP HTTP Server → Enable unsafe tools* is on (GUI), or
- `GHIDRA_MCP_UNSAFE_TOOLS=1` is set.

In `ghidra-ctl` mode, the project open, close and create tools are also hidden.

## Claude Code hooks

The installer adds three hooks to `~/.claude/settings.json` (see [install.md](install.md)):

- **SessionStart** lists the Ghidra projects in the working directory (and one level below) and
  the session's bound ones: running or not, version, headless/GUI, and the last known progress, one
  line per program. The progress comes from the last `project_progress` answer and from
  `ghidra-ctl close`, which takes a snapshot before exiting (`<state>/progress/`). Nothing is
  printed when there is no project; Ghidra is never called. Each start adds a line to
  `<state>/logs/session-start.log` (with the traceback if the report failed).

- **Stop** runs after every reply. It saves the session's projects and shows a message only if a
  save fails.
- **SessionEnd** runs when the session ends. It closes the session's projects in the background,
  except on `/clear` and except projects that another live session still uses. When no other
  Claude Code process is left running, it also saves and closes every other Ghidra instance
  (including headless servers such as the e2e one), to release their memory. Closing always saves
  first and is never forced. A Ghidra that cannot save everything, or that has a dialog waiting,
  stays open: its windows are restored and brought to the front (headless: nothing to show), and
  a desktop notification names it. Log: `~/.local/state/ghidra-mcp/logs/session-end.log`.

## Commands

```
ghidra-ctl open   [--ghidra VER] [--headless|--gui|--show] [--all-programs] TARGET [PROGRAM ...]
ghidra-ctl load   TARGET [PROGRAM ...]          (like open; with no PROGRAM opens every program)
ghidra-ctl save   [TARGET ...]
ghidra-ctl close  [TARGET ...] [--force] [--kill]
ghidra-ctl status
ghidra-ctl import [--ghidra VER] [--headless|--gui] TARGET FILE ... (project closed; a new one asks the mode)
ghidra-ctl install-extension VER [ZIP]
ghidra-ctl usage [--days N] [--json]             (how often each tool and command was used)
```

Exit codes:

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | Error |
| 2 | Timed out waiting for Ghidra; GUI: a dialog is probably waiting in its window; headless: see the log it names |
| 4 | Version conflict |
| 5 | Not enough free RAM |
| 6 | Upgrade decision needed: ask the user, then run again with `--ghidra NEWEST` or `--ghidra OLD` |
| 7 | Mode decision needed (new project): ask the user, then run again with `--headless` or `--gui` |

### Usage counters

Every MCP tool call and `ghidra-ctl` command (not the hooks) adds one line to
`<state>/usage/usage-YYYY-MM.jsonl`. Each line holds the time, the name, success, the size of the
answer in characters, the duration, the project and the names of the arguments used (never
their values). `ghidra-ctl usage` shows calls, errors and characters per tool, plus the tools
never used. `GHIDRA_MCP_USAGE=0` turns counting off.

## Tool profile (fewer tools listed, fewer tokens)

Every session reads the schema of every listed tool. `ghidra-ctl profile` lists only the tools
you actually use, from the usage log (`ghidra-ctl usage`):

    ghidra-ctl profile suggest [--days 28] [--min-calls 1]   # what would be kept / hidden
    ghidra-ctl profile apply                                 # write it (needs 14 days / 200 calls of data,
                                                             #  or --thin-data-ok)
    ghidra-ctl profile keep emulate apply_svd                # always list these (survives apply)
    ghidra-ctl profile hide find_code_caves                  # never list these (survives apply)
    ghidra-ctl profile off | on | show

A core set (program info, open/save, function lists, decompile, xrefs, rename, comment, ...) is
never hidden. Hidden tools are named in the server instructions and still work when called by
name; `GHIDRA_MCP_PROFILE=off` lists everything for one session. New sessions see a change at
once, running ones at their next tool list. The plugin is not changed.


## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `GHIDRA_TOOLS_DIR` | `~/tools` | folder with the Ghidra installs (`ghidra_<ver>_PUBLIC`) |
| `GHIDRA_DEFAULT_VERSION` | newest installed | Ghidra version for new and up-to-date projects |
| `GHIDRA_MCP_MODE` | `headless` | mode for projects with no recorded choice (`headless` or `gui`) |
| `GHIDRA_MCP_HEAP` | `auto` | Java heap for Ghidra (`auto`, `default` or a size such as `2G`) |
| `GHIDRA_OPEN_TIMEOUT` | `180` | seconds `open`/`load` wait for Ghidra |
| `GHIDRA_GUI_MIN_FREE_MB`, `GHIDRA_HEADLESS_MIN_FREE_MB` | `1500`, `2500` | free RAM needed to start another Ghidra |
| `GHIDRA_APP_SETTINGS_DIR` | | a separate Ghidra settings folder for the Ghidra that `ghidra-ctl` starts (its own extensions and preferences). Like Ghidra, `ghidra-ctl` uses `<dir>/ghidra/` inside your home folder and `<dir>/<user>-ghidra/` outside it; the same rule applies to `XDG_CONFIG_HOME` |
| `GHIDRA_MCP_STATE_DIR` | `~/.local/state/ghidra-mcp` | instances, session bindings, pins, logs, usage |
| `GHIDRA_MCP_BUILDS` | `<tools>/GhidraMCP-builds` | where `install-extension` looks for builds when given no zip: the folder itself and its `GhidraMCP-Pro-<version>/` subfolders |
| `GHIDRA_MCP_CALL_TIMEOUT` | `600` | seconds the router waits for one tool call |
| `GHIDRA_MCP_MAX_ANSWER` | `40000` | longest answer in characters (0 = no limit) |
| `GHIDRA_MCP_OUTPUT_DIRS` | | extra folders `output_file` may write to (`:`-separated, `;` on Windows) |
| `GHIDRA_MCP_PROFILE` | | `off` lists every tool for one session |
| `GHIDRA_MCP_USAGE` | | `0` turns the usage counters off |
| `GHIDRA_MCP_UNSAFE_TOOLS` | | `1` shows the unsafe tools |
