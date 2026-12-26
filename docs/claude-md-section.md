# Ghidra (MCP server `{{MCP_NAME}}`, GhidraMCP-Pro)

Use this whenever a task needs Ghidra: decompiling, renaming, commenting, retyping, or browsing a binary in a Ghidra project. Tools: `mcp__{{MCP_NAME}}__*`. Program-scoped tools take an optional `program` argument.

## Open the right project first
- Find the project: a `*.gpr` file with a matching `*.rep` folder. Look in the working directory first, then wherever the user pointed. If there are several or none, ask the user.
- `ghidra-ctl load <Project.gpr | dir>` opens it with all its programs (`ghidra-ctl load <gpr> prog1 prog2` opens only those; `ghidra-ctl open <gpr>` opens none). It starts a Ghidra for that project only (or attaches to the running one), headless by default (no window, ready in seconds, less RAM; `--gui` runs the GUI minimized, `--show` shows it; remembered per project), and **binds this Claude session to that project**: the MCP tools then reach only it. `select_ghidra_project` switches between running projects; `list_ghidra_instances` lists them.
- Several projects can be open at once, each in its own Ghidra (ports 8090+). Don't close others to open a new one.
- Exit codes: 0 ready | 1 error | 2 timeout (a dialog is probably waiting: with the GUI, ask the user to look at the Ghidra window) | 4 version conflict | 5 not enough free RAM (tell the user what is running and ask which to close; never add `--ignore-memory` without asking) | 6 upgrade decision (see below) | 7 new project: ask the user headless (default) or GUI, then rerun with `--headless` or `--gui`.
- Then call `get_program_info`; wrong or no program: `list_open_programs` / `list_project_files`, then `open_program(path)`.
- Headless import (project closed; created if new): `ghidra-ctl import <gpr> FILE...`.
- `ghidra-ctl status` shows the installed Ghidra versions, running instances and this session's binding.
- The SessionStart hook lists the Ghidra projects in and just below the working directory, plus this session's bound ones: running or not, and their last known progress.

## Ghidra version
- New projects, and projects already in the newest format, open with the newest installed Ghidra. Don't pass `--ghidra` unless the user asks.
- Exit 6 = the project is in an older format: ask the user whether to upgrade it (one way: the older Ghidra can't open it once saved) or keep the older version, then rerun with the `--ghidra` the message names (remembered for that project). No `--allow-downgrade` unless the user asks.

## Save tokens
- Triage with `function_summary` (many functions per call, no decompiling), decompile several with `decompile_batch`, and use `compact`/`match` on long `decompile_function` output.
- Pass `output_file` to write a big answer to a file instead of the reply, `limit` to cap it, and `since_last` where offered.

## Save before the final answer
- Before the final answer of a job that changed anything in Ghidra, call `save_program` (`all=true`) and report the result: `saved`/`unchanged` are fine, any failure must be reported. A Stop hook also saves after every reply, as a safety net.

## Closing
- When the user is done (or asks), `ghidra-ctl close [<gpr>]` (no argument: this session's projects) saves, then exits that project's Ghidra only. "NOT CLOSED" means something could not be saved or a dialog is open: report it, never add `--force`/`--kill` without asking.
- The SessionEnd hook closes the session's projects when the session ends (not on /clear), unless another live session still uses them. When no other Claude Code process is left, it also saves and closes every other Ghidra instance to free RAM (never forced).
- `shutdown_ghidra` (MCP tool) saves every open program first, then exits; it refuses if something can't be saved. `force=true` discards that: never without asking.

## Unsafe tools
- `run_script`, `write_bytes` and `delete_project_file` are hidden. Don't enable them (`GHIDRA_MCP_UNSAFE_TOOLS=1`) without asking.

## Tools beyond decompiling
- **Raw/firmware images**: `setup_cortex_m` builds the memory map, types the vector table and names the handlers in one call; then `analyze_program`, then `apply_svd <file>` for peripheral-register structs. `assemble` previews patch bytes without writing; `find_code_caves` finds free space.
- **Triage**: `project_progress` (named vs FUN_*, coverage, findings); `resolve_call_args` for the constant or string passed at each call site; `suggest_names_from_strings` proposes names for FUN_* functions (apply with `batch_rename_functions`); `recover_functions` creates the functions analysis missed in stripped binaries, then `analyze_program`; `emulate` runs a function in the p-code emulator; `find_sink_paths` shows call paths that reach risky libc functions.
- **Across versions**: `port_annotations` carries names, signatures, comments, findings and globals over to another version of the binary.
- **Findings**: `log_finding` / `list_findings` keep notes as bookmarks in the program.

## Problems with these tools
- If a GhidraMCP-Pro tool, `ghidra-ctl` or a hook fails, gives a wrong or misleading result, reaches the wrong project or hangs, tell the user right away: what happened, what it affects, and the workaround used.
