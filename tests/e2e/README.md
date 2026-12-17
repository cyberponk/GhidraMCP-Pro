# End-to-end tests

Drive a real GhidraMCP-Pro server over HTTP and assert on tool output.

## Run

```bash
# 1. build + install the extension into your Ghidra (./build.sh; scripts/install-extension.sh),
#    then start the headless server:
GHIDRA_HOME=/path/to/ghidra_12.2_PUBLIC tests/e2e/headless.sh 18080
# 2. in another shell, run the checks:
python3 tests/e2e/run_e2e.py --url http://127.0.0.1:18080/mcp
# some groups only:
python3 tests/e2e/run_e2e.py --url http://127.0.0.1:18080/mcp --only sinks,emulate,firmware
```

Either installed Ghidra works (12.1.4 or 12.2), as long as the extension is installed into that
`GHIDRA_HOME` (`ghidra-ctl install-extension <ver>`). The project is created in the format of the
Ghidra that first creates it. If an older Ghidra refuses a project that a newer one has saved, rerun
with `E2E_REIMPORT=1`.

`headless.sh` builds `mcp_target` with the host `gcc`, creates the `MCPTest` project under
`e2e-work/project/`, imports the fixtures and serves `mcp_target` read-only. It **reuses an existing
project**. Pass `E2E_REIMPORT=1` to rebuild and reimport everything from scratch. Set `E2E_WORK=<dir>`
to use a different work directory than `e2e-work/`, for example for a second server on another port.

The server registers itself like any GhidraMCP-Pro instance (`~/.local/state/ghidra-mcp/instances/`), so
`ghidra-ctl status` lists it, and the SessionEnd hook closes it when the last Claude Code session
ends. Stop it yourself with the `shutdown_ghidra` tool (it saves first; `mcp_target` is left to
analyzeHeadless, which discards it because of `-readOnly`) or `tests/e2e/cycle.sh` to restart.

### Fixtures

| Program in project | From | Notes |
|---|---|---|
| `/mcp_target` | `target.c`, built by host `gcc` | x86-64 ELF, the main target |
| `/thumb.o` | `fixtures/thumb.o` (committed) | ARM Thumb object; also the source the `project` group's `import_file` imports as `/e2e/thumb_import` |
| `/cm.bin` | `make_cm_bin.py` | raw Cortex-M image for the `firmware` group |

`fixtures/thumb.o` is prebuilt so the suite needs no ARM cross-compiler. Existing projects pick it
up on the next `headless.sh` run (marker `.thumb_imported`), without a reimport. To regenerate it
(only after changing `target.c`), with `gcc-arm-none-eabi` and `libnewlib-dev`:

```bash
arm-none-eabi-gcc -mthumb -mcpu=cortex-m3 -O1 -c -o tests/e2e/fixtures/thumb.o tests/e2e/target.c
```

### Group dependencies

Groups always run in file order. `analysis` uses `/e2e/thumb_import`, which the `project` group
imports. `lifecycle` also needs it analyzed by `analysis`. So `--only analysis` adds `project`,
and `--only lifecycle` adds `project,analysis`, with a `note:` line (`DEPENDS` in `run_e2e.py`).

## Prerequisites

| Need | For | If missing |
|---|---|---|
| `gcc` | the x86-64 `mcp_target` fixture | most of the suite can't run |
| server started with `GHIDRA_MCP_UNSAFE_TOOLS=1` | the write/script/delete tools | 19 failures (bucket A) |

A fully green run also needs a freshly analyzed `mcp_target` (`E2E_REIMPORT=1`, see bucket C).

## Known failures with the default setup (24), and why

A plain `headless.sh` run without unsafe tools fails 24 checks (measured: 341 passed, 24 failed,
Ghidra 12.1.4 and 12.2). These are **environment/harness conditions, not plugin defects**. They are stable
across releases, so judge a release by "same failures, pass count not lower", not by zero failures.

### A. Unsafe tools are hidden by design (19)
`write_bytes`, `run_script` and `delete_project_file` are hidden unless the server runs with
`GHIDRA_MCP_UNSAFE_TOOLS=1` (see `McpPolicy.UNSAFE_TOOLS`), and `headless.sh` does not set it.
Calling a hidden tool gets a JSON-RPC error (`Unknown tool: …`, `McpServer.callTool`). The client
raises it, and the check records `exception: …Unknown tool…`. Checks that read back the effect fail
too.
- `memory` (6): `write_bytes`, `written bytes read back`, `write_bytes base64 restore`,
  `write into code refused`, `write into code with clear`, `re-disassemble`
- `scripts` (7): the six `run_script …` checks and `script change visible`
- `project` (1): `delete raw import`
- `lifecycle` (5): `delete needs confirm`, `delete_project_file`, `delete non-empty folder refused`,
  `delete folder`, `delete folder 2`
- Leftover cleanup of an earlier run goes through `c.cleanup`, which ignores a hidden tool, so it
  no longer crashes the `project` group.
- **Fix:** start the server with `GHIDRA_MCP_UNSAFE_TOOLS=1`.

### B. `mcp_target` analysis-state / compiler sensitivity (5)
These run against `mcp_target`. They depend on it being freshly imported and analyzed, on the host
`gcc` version producing the expected code, and on earlier write checks in the same run:
- `symbols`: `pre comment in decompiler` (wants a comment an earlier check sets)
- `codeanalysis`: `call graph tree` (expects a resolved `printf` thunk), `data flow by address`,
  `data flow backward`, `data flow register` (address `00401164` must still hold decompiler p-code)
- **Fix:** `E2E_REIMPORT=1` so `mcp_target` is rebuilt and reanalyzed. A couple may stay sensitive
  to the host toolchain version.

## Targeted runs
To check tools without unsafe tools or a fresh project, use groups that touch neither:
`--only sinks,emulate,firmware` (32 checks, all passing).
