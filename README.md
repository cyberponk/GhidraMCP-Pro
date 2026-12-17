# GhidraMCP-Pro

Let AI agents such as Claude Code work in your Ghidra projects: decompile, rename, retype, comment,
import, analyse and save, across several projects at once, each in its own Ghidra.

GhidraMCP-Pro has two parts:

- **The Ghidra extension** serves [MCP](https://modelcontextprotocol.io) over HTTP from inside
  Ghidra: about 100 tools, with the GUI or fully headless.
- **The launcher and router** (`ghidra-ctl`, `ghidra-mcp`) start one Ghidra per project on demand,
  route each agent session to its own project, save after every reply and close Ghidra when you are
  done.

```
Claude Code session ──stdio──► ghidra-mcp ─┬─► Ghidra, project A   127.0.0.1:8090/mcp
Claude Code session ──stdio──► ghidra-mcp ─┴─► Ghidra, project B   127.0.0.1:8091/mcp
                                   ▲
              ghidra-ctl open / load / close / status (started by the agent)
```

## Features

- **Many projects in parallel.** Each project runs in its own Ghidra process on its own port, and
  every agent session reaches only the project it is bound to.
- **Headless by default.** A project opens without a window in seconds and uses much less memory;
  `--gui` gives you the normal Ghidra GUI (minimized), and you can switch at any time.
- **Safe by design.** Work is saved after every agent reply and before Ghidra exits. Ghidra is never
  closed with unsaved changes unless you force it. Tools that can destroy work or run arbitrary code
  stay hidden until you enable them. Older-format projects are upgraded only after you agree, with
  a backup.
- **Made for agents.** Batch tools (`decompile_batch`, `function_summary`, `batch_rename_functions`),
  compact decompiler output, answers written to a file on request, a per-session diff for
  `decompile_function`, and a tool profile that lists only the tools you use, to save tokens.
- **Beyond decompiling.** Triage and progress tracking, call-argument resolution, name suggestions
  from strings, function recovery for stripped binaries, p-code emulation, sink-path search for
  audits, Cortex-M firmware setup with SVD peripherals, an assembler preview, code caves, and porting
  your annotations to a new version of the binary.
- **Linux and Windows**, Ghidra 12.1.4 and 12.2.

The full list is in [docs/tools.md](docs/tools.md).

## Install

You need Python 3.10+ (on Windows, the installer installs it with winget). If Ghidra or the JDK it
needs is missing, the installer installs it too.

**Linux**

```bash
curl -fsSLO https://github.com/cyberponk/GhidraMCP-Pro/releases/latest/download/install.sh
bash install.sh
```

**Windows** (PowerShell)

```powershell
Invoke-WebRequest https://github.com/cyberponk/GhidraMCP-Pro/releases/latest/download/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File install.ps1
```

The installer reuses or installs Ghidra and its JDK, installs `ghidra-mcp` and `ghidra-ctl`, and
installs the Ghidra extension. If Claude Code is installed, it also registers the MCP server
(`ghidra`), adds the hooks that save and close Ghidra, and adds a short `CLAUDE.md` section that
tells Claude how to use all this. Run it again to update. See [docs/install.md](docs/install.md)
for the options, a manual install, other MCP clients and uninstalling.

## Use

Ask Claude about a binary in a Ghidra project, for example *"open the project in this folder and
tell me what `main` does"*. Claude runs `ghidra-ctl load <project.gpr>`, which starts Ghidra for
that project and binds the session to it, and then uses the tools. You can drive it yourself, too:

```bash
ghidra-ctl import  --headless ~/re/Router.gpr firmware.bin   # create a project and import a file
ghidra-ctl load    ~/re/Router.gpr                           # start Ghidra with all programs open
ghidra-ctl status                                            # what runs, and on which port
ghidra-ctl close   ~/re/Router.gpr                           # save, then exit that Ghidra
```

See [docs/ghidra-ctl.md](docs/ghidra-ctl.md) for all commands, exit codes, versions and memory,
the hooks and the tool profile.

**Ghidra GUI only, without the launcher:** in the Ghidra project window, open *File → Configure →
Developer*, enable `GhidraMCPServerPlugin`, and connect your MCP client to
`http://127.0.0.1:8080/mcp` (for Claude Code: `claude mcp add --transport http ghidra
http://127.0.0.1:8080/mcp`). Host and port are in *Edit → Tool Options → GhidraMCP HTTP Server*.

## Build from source

Requires a JDK and Maven, plus the Ghidra version to build against:

```bash
GHIDRA_HOME=/path/to/ghidra_12.2_PUBLIC ./build.sh       # → target/GhidraMCP-Pro-<version>.zip
cd router && python3 -m pip install .                    # ghidra-mcp and ghidra-ctl
```

Tests, the end-to-end suite and the release process are in
[docs/development.md](docs/development.md).

## Credits

GhidraMCP-Pro started from the ideas and code of
[GhidraMCP](https://github.com/LaurieWired/GhidraMCP) by LaurieWired and its native-MCP version
[siemens-mobile-hacks/GhidraMCP](https://github.com/siemens-mobile-hacks/GhidraMCP). Many thanks to
their authors. See [NOTICE](NOTICE).

## License

[Apache License 2.0](LICENSE)
