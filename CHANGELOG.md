# Changelog

All notable changes to GhidraMCP-Pro. Versions follow [Semantic Versioning](https://semver.org).

## [1.0.2] - 2026-12-26

- The CLAUDE.md section heading "Save before every answer" is now "Save before the final answer",
  matching what it asks: save once, before the final answer of a job that changed anything.
  The installers replace the section on update.

## [1.0.1] - 2026-12-22

- Headless Ghidra now starts on Windows: `ghidra-ctl open`/`load` failed with
  `"true" class was not found`, because `launch.bat` split `-Djava.awt.headless=true` at the `=`.
  All arguments to Ghidra's batch files are now quoted, so project paths with `=`, `,` or `;` work.
- `ghidra-ctl install-extension` on Windows: the extension folder now inherits its permissions.
  Before, installing from an elevated terminal left it unreadable for the user's own Ghidra, which
  `ghidra-ctl load` then reported as "no GhidraMCP-Pro extension installed". To repair such a
  folder, run `icacls <folder> /reset /T` from an elevated terminal; `install.ps1` does it for you.
- An extension folder the user can't read or move is now reported as such, with the way to fix it,
  instead of as missing or with a traceback; a failed install leaves no temporary folder behind.
- `install-extension` with no zip also looks in the `GhidraMCP-Pro-<version>/` subfolders of the
  builds folder, and when it finds nothing says how to name a zip or set `GHIDRA_MCP_BUILDS`.

## [1.0.0] - 2026-12-17

First release.

- Ghidra extension that serves MCP natively, with the GUI or headless, for Ghidra 12.1.4 and 12.2:
  about 100 tools for projects, programs, analysis, functions, the decompiler, references, symbols,
  comments, data, data types, memory, firmware (Cortex-M setup, SVD), assembling, emulation,
  triage, progress tracking, sink paths and porting annotations between versions.
- `ghidra-ctl`: one Ghidra per project, headless by default, on its own port; open, load, import,
  save, close, status; safe version upgrades with backup; memory checks; extension install.
- `ghidra-mcp`: one MCP server entry for all projects, each agent session routed to its own
  project; answers to files, size limits, decompiler diffs, usage counters and a tool profile.
- Claude Code hooks that list nearby projects at session start, save after every reply and close
  Ghidra when the session ends.
- Installers for Linux (`install.sh`) and Windows (`install.ps1`) that install Ghidra, its JDK,
  the router, the extension and the Claude Code integration, and update them.
