# Changelog

All notable changes to GhidraMCP-Pro. Versions follow [Semantic Versioning](https://semver.org).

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
