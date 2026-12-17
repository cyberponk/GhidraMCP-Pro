# ghidra-mcp-router

The launcher and MCP router of [GhidraMCP-Pro](https://github.com/cyberponk/GhidraMCP-Pro): run
several Ghidra projects at the same time, each in its own Ghidra process, behind a single MCP
server entry, with every agent session reaching only its own project.

It installs two commands:

| Command | What it does |
|---|---|
| `ghidra-ctl` | Starts, attaches to, saves and closes per-project Ghidra instances; installs the GhidraMCP-Pro Ghidra extension; provides the Claude Code hook entry points. |
| `ghidra-mcp` | MCP server (stdio) for one agent session. It forwards every request to the Ghidra of the project bound to the session, and adds `list_ghidra_instances` and `select_ghidra_project`. |

It needs the GhidraMCP-Pro Ghidra extension, which serves MCP natively inside Ghidra. Install both
with the GhidraMCP-Pro installer; see the project's
[installation guide](https://github.com/cyberponk/GhidraMCP-Pro/blob/main/docs/install.md) and the
[ghidra-ctl reference](https://github.com/cyberponk/GhidraMCP-Pro/blob/main/docs/ghidra-ctl.md).

## Tests

```
python3 -m venv .venv && .venv/bin/pip install -e . pytest && .venv/bin/python -m pytest
```

The tests use a fake plugin, so no Ghidra is needed.
