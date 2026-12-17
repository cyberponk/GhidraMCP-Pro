# Installing GhidraMCP-Pro

## With the installer (recommended)

`install.sh` (Linux) and `install.ps1` (Windows) do the whole setup and can be run again at any time
to update. They come with every release:

```bash
# Linux
curl -fsSLO https://github.com/cyberponk/GhidraMCP-Pro/releases/latest/download/install.sh
bash install.sh
```

```powershell
# Windows
Invoke-WebRequest https://github.com/cyberponk/GhidraMCP-Pro/releases/latest/download/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File install.ps1
```

What they do, in order:

1. **Ghidra.** An installed Ghidra of the chosen version is reused. Linux looks in
   `$GHIDRA_TOOLS_DIR`, `~/tools`, `/opt`, `/usr/local` and `~`; Windows looks in
   `GHIDRA_TOOLS_DIR`, `%USERPROFILE%\tools`, `C:\`, `C:\tools` and Program Files. If it's missing,
   the installer offers to download it from the official
   [Ghidra releases](https://github.com/NationalSecurityAgency/ghidra/releases), checked against
   the SHA-256 in the release notes. `ghidra-ctl` expects every Ghidra version side by side in one
   folder, as `<folder>/ghidra_<version>_PUBLIC`. A folder other than `~/tools` is saved as
   `GHIDRA_TOOLS_DIR`.
2. **JDK.** The JDK version Ghidra asks for (`application.java.min`). An installed one is reused;
   otherwise the installer uses `apt install openjdk-<n>-jdk` on Linux, or `winget` with Eclipse
   Temurin on Windows. It's pinned in Ghidra's `support/launch.properties`, so a Ghidra started in
   the background never asks for one. If this Ghidra has never run, the installer starts it once
   so you can accept the user agreement.
3. **`ghidra-mcp` and `ghidra-ctl`** go into their own Python environment,
   `<folder>/ghidra-mcp`, by default next to Ghidra. On Linux they are linked into `~/.local/bin`.
   On Windows the launchers are copied to `%USERPROFILE%\.local\bin`, which is added to the user
   PATH. Windows can't replace a running program, so the installer offers to stop the MCP servers
   of open Claude Code sessions first. Each session gets its server back with `/mcp`.
4. **The Ghidra extension**, through `ghidra-ctl install-extension`. If another Ghidra MCP plugin
   is installed under `Extensions/GhidraMCP`, the installer asks before moving it aside, because
   both would compete for the same ports. On Windows it offers to close a running Ghidra of that
   version first, since Windows locks the extension's jar.
5. **Claude Code**, if the `claude` command is found:
   - the user-scope MCP server `ghidra` (`claude mcp add --scope user ghidra -- ghidra-mcp`);
   - three hooks in `~/.claude/settings.json`:
     - SessionStart lists the Ghidra projects near the working directory;
     - Stop saves after every reply;
     - SessionEnd saves and closes the session's Ghidra.

     Your other hooks are kept, and the old file is saved as `settings.json.bak-ghidramcp-pro`;
   - a section in `~/.claude/CLAUDE.md`, between `<!-- GhidraMCP-Pro:begin -->` and `<!--
     GhidraMCP-Pro:end -->`, that tells Claude how to open projects, save and close. It is
     updated on every run. The installer asks before adding it the first time.

### Options

| Linux | Windows | Meaning |
|---|---|---|
| `--ghidra VER` | `-Ghidra VER` | Ghidra version (default: the newest one the release has an extension for) |
| `--dir FOLDER` | `-ToolsDir FOLDER` | where to install Ghidra if it is missing (default `~/tools`) |
| `--mcp-dir FOLDER` | `-McpDir FOLDER` | where to create `ghidra-mcp/` the first time (default: next to Ghidra) |
| `--release TAG` | `-Release TAG` | install another release than the latest, e.g. `v1.0.0` |
| `--bundle DIR` | `-Bundle DIR` | install from a folder with the release files (offline, or your own build) |
| `--name NAME` | `-Name NAME` | MCP server name in Claude Code (default `ghidra`; the tools are then `mcp__NAME__*`) |
| `--no-claude` | `-NoClaude` | leave Claude Code alone |
| `--no-hooks` | `-NoHooks` | no hooks |
| `--no-claude-md` | `-NoClaudeMd` | no `CLAUDE.md` section |
| `--ghidra-only` | `-GhidraOnly` | only Ghidra and its JDK |
| `--yes` | `-Yes` | don't ask; use the defaults |
| `--check` | `-Check` | change nothing, list what is missing or outdated (exit code 3 if anything is) |

Exit codes: 0 done, 1 error, 2 you declined the Ghidra download, 3 (`--check`) something to do.

After installing, restart Claude Code (or run `/mcp`) so it loads the MCP server and hooks.

## Manual install

1. Install Ghidra and its JDK, and put Ghidra in a folder as `ghidra_<version>_PUBLIC` (for example
   `~/tools/ghidra_12.2_PUBLIC`). Set `GHIDRA_TOOLS_DIR` if that folder isn't `~/tools`. Start
   Ghidra once to accept the user agreement.
2. Install the launcher and router from the release wheel (or from `router/` in a checkout):

   ```bash
   python3 -m venv ~/tools/ghidra-mcp
   ~/tools/ghidra-mcp/bin/pip install ghidra_mcp_router-*.whl
   ln -s ~/tools/ghidra-mcp/bin/ghidra-mcp ~/tools/ghidra-mcp/bin/ghidra-ctl ~/.local/bin/
   ```

3. Install the extension that matches your Ghidra version:
   `ghidra-ctl install-extension 12.2 GhidraMCP-Pro-<version>-ghidra12.2.zip`. Ghidra's own
   *File → Install Extensions* works too.
4. Register the MCP server: `claude mcp add --scope user ghidra -- ~/.local/bin/ghidra-mcp`.
5. Optional: add the hooks to `~/.claude/settings.json`:

   ```json
   "hooks": {
     "SessionStart": [{"hooks": [{"type": "command", "command": "ghidra-ctl hook session-start", "timeout": 15}]}],
     "Stop":         [{"hooks": [{"type": "command", "command": "ghidra-ctl hook stop", "timeout": 130}]}],
     "SessionEnd":   [{"hooks": [{"type": "command", "command": "ghidra-ctl hook session-end", "timeout": 15}]}]
   }
   ```

   Then copy [claude-md-section.md](claude-md-section.md) into `~/.claude/CLAUDE.md`, replacing
   `{{MCP_NAME}}` with the server name.

## Other MCP clients

`ghidra-mcp` is a standard stdio MCP server, and works with any client that can start one. For
example, with Codex: `codex mcp add ghidra -- ghidra-mcp`. The client's sessions are routed the same
way: to the project bound with `ghidra-ctl open`, or to the only running project under the client's
working directory. Clients that speak MCP over HTTP can also connect straight to one Ghidra at
`http://127.0.0.1:<port>/mcp` (`ghidra-ctl status` shows the port).

## Updating

Run the installer again. A running Ghidra keeps the old extension until it restarts, and running
Claude Code sessions keep the old MCP server until `/mcp` or a restart.

## Uninstalling

1. Close Ghidra: `ghidra-ctl close` for each project, or `ghidra-ctl status` to see what runs.
2. Remove the extension folder: `~/.config/ghidra/ghidra_<ver>_PUBLIC/Extensions/GhidraMCP-Pro` on
   Linux, or `%APPDATA%\ghidra\ghidra_<ver>_PUBLIC\Extensions\GhidraMCP-Pro` on Windows.
3. Remove the MCP server, `claude mcp remove --scope user ghidra`, and the hooks that run
   `ghidra-ctl hook` from `~/.claude/settings.json`. Also remove the marked GhidraMCP-Pro section
   from `~/.claude/CLAUDE.md`.
4. Delete the `ghidra-mcp` folder and the `ghidra-mcp` and `ghidra-ctl` links or launchers in
   `~/.local/bin`. The state folder `~/.local/state/ghidra-mcp` holds logs, session bindings and
   usage counters; delete it too.
