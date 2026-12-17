# Development

## Layout

| Path | What |
|---|---|
| `src/main/java/io/github/cyberponk/ghidramcp/` | the Ghidra extension: MCP server, tools (`*Tools.java`), plugins, headless launcher |
| `src/test/java/` | unit tests of the extension (JUnit, run by Maven) |
| `ghidra_scripts/StartGhidraMcpServer.java` | starts the server from `analyzeHeadless` |
| `router/` | the Python package `ghidra-mcp-router`: `ghidra-ctl` (launcher, hooks) and `ghidra-mcp` (router) |
| `tests/e2e/` | end-to-end checks of every tool against a live Ghidra |
| `install.sh`, `install.ps1` | the user installers (published with every release) |
| `docs/` | user documentation; `claude-md-section.md` is what the installers add to `CLAUDE.md` |

## Build the extension

Needs a JDK of the version that Ghidra needs (`application.java.min` in
`Ghidra/application.properties`), Maven and the Ghidra version to build against:

```bash
GHIDRA_HOME=/path/to/ghidra_12.2_PUBLIC ./build.sh          # builds and runs the unit tests
GHIDRA_HOME=/path/to/ghidra_12.2_PUBLIC scripts/install-extension.sh   # into that Ghidra's settings
```

`build.sh` copies the Ghidra jars it compiles against into `lib/` (not committed) and writes
`target/GhidraMCP-Pro-<version>.zip`. An extension only loads into the Ghidra version it was built
for, so build once per Ghidra version.

`scripts/build-for-ghidra.sh <ver>` builds for `$GHIDRA_TOOLS_DIR/ghidra_<ver>_PUBLIC` with the JDK
that Ghidra is pinned to, and copies the zip into the builds folder (`$GHIDRA_MCP_BUILDS`), where
`ghidra-ctl install-extension <ver>` finds it.

## Router tests

```bash
cd router
python3 -m venv .venv && .venv/bin/pip install -e . pytest
.venv/bin/python -m pytest -q
```

They use a fake plugin, so no Ghidra is needed.

## End-to-end tests

See [tests/e2e/README.md](../tests/e2e/README.md). In short: start the headless e2e server with
`tests/e2e/headless.sh`, then run `python3 tests/e2e/run_e2e.py --url http://127.0.0.1:18080/mcp`.

## Release

1. Set the new version everywhere: `pom.xml` (`<version>`), `McpRuntime.VERSION`,
   `router/pyproject.toml` and `router/src/ghidra_mcp_router/__init__.py`.
2. Add a `## [X.Y.Z] - YYYY-MM-DD` section at the top of `CHANGELOG.md`.
3. Commit, tag `vX.Y.Z` and push the tag. The `Build` workflow tests everything, builds the
   extension for each supported Ghidra version and the router wheel, checks that the versions match
   the tag, and publishes a GitHub release with:
   - `GhidraMCP-Pro-X.Y.Z-ghidra<ver>.zip` (one per Ghidra version);
   - `ghidra_mcp_router-X.Y.Z-py3-none-any.whl`;
   - `install.sh`, `install.ps1`, `claude-md-section.md` and `SHA256SUMS.txt`.

   The installers take these files from the latest release.

To support another Ghidra version, add it to the `extension` matrix in
`.github/workflows/build.yml` with the JDK it needs.

To try a release locally before tagging, put the same files in a folder and run
`bash install.sh --bundle <folder>` or `install.ps1 -Bundle <folder>`.
