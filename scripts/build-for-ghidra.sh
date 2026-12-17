#!/usr/bin/env bash
# Builds (and tests) the GhidraMCP-Pro extension for one installed Ghidra and copies the zip to the
# builds folder (${GHIDRA_MCP_BUILDS:-<tools>/GhidraMCP-builds}), where
# `ghidra-ctl install-extension VER` finds it.
#   scripts/build-for-ghidra.sh 12.2      (Ghidra in ${GHIDRA_TOOLS_DIR:-~/tools}/ghidra_12.2_PUBLIC)
# The JDK is the one that Ghidra uses: JAVA_HOME_OVERRIDE in its support/launch.properties, else
# $JAVA_HOME, else the javac on PATH. Maven: $MAVEN_HOME/bin, else mvn on PATH.
set -euo pipefail
VER="${1:?usage: $0 GHIDRA_VERSION}"
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
TOOLS="${GHIDRA_TOOLS_DIR:-$HOME/tools}"
GHIDRA_HOME="$TOOLS/ghidra_${VER}_PUBLIC"
BUILDS="${GHIDRA_MCP_BUILDS:-$TOOLS/GhidraMCP-builds}"
[[ -d "$GHIDRA_HOME" ]] || { echo "Ghidra $VER not found at $GHIDRA_HOME" >&2; exit 1; }
override="$(sed -n 's/^JAVA_HOME_OVERRIDE=//p' "$GHIDRA_HOME/support/launch.properties" | tail -1)"
if [[ -n "$override" ]]; then
    export JAVA_HOME="$override"
elif [[ -z "${JAVA_HOME:-}" ]]; then
    export JAVA_HOME="$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")"
fi
[[ -n "${MAVEN_HOME:-}" ]] && export PATH="$MAVEN_HOME/bin:$PATH"
if ! command -v mvn >/dev/null; then
    for m in "$TOOLS"/apache-maven-*/bin; do [[ -x "$m/mvn" ]] && export PATH="$m:$PATH"; done
fi
echo "Ghidra $VER, JDK $JAVA_HOME"
GHIDRA_HOME="$GHIDRA_HOME" "$ROOT/build.sh" -B -q
mkdir -p "$BUILDS"
plugin_version="$(sed -n '0,/<version>/s|.*<version>\(.*\)</version>.*|\1|p' "$ROOT/pom.xml")"
out="$BUILDS/GhidraMCP-Pro-${plugin_version}-ghidra${VER}.zip"
cp "$ROOT/target/GhidraMCP-Pro-${plugin_version}.zip" "$out"
echo "Built $out"
