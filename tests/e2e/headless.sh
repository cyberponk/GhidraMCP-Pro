#!/usr/bin/env bash
# Builds the e2e test binaries, (re)creates the e2e Ghidra project and runs the
# GhidraMCP-Pro server headless on it (blocks until shutdown_ghidra is called).
#   tests/e2e/headless.sh [port]        default port 18080
# Requires the extension to be installed (scripts/install-extension.sh).
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
GHIDRA_HOME="${GHIDRA_HOME:-/opt/ghidra}"
PORT="${1:-18080}"
E2E="${E2E_WORK:-${ROOT}/e2e-work}"  # E2E_WORK: separate work dir, e.g. for a second server
BIN="${E2E}/bin"
PROJ="${E2E}/project"
mkdir -p "${BIN}" "${PROJ}"

gcc -O1 -g0 -fno-pie -no-pie -o "${BIN}/mcp_target" "${ROOT}/tests/e2e/target.c"

if [[ ! -d "${PROJ}/MCPTest.rep" || "${E2E_REIMPORT:-0}" == 1 ]]; then
    rm -rf "${PROJ}/MCPTest.rep" "${PROJ}/MCPTest.gpr" "${PROJ}/.cm_imported" "${PROJ}/.thumb_imported"
    "${GHIDRA_HOME}/support/analyzeHeadless" "${PROJ}" MCPTest -import "${BIN}/mcp_target" \
        2>&1 | grep -E "REPORT|ERROR" || true
fi

# ARM Thumb object (tests/e2e/fixtures/thumb.o, prebuilt and committed so no
# cross-compiler is needed; see tests/e2e/README.md to regenerate it)
if [[ ! -f "${PROJ}/.thumb_imported" || "${E2E_REIMPORT:-0}" == 1 ]]; then
    "${GHIDRA_HOME}/support/analyzeHeadless" "${PROJ}" MCPTest -import "${ROOT}/tests/e2e/fixtures/thumb.o" \
        -overwrite 2>&1 | grep -E "REPORT|ERROR" || true
    touch "${PROJ}/.thumb_imported"
fi

# raw Cortex-M image for the firmware checks (imported once; own loader options)
if [[ ! -f "${PROJ}/.cm_imported" || "${E2E_REIMPORT:-0}" == 1 ]]; then
    python3 "${ROOT}/tests/e2e/make_cm_bin.py" "${BIN}/cm.bin"
    "${GHIDRA_HOME}/support/analyzeHeadless" "${PROJ}" MCPTest -import "${BIN}/cm.bin" -overwrite \
        -loader BinaryLoader -loader-baseAddr 0x08000000 -processor ARM:LE:32:Cortex -noanalysis \
        2>&1 | grep -E "REPORT|ERROR" || true
    touch "${PROJ}/.cm_imported"
fi

exec "${GHIDRA_HOME}/support/analyzeHeadless" "${PROJ}" MCPTest -process mcp_target -readOnly \
    -noanalysis -postScript StartGhidraMcpServer.java "${PORT}"
