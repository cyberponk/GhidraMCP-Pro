#!/usr/bin/env bash
# Installs a built GhidraMCP-Pro extension into the Ghidra settings folder of $GHIDRA_HOME (default
# /opt/ghidra): the same place "File > Install Extensions" uses. For development and the e2e tests;
# users install with install.sh or `ghidra-ctl install-extension`. Restart Ghidra afterwards.
#   scripts/install-extension.sh [path/to/GhidraMCP-Pro-*.zip]     default: the one in target/

set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
GHIDRA_HOME="${GHIDRA_HOME:-/opt/ghidra}"
PROPS="${GHIDRA_HOME}/Ghidra/application.properties"
ZIP="${1:-$(ls -1t "${ROOT_DIR}"/target/GhidraMCP-Pro-*.zip 2>/dev/null | head -1)}"
NAME=GhidraMCP-Pro

[[ -f "${PROPS}" ]] || { echo "Ghidra not found: ${PROPS} (set GHIDRA_HOME)" >&2; exit 1; }
[[ -n "${ZIP}" && -f "${ZIP}" ]] || { echo "Extension zip not found (run ./build.sh)" >&2; exit 1; }

VERSION="$(sed -n 's/^application\.version=//p' "${PROPS}")"
RELEASE="$(sed -n 's/^application\.release\.name=//p' "${PROPS}")"
SETTINGS="${XDG_CONFIG_HOME:-${HOME}/.config}/ghidra/ghidra_${VERSION}_${RELEASE}"
EXT_DIR="${SETTINGS}/Extensions"

mkdir -p -- "${EXT_DIR}"
if [[ -d "${EXT_DIR}/${NAME}" ]]; then
    BACKUP_DIR="${SETTINGS}/ExtensionBackups"
    mkdir -p -- "${BACKUP_DIR}"
    BACKUP="${BACKUP_DIR}/${NAME}-$(date +%Y%m%d-%H%M%S)"
    mv -- "${EXT_DIR}/${NAME}" "${BACKUP}"
    echo "Previous version moved to ${BACKUP}"
    # Keep only the three most recent backups.
    ls -1d "${BACKUP_DIR}/${NAME}"-* 2>/dev/null | sort | head -n -3 | while read -r old; do
        rm -rf -- "${old}"
    done
fi
unzip -q -- "${ZIP}" -d "${EXT_DIR}"
echo "Installed ${NAME} into ${EXT_DIR}/${NAME} (Ghidra ${VERSION} ${RELEASE}). Restart Ghidra."
