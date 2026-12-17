#!/usr/bin/env bash
# Builds and tests the GhidraMCP-Pro extension for the Ghidra in $GHIDRA_HOME (default /opt/ghidra).
# Extra arguments go to Maven (e.g. -q, -DskipTests).

set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
GHIDRA_HOME="${GHIDRA_HOME:-/opt/ghidra}"
GHIDRA_DIR="${GHIDRA_HOME}/Ghidra"
LIB_DIR="${ROOT_DIR}/lib"
APPLICATION_PROPERTIES="${GHIDRA_DIR}/application.properties"

if [[ ! -f "${APPLICATION_PROPERTIES}" ]]; then
    echo "Ghidra not found: ${APPLICATION_PROPERTIES}" >&2
    echo "Set GHIDRA_HOME to the Ghidra installation directory." >&2
    exit 1
fi

GHIDRA_VERSION="$(sed -n 's/^application\.version=//p' "${APPLICATION_PROPERTIES}")"
if [[ -z "${GHIDRA_VERSION}" ]]; then
    echo "Unable to determine the Ghidra version from ${APPLICATION_PROPERTIES}" >&2
    exit 1
fi

copy_jar() {
    local source="$1"
    local destination="$2"

    if [[ ! -f "${source}" ]]; then
        echo "Required Ghidra library not found: ${source}" >&2
        exit 1
    fi

    cp -- "${source}" "${LIB_DIR}/${destination}"
}

copy_versioned_jar() {
    local directory="$1"
    local pattern="$2"
    local destination="$3"
    local source

    source="$(find "${directory}" -maxdepth 1 -type f -name "${pattern}" -print -quit)"
    if [[ -z "${source}" ]]; then
        echo "Required Ghidra library not found: ${directory}/${pattern}" >&2
        exit 1
    fi
    copy_jar "${source}" "${destination}"
}

mkdir -p -- "${LIB_DIR}"

copy_jar "${GHIDRA_DIR}/Features/Base/lib/Base.jar" Base.jar
copy_jar "${GHIDRA_DIR}/Features/Decompiler/lib/Decompiler.jar" Decompiler.jar
copy_jar "${GHIDRA_DIR}/Framework/DB/lib/DB.jar" DB.jar
copy_jar "${GHIDRA_DIR}/Framework/Docking/lib/Docking.jar" Docking.jar
copy_jar "${GHIDRA_DIR}/Framework/FileSystem/lib/FileSystem.jar" FileSystem.jar
copy_jar "${GHIDRA_DIR}/Framework/Generic/lib/Generic.jar" Generic.jar
copy_versioned_jar "${GHIDRA_DIR}/Framework/Generic/lib" 'commons-lang3-*.jar' commons-lang3.jar
copy_versioned_jar "${GHIDRA_DIR}/Framework/Generic/lib" 'commons-collections4-*.jar' commons-collections4.jar
copy_versioned_jar "${GHIDRA_DIR}/Framework/Generic/lib" 'log4j-api-*.jar' log4j-api.jar
copy_versioned_jar "${GHIDRA_DIR}/Framework/Generic/lib" 'log4j-core-*.jar' log4j-core.jar
copy_jar "${GHIDRA_DIR}/Framework/Emulation/lib/Emulation.jar" Emulation.jar
copy_jar "${GHIDRA_DIR}/Framework/Graph/lib/Graph.jar" Graph.jar
copy_jar "${GHIDRA_DIR}/Framework/Help/lib/javahelp-2.0.05.jar" javahelp.jar
copy_jar "${GHIDRA_DIR}/Framework/Project/lib/Project.jar" Project.jar
copy_jar "${GHIDRA_DIR}/Framework/SoftwareModeling/lib/SoftwareModeling.jar" SoftwareModeling.jar
copy_jar "${GHIDRA_DIR}/Framework/Utility/lib/Utility.jar" Utility.jar
copy_jar "${GHIDRA_DIR}/Framework/Gui/lib/Gui.jar" Gui.jar

copy_versioned_jar "${GHIDRA_DIR}/Framework/Generic/lib" 'gson-*.jar' gson.jar

echo "Building GhidraMCP-Pro for Ghidra ${GHIDRA_VERSION} from ${GHIDRA_HOME}"
mvn -f "${ROOT_DIR}/pom.xml" clean package -Dghidra.version="${GHIDRA_VERSION}" "$@"

PLUGIN_VERSION="$(sed -n '0,/<version>/s|.*<version>\(.*\)</version>.*|\1|p' "${ROOT_DIR}/pom.xml")"
echo "Extension package: ${ROOT_DIR}/target/GhidraMCP-Pro-${PLUGIN_VERSION}.zip"
