#!/usr/bin/env bash
# GhidraMCP-Pro installer for Linux: installs or updates everything needed to use Ghidra from Claude
# Code (or another MCP client), and can be run again at any time to update.
#
#   1. Ghidra: an existing install is reused (looked for in $GHIDRA_TOOLS_DIR, ~/tools, /opt,
#      /usr/local, ~). If missing, it is downloaded from the official GitHub release (checked against
#      the SHA-256 in the release notes). A folder other than ~/tools is saved as GHIDRA_TOOLS_DIR.
#   2. A JDK of the version that Ghidra needs (an existing one, else apt openjdk-<n>-jdk), pinned in
#      Ghidra's support/launch.properties (JAVA_HOME_OVERRIDE).
#   3. The MCP server and launcher (ghidra-mcp, ghidra-ctl) in their own Python environment
#      <folder>/ghidra-mcp, linked into ~/.local/bin.
#   4. The GhidraMCP-Pro Ghidra extension (ghidra-ctl install-extension).
#   5. Claude Code, if installed: the user-scope MCP server entry, the hooks (SessionStart, Stop,
#      SessionEnd) in ~/.claude/settings.json, and a section in ~/.claude/CLAUDE.md that tells
#      Claude how to use the tools.
#
# The files come from a GitHub release of GhidraMCP-Pro (default: the latest), or from a local
# folder with the same files (--bundle).
#
# Usage:  bash install.sh [options]
#    or:  curl -fsSL https://github.com/cyberponk/GhidraMCP-Pro/releases/latest/download/install.sh | bash
#   --ghidra VER       Ghidra version (default: the newest one the release has a plugin for)
#   --dir FOLDER       where to install Ghidra if it is missing (FOLDER/ghidra_<ver>_PUBLIC);
#                      asked when not given (default ~/tools)
#   --mcp-dir FOLDER   where to install the MCP server (FOLDER/ghidra-mcp) the first time;
#                      asked when not given (default: Ghidra's parent folder)
#   --release TAG      GitHub release to install from (default: latest)
#   --bundle DIR       install from a local folder with the release files instead
#   --name NAME        MCP server name in Claude Code (default: ghidra)
#   --no-claude        leave Claude Code alone (no MCP entry, hooks or CLAUDE.md section)
#   --no-hooks         no hooks;  --no-claude-md: no CLAUDE.md section
#   --ghidra-only      only Ghidra and its JDK
#   --yes              don't ask: download Ghidra if missing, use the default folders
#   --check            change nothing; list what is missing or outdated
# Exit codes: 0 done (or up to date) | 1 error | 2 you declined the Ghidra download |
#             3 --check: something to install or update
set -euo pipefail

REPO="${GHIDRA_MCP_PRO_REPO:-cyberponk/GhidraMCP-Pro}"
version=""; dir_arg=""; mcp_arg=""; release=latest; bundle=""; mcp_name=ghidra
assume_yes=0; check=0; ghidra_only=0; do_claude=1; do_hooks=1; do_claude_md=1
while [ $# -gt 0 ]; do
  case "$1" in
    --ghidra|--version) version="${2:-}"; shift ;;
    --dir) dir_arg="${2:-}"; shift ;;
    --mcp-dir) mcp_arg="${2:-}"; shift ;;
    --release) release="${2:-}"; shift ;;
    --bundle) bundle="${2:-}"; shift ;;
    --name) mcp_name="${2:-}"; shift ;;
    --no-claude) do_claude=0 ;;
    --no-hooks) do_hooks=0 ;;
    --no-claude-md) do_claude_md=0 ;;
    --ghidra-only) ghidra_only=1 ;;
    --yes|-y) assume_yes=1 ;;
    --check) check=1 ;;
    -h|--help) sed -n '2,37p' "${BASH_SOURCE[0]:-$0}" 2>/dev/null || echo "see the header of install.sh"; exit 0 ;;
    *) echo "unknown option: $1 (--help lists them)" >&2; exit 1 ;;
  esac
  shift
done
[[ "$mcp_name" =~ ^[A-Za-z0-9_-]+$ ]] || { echo "--name: letters, digits, - and _ only" >&2; exit 1; }

default_tools="$HOME/tools"                   # ghidra-ctl's default parent folder
bin="$HOME/.local/bin"
ctl="$bin/ghidra-ctl"
config="${XDG_CONFIG_HOME:-$HOME/.config}"
envd="$config/environment.d/60-ghidra-mcp.conf"
bashrc_mark='# GhidraMCP-Pro tools folder (install.sh)'
claude_dir="$HOME/.claude"
export PATH="$bin:$PATH"

step() { printf '\e[36m== %s\e[0m\n' "$1"; }
die() { echo "  error: $*" >&2; exit 1; }
have_tty() { { : < /dev/tty; } 2>/dev/null; }
pkg_install() {
  command -v apt-get >/dev/null 2>&1 ||
    die "needed: $* (install with your package manager, then rerun)"
  echo "  installing (apt): $*"
  sudo apt-get update -qq && sudo apt-get install -y "$@"
}
todo=()
need() { todo+=("$1"); echo "  needed: $1"; }
ask_folder() { # $1 = question, $2 = default; prints the answer (Enter keeps the default)
  local a
  echo "  $1 Enter keeps it; edit it to change." > /dev/tty
  read -e -r -i "$2" -p "  Folder: " a < /dev/tty
  printf '%s' "${a:-$2}"
}
ask_yes() { # $1 = question, $2 = default (Y or N)
  local a
  [ "$assume_yes" = 1 ] && { [ "$2" = Y ]; return; }
  have_tty || { [ "$2" = Y ]; return; }
  read -r -p "  $1 [$([ "$2" = Y ] && echo Y/n || echo y/N)] " a < /dev/tty
  case "$a" in [yY]*) return 0 ;; [nN]*) return 1 ;; *) [ "$2" = Y ] ;; esac
}
full_path() { local p="${1/#\~/$HOME}"; realpath -m -- "$p"; }
venv_of() { # $1 = a command linked into ~/.local/bin; prints the Python environment it runs from
  local t v
  [ -e "$1" ] || return 1
  t=$(readlink -f -- "$1")
  v=$(dirname "$(dirname "$t")")
  [ -f "$v/pyvenv.cfg" ] && printf '%s\n' "$v"
}
venv_version() { # $1 = environment; prints the installed ghidra-mcp-router version
  "$1/bin/python" -c 'import importlib.metadata as m; print(m.version("ghidra-mcp-router"))' 2>/dev/null
}
ghidra_settings_root() {
  # Ghidra's settings folder, found as Ghidra finds it: -Dapplication.settingsdir (which ghidra-ctl
  # sets from GHIDRA_APP_SETTINGS_DIR), then XDG_CONFIG_HOME, then ~/.config. A folder given by
  # either of the first two holds "<user>-ghidra" instead of "ghidra" when it is outside the home
  # folder (Java's user.home, from the user database).
  local home user base
  home=$(getent passwd "$(id -u)" 2>/dev/null | cut -d: -f6); [ -n "$home" ] || home=$HOME
  user=$(id -un); user=${user// /}
  base="${GHIDRA_APP_SETTINGS_DIR:-${XDG_CONFIG_HOME:-}}"
  if [ -z "$base" ]; then printf '%s\n' "$home/.config/ghidra"; return; fi
  base=$(realpath -m -- "$base"); home=$(realpath -m -- "$home")
  case "$base/" in "${home%/}"/*) printf '%s\n' "$base/ghidra" ;; *) printf '%s\n' "$base/$user-ghidra" ;; esac
}
sha_ok() { # $1 = file, $2 = SHA256SUMS.txt
  local want
  want=$(grep -F " $(basename "$1")" "$2" | head -1 | cut -d' ' -f1)
  [ -n "$want" ] || { echo "  warning: $(basename "$1") is not listed in $(basename "$2")"; return 0; }
  [ "$(sha256sum "$1" | cut -d' ' -f1)" = "$want" ]
}

# 0. Tools this script needs --------------------------------------------------------------------
if [ "$check" = 0 ]; then
  pkgs=()
  for pair in curl:curl jq:jq unzip:unzip python3:python3; do
    command -v "${pair%%:*}" >/dev/null 2>&1 || pkgs+=("${pair#*:}")
  done
  # python3 -m venv needs ensurepip, which Debian/Ubuntu ship separately
  [ "$ghidra_only" = 1 ] || python3 -c 'import ensurepip' >/dev/null 2>&1 || pkgs+=(python3-venv)
  [ ${#pkgs[@]} -eq 0 ] || pkg_install "${pkgs[@]}"
else
  for c in curl jq unzip python3; do command -v "$c" >/dev/null 2>&1 || die "$c is needed for --check"; done
fi

# 1. Release files -------------------------------------------------------------------------------
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
# run from a folder that holds the release files (downloaded, or copied for an offline install): use them
script_dir=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)
if [ -z "$bundle" ] && [ -n "$script_dir" ] && compgen -G "$script_dir/GhidraMCP-Pro-*-ghidra*.zip" >/dev/null; then
  bundle="$script_dir"
fi
if [ -n "$bundle" ]; then
  bundle=$(full_path "$bundle")
  step "release files in $bundle"
  [ -d "$bundle" ] || die "not a folder: $bundle"
else
  api="${GHIDRA_MCP_PRO_RELEASE_URL:-https://api.github.com/repos/$REPO/releases/$([ "$release" = latest ] && echo latest || echo "tags/$release")}"
  step "release $release of $REPO"
  code=$(curl -sSL -o "$work/release.json" -w '%{http_code}' -H 'User-Agent: GhidraMCP-Pro-install' "$api" 2>/dev/null) || code=000
  case "$code" in
    200|000) ;;
    404) die "$REPO has no release '$release' on GitHub. Install from a folder with the release files instead: --bundle DIR" ;;
    *) die "can't read $api (HTTP $code). Install from a folder with the release files instead: --bundle DIR" ;;
  esac
  rel=$(cat "$work/release.json" 2>/dev/null) && jq -e .tag_name <<< "$rel" >/dev/null 2>&1 ||
    die "can't read $api (offline?). Install from a folder with the release files instead: --bundle DIR"
  echo "  $(jq -r .tag_name <<< "$rel")"
  bundle="$work/release"; mkdir -p "$bundle"
fi
fetch() { # $1 = file name pattern (glob); downloads the newest matching release asset into $bundle
  local name url
  [ -z "${rel:-}" ] && return 0
  name=$(jq -r '.assets[].name' <<< "$rel" | grep -E "^$1\$" | sort -V | tail -1)
  [ -n "$name" ] || return 0
  [ -f "$bundle/$name" ] && return 0
  url=$(jq -r --arg n "$name" '.assets[] | select(.name == $n) | .browser_download_url' <<< "$rel")
  curl -fsSL -o "$bundle/$name" "$url" || die "download failed: $url"
}
fetch 'SHA256SUMS\.txt'
fetch 'ghidra_mcp_router-.*-py3-none-any\.whl'
fetch 'claude-md-section\.md'
# Ghidra versions the release has a plugin for
plugin_versions() {
  if [ -n "${rel:-}" ]; then jq -r '.assets[].name' <<< "$rel"; else ls -1 "$bundle"; fi |
    sed -n 's/^GhidraMCP-Pro-.*-ghidra\(.*\)\.zip$/\1/p' | sort -uV
}
available=$(plugin_versions | tr '\n' ' ')
[ -n "$available" ] || die "no GhidraMCP-Pro plugin build in the release files"
if [ -z "$version" ]; then
  version=$(plugin_versions | tail -1)
elif [[ " $available " != *" $version "* ]]; then
  die "no plugin for Ghidra $version in this release (has: $available)"
fi
fetch "GhidraMCP-Pro-.*-ghidra${version//./\\.}\\.zip"
wheel=$(ls -1 "$bundle"/ghidra_mcp_router-*-py3-none-any.whl 2>/dev/null | sort -V | tail -1 || true)
plugin=$(ls -1 "$bundle"/GhidraMCP-Pro-*-ghidra"$version".zip 2>/dev/null | sort -V | tail -1 || true)
[ -n "$wheel" ] || [ "$ghidra_only" = 1 ] || die "no ghidra_mcp_router wheel in the release files"
[ -n "$plugin" ] || die "no plugin build for Ghidra $version in the release files"
if [ -f "$bundle/SHA256SUMS.txt" ]; then
  for f in "$plugin" ${wheel:+"$wheel"}; do sha_ok "$f" "$bundle/SHA256SUMS.txt" || die "$(basename "$f"): SHA-256 mismatch"; done
elif [ -z "${rel:-}" ]; then
  echo "  note: no SHA256SUMS.txt in $bundle; files not verified"
fi
wheel_ver=$(basename "${wheel:-x-0-}" | sed -E 's/^ghidra_mcp_router-([^-]+)-.*/\1/')
gh_name="ghidra_${version}_PUBLIC"
settings="$(ghidra_settings_root)/$gh_name"    # Ghidra writes it on its first start
echo "  Ghidra $version: $(basename "$plugin")${wheel:+, $(basename "$wheel")}"

# The MCP server installed now (its folder is needed for the folder questions) -----------------
router_venv=$(venv_of "$ctl" || true); router_ver=""
[ -n "$router_venv" ] && router_ver=$(venv_version "$router_venv" || true)

# 2. Ghidra --------------------------------------------------------------------------------------
step "Ghidra $version"
saved_tools=""
[ -f "$envd" ] && saved_tools=$(sed -n 's/^GHIDRA_TOOLS_DIR=//p' "$envd" | head -1)
candidates=()
for p in "${GHIDRA_TOOLS_DIR:-}" "$saved_tools" "$default_tools" /opt /usr/local "$HOME"; do
  [ -n "$p" ] && [[ " ${candidates[*]-} " != *" $p "* ]] && candidates+=("$p")
done
ghidra=""
for p in "${candidates[@]}"; do
  if [ -x "$p/$gh_name/ghidraRun" ]; then ghidra="$p/$gh_name"; break; fi
done
parent="$(full_path "${dir_arg:-$default_tools}")"     # where a missing Ghidra goes

if [ -n "$ghidra" ]; then
  echo "  installed: $ghidra"
elif [ "$check" = 1 ]; then
  need "Ghidra $version into $parent (not found in: ${candidates[*]})"
else
  echo "  Ghidra $version is not installed (looked for $gh_name in: ${candidates[*]})."
  grel=$(curl -fsSL -H 'User-Agent: GhidraMCP-Pro-install' "https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/tags/Ghidra_${version}_build") ||
    die "can't read the GitHub release Ghidra_${version}_build (offline?)"
  url=$(jq -r --arg n "$gh_name" '.assets[] | select(.name | startswith($n + "_") and endswith(".zip")) | .browser_download_url' <<< "$grel" | head -1)
  size=$(jq -r --arg n "$gh_name" '.assets[] | select(.name | startswith($n + "_") and endswith(".zip")) | .size' <<< "$grel" | head -1)
  [ -n "$url" ] || die "no $gh_name zip in the GitHub release Ghidra_${version}_build"
  sha=$(jq -r '.body' <<< "$grel" | grep -oiE 'SHA-256:[[:space:]]*`?[0-9a-f]{64}' | grep -oiE '[0-9a-f]{64}' | head -1)
  [ -n "$sha" ] || die "no SHA-256 in the release notes of Ghidra_${version}_build"
  mb=$((size / 1048576))

  if [ "$assume_yes" = 0 ]; then
    have_tty || die "Ghidra $version is missing and there is no terminal to ask; rerun with --yes [--dir FOLDER]"
    read -r -p "  Download Ghidra $version ($mb MB) from GitHub and install it? [Y/n] " a < /dev/tty
    if [[ "$a" =~ ^[nN] ]]; then echo "  Ghidra not installed (declined)"; exit 2; fi
    if [ -z "$dir_arg" ]; then
      parent=$(full_path "$(ask_folder "Install folder: Ghidra goes into <folder>/$gh_name." "$parent")")
    fi
  fi
  ghidra="$parent/$gh_name"
  [ ! -e "$ghidra" ] || die "$ghidra exists but has no ghidraRun; move it away or pick another folder"
  mkdir -p "$parent" 2>/dev/null || die "can't create $parent (choose a folder you own)"
  [ -w "$parent" ] || die "$parent is not writable (choose a folder you own)"
  avail=$(df -Pk "$parent" | awk 'NR == 2 {print int($4 / 1024)}')
  [ "$avail" -ge $((mb * 3)) ] || die "not enough space in $parent: $avail MB free, about $((mb * 3)) MB needed"

  zip="$parent/.$(basename "$url").part"      # same disk as the target, not a RAM-backed /tmp
  echo "  downloading $(basename "$url") ($mb MB) into $parent"
  curl -fL --progress-bar -o "$zip" "$url" || { rm -f "$zip"; die "download failed"; }
  if [ "$(sha256sum "$zip" | cut -d' ' -f1)" != "${sha,,}" ]; then rm -f "$zip"; die "SHA-256 mismatch for $(basename "$url"); download deleted"; fi
  echo "  SHA-256 ok; extracting"
  unzip -q "$zip" -d "$parent" || { rm -f "$zip"; die "unzip failed"; }   # the zip holds ghidra_<ver>_PUBLIC/
  rm -f "$zip"
  [ -x "$ghidra/ghidraRun" ] || die "ghidraRun not found in $ghidra after extracting"
  echo "  installed: $ghidra"
fi
tools=""; [ -n "$ghidra" ] && tools=$(dirname "$ghidra")

# GHIDRA_TOOLS_DIR: ghidra-ctl looks for every Ghidra version in one parent folder (default ~/tools)
want_env=""; [ -n "$tools" ] && [ "$tools" != "$default_tools" ] && want_env="$tools"
if [ -n "$want_env" ]; then
  export GHIDRA_TOOLS_DIR="$want_env"
  if [ "$check" = 1 ]; then
    [ "$saved_tools" = "$want_env" ] || need "GHIDRA_TOOLS_DIR=$want_env saved for new shells"
  else
    mkdir -p "$(dirname "$envd")"
    printf 'GHIDRA_TOOLS_DIR=%s\n' "$want_env" > "$envd"
    touch "$HOME/.bashrc"
    grep -vF "$bashrc_mark" "$HOME/.bashrc" > "$work/bashrc" || true
    cat "$work/bashrc" > "$HOME/.bashrc"
    printf 'export GHIDRA_TOOLS_DIR=%q  %s\n' "$want_env" "$bashrc_mark" >> "$HOME/.bashrc"
    echo "  GHIDRA_TOOLS_DIR=$want_env (~/.bashrc and $envd: new terminals and the next login)"
  fi
elif [ -n "$tools" ] && [ "$check" = 0 ]; then
  # back in the default folder: drop what an earlier run saved
  [ -f "$envd" ] && rm -f "$envd" && echo "  removed $envd (Ghidra is in ~/tools)"
  if [ -f "$HOME/.bashrc" ] && grep -qF "$bashrc_mark" "$HOME/.bashrc"; then
    grep -vF "$bashrc_mark" "$HOME/.bashrc" > "$work/bashrc" || true
    cat "$work/bashrc" > "$HOME/.bashrc"
  fi
  unset GHIDRA_TOOLS_DIR
fi

# 3. JDK -----------------------------------------------------------------------------------------
jdk=""
if [ -n "$ghidra" ]; then
  jdk_major=$(sed -n 's/^application\.java\.min=//p' "$ghidra/Ghidra/application.properties" | head -1)
  [ -n "$jdk_major" ] || jdk_major=21
  jdk_ok() { # $1 = JDK folder: has java and javac of major $jdk_major
    [ -x "$1/bin/java" ] && [ -x "$1/bin/javac" ] || return 1
    local v; v=$(sed -n 's/^JAVA_VERSION="\([0-9]*\).*/\1/p' "$1/release" 2>/dev/null | head -1)
    [ "$v" = "$jdk_major" ]
  }
  lp="$ghidra/support/launch.properties"
  cur=$(sed -n 's/^JAVA_HOME_OVERRIDE=//p' "$lp" | head -1)
  if [ -n "$cur" ] && jdk_ok "$cur"; then
    jdk="$cur"
  else
    for d in "${JAVA_HOME:-}" /usr/lib/jvm/java-"$jdk_major"-openjdk-* /usr/lib/jvm/*"$jdk_major"* "$tools"/jdk-"$jdk_major"* "$default_tools"/jdk-"$jdk_major"*; do
      [ -n "$d" ] && jdk_ok "$d" && { jdk="$d"; break; }
    done
  fi
  if [ "$check" = 1 ]; then
    [ -n "$jdk" ] || need "JDK $jdk_major (openjdk-$jdk_major-jdk)"
    [ -z "$jdk" ] || [ "$cur" = "$jdk" ] || need "JAVA_HOME_OVERRIDE=$jdk in $lp"
  else
    step "JDK $jdk_major"
    if [ -z "$jdk" ]; then
      pkg_install "openjdk-$jdk_major-jdk"
      for d in /usr/lib/jvm/java-"$jdk_major"-openjdk-*; do jdk_ok "$d" && { jdk="$d"; break; }; done
      [ -n "$jdk" ] || die "JDK $jdk_major not found in /usr/lib/jvm after installing openjdk-$jdk_major-jdk"
    fi
    echo "  $jdk"
    # Ghidra started in the background can't ask for a JDK, so pin it in launch.properties
    if [ "$cur" = "$jdk" ]; then
      echo "  JAVA_HOME_OVERRIDE already set"
    else
      if grep -q '^JAVA_HOME_OVERRIDE=' "$lp"; then sed -i "s|^JAVA_HOME_OVERRIDE=.*|JAVA_HOME_OVERRIDE=$jdk|" "$lp"
      else printf '\nJAVA_HOME_OVERRIDE=%s\n' "$jdk" >> "$lp"; fi
      echo "  JAVA_HOME_OVERRIDE=$jdk"
    fi
    # First start: the user agreement (and tips) dialogs would block ghidra-ctl's background start
    if [ ! -d "$settings" ]; then
      have_tty || die "Ghidra $version has never been started; start $ghidra/ghidraRun once, accept the user agreement, exit it, then rerun"
      echo
      printf '\e[33m  Ghidra now starts once by itself. Accept the user agreement, close the tips dialog,\n  then exit Ghidra (File > Exit).\e[0m\n'
      (cd "$ghidra" && setsid -f ./ghidraRun >/dev/null 2>&1 < /dev/null)
      read -r -p "  Press Enter here once Ghidra is closed " _ < /dev/tty
    fi
  fi
fi
finish_check() { if [ ${#todo[@]} -eq 0 ]; then step "up to date"; exit 0; fi; exit 3; }
if [ "$ghidra_only" = 1 ]; then
  [ "$check" = 1 ] && finish_check
  step "done"; echo "  Ghidra $version: $ghidra"; echo "  JDK: $jdk"; exit 0
fi

# 4. MCP server (ghidra-mcp and ghidra-ctl) in <folder>/ghidra-mcp ---------------------------------
# An existing install stays where it is (updated in place); otherwise --mcp-dir, asked, or by
# default Ghidra's parent folder.
if [ -n "$router_venv" ]; then
  router_target="$router_venv"
  if [ -n "$mcp_arg" ] && [ "$(full_path "$mcp_arg")/ghidra-mcp" != "$router_venv" ]; then
    echo "  note: the MCP server is installed in $router_venv; --mcp-dir ignored (delete that folder to move it)"
  fi
else
  router_target="$(full_path "${mcp_arg:-${tools:-$parent}}")/ghidra-mcp"
fi
step "MCP server (ghidra-mcp, ghidra-ctl)"
links_ok() {
  local c; for c in ghidra-mcp ghidra-ctl; do
    [ "$(readlink -f -- "$bin/$c" 2>/dev/null)" = "$(readlink -f -- "$router_target/bin/$c" 2>/dev/null)" ] || return 1
  done
}
if [ -n "$router_ver" ] && [ "$(printf '%s\n%s\n' "$wheel_ver" "$router_ver" | sort -V | tail -1)" = "$router_ver" ] && links_ok; then
  if [ "$router_ver" = "$wheel_ver" ]; then echo "  up to date: $router_ver in $router_target"
  else echo "  $router_ver in $router_target is newer than the release's $wheel_ver: kept"; fi
elif [ "$check" = 1 ]; then
  need "MCP server $wheel_ver in $router_target (installed: ${router_ver:-none})"
else
  if [ -z "$router_venv" ] && [ -z "$mcp_arg" ] && [ "$assume_yes" = 0 ] && have_tty; then
    router_target="$(full_path "$(ask_folder "MCP server folder: it goes into <folder>/ghidra-mcp." "$(dirname "$router_target")")")/ghidra-mcp"
  fi
  if [ ! -x "$router_target/bin/python" ]; then
    [ ! -e "$router_target" ] || [ -z "$(ls -A "$router_target" 2>/dev/null)" ] ||
      die "$router_target exists and is not a Python environment; move it away or pick another folder"
    mkdir -p "$(dirname "$router_target")" 2>/dev/null || die "can't create $(dirname "$router_target")"
    python3 -m venv "$router_target" || die "can't create the Python environment $router_target"
  fi
  "$router_target/bin/python" -m pip install --disable-pip-version-check -q --upgrade "$wheel" 2>&1 | sed 's/^/  /'
  new_ver=$(venv_version "$router_target") || die "pip install of $(basename "$wheel") into $router_target failed"
  mkdir -p "$bin"
  for c in ghidra-mcp ghidra-ctl; do ln -sfn "$router_target/bin/$c" "$bin/$c"; done
  echo "  ${router_ver:+$router_ver -> }$new_ver in $router_target (commands linked in $bin)"
fi
case ":$PATH:" in *":$bin:"*) ;; *) echo "  note: $bin is not on PATH in this shell" ;; esac
if [ -n "$ghidra" ] && [ -x "$ctl" ]; then
  gstatus=$("$ctl" status 2>&1 || true)
  if jq -e --arg v "$version" '.installed_versions[$v]' <<< "$gstatus" >/dev/null 2>&1; then
    echo "  ghidra-ctl sees Ghidra $version"
  elif [ "$check" = 1 ]; then
    need "ghidra-ctl to see Ghidra $version"
  else
    echo "$gstatus"; die "ghidra-ctl status doesn't list Ghidra $version (folder must be $gh_name in ${GHIDRA_TOOLS_DIR:-$default_tools})"
  fi
fi

# 5. GhidraMCP-Pro extension ----------------------------------------------------------------------
step "GhidraMCP-Pro extension"
plugin_installed=0
new_sum=$(unzip -p "$plugin" 'GhidraMCP-Pro/lib/GhidraMCP-Pro.jar' | sha256sum | cut -d' ' -f1)
jar="$settings/Extensions/GhidraMCP-Pro/lib/GhidraMCP-Pro.jar"
if [ -f "$jar" ] && [ "$(sha256sum "$jar" | cut -d' ' -f1)" = "$new_sum" ]; then
  echo "  up to date: $(basename "$plugin")"
elif [ "$check" = 1 ]; then
  need "extension $(basename "$plugin") (installed: $([ -f "$jar" ] && echo 'another build' || echo none))"
else
  if ! out=$("$ctl" install-extension "$version" "$plugin" 2>&1); then
    echo "$out" | sed 's/^/  /'
    grep -q 'replace-other' <<< "$out" || die "ghidra-ctl install-extension failed"
    ask_yes "Another Ghidra MCP plugin is installed for Ghidra $version. Move it aside (kept in ~/.local/state/ghidra-mcp/old-extensions) and install GhidraMCP-Pro?" N ||
      die "extension not installed"
    "$ctl" install-extension "$version" "$plugin" --replace-other | sed 's/^/  /'
  else
    echo "$out" | sed 's/^/  /'
  fi
  plugin_installed=1
fi

# 6. Claude Code ----------------------------------------------------------------------------------
if [ "$do_claude" = 1 ]; then
  step "Claude Code"
  mcp_bin="$bin/ghidra-mcp"
  if ! command -v claude >/dev/null 2>&1; then
    echo "  claude not found: add the MCP server later with"
    echo "    claude mcp add --scope user $mcp_name${want_env:+ -e GHIDRA_TOOLS_DIR=$want_env} -- $mcp_bin"
  else
    cur_entry=""
    [ -f "$HOME/.claude.json" ] && cur_entry=$(jq -r --arg n "$mcp_name" '.mcpServers[$n] // empty
      | "\(.command // "")\u001f\(.env.GHIDRA_TOOLS_DIR // "")"' "$HOME/.claude.json" 2>/dev/null || true)
    if [ "$cur_entry" = "$mcp_bin"$'\x1f'"$want_env" ]; then
      echo "  MCP server '$mcp_name': registered"
    elif [ "$check" = 1 ]; then
      need "MCP server '$mcp_name' -> $mcp_bin"
    else
      [ -n "$cur_entry" ] && claude mcp remove "$mcp_name" --scope user >/dev/null 2>&1
      args=(mcp add --scope user "$mcp_name")   # the name goes before -e, which takes several values
      [ -n "$want_env" ] && args+=(-e "GHIDRA_TOOLS_DIR=$want_env")
      claude "${args[@]}" -- "$mcp_bin" | sed 's/^/  /'
    fi
  fi

  # Hooks: entries that run ghidra-ctl hooks are replaced by the current ones
  if [ "$do_hooks" = 1 ]; then
    settings_json="$claude_dir/settings.json"
    hooks=$(jq -n --arg c "\"$ctl\"" '{
      SessionStart: {command: ($c + " hook session-start 2>/dev/null"), timeout: 15},
      Stop:         {command: ($c + " hook stop 2>/dev/null"),          timeout: 130},
      SessionEnd:   {command: ($c + " hook session-end"),               timeout: 15}}')
    cur='{}'; [ -f "$settings_json" ] && cur=$(cat "$settings_json")
    jq empty <<< "$cur" 2>/dev/null || die "$settings_json is not valid JSON; fix it, or rerun with --no-hooks"
    new=$(jq --argjson h "$hooks" '
      def ours: (.command // "") | test("ghidra-ctl(\\.exe)?\"? hook |/ghidra-(autosave|session-start|session-end)\\.sh");
      .hooks //= {}
      | reduce ($h | keys[]) as $ev (.;
          .hooks[$ev] = ([(.hooks[$ev] // [])[] | .hooks |= map(select(ours | not)) | select(.hooks | length > 0)]
                         + [{hooks: [{type: "command", command: $h[$ev].command, timeout: $h[$ev].timeout}]}]))' <<< "$cur")
    if [ "$(jq -S . <<< "$new")" = "$(jq -S . <<< "$cur")" ]; then
      echo "  hooks: up to date"
    elif [ "$check" = 1 ]; then
      need "hooks (SessionStart, Stop, SessionEnd) in $settings_json"
    else
      mkdir -p "$claude_dir"
      note=""
      if [ -f "$settings_json" ]; then cp "$settings_json" "$settings_json.bak-ghidramcp-pro"; note=" (backup: settings.json.bak-ghidramcp-pro)"; fi
      printf '%s\n' "$new" > "$settings_json"
      echo "  hooks: SessionStart, Stop, SessionEnd in $settings_json$note"
    fi
  fi

  # CLAUDE.md: a marked section, replaced on update
  section="$bundle/claude-md-section.md"
  if [ "$do_claude_md" = 1 ] && [ -f "$section" ]; then
    md="$claude_dir/CLAUDE.md"
    begin='<!-- GhidraMCP-Pro:begin -->'; end='<!-- GhidraMCP-Pro:end -->'
    block=$(printf '%s\n%s\n%s' "$begin" "$(sed "s/{{MCP_NAME}}/$mcp_name/g" "$section")" "$end")
    have=""; [ -f "$md" ] && have=$(awk -v b="$begin" -v e="$end" '$0 == b {on = 1} on {print} $0 == e {on = 0}' "$md")
    if [ "$have" = "$block" ]; then
      echo "  CLAUDE.md: up to date"
    elif [ -z "$have" ] && [ -f "$md" ] && grep -q "mcp__${mcp_name}__" "$md"; then
      echo "  CLAUDE.md already has its own section for mcp__${mcp_name}__: left alone"
    elif [ "$check" = 1 ]; then
      need "GhidraMCP-Pro section in $md"
    elif [ -n "$have" ] || ask_yes "Add a GhidraMCP-Pro section to $md (how Claude should use the tools)?" Y; then
      mkdir -p "$claude_dir"; touch "$md"
      awk -v b="$begin" -v e="$end" '$0 == b {skip = 1} !skip {print} $0 == e {skip = 0}' "$md" > "$work/md"
      { cat "$work/md"; [ -s "$work/md" ] && echo; printf '%s\n' "$block"; } > "$md"
      echo "  CLAUDE.md: section $([ -n "$have" ] && echo updated || echo added) in $md"
    fi
  fi
fi

# Done ---------------------------------------------------------------------------------------------
[ "$check" = 1 ] && finish_check
step "done"
echo "  Ghidra $version: $ghidra"
echo "  JDK: $jdk"
echo "  MCP server: $(venv_version "$router_target" || echo '?') in $router_target; extension $(basename "$plugin")"
running=""
[ "$plugin_installed" = 1 ] && running=$("$ctl" status 2>/dev/null | jq -r --arg v "$version" '[.instances[]? | select(.ghidra_version == $v) | .project] | join(", ")' 2>/dev/null || true)
[ -z "$running" ] || echo "  note: running Ghidra $version instances keep the old extension until they restart: $running"
[ "$do_claude" = 1 ] && echo "  Restart Claude Code (or run /mcp) to load the MCP server and hooks."
exit 0
