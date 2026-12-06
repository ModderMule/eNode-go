#!/usr/bin/env bash
set -euo pipefail

# Self-updater for an installed eNode-go release bundle.
#
# Detects the OS/arch, downloads the matching bundle of the latest published
# GitHub release, verifies its .sha256, installs it over the directory this
# script lives in, and starts enode.
#
# The script ships inside every bundle and as a standalone release asset, so a
# fresh install can bootstrap with:
#
#   curl -fLO https://github.com/ModderMule/eNode-go/releases/latest/download/update.sh
#   bash update.sh
#
# Usage: ./update.sh [--autoupdate [HOURS]] [enode arguments...]
#
#   --autoupdate [HOURS]  (also -autoupdate, --autoupdate=HOURS; only as the
#   first argument) keeps the script running in the terminal: it installs and
#   starts enode as usual, then checks for a newer release every HOURS hours
#   (default 24, fractions allowed, at least one minute) and installs it, handing
#   the running enode's connections over to it. A failed check or install is
#   reported and retried at the next interval. Ctrl+C stops the updater; an enode
#   it started itself in the foreground stops with it, while one that was handed
#   over or runs with -daemon keeps running. Not on Windows.
#
#   Every other argument is handed to enode unchanged when it is started, e.g.
#     ./update.sh -daemon                      start in the background
#     ./update.sh -config config.yaml -daemon  use another config file
#   Relative paths resolve against the install directory. The environment is
#   inherited too, so GOMEMLIMIT=3GiB ./update.sh ... applies to the new enode.
#
#   When an enode is already running from this directory (its pid file names a
#   live enode process), it is not restarted: it is sent SIGUSR2 and hands every
#   connection over to the new binary, so no client is disconnected. The new
#   process keeps the running one's arguments; the ones given here are not used.
#   See docs/server-handoff.md. Not on Windows, which cannot pass sockets between
#   processes: stop enode there first.
#
# Environment:
#   ENODE_REPO          GitHub owner/repo to update from (default ModderMule/eNode-go)
#   ENODE_VERSION       install this tag (e.g. v0.3.4) instead of the latest release;
#                       not with --autoupdate
#   UPDATE_INSECURE     non-empty disables TLS verification (see below)
#   ENODE_PIDFILE       the running enode's pid file. Default: pidFile from the
#                       config file (-config among the arguments, else
#                       enode.config.yaml), else data/enode.pid
#   ENODE_NO_HANDOFF    non-empty skips the handover and starts enode as before
#   ENODE_HANDOFF_WAIT  seconds to wait for a handover to finish (default 900); a
#                       refused or failed one is reported as soon as enode says so
#
# The installed tag is recorded in .enode-version, which --autoupdate compares
# with the latest release.
#
# An existing enode.config.yaml is never overwritten: it carries the operator's
# settings, and enode has no overlay file. The release's copy is written next to
# it as enode.config.yaml.new so new keys can be merged by hand.
#
# Everything lives in main() and the file ends with `main "$@"; exit`. Bash
# reads a script incrementally, and this one replaces itself with the bundle's
# copy; parsing the whole function up front keeps that from executing a mix of
# old and new bytes.

usage() {
  sed -n 's/^# \{0,1\}//; /^Usage:/,/^Environment:/p' "$0" | sed '$d'
}

main() {
  # Only -h/--help and --autoupdate as the first argument are the script's own;
  # everything else belongs to enode, including the value of a flag such as -config.
  local AUTO="" AUTO_HOURS=24 AUTO_SECS=0 NUM='^([0-9]+([.][0-9]*)?|[.][0-9]+)$'
  case "${1:-}" in
    -h|--help) usage; exit 0 ;;
    -autoupdate|--autoupdate)
      AUTO=1; shift
      # The interval is optional: only a number right after it is taken as one.
      if [[ "${1:-}" =~ $NUM ]]; then AUTO_HOURS="$1"; shift; fi
      ;;
    -autoupdate=*|--autoupdate=*)
      AUTO=1; AUTO_HOURS="${1#*=}"; shift ;;
  esac
  local START_ARGS=("$@")

  if [[ -n "$AUTO" ]]; then
    [[ "$AUTO_HOURS" =~ $NUM ]] && AUTO_SECS="$(awk -v h="$AUTO_HOURS" 'BEGIN { printf "%d", h * 3600 }')"
    if ((AUTO_SECS < 60)); then
      echo "error: --autoupdate takes a number of hours, at least one minute (0.0167), not '${AUTO_HOURS}'" >&2
      exit 1
    fi
    if [[ -n "${ENODE_VERSION:-}" ]]; then
      echo "error: ENODE_VERSION pins a release; it cannot be combined with --autoupdate" >&2
      exit 1
    fi
  fi

  # --- install dir: wherever this script sits -----------------------------
  local DIR
  DIR="$(cd "$(dirname "$0")" && pwd)"
  cd "$DIR"

  # The repo itself also contains scripts/update.sh; running it there would
  # spray a release bundle over the source tree.
  if [[ -e "$DIR/.git" || ( "$(basename "$DIR")" == "scripts" && -e "$DIR/../go.mod" ) ]]; then
    echo "error: $DIR is a git checkout; copy update.sh into the install directory and run it there" >&2
    exit 1
  fi

  local REPO="${ENODE_REPO:-ModderMule/eNode-go}"

  # --- platform -------------------------------------------------------------
  # Only the targets .github/workflows/{linux,macos,windows}.yml build.
  local OS ARCH PLAT EXT EXE=""
  OS="$(uname -s)"
  ARCH="$(uname -m)"
  case "$OS/$ARCH" in
    Linux/x86_64|Linux/amd64)                  PLAT="linux-amd64"; EXT="tar.gz" ;;
    Darwin/arm64|Darwin/aarch64)               PLAT="macos-arm64"; EXT="tar.gz" ;;
    MINGW*/x86_64|MSYS*/x86_64|CYGWIN*/x86_64) PLAT="win64";       EXT="zip"; EXE=".exe" ;;
    *)
      echo "error: unsupported platform ${OS}/${ARCH}; supported: linux/amd64, macos/arm64, windows/amd64 (Git Bash)" >&2
      exit 1
      ;;
  esac
  # A running enode.exe is locked and cannot hand over, so every update after the
  # first would fail.
  if [[ -n "$AUTO" && -n "$EXE" ]]; then
    echo "error: --autoupdate is not supported on Windows: a running enode.exe cannot be replaced" >&2
    exit 1
  fi

  # --- required tools -------------------------------------------------------
  need curl
  if [[ "$EXT" == "zip" ]]; then need unzip; else need tar; fi
  local SHA_CMD
  if command -v sha256sum >/dev/null 2>&1; then
    SHA_CMD=(sha256sum)
  elif command -v shasum >/dev/null 2>&1; then
    SHA_CMD=(shasum -a 256)
  else
    echo "error: neither sha256sum nor shasum found; cannot verify the download" >&2
    exit 1
  fi

  # TLS verification stays on unless the operator opts out for a host with a
  # self-signed certificate. Turning it off by default would silently accept any
  # tarball a network attacker cared to serve, and this one is executed.
  CURL_OPTS=(-fsSL)
  if [[ -n "${UPDATE_INSECURE:-}" ]]; then
    echo "WARNING: UPDATE_INSECURE is set — the download is not authenticated."
    CURL_OPTS+=(--insecure)
  fi

  # --- pid file of a running enode --------------------------------------------
  local PIDFILE="${ENODE_PIDFILE:-}"
  if [[ -z "$PIDFILE" ]]; then
    PIDFILE="$(config_pidfile "$(config_path ${START_ARGS[@]+"${START_ARGS[@]}"})")"
  fi
  PIDFILE="${PIDFILE:-data/enode.pid}"
  [[ "$PIDFILE" == /* ]] || PIDFILE="$DIR/$PIDFILE"

  echo "Platform:  ${PLAT}"
  echo "Install:   ${DIR}"

  if [[ -n "$AUTO" ]]; then
    autoupdate
    exit
  fi

  # --- target version -------------------------------------------------------
  local TAG="${ENODE_VERSION:-}"
  if [[ -z "$TAG" ]]; then
    TAG="$(latest_tag)"
    if [[ -z "$TAG" ]]; then
      echo "error: could not determine the latest release of ${REPO} (no published release, or GitHub API rate limit)" >&2
      echo "       set ENODE_VERSION=vX.Y.Z to pick a tag explicitly" >&2
      exit 1
    fi
  fi
  [[ "$TAG" == v* ]] || TAG="v${TAG}"

  # A subshell, so that a failed install exits only it; --autoupdate relies on that.
  ( install_release "$TAG" ) || exit 1

  # --- hand over --------------------------------------------------------------
  # A running enode is told to start the new binary and pass it every socket and
  # session; it exits once the new one serves.
  local OLD
  if [[ -z "${ENODE_NO_HANDOFF:-}" ]] && OLD="$(running_pid)"; then
    handover "$OLD" "$PIDFILE" "${ENODE_HANDOFF_WAIT:-900}"
    exit
  fi

  # --- start ----------------------------------------------------------------
  echo "Starting ./enode${EXE} ${START_ARGS[*]:-}"
  exec "./enode${EXE}" ${START_ARGS[@]+"${START_ARGS[@]}"}
}

# autoupdate installs the latest release whenever it differs from the installed
# one, every AUTO_SECS seconds, until the script is stopped. It runs in main's
# scope and uses its variables.
autoupdate() {
  local tag installed pid first=1 SLEEPER=""
  # The enode this updater started in the background, if any; Ctrl+C stops it
  # with the updater. A handed-over successor is detached and keeps running.
  local CHILD="${_ENODE_AUTOUPDATE_CHILD:-}"
  trap 'stop_child; exit 130' INT
  trap 'stop_child; exit 143' TERM

  echo "Auto-update: checking ${REPO} every ${AUTO_HOURS}h; Ctrl+C stops the updater."
  echo

  # After an update the updater re-executes the release's own update.sh, which
  # has nothing to do until the next interval.
  if [[ -n "${_ENODE_AUTOUPDATE_RESUMED:-}" ]]; then
    first=0
    pause
  fi
  unset _ENODE_AUTOUPDATE_RESUMED _ENODE_AUTOUPDATE_CHILD

  while :; do
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] Checking for a new release ..."
    tag="$(latest_tag)"
    installed="$(cat "$DIR/.enode-version" 2>/dev/null || true)"
    if [[ -z "$tag" ]]; then
      echo "warning: could not determine the latest release of ${REPO} (GitHub API rate limit?); retrying in ${AUTO_HOURS}h" >&2
    elif [[ "$tag" == "$installed" ]]; then
      echo "${tag} is installed and current."
    elif ( install_release "$tag" ); then
      if pid="$(running_pid)"; then
        if [[ -n "${ENODE_NO_HANDOFF:-}" ]]; then
          echo "ENODE_NO_HANDOFF is set: enode (pid ${pid}) keeps running the previous version until it is restarted."
        else
          handover "$pid" "$PIDFILE" "${ENODE_HANDOFF_WAIT:-900}" || true
        fi
      else
        start_child
      fi
      # Carry on with the update.sh the release just installed, so fixes to the
      # updater itself take effect too.
      echo
      export _ENODE_AUTOUPDATE_RESUMED=1 _ENODE_AUTOUPDATE_CHILD="$CHILD"
      exec bash "$DIR/update.sh" --autoupdate="$AUTO_HOURS" ${START_ARGS[@]+"${START_ARGS[@]}"}
    else
      echo "warning: installing ${tag} failed; retrying in ${AUTO_HOURS}h" >&2
    fi

    # The first round starts enode like a plain run would, also when the check or
    # the install failed but an earlier install is there.
    if ((first)) && [[ -f "$DIR/enode" ]] && ! running_pid >/dev/null; then
      start_child
    fi
    first=0
    echo
    pause
  done
}

# install_release downloads release $1, verifies it and installs it over DIR.
# It exits on any error, so callers run it in a subshell.
install_release() {
  local TAG="$1"
  local NAME="enode-${TAG}-${PLAT}"
  local ASSET="${NAME}.${EXT}"
  local BASE="https://github.com/${REPO}/releases/download/${TAG}"

  echo "Release:   ${REPO} ${TAG}"
  echo

  # --- download + verify into a staging dir ---------------------------------
  STAGE="$(mktemp -d)"
  trap 'rm -rf "$STAGE"' EXIT

  echo "Downloading ${ASSET} ..."
  curl "${CURL_OPTS[@]}" -o "$STAGE/$ASSET" "$BASE/$ASSET"
  curl "${CURL_OPTS[@]}" -o "$STAGE/$ASSET.sha256" "$BASE/$ASSET.sha256"

  # The .sha256 records a bare filename, so -c must run next to the archive.
  if ! (cd "$STAGE" && "${SHA_CMD[@]}" -c "$ASSET.sha256" >/dev/null); then
    echo "error: checksum mismatch for ${ASSET}; nothing was installed" >&2
    exit 1
  fi
  echo "Checksum OK."

  if [[ "$EXT" == "zip" ]]; then
    unzip -q "$STAGE/$ASSET" -d "$STAGE"
  else
    tar -xzf "$STAGE/$ASSET" -C "$STAGE"
  fi
  local SRC="$STAGE/$NAME"
  if [[ ! -x "$SRC/enode${EXE}" && ! -f "$SRC/enode${EXE}" ]]; then
    echo "error: ${ASSET} does not contain ${NAME}/enode${EXE}" >&2
    exit 1
  fi

  # --- keep the operator's config ------------------------------------------
  if [[ -f "$DIR/enode.config.yaml" && -f "$SRC/enode.config.yaml" ]]; then
    mv "$SRC/enode.config.yaml" "$SRC/enode.config.yaml.new"
    echo "Kept existing enode.config.yaml; the release copy is enode.config.yaml.new (diff it for new keys)."
  fi

  # --- install --------------------------------------------------------------
  # Each file is removed before it is copied. On Linux, writing into a running
  # binary fails with "Text file busy", and on macOS rewriting a signed binary in
  # place can get it killed; unlinking first gives the new file a fresh inode
  # while a running enode keeps the old one. On Windows a running enode.exe is
  # locked and cannot be removed at all.
  local f rel
  while IFS= read -r f; do
    rel="${f#"$SRC"/}"
    mkdir -p "$DIR/$(dirname "$rel")"
    if ! { rm -f "$DIR/$rel" && cp -p "$f" "$DIR/$rel"; }; then
      echo "error: could not replace ${rel}; stop enode (and natsim) first and re-run" >&2
      exit 1
    fi
  done < <(find "$SRC" -type f)
  chmod +x "$DIR/enode${EXE}" "$DIR"/natsim*"${EXE}" "$DIR/update.sh" 2>/dev/null || true
  printf '%s\n' "$TAG" > "$DIR/.enode-version"

  echo "Installed ${TAG}."
  echo
}

# latest_tag prints the tag of the latest published release of REPO, or nothing
# when it cannot be determined. releases/latest skips drafts and pre-releases, so
# a tag only becomes visible here once its draft has been published.
latest_tag() {
  local tag
  tag="$(curl "${CURL_OPTS[@]}" "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)" || true
  [[ -z "$tag" || "$tag" == v* ]] || tag="v${tag}"
  printf '%s\n' "$tag"
}

# running_pid prints the pid of the enode running from DIR and succeeds, or fails
# when there is none. Only an enode that writes a pid file can hand over, so a
# missing file means an older version, which SIGUSR2 would simply kill — it is
# left alone, and a start fails to bind until it is stopped. The process name is
# checked so a stale file whose pid has been reused never signals an unrelated
# process. Never on Windows, which cannot pass sockets between processes.
running_pid() {
  [[ -z "$EXE" && -f "$PIDFILE" ]] || return 1
  local pid
  pid="$(tr -cd '0-9' < "$PIDFILE")"
  [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null && ps -p "$pid" -o comm= 2>/dev/null | grep -q enode || return 1
  printf '%s\n' "$pid"
}

# start_child starts enode in the background of the autoupdater and records it
# in CHILD. Its output still goes to this terminal.
start_child() {
  echo "Starting ./enode${EXE} ${START_ARGS[*]:-}"
  "./enode${EXE}" ${START_ARGS[@]+"${START_ARGS[@]}"} &
  CHILD=$!
}

# stop_child stops the enode the autoupdater started, if it is still running.
# It waits up to a minute for the shutdown; after a re-exec the child is no
# longer one bash can `wait` for, so it polls.
stop_child() {
  local i
  echo
  [[ -n "${SLEEPER:-}" ]] && kill "$SLEEPER" 2>/dev/null
  if [[ -n "${CHILD:-}" ]] && kill -0 "$CHILD" 2>/dev/null && ps -p "$CHILD" -o comm= 2>/dev/null | grep -q enode; then
    echo "Stopping enode (pid ${CHILD}) ..."
    kill -TERM "$CHILD" 2>/dev/null || true
    for ((i = 0; i < 60; i++)); do
      kill -0 "$CHILD" 2>/dev/null || break
      sleep 1
    done
  fi
  echo "Auto-update stopped."
}

# pause sleeps for one interval. sleep runs in the background so that a signal
# interrupts the wait at once and runs its trap.
pause() {
  sleep "$AUTO_SECS" &
  SLEEPER=$!
  wait "$SLEEPER" || true
  SLEEPER=""
}

# handover signals the running enode $1 and waits up to $3 seconds for it to exit
# and for the pid file $2 to name its successor.
handover() {
  local old="$1" pidfile="$2" wait="$3" new="" i
  # enode writes why a handover did not happen to this file (handoff.memory: off,
  # a successor that failed to start, ...), and keeps serving.
  local status="${pidfile}.handoff"
  echo "enode is running as pid ${old}: handing its connections over to the new binary ..."
  rm -f "$status"
  kill -USR2 "$old"
  for ((i = 0; i < wait; i++)); do
    if [[ -s "$status" ]]; then
      echo "error: no handover: $(cat "$status")" >&2
      echo "enode is still running the previous version as pid ${old}; restart it to run the new one." >&2
      return 1
    fi
    if ! kill -0 "$old" 2>/dev/null; then
      new="$(tr -cd '0-9' < "$pidfile" 2>/dev/null || true)"
      if [[ -n "$new" && "$new" != "$old" ]] && kill -0 "$new" 2>/dev/null; then
        echo "Handed over: enode is running as pid ${new}."
        echo "It runs detached from this terminal, so Ctrl+C no longer stops it; use: kill ${new}"
        return 0
      fi
    fi
    sleep 1
  done
  if kill -0 "$old" 2>/dev/null; then
    echo "error: pid ${old} is still serving after ${wait}s; the handover failed or is still running — see the log" >&2
  else
    echo "error: pid ${old} exited but no new enode is running — see the log, then start enode" >&2
  fi
  return 1
}

# config_path prints the config file enode is given in the arguments ($@), the way
# enode's flag package reads them: -config or --config, the value separate or after
# "=". Without one it prints enode's default.
config_path() {
  local cfg="enode.config.yaml"
  while (($#)); do
    case "$1" in
      -config|--config) (($# > 1)) && { cfg="$2"; shift; } ;;
      -config=*|--config=*) cfg="${1#*=}" ;;
    esac
    shift
  done
  printf '%s\n' "$cfg"
}

# config_pidfile prints the top-level pidFile value of the YAML config $1, or nothing
# when the file or the key is missing. Only the plain one-line form is understood:
# quoted or bare, with an optional trailing comment.
config_pidfile() {
  [[ -f "$1" ]] || return 0
  local v
  v="$(sed -n -E 's/^pidFile:[[:space:]]*//p' "$1" | head -n 1 | tr -d '\r')"
  case "$v" in
    \"*) v="${v#\"}"; v="${v%%\"*}" ;;
    \'*) v="${v#\'}"; v="${v%%\'*}" ;;
    *) v="${v%%[[:space:]]#*}"; v="${v%"${v##*[![:space:]]}"}" ;;
  esac
  printf '%s\n' "$v"
}

need() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required tool '$1' not found" >&2
    exit 1
  fi
}

main "$@"; exit
