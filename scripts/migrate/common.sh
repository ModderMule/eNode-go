# shellcheck shell=bash disable=SC2034
# Shared parts of migrate-mysql.sh and migrate-mongodb.sh. Sourced, not run.
#
# What the two scripts have in common: options, SSH and rsync to the target, reading
# and patching the enode config, the operator prompt, the handover (as update.sh does
# it) and the refill of the Manticore index. The database work is in the callers.

log()  { printf '[%s] %s\n'        "$TAG" "$*"; }
warn() { printf '[%s] WARN: %s\n'  "$TAG" "$*" >&2; }
err()  { printf '[%s] ERROR: %s\n' "$TAG" "$*" >&2; }
die()  { err "$*"; exit 1; }

# --- options ------------------------------------------------------------------

SSH_TARGET="" SSH_PORT="" SSH_KEY=""
ENODE_DIR=$PWD CONFIG=""
NEW_HOST="" NEW_PORT="" NEW_DB=""
DUMP_DIR="" REMOTE_BASE=/var/tmp
OVERWRITE=0 NO_RESTART=0
SKIP_MANTICORE=0 NEW_MANTICORE_DSN="" REFILL_DELAY=90
# Rows changed this long before a copy started are copied again by the next one: a
# write may carry an earlier time than the moment it became visible.
SYNC_OVERLAP=120

# common_option handles one option both scripts take. It sets SHIFT to the number of
# arguments used, or returns 1 for an option it does not know.
common_option() {
  SHIFT=2
  case "$1" in
    --overwrite)      OVERWRITE=1; SHIFT=1; return 0 ;;
    --no-restart)     NO_RESTART=1; SHIFT=1; return 0 ;;
    --skip-manticore) SKIP_MANTICORE=1; SHIFT=1; return 0 ;;
    --target|--ssh-port|--ssh-key|--enode-dir|--config|--db-host|--db-port|--db-name|--dump-dir|--remote-dir|--manticore-dsn|--refill-delay)
      [ $# -ge 2 ] || die "$1 needs a value" ;;
    *) return 1 ;;
  esac
  case "$1" in
    --target)        SSH_TARGET=$2 ;;
    --ssh-port)      SSH_PORT=$2 ;;
    --ssh-key)       SSH_KEY=$2 ;;
    --enode-dir)     ENODE_DIR=$2 ;;
    --config)        CONFIG=$2 ;;
    --db-host)       NEW_HOST=$2 ;;
    --db-port)       NEW_PORT=$2 ;;
    --db-name)       NEW_DB=$2 ;;
    --dump-dir)      DUMP_DIR=$2 ;;
    --remote-dir)    REMOTE_BASE=${2%/} ;;
    --manticore-dsn) NEW_MANTICORE_DSN=$2 ;;
    --refill-delay)  REFILL_DELAY=$2 ;;
  esac
}

# common_setup checks the options, loads the config's location, opens the SSH
# connection and creates the working directories. $1 is the engine expected.
common_setup() {
  local engine
  [ -n "$SSH_TARGET" ] || die "--target [USER@]HOST is required (try --help)"
  case "$SSH_TARGET" in -*) die "bad --target $SSH_TARGET" ;; esac
  [[ "$REFILL_DELAY" =~ ^[0-9]+$ ]] || die "--refill-delay must be a number of seconds"
  # The names go into SQL, file names and a remote shell.
  [ -z "$NEW_DB" ] || valid_db_name "$NEW_DB"
  # Found out now rather than after hours of copying.
  [ "$NO_RESTART" = 1 ] || [ -t 0 ] || die "the restart is confirmed at a terminal; run interactively, or with --no-restart"

  ENODE_DIR=$(cd "$ENODE_DIR" 2>/dev/null && pwd) || die "no such directory: --enode-dir"
  CONFIG=${CONFIG:-enode.config.yaml}
  [[ "$CONFIG" == /* ]] || CONFIG="$ENODE_DIR/$CONFIG"
  [ -f "$CONFIG" ] || die "config not found: $CONFIG (use --enode-dir and --config)"
  [ -w "$CONFIG" ] || die "config is not writable: $CONFIG"
  engine=$(yaml_get storage.engine)
  [ "$engine" = "$1" ] || die "$CONFIG has storage.engine '$engine', not $1"

  PIDFILE=${ENODE_PIDFILE:-$(yaml_get pidFile)}
  PIDFILE=${PIDFILE:-data/enode.pid}
  [[ "$PIDFILE" == /* ]] || PIDFILE="$ENODE_DIR/$PIDFILE"
  if ENODE_PID=$(running_pid); then
    log "enode is running as pid $ENODE_PID"
    kill -0 "$ENODE_PID" 2>/dev/null || die "no permission to signal pid $ENODE_PID; run as its user or root"
  else
    ENODE_PID=""
    warn "no running enode found through $PIDFILE; there will be nothing to hand over"
  fi

  need ssh; need rsync; need awk; need sed
  # Short: a control socket path is limited to about 100 bytes.
  WORK=$(mktemp -d /tmp/enode-mig.XXXXXX)
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  STAMP=$(date +%Y%m%d-%H%M%S)
  DUMP_DIR=${DUMP_DIR:-$ENODE_DIR/data/migrate}
  mkdir -p "$DUMP_DIR" || die "cannot create $DUMP_DIR"
  DUMP_DIR=$(cd "$DUMP_DIR" && pwd)
  # Dumping to tmpfs would eat RAM.
  [ "$(df -PT "$DUMP_DIR" 2>/dev/null | awk 'NR==2{print $2}')" != tmpfs ] ||
    die "$DUMP_DIR is on tmpfs; use a disk-backed --dump-dir"

  SSH=(ssh -o ServerAliveInterval=30 -o ServerAliveCountMax=10
       -o ControlMaster=auto -o "ControlPath=$WORK/cm" -o ControlPersist=120)
  [ -z "$SSH_PORT" ] || SSH+=(-p "$SSH_PORT")
  [ -z "$SSH_KEY" ]  || SSH+=(-i "$SSH_KEY")
  "${SSH[@]}" "$SSH_TARGET" true </dev/null || die "cannot log in to $SSH_TARGET over SSH"
  NEW_HOST=${NEW_HOST:-${SSH_TARGET##*@}}
  case "$NEW_HOST" in
    localhost|127.*|::1) warn "enode will be pointed at $NEW_HOST, which is this machine; --db-host sets another address" ;;
  esac
  REMOTE_DIR="$REMOTE_BASE/enode-migrate-$STAMP"
  remote "$REMOTE_DIR" <<'REMOTE' || die "the target lacks bash or rsync, or $REMOTE_BASE is not writable"
umask 077
command -v rsync >/dev/null || { echo "rsync is not installed on the target" >&2; exit 1; }
mkdir -p "$1"
REMOTE
}

# cleanup removes what must not stay behind: credentials here and on the target.
# The dump is kept, and so is the target database.
cleanup() {
  local rc=$?
  trap - EXIT
  if [ -n "${REMOTE_DIR:-}" ]; then
    # shellcheck disable=SC2029
    "${SSH[@]}" "$SSH_TARGET" "rm -rf $(printf %q "$REMOTE_DIR")" </dev/null 2>/dev/null || true
    "${SSH[@]}" -O exit "$SSH_TARGET" 2>/dev/null || true
  fi
  [ -z "${WORK:-}" ] || rm -rf "$WORK"
  exit "$rc"
}

# utc_time prints Unix time $1 for a reader; BSD date first, then GNU.
utc_time() { date -u -r "$1" '+%F %T' 2>/dev/null || date -u -d "@$1" '+%F %T'; }

need() { command -v "$1" >/dev/null 2>&1 || die "required tool '$1' not found"; }

# find_bin prints the first of the named programs that exists. /usr/local/mysql/bin is
# where DirectAdmin puts them.
find_bin() {
  local name dir
  for name in "$@"; do
    for dir in /usr/local/mysql/bin /usr/bin /usr/local/bin; do
      [ -x "$dir/$name" ] && { echo "$dir/$name"; return 0; }
    done
    command -v "$name" 2>/dev/null && return 0
  done
  return 1
}

valid_db_name() { [[ "$1" =~ ^[A-Za-z0-9_-]+$ ]] || die "database name '$1': only letters, digits, _ and - are supported"; }

# --- target -------------------------------------------------------------------

# remote runs the bash script on stdin on the target, with $@ as its arguments.
remote() {
  local args
  args=$(printf ' %q' "$@")
  # shellcheck disable=SC2029
  "${SSH[@]}" "$SSH_TARGET" "bash -s --$args"
}

# ship copies files into the target's working directory.
ship() {
  local e
  e=$(printf '%q ' "${SSH[@]}")
  rsync -a --partial -e "$e" "$@" "$SSH_TARGET:$REMOTE_DIR/"
}

# check_remote_space fails when the target cannot hold file $1 in its work directory.
check_remote_space() {
  local kb free
  kb=$(du -k "$1" | cut -f1)
  free=$(remote "$REMOTE_DIR" <<'REMOTE'
df -Pk "$1" | awk 'NR==2{print $4}'
REMOTE
  )
  [ "$free" -gt "$kb" ] || die "the target has $((free / 1024)) MB free in $REMOTE_BASE, the dump needs $((kb / 1024)) MB (--remote-dir)"
}

# --- enode config -------------------------------------------------------------

# yaml_line prints the line number of key $1 (dotted path) in file $2. Block style
# only, which is what every enode config uses.
yaml_line() {
  awk -v path="$1" '
    BEGIN { n = split(path, p, "."); d = 0; own = -1; child = 0 }
    /^[ \t]*(#|\r?$)/ { next }
    {
      match($0, /^ */); i = RLENGTH
      if (i <= own) exit
      if (child < 0) child = i
      if (i != child) next
      key = substr($0, i + 1)
      if (key !~ /^[A-Za-z0-9_]+:/) next
      sub(/:.*/, "", key)
      if (key != p[d + 1]) next
      d++
      if (d == n) { print NR; exit }
      own = i; child = -1
    }' "$2"
}

# yaml_get prints the scalar at dotted path $1 of the config ($2, default $CONFIG), or
# nothing when it is missing.
yaml_get() {
  local file=${2:-$CONFIG} line
  line=$(yaml_line "$1" "$file")
  [ -n "$line" ] || return 0
  awk -v line="$line" '
    NR == line {
      sub(/\r$/, ""); sub(/^[^:]*:[ \t]*/, "")
      q = substr($0, 1, 1); out = ""
      if (q == "\"" || q == "\047") {
        for (i = 2; i <= length($0); i++) {
          c = substr($0, i, 1)
          if (q == "\"" && c == "\\") { i++; out = out substr($0, i, 1); continue }
          if (c == q) { if (q == "\047" && substr($0, i + 1, 1) == q) i++; else break }
          out = out c
        }
      } else {
        out = $0; if (out ~ /^#/) out = ""
        sub(/[ \t]+#.*$/, "", out); sub(/[ \t]+$/, "", out)
      }
      print out; exit
    }' "$file"
}

# yaml_set writes $3 as the value of dotted path $2 in file $1, keeping the rest of the
# line's comment. A key that is missing is added first under its section. $4 "raw"
# writes the value unquoted (numbers).
yaml_set() {
  local file=$1 path=$2 value=$3 line parent=0 insert=0
  if [ "${4:-}" != raw ]; then
    value=${value//\\/\\\\}; value=${value//\"/\\\"}; value="\"$value\""
  fi
  line=$(yaml_line "$path" "$file")
  if [ -n "$line" ] && [ "$(yaml_get "$path" "$file")" = "$3" ]; then return 0; fi
  if [ -z "$line" ]; then
    parent=$(yaml_line "${path%.*}" "$file")
    [ -n "$parent" ] || die "$file has no section ${path%.*}"
    insert=1
  fi
  VALUE=$value awk -v line="${line:-0}" -v parent="$parent" -v insert="$insert" -v key="${path##*.}" '
    insert && NR == parent { print; match($0, /^ */); ind = RLENGTH; hold = 1; next }
    hold && !/^[ \t]*(#|\r?$)/ {
      match($0, /^ */); w = RLENGTH > ind ? RLENGTH : ind + 2
      printf "%*s%s: %s\n", w, "", key, ENVIRON["VALUE"]; hold = 0
    }
    NR == line {
      rest = $0; sub(/^[^:]*:[ \t]*/, "", rest); q = substr(rest, 1, 1); tail = ""
      if (q == "\"" || q == "\047") {
        for (i = 2; i <= length(rest); i++) {
          c = substr(rest, i, 1)
          if (q == "\"" && c == "\\") { i++; continue }
          if (c == q) { if (q == "\047" && substr(rest, i + 1, 1) == q) i++; else break }
        }
        tail = substr(rest, i + 1)
      } else if (rest ~ /^#/) tail = " " rest
      else if (match(rest, /[ \t]+#/)) tail = substr(rest, RSTART)
      head = $0; sub(/:.*/, ":", head)
      print head " " ENVIRON["VALUE"] tail; next
    }
    { print }
    END { if (hold) printf "%*s%s: %s\n", ind + 2, "", key, ENVIRON["VALUE"] }' "$file" > "$file.tmp"
  cat "$file.tmp" > "$file"; rm -f "$file.tmp"
  [ "$(yaml_get "$path" "$file")" = "$3" ] || die "could not set $path in $file"
}

# prepare_config makes NEW_CONFIG, a private copy of the config that patch_config (in
# the calling script) points at the target. It goes live only at the switch.
prepare_config() {
  NEW_CONFIG="$WORK/config.yaml"
  (umask 077; cat "$CONFIG" > "$NEW_CONFIG")
  patch_config "$NEW_CONFIG"
  [ -z "$NEW_MANTICORE_DSN" ] || yaml_set "$NEW_CONFIG" storage.manticore.dsn "$NEW_MANTICORE_DSN"
  # Only when the current config passes: a binary without -validate, or a config with
  # findings of its own, says nothing about the patch.
  if [ -x "$ENODE_DIR/enode" ] && (cd "$ENODE_DIR" && ./enode -validate -config "$CONFIG") >/dev/null 2>&1; then
    (cd "$ENODE_DIR" && ./enode -validate -config "$NEW_CONFIG") >"$WORK/validate" 2>&1 ||
      { cat "$WORK/validate" >&2; die "the patched config does not validate"; }
  fi
}

show_config_change() {
  diff "$CONFIG" "$NEW_CONFIG" | sed -n '/^[<>]/p' |
    sed -E 's/^([<>] *(pass|uri|dsn):).*/\1 (hidden)/; s/^/    /' || true
}

# --- switch -------------------------------------------------------------------

# operator_prompt returns 0 once the operator confirms the restart. "sync" copies what
# changed since and prints the summary again.
operator_prompt() {
  local answer
  while :; do
    cat <<TXT

enode still runs on the old database. Check the new one now; take as long as you need.

  yes    copy the latest changes, point enode at the new database and restart it,
         handing its connections over
  sync   copy the latest changes and print this summary again
  abort  leave enode as it is

TXT
    printf 'Restart enode on the new database? [yes/sync/abort] '
    read -r answer || die "no answer; enode was not touched"
    case "$answer" in
      yes)   return 0 ;;
      sync)
        sync_changes pre || die "copying the changes failed; enode was not touched"
        print_summary ;;
      abort) return 1 ;;
      *)     echo "Please type yes, sync or abort." ;;
    esac
  done
}

# final_sync repeats the copy of changes until a round is quick: what the last round
# missed is then only seconds old.
final_sync() {
  local i start took
  for i in 1 2 3 4 5; do
    start=$(date +%s)
    sync_changes pre || die "copying the changes failed; enode was not touched"
    took=$(( $(date +%s) - start ))
    ((took > 20)) || return 0
    log "round $i took ${took}s; copying again to shorten the gap"
  done
  warn "the changes keep taking ${took}s to copy; the switch goes on"
}

# switch_over makes the new config live and restarts enode. The calling script's
# before_switch and after the handover sync_changes post do the database's part.
switch_over() {
  local pid backup="$CONFIG.pre-migrate-$STAMP"
  cmp -s "$CONFIG" "$WORK/config.seen" || die "$CONFIG was edited since the start; run the migration again"
  final_sync
  before_switch
  # The pid may have changed while the operator was checking (update.sh --autoupdate).
  pid=$(running_pid) || pid=""
  cp -p "$CONFIG" "$backup"
  manticore_schedule_refill
  # Written in place, so owner and mode stay.
  cat "$NEW_CONFIG" > "$CONFIG"
  log "$CONFIG now names the new database; the previous one is $backup"

  if [ -z "$pid" ]; then
    log "enode is not running. Start it as usual, for example:"
    log "  cd $ENODE_DIR && ./enode -config $CONFIG -daemon"
  elif handover "$pid" "$PIDFILE" "${ENODE_HANDOFF_WAIT:-900}"; then
    # Logins and offers the old process still wrote to the old database between the
    # last sync and the handover.
    log "Copying what was written to the old database during the handover"
    sync_changes post || warn "that copy failed; clients that logged in during the handover have to reconnect"
    manticore_watch_refill
  elif alive "$pid"; then
    cat "$backup" > "$CONFIG"
    manticore_restore_state
    die "enode still runs on the old database, and its config was put back. Fix the cause and run the migration again."
  else
    die "enode is down. $CONFIG names the new database; to go back: cp $backup $CONFIG"
  fi

  echo
  log "Done. The old database was not changed or removed. To go back to it, restore"
  log "  $backup"
  log "and restart enode; what was written since the switch exists only in the new database."
}

# running_pid prints the pid of the running enode, as in update.sh: the pid file's
# process, if it is an enode.
running_pid() {
  [ -f "$PIDFILE" ] || return 1
  local pid
  pid=$(tr -cd '0-9' < "$PIDFILE")
  [ -n "$pid" ] && alive "$pid" && ps -p "$pid" -o comm= 2>/dev/null | grep -q enode || return 1
  printf '%s\n' "$pid"
}

# alive tells whether pid $1 still runs. One that has exited but was not collected by its
# parent (common in containers) counts as gone; kill -0 would still find it.
alive() {
  local stat
  stat=$(ps -p "$1" -o stat= 2>/dev/null) || return 1
  [[ "$stat" != *Z* ]]
}

# handover_wait passes the time between two looks at the handover. migrate-mysql.sh
# replaces it.
handover_wait() { sleep 1; }

# handover signals the running enode $1 and waits up to $3 seconds for it to exit and
# for the pid file $2 to name its successor. The same steps as update.sh; the successor
# reads the config again, which is how it gets to the new database.
handover() {
  local old=$1 pidfile=$2 wait=$3 new="" status="$2.handoff" start=$SECONDS
  log "enode is running as pid $old: handing its connections over ..."
  rm -f "$status"
  kill -USR2 "$old" || return 1
  while ((SECONDS - start < wait)); do
    if [ -s "$status" ]; then
      err "no handover: $(cat "$status")"
      return 1
    fi
    if ! alive "$old"; then
      new=$(tr -cd '0-9' < "$pidfile" 2>/dev/null || true)
      if [ -n "$new" ] && [ "$new" != "$old" ] && alive "$new"; then
        log "Handed over: enode is running as pid $new (stop it with: kill $new)"
        return 0
      fi
    fi
    handover_wait
  done
  err "the handover did not finish within ${wait}s; see enode's log"
  return 1
}

# --- Manticore ----------------------------------------------------------------
# The index is not migrated: enode rebuilds it from the database in a reconcile pass.
# After a restart that pass is only due once reconcileIntervalMinutes have gone by since
# the last one, and a handover drops -reindex-manticore. So the time of the last pass,
# which enode keeps in <table>_state, is set back. The index goes on serving searches
# until the pass has replaced it.

manticore_sql() { "$MYSQL_CLI" --defaults-extra-file="$WORK/manticore.cnf" -N -B -e "$1"; }

manticore_setup() {
  MANTICORE=0
  [ "$(yaml_get storage.manticore.enabled)" = true ] || { log "Manticore is off in the config"; return 0; }
  if [ "$SKIP_MANTICORE" = 1 ]; then
    warn "--skip-manticore: the index is rebuilt only when its next periodic pass is due"
    return 0
  fi
  local dsn addr user="" pass=""
  dsn=${NEW_MANTICORE_DSN:-$(yaml_get storage.manticore.dsn)}
  dsn=${dsn:-tcp(127.0.0.1:9306)/}
  [[ "$dsn" =~ ^((.*)@)?tcp\(([^\)]+)\) ]] || die "cannot read the Manticore address from storage.manticore.dsn"
  addr=${BASH_REMATCH[3]}
  if [ -n "${BASH_REMATCH[2]}" ]; then
    user=${BASH_REMATCH[2]%%:*}
    [[ "${BASH_REMATCH[2]}" != *:* ]] || pass=${BASH_REMATCH[2]#*:}
  fi
  MYSQL_CLI=${MYSQL_CLI:-$(find_bin mariadb mysql)} ||
    die "a mariadb or mysql client is needed to schedule the Manticore refill (or --skip-manticore)"
  local port=${addr##*:} host=${addr%:*}
  [[ "$addr" == *:* ]] || port=9306
  host=${host#[}; host=${host%]}
  write_cnf "$WORK/manticore.cnf" "$host" "$port" "${user:-enode}" "$pass"
  MANTICORE_TABLE=$(yaml_get storage.manticore.table)
  MANTICORE_TABLE=${MANTICORE_TABLE:-enode_sources}
  [[ "$MANTICORE_TABLE" =~ ^[A-Za-z0-9_]+$ ]] || die "unexpected storage.manticore.table"
  MANTICORE_INTERVAL=$(yaml_get storage.manticore.reconcileIntervalMinutes)
  # As enode reads it: a key left out is the default.
  MANTICORE_INTERVAL=${MANTICORE_INTERVAL:-1440}
  manticore_sql "SHOW TABLES" >"$WORK/manticore.tables" 2>"$WORK/manticore.err" ||
    { cat "$WORK/manticore.err" >&2; die "Manticore does not answer at $addr (or --skip-manticore)"; }
  MANTICORE=1
  log "Manticore answers at $addr; its index will be rebuilt after the restart"
}

manticore_has_state() {
  manticore_sql "SHOW TABLES" | awk -v t="${MANTICORE_TABLE}_state" '$1 == t { f = 1 } END { exit !f }'
}

# manticore_pass prints the number of the last finished pass, or 0.
manticore_pass() {
  local n=""
  if manticore_has_state; then n=$(manticore_sql "SELECT pass FROM ${MANTICORE_TABLE}_state WHERE id = 1"); fi
  echo "${n:-0}"
}

manticore_schedule_refill() {
  [ "$MANTICORE" = 1 ] || return 0
  MANTICORE_PASS=$(manticore_pass) MANTICORE_FINISHED=""
  if [ "$MANTICORE_PASS" = 0 ]; then
    log "Manticore: no finished index there; enode fills it as soon as it starts"
  elif [ "$MANTICORE_INTERVAL" -gt 0 ]; then
    MANTICORE_FINISHED=$(manticore_sql "SELECT finished FROM ${MANTICORE_TABLE}_state WHERE id = 1")
    # Due REFILL_DELAY seconds from now rather than at once, so that the pass also reads
    # the rows copied right after the handover.
    manticore_sql "UPDATE ${MANTICORE_TABLE}_state SET finished = $(( $(date +%s) - MANTICORE_INTERVAL * 60 + REFILL_DELAY )) WHERE id = 1"
    log "Manticore: the rebuild is due in ${REFILL_DELAY}s; searches keep using the current index meanwhile"
  else
    # No periodic pass: only an index without a finished pass is filled at startup.
    manticore_sql "DELETE FROM ${MANTICORE_TABLE}_state WHERE id = 1"
    warn "Manticore: reconcileIntervalMinutes is 0, so the index is refilled as on a first start; until that is done searches need fallbackToEngine: true"
  fi
}

# manticore_restore_state undoes manticore_schedule_refill after a failed handover.
manticore_restore_state() {
  [ "$MANTICORE" = 1 ] && [ -n "$MANTICORE_FINISHED" ] || return 0
  manticore_sql "UPDATE ${MANTICORE_TABLE}_state SET finished = $MANTICORE_FINISHED WHERE id = 1" || true
}

# manticore_watch_refill waits until the rebuild has written its first documents: every
# document carries the number of the pass that wrote it.
manticore_watch_refill() {
  [ "$MANTICORE" = 1 ] || return 0
  local i now
  log "Waiting for the Manticore rebuild to start (Ctrl+C is safe, the migration is complete)"
  for ((i = 0; i < REFILL_DELAY + 120; i += 5)); do
    now=$(manticore_pass 2>/dev/null) || now=0
    if [ "${now:-0}" -gt "$MANTICORE_PASS" ]; then
      log "Manticore: the rebuild finished (pass $now, $(manticore_sql "SELECT written FROM ${MANTICORE_TABLE}_state WHERE id = 1") sources)"
      return 0
    fi
    now=$(manticore_sql "SELECT MAX(pass) FROM $MANTICORE_TABLE" 2>/dev/null) || now=0
    if [[ "$now" =~ ^[0-9]+$ ]] && [ "$now" -gt "$MANTICORE_PASS" ]; then
      log "Manticore: the rebuild is running (pass $now); the admin Runtime tab shows its progress"
      return 0
    fi
    sleep 5
  done
  warn "the Manticore rebuild has not started; check enode's log for 'manticore:' lines. Restarting enode with -reindex-manticore forces it"
}

# write_cnf writes a client option file: $1 path, $2 host, $3 port, $4 user, $5
# password. Credentials never go on a command line.
write_cnf() {
  (
    umask 077
    {
      echo "[client]"
      [ -z "$2" ] || printf 'host="%s"\nprotocol=tcp\n' "$2"
      [ -z "$3" ] || printf 'port=%s\n' "$3"
      [ -z "$4" ] || printf 'user="%s"\n' "$(cnf_quote "$4")"
      [ -z "$5" ] || printf 'password="%s"\n' "$(cnf_quote "$5")"
      # MariaDB 11.4+ clients refuse a server without a verifiable certificate; enode
      # does not ask for one either. "loose": other clients ignore the option.
      echo "loose-skip-ssl-verify-server-cert"
    } > "$1"
  )
}

cnf_quote() { printf '%s' "$1" | sed 's/[\\"]/\\&/g'; }
