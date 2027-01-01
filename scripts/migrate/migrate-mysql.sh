#!/usr/bin/env bash
#
# migrate-mysql.sh
# Moves enode's MySQL/MariaDB database to another server running a current MariaDB,
# while enode keeps serving, and restarts enode there without dropping a client.
#
# Run it on the enode host:
#   ./migrate-mysql.sh --target root@db2.example.net --enode-dir /opt/enode
#
# Steps:
#   1. mysqldump of the database named in the enode config (storage.mysql)
#   2. rsync of the dump to the target
#   3. import there into the database given with --db-name
#   4. copy of what changed since the dump started, then a summary
#   5. prompt; enode is not touched before "yes"
#   6. copy of the latest changes, new connection data in the enode config, restart by
#      connection handover (SIGUSR2, as update.sh does), rebuild of the Manticore index
#
# Options:
#   --target [USER@]HOST  SSH login on the new database server (required)
#   --ssh-port N, --ssh-key FILE
#   --enode-dir DIR       enode's install directory. Default: the current directory
#   --config FILE         enode's config, relative to --enode-dir.
#                         Default: enode.config.yaml
#   --db-name NAME        database to import into. Default: the current name
#   --db-host HOST        address enode reaches the new server at. Default: the host
#                         of --target
#   --db-port N           its port. Default: 3306
#   --db-user NAME        enode's user there. Default: the current one. Its password is
#                         read from $NEW_DB_PASS, default the current one
#   --grant-from HOST     create that user on the target for connections from HOST (the
#                         enode host's address, or %) with all rights on the database
#   --admin-user NAME     MariaDB admin on the target, password in $ADMIN_PASS.
#                         Default: the SSH user over the Unix socket
#   --overwrite           replace the tables of a target database that has some
#   --dump-dir DIR        where the dump is kept here. Default: ENODE_DIR/data/migrate
#   --remote-dir DIR      where it is unpacked from on the target. Default: /var/tmp
#   --no-restart          stop after the summary
#   --manticore-dsn DSN   also switch storage.manticore.dsn, to an empty Manticore
#   --skip-manticore      do not schedule the rebuild of the Manticore index
#   --refill-delay N      seconds from the restart to that rebuild. Default: 90
#   -h, --help
#
# ./migrate-mysql.sh   --target root@newhost --enode-dir /opt/enode
# Environment: NEW_DB_PASS, ADMIN_PASS, ENODE_PIDFILE, ENODE_HANDOFF_WAIT (see update.sh)
#
# See docs/migrate-database.md.

set -euo pipefail
umask 077
TAG=migrate-mysql
# shellcheck source=scripts/migrate/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

NEW_USER="" GRANT_FROM="" ADMIN_USER=""
SERVER_ID='SELECT @@hostname, @@port, @@datadir, @@server_id'

main() {
  while [ $# -gt 0 ]; do
    case "$1" in
      -h|--help) sed -n '3,/^# See docs/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
      --db-user|--grant-from|--admin-user) [ $# -ge 2 ] || die "$1 needs a value" ;;
    esac
    case "$1" in
      --db-user)    NEW_USER=$2; shift 2 ;;
      --grant-from) GRANT_FROM=$2; shift 2 ;;
      --admin-user) ADMIN_USER=$2; shift 2 ;;
      *) common_option "$@" || die "unknown option: $1 (try --help)"; shift "$SHIFT" ;;
    esac
  done
  common_setup mysql
  cat "$CONFIG" > "$WORK/config.seen"
  preflight
  manticore_setup
  prepare_config

  dump_and_import
  grant_enode
  log "Copying what changed since the dump started"
  sync_changes pre || die "copying the changes failed; enode was not touched"
  print_summary
  if [ "$NO_RESTART" = 1 ]; then log "--no-restart: enode was not touched"; return; fi
  operator_prompt || { log "Aborted. enode was not touched; the copy stays in $NEW_DB on $SSH_TARGET."; return; }
  switch_over
}

# --- clients ------------------------------------------------------------------

src_sql() { "$MYSQL_CLI" --defaults-extra-file="$WORK/source.cnf" -N -B -e "$1"; }

# dst_sql runs the SQL on stdin on the target as admin, in database $1 if given.
dst_sql() {
  local sql
  sql=$(cat)
  remote "$REMOTE_DIR/admin.cnf" "$DST_CLI" "${1:-}" <<REMOTE
"\$2" --defaults-extra-file="\$1" --default-character-set=utf8mb4 -N -B \${3:+"\$3"} <<'ENODE_SQL'
$sql
ENODE_SQL
REMOTE
}

# sql_quote prints $1 as a SQL string literal.
sql_quote() { printf "'%s'" "$(printf '%s' "$1" | sed "s/\\\\/\\\\\\\\/g; s/'/''/g")"; }

# --- steps --------------------------------------------------------------------

preflight() {
  local version tables
  MYSQL_CLI=$(find_bin mariadb mysql) || die "neither mariadb nor mysql client found"
  DUMP=$(find_bin mariadb-dump mysqldump) || die "neither mariadb-dump nor mysqldump found"
  SRC_DB=$(yaml_get storage.mysql.database)
  valid_db_name "$SRC_DB"
  local src_host src_port src_user src_pass
  src_host=$(yaml_get storage.mysql.host); src_port=$(yaml_get storage.mysql.port)
  src_user=$(yaml_get storage.mysql.user); src_pass=$(yaml_get storage.mysql.pass)
  NEW_DB=${NEW_DB:-$SRC_DB} NEW_PORT=${NEW_PORT:-3306}
  NEW_USER=${NEW_USER:-$src_user} NEW_PASS=${NEW_DB_PASS-$src_pass}
  SCRATCH="${NEW_DB}_migrate_tmp"
  if [ "$src_host:$src_port/$SRC_DB" = "$NEW_HOST:$NEW_PORT/$NEW_DB" ]; then
    die "source and target are the same database"
  fi

  write_cnf "$WORK/source.cnf" "$src_host" "$src_port" "$src_user" "$src_pass"
  write_cnf "$WORK/new.cnf" "$NEW_HOST" "$NEW_PORT" "$NEW_USER" "$NEW_PASS"
  write_cnf "$WORK/admin.cnf" "" "" "$ADMIN_USER" "${ADMIN_PASS:-}"
  version=$(src_sql 'SELECT VERSION()') || die "cannot connect to the current database at $src_host:$src_port"
  log "Source: $SRC_DB on $src_host:$src_port ($version)"

  ship "$WORK/admin.cnf"
  DST_CLI=$(remote <<'REMOTE'
for n in mariadb mysql; do
  for d in /usr/local/mysql/bin /usr/bin /usr/local/bin; do [ -x "$d/$n" ] && { echo "$d/$n"; exit; }; done
  command -v "$n" && exit
done
exit 1
REMOTE
  ) || die "no mariadb client on the target"
  DST_VERSION=$(dst_sql <<<'SELECT VERSION()') || die "cannot connect to MariaDB on the target as admin (--admin-user, \$ADMIN_PASS)"
  [[ "$DST_VERSION" == *MariaDB* ]] || die "the target runs $DST_VERSION, not MariaDB"
  log "Target: $NEW_DB on $NEW_HOST:$NEW_PORT ($DST_VERSION)"
  # One and the same server behind two names.
  if [ "$NEW_DB" = "$SRC_DB" ] && [ "$(src_sql "$SERVER_ID")" = "$(dst_sql <<<"$SERVER_ID")" ]; then
    die "the target is the server enode already uses; give another --db-name to copy within it"
  fi
  tables=$(dst_sql <<<"SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = '$NEW_DB'")
  if [ "$tables" != 0 ] && [ "$OVERWRITE" != 1 ]; then
    die "database $NEW_DB on the target already has $tables table(s); --overwrite replaces them"
  fi
  # Without --grant-from the user must be there already; better known now than after
  # the import.
  [ -n "$GRANT_FROM" ] || check_enode_login

  ZIP=gzip EXT=gz
  if command -v zstd >/dev/null && remote <<<'command -v zstd >/dev/null'; then ZIP=zstd EXT=zst; fi

  TABLES=() STAMPS=() IDS=()
  local t cols
  # sources before files before clients: each is read before the rows it refers to, so
  # a copy never holds a source whose file or client it lacks.
  while read -r t; do
    [[ "$t" =~ ^[A-Za-z0-9_]+$ ]] || die "unexpected table name '$t' in $SRC_DB"
    cols=$(src_sql "SELECT column_name FROM information_schema.columns WHERE table_schema = '$SRC_DB' AND table_name = '$t'")
    TABLES+=("$t")
    STAMPS+=("$(grep -xE -m1 'time_login|time_offer|updated_at' <<<"$cols" || true)")
    IDS+=("$(grep -xE -m1 'id' <<<"$cols" || true)")
  done < <(src_sql "SELECT table_name FROM information_schema.tables
    WHERE table_schema = '$SRC_DB' AND table_type = 'BASE TABLE'
    ORDER BY FIELD(table_name, 'clients', 'files', 'sources') DESC, table_name")
  [[ " ${TABLES[*]:-} " == *" clients "* ]] || die "$SRC_DB has no clients table; is it enode's database?"

  # Client options that only one of the two dump tools has.
  DUMP_OPTS=(--single-transaction --quick --skip-lock-tables --no-tablespaces
    --max-allowed-packet=1G --net-buffer-length=1M --hex-blob
    --default-character-set=utf8mb4 --complete-insert)
  local help
  help=$("$DUMP" --help 2>/dev/null || true)
  [[ "$help" != *--column-statistics* ]] || DUMP_OPTS+=(--column-statistics=0)
  [[ "$help" != *--set-gtid-purged* ]]   || DUMP_OPTS+=(--set-gtid-purged=OFF)
  NICE=(nice -n 19)
  if command -v ionice >/dev/null; then NICE+=(ionice -c2 -n7); fi

  local bytes free
  bytes=$(src_sql "SELECT COALESCE(SUM(data_length + index_length), 0) FROM information_schema.tables WHERE table_schema = '$SRC_DB'")
  free=$(df -Pk "$DUMP_DIR" | awk 'NR==2{print $4}')
  log "Size: about $((${bytes%.*} / 1048576)) MB in the database, $((free / 1024)) MB free in $DUMP_DIR"
  [ "$free" -gt $((${bytes%.*} / 1024 / 3)) ] || warn "the dump may not fit in $DUMP_DIR"
}

check_enode_login() {
  "$MYSQL_CLI" --defaults-extra-file="$WORK/new.cnf" --connect-timeout=10 -e 'SELECT 1' >/dev/null ||
    die "enode's user '$NEW_USER' cannot log in to $NEW_HOST:$NEW_PORT from here. Create it on the target, or let --grant-from do it (which leaves the password of an existing user alone: give that one in \$NEW_DB_PASS); also check bind-address and the firewall"
}

dump_and_import() {
  local file="$DUMP_DIR/$SRC_DB-$STAMP.sql.$EXT" start
  # Taken before the dump: the copy of changes starts here.
  SINCE=$(source_now)
  start=$(date +%s)
  log "Dumping $SRC_DB to $file"
  # MariaDB has no ngram parser: an index of storage.mysql.dialect "mysql" is created
  # as a plain word index, which dialect "mariadb" searches.
  # shellcheck disable=SC2016
  "${NICE[@]}" "$DUMP" --defaults-extra-file="$WORK/source.cnf" "${DUMP_OPTS[@]}" --triggers "$SRC_DB" |
    sed '/^  FULLTEXT KEY /s, */\*![0-9]* WITH PARSER `ngram` \*/,,' |
    "${NICE[@]}" "$ZIP" -c > "$file.partial" || die "the dump failed"
  "$ZIP" -dc "$file.partial" | tail -c 512 | grep -q -- '-- Dump completed' || die "the dump is incomplete"
  mv "$file.partial" "$file"
  log "Dump done: $(du -h "$file" | cut -f1) in $(($(date +%s) - start))s"

  check_remote_space "$file"
  start=$(date +%s)
  log "Copying it to $SSH_TARGET:$REMOTE_DIR"
  ship "$file"
  log "Copied in $(($(date +%s) - start))s"

  start=$(date +%s)
  log "Importing into $NEW_DB on the target"
  dst_sql <<<"CREATE DATABASE IF NOT EXISTS \`$NEW_DB\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
  remote "$REMOTE_DIR" "$(basename "$file")" "$ZIP" "$DST_CLI" "$NEW_DB" <<'REMOTE' || die "the import failed; enode was not touched"
set -euo pipefail
"$3" -dc "$1/$2" </dev/null | "$4" --defaults-extra-file="$1/admin.cnf" --binary-mode --max-allowed-packet=1G --default-character-set=utf8mb4 "$5"
rm -f "$1/$2"
REMOTE
  local t
  for t in "${TABLES[@]}"; do echo "ANALYZE TABLE \`$t\`;"; done | dst_sql "$NEW_DB" >/dev/null
  log "Imported in $(($(date +%s) - start))s"
}

grant_enode() {
  if [ -n "$GRANT_FROM" ]; then
    local who
    who="$(sql_quote "$NEW_USER")@$(sql_quote "$GRANT_FROM")"
    dst_sql <<SQL
CREATE USER IF NOT EXISTS $who IDENTIFIED BY $(sql_quote "$NEW_PASS");
GRANT ALL PRIVILEGES ON \`${NEW_DB//_/\\_}\`.* TO $who;
SQL
    log "Granted $NEW_USER@$GRANT_FROM all rights on $NEW_DB"
  fi
  check_enode_login
  "$MYSQL_CLI" --defaults-extra-file="$WORK/new.cnf" -N -e "SELECT 1 FROM clients LIMIT 1" "$NEW_DB" >/dev/null ||
    die "enode's user '$NEW_USER' cannot read $NEW_DB on the target"
}

source_now() { src_sql "SELECT DATE_FORMAT(UTC_TIMESTAMP() - INTERVAL $SYNC_OVERLAP SECOND, '%Y-%m-%d %H:%i:%s')"; }

# sync_changes copies the rows changed since SINCE. They are loaded into a scratch
# database on the target and merged from there, a row only where it is the newer one.
#
# pre   enode still runs on the source, so the source is right: its row replaces one
#       that holds the same unique key under another id.
# post  enode runs on the target, which is right: only rows it does not have, or has in
#       an older state, are taken over.
#
# With a table as $2 only that one is copied, silently, and SINCE stays.
sync_changes() {
  local mode=$1 only=${2:-} next file="$DUMP_DIR/$SRC_DB-$STAMP.changes.sql.$EXT" i t where merge="" rows full same
  next=$(source_now) || return 1
  for i in "${!TABLES[@]}"; do
    t=${TABLES[$i]}
    [ -z "$only" ] || [ "$t" = "$only" ] || continue
    # The account tables are small, and a deleted session must not come back: they are
    # copied whole, and rows the source no longer has are deleted.
    full=0; [[ "$t" != account* && "$t" != payments && -n "${STAMPS[$i]}" ]] || full=1
    where="1=1"
    if [ -n "${STAMPS[$i]}" ] && { [ "$full" = 0 ] || [ "$mode" = post ]; }; then
      where="${STAMPS[$i]} >= '$SINCE'"
      # Lets the (online, time_offer) and (online, time_login) indexes serve it.
      case "$t" in clients|sources) where="online IN (0,1) AND $where" ;; esac
    fi
    # The dump tool sets the session to UTC, which SINCE is in.
    "$DUMP" --defaults-extra-file="$WORK/source.cnf" "${DUMP_OPTS[@]}" --no-create-info --skip-triggers \
      --where="$where" "$SRC_DB" "$t" || return 1
  done | "$ZIP" -c > "$file" || { err "reading the changes failed"; return 1; }

  # Parents first, the reverse of the order they were read in.
  for ((i = ${#TABLES[@]} - 1; i >= 0; i--)); do
    t=${TABLES[$i]}
    [ -z "$only" ] || [ "$t" = "$only" ] || continue
    if [ -z "${IDS[$i]}" ]; then
      merge+="INSERT IGNORE INTO \`$NEW_DB\`.\`$t\` SELECT * FROM \`$SCRATCH\`.\`$t\`;"$'\n'
      continue
    fi
    full=0; [[ "$t" != account* && "$t" != payments && -n "${STAMPS[$i]}" ]] || full=1
    if [ -n "${STAMPS[$i]}" ]; then
      # Without foreign key checks REPLACE does not cascade to the row's children.
      merge+=$'SET FOREIGN_KEY_CHECKS=0;\n'
      merge+="REPLACE INTO \`$NEW_DB\`.\`$t\` SELECT m.* FROM \`$SCRATCH\`.\`$t\` m JOIN \`$NEW_DB\`.\`$t\` t ON t.id = m.id WHERE t.${STAMPS[$i]} <= m.${STAMPS[$i]};"$'\n'
    fi
    if [ "$mode" = pre ]; then
      if [ "$full" = 1 ]; then
        merge+="DELETE t FROM \`$NEW_DB\`.\`$t\` t LEFT JOIN \`$SCRATCH\`.\`$t\` m ON m.id = t.id WHERE m.id IS NULL;"$'\n'
      fi
      # A file or client the source deleted and inserted again since: its old row goes,
      # and with it, by the foreign key, the sources that name the old id.
      case "$t" in
        files)   same="t.hash = m.hash AND t.size = m.size" ;;
        clients) same="t.hash = m.hash" ;;
        *)       same="" ;;
      esac
      if [ -n "$same" ]; then
        merge+=$'SET FOREIGN_KEY_CHECKS=1;\n'
        merge+="DELETE t FROM \`$NEW_DB\`.\`$t\` t JOIN \`$SCRATCH\`.\`$t\` m ON $same WHERE t.id <> m.id;"$'\n'
      fi
      merge+=$'SET FOREIGN_KEY_CHECKS=0;\n'
      merge+="REPLACE INTO \`$NEW_DB\`.\`$t\` SELECT m.* FROM \`$SCRATCH\`.\`$t\` m LEFT JOIN \`$NEW_DB\`.\`$t\` t ON t.id = m.id WHERE t.id IS NULL;"$'\n'
    else
      merge+=$'SET FOREIGN_KEY_CHECKS=1;\n'
      merge+="INSERT IGNORE INTO \`$NEW_DB\`.\`$t\` SELECT m.* FROM \`$SCRATCH\`.\`$t\` m LEFT JOIN \`$NEW_DB\`.\`$t\` t ON t.id = m.id WHERE t.id IS NULL;"$'\n'
    fi
  done

  if [ "$mode" = post ] && [ -z "$only" ]; then
    # The counters of the files whose sources were merged, as enode's refreshFileCounters
    # counts them: complete = 2 is a row kept for a file without sources.
    merge+="UPDATE \`$NEW_DB\`.files f JOIN (
  SELECT s.id_file, SUM(s.complete <> 2) AS n, SUM(s.complete = 1) AS c FROM \`$NEW_DB\`.sources s
  JOIN (SELECT DISTINCT id_file FROM \`$SCRATCH\`.sources) m ON m.id_file = s.id_file GROUP BY s.id_file
) x ON x.id_file = f.id SET f.sources = x.n, f.completed = x.c;"$'\n'
  fi

  ship "$file" || return 1
  {
    echo "DROP DATABASE IF EXISTS \`$SCRATCH\`; CREATE DATABASE \`$SCRATCH\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
    for t in "${TABLES[@]}"; do echo "CREATE TABLE \`$SCRATCH\`.\`$t\` LIKE \`$NEW_DB\`.\`$t\`;"; done
    # Not searched, and slow to fill.
    echo "ALTER TABLE \`$SCRATCH\`.sources DROP INDEX IF EXISTS name_ft;"
  } | dst_sql || return 1
  remote "$REMOTE_DIR" "$(basename "$file")" "$ZIP" "$DST_CLI" "$SCRATCH" <<'REMOTE' || return 1
set -euo pipefail
"$3" -dc "$1/$2" </dev/null | "$4" --defaults-extra-file="$1/admin.cnf" --binary-mode --max-allowed-packet=1G --default-character-set=utf8mb4 "$5"
rm -f "$1/$2"
REMOTE
  rows=$(for t in "${TABLES[@]}"; do echo "SELECT COUNT(*) FROM \`$t\`;"; done | dst_sql "$SCRATCH" | awk '{s += $1} END {print s + 0}')
  { echo "SET SESSION sql_mode='NO_AUTO_VALUE_ON_ZERO';"; echo "$merge"; } | dst_sql "$NEW_DB" || return 1
  dst_sql <<<"DROP DATABASE \`$SCRATCH\`" || return 1
  rm -f "$file"
  [ -z "$only" ] || return 0
  log "Copied $rows row(s) changed since $SINCE UTC"
  SINCE=$next
}

# before_switch keeps ids apart. Until the handover the old process goes on inserting
# rows at the source, and its sessions keep the ids of their client rows; the new one
# must not give the same ids to other rows.
before_switch() {
  local i t src dst
  for i in "${!TABLES[@]}"; do
    [ -n "${IDS[$i]}" ] || continue
    t=${TABLES[$i]}
    [ -n "$(src_sql "SELECT 1 FROM information_schema.columns WHERE table_schema = '$SRC_DB' AND table_name = '$t' AND extra LIKE '%auto_increment%'")" ] || continue
    src=$(src_sql "SELECT COALESCE(MAX(id), 0) FROM \`$SRC_DB\`.\`$t\`")
    dst=$(dst_sql "$NEW_DB" <<<"SELECT COALESCE(MAX(id), 0) FROM \`$t\`")
    [ "$src" -ge "$dst" ] || src=$dst
    dst_sql "$NEW_DB" <<<"ALTER TABLE \`$t\` AUTO_INCREMENT = $((src + 1000000))"
  done
}

# handover_wait keeps copying new client rows until the old process is gone. A source
# refers to its client, so the new enode cannot store the offers of a session whose row is
# still missing; this leaves only logins of the handover's last second.
handover_wait() {
  sync_changes post clients >/dev/null 2>&1 || true
  sleep 0.2
}

patch_config() {
  yaml_set "$1" storage.mysql.host "$NEW_HOST"
  yaml_set "$1" storage.mysql.port "$NEW_PORT" raw
  yaml_set "$1" storage.mysql.database "$NEW_DB"
  yaml_set "$1" storage.mysql.user "$NEW_USER"
  yaml_set "$1" storage.mysql.pass "$NEW_PASS"
  yaml_set "$1" storage.mysql.dialect mariadb
}

print_summary() {
  local t src dst note
  echo
  echo "=== Migration summary ==="
  echo "  from      $SRC_DB on $(yaml_get storage.mysql.host):$(yaml_get storage.mysql.port)"
  echo "  to        $NEW_DB on $NEW_HOST:$NEW_PORT ($DST_VERSION)"
  echo "  dump      $DUMP_DIR/$SRC_DB-$STAMP.sql.$EXT"
  echo
  printf '  %-20s %14s %14s\n' table source target
  for t in "${TABLES[@]}"; do
    src=$(src_sql "SELECT COUNT(*) FROM \`$SRC_DB\`.\`$t\`")
    dst=$(dst_sql "$NEW_DB" <<<"SELECT COUNT(*) FROM \`$t\`")
    note=""; [ "$src" = "$dst" ] || note="  $((dst - src))"
    printf '  %-20s %14s %14s%s\n' "$t" "$src" "$dst" "$note"
  done
  echo
  echo "  enode keeps writing to the source, so small differences are normal; they are"
  echo "  copied at the restart. Rows its cleanup deleted meanwhile are deleted again by"
  echo "  the next cleanup."
  echo
  echo "  Config changes at the restart ($CONFIG):"
  show_config_change
}

main "$@"; exit
