#!/usr/bin/env bash
#
# migrate-mongodb.sh
# Moves enode's MongoDB database to another server while enode keeps serving, and
# restarts enode there without dropping a client. The MongoDB counterpart of
# migrate-mysql.sh, with the same steps.
#
# Run it on the enode host:
#   ./migrate-mongodb.sh --target root@db2.example.net --enode-dir /opt/enode
#
# Steps:
#   1. mongodump of the database named in the enode config (storage.mongodb)
#   2. rsync of the dump to the target
#   3. mongorestore there into the database given with --db-name
#   4. copy of what changed since the dump started, then a summary
#   5. prompt; enode is not touched before "yes"
#   6. copy of the latest changes, new connection data in the enode config, restart by
#      connection handover (SIGUSR2, as update.sh does), rebuild of the Manticore index
#
# Needs mongodump and mongosh here, mongorestore and mongosh on the target.
#
# Options:
#   --target [USER@]HOST  SSH login on the new database server (required)
#   --ssh-port N, --ssh-key FILE
#   --enode-dir DIR       enode's install directory. Default: the current directory
#   --config FILE         enode's config, relative to --enode-dir.
#                         Default: enode.config.yaml
#   --db-name NAME        database to restore into. Default: the current name
#   --db-host HOST        address enode reaches the new server at. Default: the host
#                         of --target
#   --db-port N           its port. Default: 27017
#   --overwrite           drop the collections of a target database that has some
#   --dump-dir DIR        where the dump is kept here. Default: ENODE_DIR/data/migrate
#   --remote-dir DIR      where it is unpacked from on the target. Default: /var/tmp
#   --no-restart          stop after the summary
#   --manticore-dsn DSN   also switch storage.manticore.dsn, to an empty Manticore
#   --skip-manticore      do not schedule the rebuild of the Manticore index
#   --refill-delay N      seconds from the restart to that rebuild. Default: 90
#   -h, --help
#
# Environment:
#   NEW_DB_URI    enode's connection string for the new server. Default: the current
#                 storage.mongodb.uri with its host replaced, or --db-host and --db-port.
#                 Required for mongodb+srv and replica sets. The user in it must exist
#                 on the target.
#   ADMIN_URI     connection string used on the target itself.
#                 Default: mongodb://127.0.0.1:27017/
#   ENODE_PIDFILE, ENODE_HANDOFF_WAIT   see update.sh
#
# See docs/migrate-database.md.

set -euo pipefail
umask 077
TAG=migrate-mongodb
# shellcheck source=scripts/migrate/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

main() {
  while [ $# -gt 0 ]; do
    case "$1" in
      -h|--help) sed -n '3,/^# See docs/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
      *) common_option "$@" || die "unknown option: $1 (try --help)"; shift "$SHIFT" ;;
    esac
  done
  common_setup mongodb
  cat "$CONFIG" > "$WORK/config.seen"
  preflight
  manticore_setup
  prepare_config

  dump_and_restore
  log "Copying what changed since the dump started"
  sync_changes pre || die "copying the changes failed; enode was not touched"
  print_summary
  if [ "$NO_RESTART" = 1 ]; then log "--no-restart: enode was not touched"; return; fi
  operator_prompt || { log "Aborted. enode was not touched; the copy stays in $NEW_DB on $SSH_TARGET."; return; }
  switch_over
}

# --- clients ------------------------------------------------------------------

# js_quote prints $1 as a JavaScript string literal.
js_quote() { printf '"%s"' "$(printf '%s' "$1" | sed 's/[\\"]/\\&/g')"; }

# src_js and dst_js run the JavaScript on stdin on the source and, as admin, on the
# target. "conn" is the connection. The connection string goes through a file, not the
# command line, where every user of the host could read it.
src_js() { local_js "$SRC_URI"; }

local_js() {
  local f="$WORK/run.js"
  { echo "const conn = connect($(js_quote "$1")).getMongo();"; cat; } > "$f"
  mongosh --quiet --norc --nodb --file "$f" </dev/null
}

dst_js() {
  { echo "const conn = connect($(js_quote "$ADMIN_URI")).getMongo();"; cat; } > "$WORK/remote.js"
  ship "$WORK/remote.js" || return 1
  remote "$REMOTE_DIR" <<'REMOTE'
mongosh --quiet --norc --nodb --file "$1/remote.js" </dev/null
REMOTE
}

# dump_tool runs mongodump on the source with $@.
dump_tool() {
  local err="$WORK/dump.log"
  "${NICE[@]}" mongodump --config "$WORK/dump.yaml" --db "$SRC_DB" "$@" 2>"$err" || { tail -n 5 "$err" >&2; return 1; }
}

# restore_tool runs mongorestore on the target from archive $1 into database $2 with the
# remaining arguments.
restore_tool() {
  local archive=$1 db=$2
  shift 2
  remote "$REMOTE_DIR" "$archive" "$SRC_DB" "$db" "$@" <<'REMOTE'
set -euo pipefail
dir=$1 archive=$2 from=$3 to=$4; shift 4
if ! mongorestore --config "$dir/restore.yaml" --archive="$dir/$archive" --gzip \
    --nsInclude "$from.*" --nsFrom "$from.*" --nsTo "$to.*" "$@" </dev/null >"$dir/restore.log" 2>&1; then
  tail -n 20 "$dir/restore.log" >&2; exit 1
fi
if grep -E '[1-9][0-9]* document\(s\) failed' "$dir/restore.log" >&2; then exit 1; fi
rm -f "$dir/$archive"
REMOTE
}

# plain_uri prints connection string $1 without a database path, which the tools refuse
# next to --db. The path is also where a user without authSource logs in, so it moves
# there.
plain_uri() {
  local uri=$1 scheme rest query="" path=""
  scheme=${uri%%://*}; rest=${uri#*://}
  [[ "$rest" != *\?* ]] || { query=${rest#*\?}; rest=${rest%%\?*}; }
  [[ "$rest" != */* ]] || { path=${rest#*/}; rest=${rest%%/*}; }
  if [ -n "$path" ] && [[ "$rest" == *@* ]] && [[ "$query" != *authSource=* ]]; then
    query="authSource=$path${query:+&$query}"
  fi
  printf '%s://%s/%s\n' "$scheme" "$rest" "${query:+?$query}"
}

# --- steps --------------------------------------------------------------------

preflight() {
  local uri rest creds="" count version
  need mongodump; need mongosh
  SRC_DB=$(yaml_get storage.mongodb.database)
  valid_db_name "$SRC_DB"
  NEW_DB=${NEW_DB:-$SRC_DB} NEW_PORT=${NEW_PORT:-27017}
  SCRATCH="${NEW_DB}_migrate_tmp"
  uri=$(yaml_get storage.mongodb.uri)
  URI_IN_CONFIG=$uri
  [ -n "$uri" ] || uri="mongodb://$(yaml_get storage.mongodb.host):$(yaml_get storage.mongodb.port)"
  if [ -z "${NEW_DB_URI:-}" ]; then
    if [[ "$uri" == mongodb+srv://* || "$uri" == *replicaSet=* || "${uri#*://}" == *,* ]]; then
      die "storage.mongodb.uri names a replica set or an SRV record; give the new connection string in \$NEW_DB_URI"
    fi
    rest=${uri#*://}
    [[ "$rest" != *@* ]] || { creds="${rest%@*}@"; rest=${rest##*@}; }
    # What follows the host: a path, a query or nothing.
    [[ "$rest" =~ ^[^/?]*(.*)$ ]]
    NEW_DB_URI="mongodb://$creds$NEW_HOST:$NEW_PORT${BASH_REMATCH[1]}"
  fi
  SRC_URI=$(plain_uri "$uri")
  NEW_URI=$(plain_uri "$NEW_DB_URI")
  ADMIN_URI=$(plain_uri "${ADMIN_URI:-mongodb://127.0.0.1:27017/}")
  if [ "$SRC_URI" = "$NEW_URI" ] && [ "$SRC_DB" = "$NEW_DB" ]; then die "source and target are the same database"; fi
  printf 'uri: %s\n' "$(js_quote "$SRC_URI")" > "$WORK/dump.yaml"
  printf 'uri: %s\n' "$(js_quote "$ADMIN_URI")" > "$WORK/restore.yaml"
  NICE=(nice -n 19)
  if command -v ionice >/dev/null; then NICE+=(ionice -c2 -n7); fi

  version=$(src_js <<<'print(conn.getDB("admin").version())') || die "cannot connect to the current database"
  log "Source: $SRC_DB ($version)"
  remote <<'REMOTE' || die "the target needs mongorestore and mongosh"
command -v mongorestore >/dev/null && command -v mongosh >/dev/null
REMOTE
  ship "$WORK/restore.yaml"
  DST_VERSION=$(dst_js <<<'print(conn.getDB("admin").version())') || die "cannot connect to MongoDB on the target (\$ADMIN_URI)"
  log "Target: $NEW_DB on $NEW_HOST ($DST_VERSION)"
  # From here, as enode will: the address, the firewall and the user in one check.
  [ "$(local_js "$NEW_URI" <<<"conn.getDB($(js_quote "$NEW_DB")).clients.findOne(); print('ok')" | tail -n 1)" = ok ] ||
    die "enode's connection string for the new server does not work from here: create its user on the target, and check bindIp and the firewall"

  # One and the same server behind two names: a mark set on one shows on the other.
  if [ "$NEW_DB" = "$SRC_DB" ]; then
    local mark="m$STAMP$$"
    dst_js <<<"conn.getDB($(js_quote "$SCRATCH")).mark.insertOne({_id: '$mark'})" >/dev/null
    count=$(src_js <<<"let n = 0; try { n = conn.getDB($(js_quote "$SCRATCH")).mark.countDocuments({_id: '$mark'}) } catch (e) {} print(n)" | tail -n 1)
    dst_js <<<"conn.getDB($(js_quote "$SCRATCH")).dropDatabase()" >/dev/null
    [ "$count" = 0 ] || die "the target is the server enode already uses; give another --db-name to copy within it"
  fi
  count=$(dst_js <<<"print(conn.getDB($(js_quote "$NEW_DB")).getCollectionNames().length)" | tail -n 1)
  if [ "$count" != 0 ] && [ "$OVERWRITE" != 1 ]; then
    die "database $NEW_DB on the target already has $count collection(s); --overwrite replaces them"
  fi

  COLLECTIONS=()
  local c
  while read -r c; do
    [[ "$c" =~ ^[A-Za-z0-9_]+$ ]] || die "unexpected collection name '$c' in $SRC_DB"
    COLLECTIONS+=("$c")
  done < <(src_js <<<"conn.getDB($(js_quote "$SRC_DB")).getCollectionInfos({type: 'collection'}).map(c => c.name).filter(n => !n.startsWith('system.')).sort().forEach(n => print(n))")
  [[ " ${COLLECTIONS[*]:-} " == *" clients "* ]] || die "$SRC_DB has no clients collection; is it enode's database?"
}

dump_and_restore() {
  local file="$DUMP_DIR/$SRC_DB-$STAMP.archive.gz" start drop=()
  # Taken before the dump: the copy of changes starts here. A dump of a live database is
  # not one point in time; that copy is what makes it consistent.
  SINCE=$(source_now)
  start=$(date +%s)
  log "Dumping $SRC_DB to $file"
  dump_tool --archive="$file.partial" --gzip || die "the dump failed"
  mv "$file.partial" "$file"
  log "Dump done: $(du -h "$file" | cut -f1) in $(($(date +%s) - start))s"

  check_remote_space "$file"
  start=$(date +%s)
  log "Copying it to $SSH_TARGET:$REMOTE_DIR"
  ship "$file"
  log "Copied in $(($(date +%s) - start))s"

  start=$(date +%s)
  log "Restoring into $NEW_DB on the target"
  [ "$OVERWRITE" = 0 ] || drop=(--drop)
  restore_tool "$(basename "$file")" "$NEW_DB" --numInsertionWorkersPerCollection=4 ${drop[@]+"${drop[@]}"} ||
    die "the restore failed; enode was not touched"
  log "Restored in $(($(date +%s) - start))s"
}

# enode stamps documents with its own clock, and this runs on its host.
source_now() { echo $(( ($(date +%s) - SYNC_OVERLAP) * 1000 )); }

# stamp_of prints the field of collection $1 that every write sets to the current time.
stamp_of() {
  case "$1" in
    clients) echo time_login ;;
    files|sources) echo time_offer ;;
    ed3k_keywords) echo stored_at ;;
    accounts|account_steps|payments|account_sessions) echo updated_at ;;
  esac
}

# sync_changes copies the documents changed since SINCE. They are restored into a
# scratch database on the target and merged from there, a document only where it is the
# newer one.
#
# pre   enode still runs on the source, so the source is right: its document replaces
#       one that holds the same unique key under another _id.
# post  enode runs on the target, which is right: only documents it does not have, or
#       has in an older state, are taken over.
sync_changes() {
  local mode=$1 next c stamp query full file specs="" total
  next=$(source_now)
  dst_js <<<"conn.getDB($(js_quote "$SCRATCH")).dropDatabase()" >/dev/null || return 1
  for c in "${COLLECTIONS[@]}"; do
    stamp=$(stamp_of "$c")
    # The account collections are small, and a deleted session must not come back: they
    # are copied whole, and documents the source no longer has are deleted.
    full=false; case "$c" in account*|payments) full=true ;; esac
    query='{}'
    if [ -n "$stamp" ] && { [ $full = false ] || [ "$mode" = post ]; }; then
      case "$c" in
        ed3k_keywords) query="{\"$stamp\": {\"\$gte\": {\"\$numberLong\": \"$SINCE\"}}}" ;;
        # A new ed2k ID of a connected client is written without a new time_login.
        clients) query="{\"\$or\": [{\"online\": true}, {\"$stamp\": {\"\$gte\": {\"\$date\": {\"\$numberLong\": \"$SINCE\"}}}}]}" ;;
        *) query="{\"$stamp\": {\"\$gte\": {\"\$date\": {\"\$numberLong\": \"$SINCE\"}}}}" ;;
      esac
    fi
    printf '%s\n' "$query" > "$WORK/query.json"
    file="$DUMP_DIR/$SRC_DB-$STAMP.$c.changes.gz"
    dump_tool --collection "$c" --queryFile "$WORK/query.json" --archive="$file" --gzip || return 1
    ship "$file" || return 1
    restore_tool "$(basename "$file")" "$SCRATCH" --noIndexRestore || return 1
    rm -f "$file"
    specs+="{name: '$c', stamp: '$stamp', full: $full},"
  done

  # Not in $( ): bash 3.2, which macOS has, misreads quotes in a heredoc there.
  dst_js > "$WORK/merge.out" <<JS || return 1
const from = conn.getDB($(js_quote "$SCRATCH")), to = conn.getDB($(js_quote "$NEW_DB"));
const pre = "$mode" === "pre";
let total = 0;
for (const spec of [$specs]) {
  const src = from.getCollection(spec.name), dst = to.getCollection(spec.name);
  const unique = dst.getIndexes().filter(i => i.unique).map(i => Object.keys(i.key));
  if (pre && spec.full) {
    const keep = new Set(src.find({}, {_id: 1}).toArray().map(d => EJSON.stringify(d._id)));
    const gone = dst.find({}, {_id: 1}).toArray().map(d => d._id).filter(id => !keep.has(EJSON.stringify(id)));
    if (gone.length) dst.deleteMany({_id: {\$in: gone}});
  }
  // \$literal: a file name may start with a dollar sign.
  const op = doc => {
    if (!spec.stamp) {
      return pre ? {replaceOne: {filter: {_id: doc._id}, replacement: doc, upsert: true}}
                 : {updateOne: {filter: {_id: doc._id}, update: {\$setOnInsert: doc}, upsert: true}};
    }
    return {updateOne: {filter: {_id: doc._id}, upsert: true, update: [{\$replaceWith: {\$cond: [
      {\$lte: ["\$" + spec.stamp, {\$literal: doc[spec.stamp]}]}, {\$literal: doc}, "\$\$ROOT"]}}]}};
  };
  // Returns the documents refused because another _id holds their unique key.
  const write = docs => {
    try { dst.bulkWrite(docs.map(op), {ordered: false}); return []; }
    catch (e) {
      const errors = [].concat(e.writeErrors || []);
      if (!errors.length || errors.some(w => w.code !== 11000)) throw e;
      return errors.map(w => docs[w.index]);
    }
  };
  const flush = docs => {
    if (!docs.length) return;
    total += docs.length;
    const refused = write(docs);
    if (!pre || !refused.length) return;
    // Deleted and written again at the source since the last copy.
    for (const doc of refused) {
      for (const keys of unique) {
        const filter = Object.fromEntries(keys.map(k => [k, doc[k] === undefined ? null : doc[k]]));
        dst.deleteMany({...filter, _id: {\$ne: doc._id}});
      }
    }
    write(refused);
  };
  let batch = [];
  src.find().forEach(doc => { batch.push(doc); if (batch.length === 1000) { flush(batch); batch = []; } });
  flush(batch);
}
// The counters of the files whose sources were merged, as enode's refreshFileCounters
// counts them. Before the switch the files come with the counters the source has.
if (!pre) {
  const kept = Binary.createFromBase64("ZU5vZGU6a2VwdC1maWxlcw==", 0);
  let hashes = [];
  const recount = () => {
    if (!hashes.length) return;
    const ops = to.sources.aggregate([
      {\$match: {file_hash: {\$in: hashes}}},
      {\$group: {_id: {h: "\$file_hash", s: "\$file_size"},
        n: {\$sum: {\$cond: [{\$eq: ["\$client_hash", kept]}, 0, 1]}}, c: {\$sum: {\$cond: ["\$complete", 1, 0]}}}}
    ]).toArray().map(g => ({updateOne: {filter: {hash: g._id.h, size: g._id.s}, update: {\$set: {sources: g.n, completed: g.c}}}}));
    if (ops.length) to.files.bulkWrite(ops, {ordered: false});
    hashes = [];
  };
  from.sources.aggregate([{\$group: {_id: "\$file_hash"}}]).forEach(d => { hashes.push(d._id); if (hashes.length === 1000) recount(); });
  recount();
}
from.dropDatabase();
print("copied " + total);
JS
  total=$(sed -n 's/^copied //p' "$WORK/merge.out")
  [ -n "$total" ] || { err "the merge on the target did not finish"; return 1; }
  log "Copied $total document(s) changed since $(utc_time $((SINCE / 1000))) UTC"
  SINCE=$next
}

# before_switch keeps ids apart: until the handover the old process may go on handing
# out account ids from the blocks it reserved at the source.
before_switch() {
  [[ " ${COLLECTIONS[*]} " == *" account_counters "* ]] || return 0
  dst_js <<<"conn.getDB($(js_quote "$NEW_DB")).account_counters.updateMany({}, {\$inc: {seq: Long.fromNumber(100000)}})" >/dev/null ||
    die "could not raise the account counters; enode was not touched"
}

patch_config() {
  # enode uses host and port only without a uri.
  if [ -n "$URI_IN_CONFIG" ] || [ "$NEW_DB_URI" != "mongodb://$NEW_HOST:$NEW_PORT" ]; then
    yaml_set "$1" storage.mongodb.uri "$NEW_DB_URI"
  fi
  yaml_set "$1" storage.mongodb.host "$NEW_HOST"
  yaml_set "$1" storage.mongodb.port "$NEW_PORT" raw
  yaml_set "$1" storage.mongodb.database "$NEW_DB"
}

count_js() {
  echo "for (const c of ['$(printf '%s' "$2" | sed "s/ /','/g")']) print('count ' + c + ' ' + conn.getDB($(js_quote "$1")).getCollection(c).countDocuments({}))"
}

print_summary() {
  local c src dst s d note
  src=$(count_js "$SRC_DB" "${COLLECTIONS[*]}" | src_js)
  dst=$(count_js "$NEW_DB" "${COLLECTIONS[*]}" | dst_js)
  echo
  echo "=== Migration summary ==="
  echo "  from      $SRC_DB"
  echo "  to        $NEW_DB on $NEW_HOST ($DST_VERSION)"
  echo "  dump      $DUMP_DIR/$SRC_DB-$STAMP.archive.gz"
  echo
  printf '  %-20s %14s %14s\n' collection source target
  for c in "${COLLECTIONS[@]}"; do
    s=$(awk -v c="$c" '$1 == "count" && $2 == c { print $3 }' <<<"$src")
    d=$(awk -v c="$c" '$1 == "count" && $2 == c { print $3 }' <<<"$dst")
    note=""; [ "$s" = "$d" ] || note="  $((d - s))"
    printf '  %-20s %14s %14s%s\n' "$c" "$s" "$d" "$note"
  done
  echo
  echo "  enode keeps writing to the source, so small differences are normal; they are"
  echo "  copied at the restart. Documents its cleanup deleted meanwhile are deleted again"
  echo "  by the next cleanup."
  echo
  echo "  Config changes at the restart ($CONFIG):"
  show_config_change
}

main "$@"; exit
