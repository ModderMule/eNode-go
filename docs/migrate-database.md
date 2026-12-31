# Moving the database to another server

`scripts/migrate/migrate-mysql.sh` and `scripts/migrate/migrate-mongodb.sh` move enode's
database to another server while enode keeps serving. enode is then restarted on the new
database by connection handover ([server-handoff.md](server-handoff.md)), so no client is
disconnected. The old database is only read.

Run them on the enode host, at a terminal, as enode's user or root. Release bundles do not
contain them: copy the whole `scripts/migrate` directory, since both need `common.sh`.

```bash
# MySQL or MariaDB -> MariaDB
./migrate-mysql.sh --target root@db2.example.net --enode-dir /opt/enode --grant-from 203.0.113.7

# MongoDB -> MongoDB
./migrate-mongodb.sh --target root@db2.example.net --enode-dir /opt/enode
```

`--help` lists every option.

## Needed

| | enode host | target |
|---|---|---|
| both | `ssh`, `rsync` | SSH login, `bash`, `rsync` |
| mysql | `mysqldump` or `mariadb-dump`, `mysql` or `mariadb` | MariaDB and its client |
| mongodb | `mongodump`, `mongosh` | MongoDB, `mongorestore`, `mongosh` |
| Manticore in use | `mysql` or `mariadb` | |

- enode must reach the new database directly (bind address, firewall).
- **mysql:** enode's user must exist on the target, or `--grant-from HOST` creates it with
  the current name and password. An existing user keeps its password; give another one in
  `$NEW_DB_PASS`. Imports run as the SSH user over the Unix socket, or as `--admin-user`
  with `$ADMIN_PASS`.
- **mongodb:** a user in the connection string must exist on the target. `$NEW_DB_URI` gives
  a new connection string (required for replica sets and `mongodb+srv`), `$ADMIN_URI` the
  one used on the target itself.

## What happens

1. Checks: both servers, enode's login to the new one, an empty target database
   (`--overwrite` to replace one), Manticore.
2. Dump, `rsync`, import into `--db-name` (default: the current name). The dump stays in
   `data/migrate`.
3. Copy of the rows changed since the dump began, found by `time_login`, `time_offer` and
   `updated_at`.
4. Summary with the row counts of both sides and the config changes, then the prompt.
   Nothing about enode has changed yet. `sync` copies the latest changes and shows the
   summary again, `abort` leaves everything as it is, `yes` goes on.
5. Copy of the latest changes. The config gets the new connection data; the old file is
   kept as `<config>.pre-migrate-<time>`.
6. SIGUSR2 and the wait for the successor, as in `update.sh`. If the handover fails, the
   config is put back and enode goes on with the old database.
7. Copy of what the old process wrote during the handover. A row the new enode has changed
   since is left alone.

If no enode is running, step 6 is left to the operator.

- **Ids (mysql).** Sessions keep the `clients.id` they had, so rows keep their ids, and the
  target's `AUTO_INCREMENT` is raised by a million before the switch.
- **Dialect (mysql).** MariaDB has no ngram parser. `storage.mysql.dialect` becomes
  `mariadb`, and an ngram `name_ft` index is created as a word index.
- **Logins during the handover (mysql).** A client that logged in during its last second
  may have its first offers refused, because its row is not on the target yet. Its files
  come back when it reconnects.

## Manticore

The index is not migrated; enode rebuilds it from the new database. A restart alone would
not do that: the next pass is due only `reconcileIntervalMinutes` after the last one, and a
handover drops `-reindex-manticore`. The scripts therefore set back the time of the last
pass in `<table>_state`, so that the pass runs 90 seconds after the restart
(`--refill-delay`), once step 7 is done. They then wait until it has started. Searches use
the current index until the pass has replaced it.

- **An empty Manticore**, for example with `--manticore-dsn`, is filled at once. Searches
  return nothing until then, unless `fallbackToEngine` is on.
- **`reconcileIntervalMinutes: 0`** behaves the same way, as only an index without a
  finished pass is filled at startup.

## Going back

Restore `<config>.pre-migrate-<time>` and restart enode. What was written since the switch
exists only in the new database.
