# Storage guard

The storage guard keeps a database that stops answering from taking the server down
with it. One guard sits in front of each of the `mysql` and `mongodb` engines, the
ed3k index and accounts on them included, and another in front of the Manticore index. Each guard does three things:

1. It gives **every operation a deadline** (`opTimeoutMs`), and that deadline includes
   the wait for a pooled connection.
2. It **caps the operations in flight** (`maxPending`). Past the cap, an operation fails
   at once with `storage: too many database operations pending` instead of joining a
   queue.
3. It runs a **circuit breaker**. After `failureThreshold` operations in a row time out or
   lose their connection, the circuit opens. While it is open, every operation fails at
   once with `storage: database unavailable`. After `openSeconds`, one operation goes
   through as a probe. If the probe succeeds the circuit closes; if it fails the circuit
   opens again.

While the circuit is open, the **login gate** refuses ed2k logins before the dial-back
and before any storage round-trip. The client receives:

```
ERROR : The server's database is temporarily unavailable. Please try again in a few minutes.
```

## Why

On 2026-12-06 the database host of emule-qt.org stopped answering through its SSH
tunnel at 10:11 UTC. The MySQL engine had no deadlines: `database/sql` waited forever,
first for one of its 8 connections and then for the reply. Every session, UDP worker and
search that touched storage blocked. Clients kept reconnecting, and every new login
parked another goroutine with its buffers. The rate of accepted logins fell from about
2,000 per 10 minutes to about 30. The kernel OOM-killed enode at 12:28 with 1.87 GB RSS,
two hours after the database went silent. The 2026-11-22 kill looks the same.

With the guard, the first few operations against a silent database run out their
deadline (10 s by default), and then the circuit opens. From that point a storage call
costs nanoseconds. Logins are told to come back later. Existing sessions stay
connected; their searches and source requests come back empty. Nothing piles up.

## What counts as an outage

The circuit counts only an operation that **ran out of its deadline** or **lost its
connection** (`invalid connection`, `bad connection`, a network error). When the server
answers, even with an error, the operation counts as a success, because the database
is there. Examples are a deadlock, a duplicate key, `no rows`, or a syntax error.

The MongoDB engine passes no errors to the guard, so its outcomes come from the
deadline alone. That is enough here: while no server is reachable, the driver's server
selection waits until the operation's deadline runs out.

A rejection by the guard (open circuit or `maxPending`) is not itself a failure.

## Where it applies

| Engine | Bounded by `opTimeoutMs` | Refused while open | Notes |
|---|---|---|---|
| `mysql` | every statement of `engine_mysql.go` | yes | DSN also sets `timeout=5s` for opening a connection |
| `mysql`, ed3k index and accounts | every statement of `ed3k_mysql.go` and `accounts_mysql.go`; an ed3k transaction as a whole | yes | the earlier of the caller's deadline and `opTimeoutMs`; a deadlock retry is a new operation |
| `mongodb` | every operation (`opContext`); also replaces the former fixed 10 s | yes | a refused operation gets an already-cancelled context |
| `mongodb`, ed3k index and accounts | every call (`callContext`): its few round-trips together | yes | the earlier of the caller's deadline and `opTimeoutMs`; the release of an ed3k target lease uses `opContext` |
| `mongodb`, ed3k expiry and mirror rebuild | caller's deadline only (`maintenanceContext`) | yes | the pass grows with the data; the sweep gives it 5 minutes |
| Manticore | searches keep `storage.manticore.timeoutMs` (+1 s) | searches, ed3k keyword searches included | the writer and the reconcile pass keep their own 30 s deadlines; a refused search falls back to the database (file search when `fallbackToEngine` is on, ed3k always) |
| `memory` | — | — | no guard; always available |

The ed3k index and accounts share the guard of the engine they live on: their
timeouts count towards the same circuit, and an open circuit refuses them too. A
caller whose context is already done gets its own error back; nothing runs and
nothing is counted. A caller deadline that runs out while the database is silent
counts as a timeout, like the guard's own.

Not covered: engine startup (`Init`, `InitEd3k`, `InitAccounts`). It has its own
connect and reset deadlines, and an `ALTER TABLE` may rightly take longer than
`opTimeoutMs`.

On MongoDB a store of an ed3k record may wait up to 10 s for the lease of its target
when an earlier holder died without releasing it. Such a wait can end at
`opTimeoutMs` and count as one timeout; it takes five in a row, with no successful
operation between them, to open the circuit.

## Config

```yaml
storage:
  guard:
    opTimeoutMs: 10000       # deadline of one statement (mysql) or call (mongodb), its wait for a pooled connection included
    maxPending: 256          # operations running or waiting at once; one more fails at once
    failureThreshold: 5      # timeouts / lost connections in a row that open the circuit
    openSeconds: 15          # an open circuit refuses all work this long, then lets one probe through
```

Zero or missing values take the defaults shown. The section is read at startup.

- `opTimeoutMs` must exceed your slowest healthy statement. The cleanup sweep's batched
  DELETEs and the counter refresh are the longest. Setting it below InnoDB's
  `innodb_lock_wait_timeout` (50 s by default) only means a long lock wait gives up
  sooner.
- Each pool connection carries one operation at a time, and each operation lasts at most
  `opTimeoutMs`. So `maxPending` bounds the backlog to roughly
  `maxPending / connections × opTimeoutMs` of waiting work.
- Once `openSeconds` have passed, `StoreAvailable` reports true until a probe is out.
  The next login can then be the probe; there's no need to wait for background work.

## Watching it

- Logs: `mysql: 5 operations in a row failed (last: context deadline exceeded); refusing
  work, probing again every 15s` when the circuit opens, and `mysql: database answers
  again, accepting work (unavailable for 3m12s)` when it closes.
- Admin **Status** tab: a red banner above the cards names each backend that is enabled
  but down (`/stats.json` field `storageAlerts`): **MySQL** or **MongoDB** while its
  circuit is open (logins are refused), and **Manticore** while its circuit is open or
  it has not answered since the start, with where searches go meanwhile (the database,
  or nowhere with `fallbackToEngine: false`). Each line has the time it went down and
  the last error. It reads only in-process state, so a hung backend cannot slow the page.
- Admin **Blocks** tab: the **Database unavailable** row counts the logins refused at
  the gate.
- Admin **Runtime** tab, storage section: **Database circuit** (mysql or mongodb) and
  **Manticore search circuit**. Each row shows the state, the pending operations, how
  many times the circuit opened, how many operations it refused or saw time out, and the
  last failure.
- A close reason of `storage-unavailable` in `tcp session closed` lines.

## Code

- `storage/dbguard.go`: `GuardConfig`, `GuardStatus`, `StoreAvailable`, and the
  breaker (`dbGuard.acquire` and `dbGuard.context`).
- `storage/dbguard.go`: `acquireFrom` and `contextFrom` derive from the caller's
  context; `noDeadline` leaves the bound to it.
- `storage/engine_mysql.go`: `exec`, `query`, `queryRow`, their `…Context` forms
  for callers with a context, `txContext`, and the `guardedRows` and `guardedRow`
  types. The rows of a query hold its slot and deadline until they are closed.
- `storage/ed3k_mysql.go`: `ed3kTx` runs each attempt through `txContext` and hands
  its transaction function the guarded context.
- `storage/engine_mongodb.go`: `opContext`, `callContext`, `maintenanceContext`.
- `storage/manticore.go`: `search`; `storage/ed3k_manticore.go`: `ed3kSearch`.
- `ed2k/server_runtime.go`: the gate in `handleLoginRequest`.
- Tests: `storage/dbguard_test.go` (including the MySQL engine, and the ed3k index and
  accounts on MySQL and MongoDB, against a listener that accepts connections and
  never answers) and `ed2k/storage_unavailable_test.go`.
