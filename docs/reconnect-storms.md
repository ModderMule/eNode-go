# Reconnect storms

When a server with many users goes away and comes back, its clients reconnect within
seconds of each other. On an update the [handover](server-handoff.md) avoids this:
sessions move to the new process and nobody reconnects. A storm still happens after a
crash, an OOM kill, a reboot or a network outage, on Windows (no handover), and with
`handoff.memory: off`.

Every reconnecting client costs a login (a dial-back for the HighID test, a storage
`Connect`) and then a file offer (storage writes). This page lists what bounds that
work, so the burst slows down instead of breaking things. The design follows what
ed2k-server (Rust) measured: a restart with 9,000 clients put more than 0.45 pending
logins per client in flight at once.

## What bounds a storm

| Resource | Bound | Past it | Config |
|---|---|---|---|
| Accept loop | backs off 5 ms, doubling to 1 s, on `EMFILE` and other accept errors | the kernel queues the connection | — |
| Connections per address | `tcp.maxConnectionsPerIP` | refused, **Connections per address** on the Blocks tab | `tcp.maxConnectionsPerIP` |
| Unfinished logins | each is closed `tcp.loginTimeout` after accept | closed | `tcp.loginTimeout` |
| Login dial-backs | `tcp.maxDialBacks` in flight | LowID at once, untested; **Dial-back shed** | `tcp.maxDialBacks` |
| Database slots (mysql, mongodb) | `storage.guard.maxPending` running | wait up to `slotWaitMs`, then refused; **Database busy** | `storage.guard.slotWaitMs`, `maxWaiting` |
| Silent database | circuit breaker | logins refused at the gate; **Database unavailable** | `storage.guard.*` |

The database slot wait is described in [storage-guard.md](storage-guard.md#waiting-for-a-slot).

## Dial-back cap

A login whose IPv4 can be a HighID is tested by dialing the client back
(`isFirewalled`); a dual-stack client gets an IPv6 dial-back at the same time. Each
dial-back holds a socket for up to `tcp.connectionTimeout` (2 s by default) per step.
Without a cap, a storm opens one outbound socket per login in flight, on top of the
inbound ones.

`tcp.maxDialBacks` (4096 by default) caps the dial-backs in flight across all
sessions. IPv4 and IPv6 dial-backs share it. When it is reached:

- a **login** is not dialed: it gets a LowID at once and logs in normally. The client
  keeps the LowID until it reconnects or asks for a recheck (`OP_RECHECKFIREWALL`).
  That is why the cap is high: at 2 s per dial-back it admits about 2,000 HighID tests
  a second, more as most clients answer sooner.
- a **firewall recheck** leaves the session as it is (a LowID stays a LowID; a HighID
  keeps its port).
- an **IPv6 dial-back** is not run: the address stays held and unpublished, the dial is
  given back to the session's budget, and the status loop dials a held address again on
  a later visit (`redialHeldIPv6`).

Each shed dial-back is counted on the admin **Blocks** tab (**Dial-back shed**) and
logged at debug level. `0` turns the cap off. The key is reloadable.

## Open files

Startup compares the open-file limit with what the server can need: sessions
(`tcp.maxConnections`, at most 16,384 planned for), plus `tcp.maxDialBacks` dial-back
sockets, plus 256 for listeners, UDP sockets, logs and database files. It warns when
the limit is lower, and when `net.core.somaxconn` is below 4096. Go raises the soft
limit to the hard limit by itself.

## Code

- `ed2k/server_runtime.go`: `acquireDialBack`, `isFirewalledAt`,
  `isIPv6Reachable(At)`; the busy and unavailable answers in `handShake`.
- `ed2k/ipv6update.go`: `runIPv6Probe` keeps a shed address held.
- `storage/dbguard.go`: `waitSlot`.
- `cmd/enode/socketlimits.go`: `socketLimitWarnings`.
- Tests: `ed2k/storage_unavailable_test.go` (`TestDialBackCapGivesLowID`,
  `TestLoginRefusedWhileStorageBusy`), `storage/dbguard_test.go`
  (`TestDBGuardSlotWait*`, `TestDBGuardMaxWaiting`, `TestDBGuardTripWakesWaiters`),
  `cmd/enode/socketlimits_test.go`.
