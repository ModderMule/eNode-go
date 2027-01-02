# Server statistics

The dashboard's **Stats** tab shows what the server has done since it started: traffic,
logins, searches, requests by type, LowID callbacks and the hole punch. Blocks stays the
tab for what was refused.

| Endpoint | Returns |
|---|---|
| `GET /api/stats` | every counter |
| `GET /api/stats/history?minutes=` | the last 1 to 1440 minutes (default 60), at most 120 points |

Both need loopback access or the admin credentials, like the other tabs.

## Cost

- Per packet: a few atomic adds. No lock, no allocation, no database call.
- Per closed connection: one short lock for the close reason.
- Per hole punch: one small allocation that times the two writes.
- History: one sample per minute, 24 hours, about 150 KB. Sampled only while the
  dashboard is enabled.

Everything is in memory. A restart sets it to zero, and so does a handover to a new
binary, which is a new process.

The counters are read one by one, so two related ones can be a packet apart. Traffic
leaves out IP and TCP/UDP headers, the Meta API, ed3k and the dashboard itself. TCP
"packets in" are accepted eD2K requests; a request before the login is not counted.

## Hole punch

The `holePunch` object measures `OP_LOWID_HOLEPUNCH_REQUEST` (0x60) as the server sees it.

| Field | Meaning |
|---|---|
| `requests`, `repeats` | requests taken; those for a pair whose resends still run |
| `pairs`, `pairsIPv6` | rounds coordinated, resends not counted; those also given IPv6 endpoints |
| `woken`, `wakeFresh`, `wakeTimedOut` | rounds that woke the target first; it sent its keepalive in time; it did not within 3 s |
| `wakeTime` | wake sent until the keepalive arrived |
| `endpointAge`, `announced` | age of each side's IPv4 endpoint in the first 0x61; those whose port was only announced, never seen |
| `resends`, `moved` | later copies of the 0x61; those that carried a changed endpoint |
| `queued`, `skew` | coordination until each write to the client's socket; time between the two writes of a pair |
| `refused`, `lost` | first answer was a 0x62, by reason; a side left before the last copy |

`nat` is the same for the PR_NAT rendezvous, a separate cohort: packets by type, and how
waking a target ended.

What the server cannot know:

- whether the two clients connected, or how long that took;
- network delay after the write. `skew` ends at the local socket.

### Measuring a baseline

1. Restart a lab server, so the counters start at zero.
2. Run the same pairs of clients, with debug logging on. eMuleQt logs each attempt as
   `NAT-T: #<id> …` with its start, a changed peer port, `connected` or `failed`.
3. Save `/api/stats` after the run, and compare it with the clients' logs.

How to read it:

- many `wakeTimedOut`, old endpoints or a high `moved`: stale mappings, not timing;
- `skew` and `queued` of a few ms: the server adds no useful misalignment;
- failures with fresh endpoints and a small `skew`: look at the NAT types and the
  clients' packet captures before blaming the start time.
