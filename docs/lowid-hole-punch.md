# LowID hole punch (TCP `0x60`–`0x62`)

Two LowID clients of this server meet over UDP: the server tells each the other's endpoint
and both punch. It relays no data. The protocol is ed2k-server's (README "Implementing a
compatible client", issues #37–#42 and #69); eMuleQt and aMule speak it. Code:
`ed2k/holepunch.go`, `ed2k/natcallback.go`.

Config: `natTraversal.holePunch`, default on. It needs `tcp.allowLowIDs`, not
`natTraversal.enabled`. All integers are little-endian.

## Advertised

| Where | Value | Meaning |
| --- | --- | --- |
| TCP flags | `0x20000` | `0x60` is answered |
| TCP flags | `0x100000` | extension: the target is woken first. Needs `lugdunumCallback` (its `0x37` is the wake). In the UDP flags this bit is the foreign callback |
| Login `CT_SERVER_FLAGS` | `0x100000` and `0x1000` | the client uses the extension |
| Login tag `0xF9` | `kad port << 16 \| client UDP port` | announced UDP port |
| `OP_SERVERIDENT` tag `0xA7`, uint8 | `0x01` | proof `0x9F` taken over IPv6, 54-byte `0x61` |
| | `0x02` | obfuscated UDP over IPv6, key bound to the client's /64 |
| | `0x04` | foreign callback over IPv6, [below](#foreign-callback-over-ipv6). Also in the extended `OP_SERVER_DESC_RES` |
| `OP_SERVERIDENT` tags `0xAF`, `0xAE` | hash | the server's IPv6. aMule reads `0xAE` only |

`0xA7` is sent only when the server advertises its own IPv6.

## Messages

- `0x60` client → server: `<target ID 4><own UDP port 2>`.
- `0x61` server → both:
  `<peer IPv4 4><peer TCP 2><peer UDP 2><peer hash 16><role 1><peer ID 4><peer crypt 1>`
  (30 bytes), then `<own IPv4 4><own UDP 2>` when the recipient's `0x9F` was seen in the last
  10 minutes (36), then `<peer IPv6 16><peer UDP6 2>` when both sides have an IPv6 endpoint
  (54; a missing own endpoint is six zero bytes). Role 0 is the side with the lower ID. Peer
  IPv4 is 0 for a pair that meets over IPv6 only.
- `0x62` server → requester: `<target ID 4><reason 1>`: 1 not connected, 2 target has a
  HighID, 3 the requester itself, 4 no UDP port known for the target, 5 one side has no IPv4
  endpoint. 4 and 5 do not apply to a pair with two IPv6 endpoints.

## Which endpoint is handed out

1. the source of the client's last accepted `0x9F`, for 10 minutes; a proof `0x9F` counts
   from any address;
2. else the session's IPv4 with the announced port (`0xF9`, or the client's own `0x60`).

The IPv6 endpoint comes from a proof `0x9F` over IPv6 only. It shares the proof counter with
IPv4, so a client should leave a few seconds between the two.

## Flow

- **Extension** (both sides): the target gets `0x37` with the requester's endpoint. Its next
  `0x9F` over IPv4, or 3 s without one, sends the `0x61` to both. Another `0x60` for the pair
  adds nothing meanwhile.
- **Any other pair**: `0x61` at once. A target with `0x1000` but without the extension, that
  sent no `0x9F` this session, also gets a `0x37`: it may know only Lugdunum's callback.
- Both are sent again after 1.2 s and 3 s, each time with the endpoints known then.
- A `0x60` takes from the session's relay allowance, shared with callbacks (burst 200, then
  10/s); over it, it is ignored. At most 1024 pairs run timers at once; past that a request
  gets one `0x61`.

## Foreign callback over IPv6

A LowID client of another server reaches one of ours over IPv6 (eNode-go#5,
ed2k-server#70). It helps when a carrier NAT gives each destination another port, so the
IPv4 punch misses. The IPv4 form is in
[`server-client-communication.md`](server-client-communication.md) (UDP `0xA6`).

Offered (bit `0x04`) with `natTraversal.foreignCallback` and `natTraversal.holePunch` on, the
server's own IPv6 known and an obfuscated UDP port. No config key of its own.

1. **Offer**: the extended `OP_SERVER_DESC_RES` (UDP `0xA3`) adds `0xAE` (hash, the server's
   IPv6) and `0xA7` (uint8, the bits above). Without bit `0x04` neither tag is sent there.
2. **Request**, UDP over IPv6, obfuscated with the key of the requester's /64:
   `0xA6 <target ID 4><0 4><crypt 1><requester hash 16>`. The hash is required.
3. **Wake**, TCP to the target: the 54-byte `0x61` with IPv4, TCP and UDP port 0, role 1, peer
   ID `0xFFFFFFFF`, the requester's hash, crypt bits and IPv6 endpoint. The own endpoint is
   filled as above.
4. **Answer**, UDP to the requester at once, again after 1.2 s and 3 s:
   `0xA7 <0 4><0 2><target ID 4><crypt 1><target hash 16><target IPv6 16><target UDP6 2>`.
   Crypt has `0x80` when both support the crypt layer and one asks for it.

Refused without an answer: a plain or short request, a requester logged in here, a target
that is not connected or sent no proof `0x9F` over IPv6 in the last 10 minutes, crypt
settings that cannot meet, and a limit reached. Limits: requests per /64
(`foreignBurst`/`foreignPerMinute`), 60 different target IDs per /48 in 10 minutes whether
they exist or not, 6 wake-ups a minute per target, shared with IPv4.

A process handover carries the token, the proof counter and the announced port, so the
client's proofs stay valid. The endpoints themselves come back with the next `0x9F`.

## Differences from ed2k-server

- It also tries the last UDP port seen from the client's address. eNode-go does not: eMule
  sends global queries from another socket than the one that punches.
- After a `0x62` it repeats the request twice. eNode-go stops there.
- Foreign callback over IPv6: a requester whose hash is logged in here is refused, as over
  IPv4. ed2k-server answers it.
- A HighID target that is not connected gets reason 1; a connection from that address counts
  as the target.
