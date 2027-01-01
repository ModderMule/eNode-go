# IPv6 Client Implementation Spec (eNode-go)

How an eD2K/eMule client connects to eNode-go over IPv6 and exchanges IPv6
sources. This describes the **server's observable behaviour** — everything here is
implemented in eNode-go and byte-compatible with the eMuleAI / eMuleQt MOD-tag
scheme (`CT_MOD_*`, tag family `0xA0`–`0xAF`).

An IPv4-only client needs to do nothing: every classic packet is byte-identical
to the pre-IPv6 server. IPv6 is entirely additive and opt-in.

---

## 0. Constants

| Name | Value | Where |
|---|---|---|
| `CT_MOD_IP_V6` | tag `0xAE`, type `TAGTYPE_HASH` (0x01), 16 bytes | `OP_LOGINREQUEST` (client→server) |
| `CT_MOD_SVR_IP_V6` | tag `0xAF`, type `TAGTYPE_HASH`, 16 bytes | `OP_SERVERIDENT` (server→client) |
| `CT_MOD_YOUR_IP` | tag `0xAD`, type `TAGTYPE_HASH`, 16 bytes | `OP_SERVERIDENT` (server→client) — the IPv6 the server observes *you* on (§3a) |
| `ST_IPV6_STATUS` | tag `0xAB`, type `TAGTYPE_UINT8` (0x09) | `OP_SERVERIDENT` (server→client) — `IPV6ST_*` bitfield (§3a) |
| `IPV6ST_HAVE` | `0x01` | `ST_IPV6_STATUS` bit: the server holds a public IPv6 for your session |
| `IPV6ST_REACHABLE` | `0x02` | `ST_IPV6_STATUS` bit: that address is treated as reachable — you are published as a v6 source |
| `IPV6ST_PROBED` | `0x04` | `ST_IPV6_STATUS` bit: the verdict came from a real dial-back, not a trust default |
| `SRV_TCPFLG_IPV6` | `0x00004000` | `OP_IDCHANGE` / `OP_SERVERIDENT` flags word |
| `SRV_TCPFLG_IPV6_UPDATE` | `0x00008000` | `OP_IDCHANGE` / `OP_SERVERIDENT` flags word — `OP_IPV6_UPDATE` accepted (§2a) |
| `SRV_TCPFLG_IPV6_PROBE` | `0x00400000` | `OP_IDCHANGE` / `OP_SERVERIDENT` flags word — your IPv6 is dialled back before it is published (§2a) |
| `OP_IPV6_UPDATE` | `0x63`, 16 bytes | client→server, TCP, after login (§2a) |
| `SRV_UDPFLG_IPV6` | `0x00004000` | `OP_GLOBSERVSTATRES` UDP flags word |
| IPv6 source sentinel | ClientID `0xFFFFFFFF` | `OP_FOUNDSOURCES(_OBFU)`, `OP_GLOBFOUNDSOURCES` |
| `OP_GETSOURCES_IPV6` | `0x24` | client→server, TCP |
| `OP_FOUNDSOURCES_IPV6` | `0x25` | server→client, TCP |
| `OP_GLOBGETSOURCES_IPV6` | `0xA5` | client→server, UDP |
| `OP_GLOBFOUNDSOURCES_IPV6` | `0xA6` | server→client, UDP |
| `OP_CALLBACKREQUESTED_IPV6` | `0x26` | server→client, TCP — only to a target that opted in (§7) |
| `OP_IPV6_CALLBACK_REQUEST` | `0x64`, `<target LowID 4>` | client→server, TCP, after login (§7) |
| `OP_IPV6_CALLBACK_OPTIN` | `0x65`, empty or `<features 1>` | client→server, TCP, after login (§7) |
| `ST_IPV6_CALLBACK` | tag `0xAA`, type `TAGTYPE_UINT8` | `OP_SERVERIDENT` (server→client) — bit 0 `IPV6CB_CALLBACK`: the IPv6 callback is offered (§7) |
| `OP_NAT_REGISTER_IPV6` | `0xEC` (under `PR_NAT 0xF1`) | server→client, UDP |
| `OP_NAT_SYNC_IPV6` | `0xED` (under `PR_NAT 0xF1`) | server→client, UDP |
| `SRV_TCPFLG_NAT_RENDEZVOUS` | `0x00040000` | `OP_IDCHANGE` / `OP_SERVERIDENT` flags word |
| `ST_NAT_PORT` (server NAT UDP port) | tag `0x9D`, type `TAGTYPE_UINT16` | `OP_SERVERIDENT` (server→client) |

**Byte order:** every 16-byte IPv6 field is the raw `in6_addr` in network byte
order (big-endian, the order `inet_pton` produces and a textual `2001:db8::1`
reads left to right). No swapping. Send a genuine IPv6 in the 16-byte field and an
IPv4 in the existing 32-bit ClientID/IP fields — never an IPv4-mapped
(`::ffff:a.b.c.d`) form in a 16-byte field, since it will not compare equal to the
plain IPv4 on the peer side.

---

## 1. Transport: reaching the server over IPv6

eNode-go binds a **dual-stack** listener (single socket, `[::]`, `IPV6_V6ONLY=0`)
when `ipv6.enabled` (the default). It accepts both IPv4 and IPv6 client
connections on the same TCP and UDP ports. No separate v6 port.

A client that wants to connect over IPv6 needs, on its own side:

- an `AF_INET6` (dual-stack) socket for the server TCP and UDP connections;
- `AAAA` DNS resolution for a server given by hostname;
- a 16-byte IPv6 field in its server list / `server.met` equivalent, not a
  `uint32` IP.

A client that connects over IPv4 keeps working unchanged and may still advertise
its IPv6 (see §2) so it can be published as a v6 source.

---

## 2. Announcing IPv6 capability to the server

Two independent signals; either marks the session as "understands the IPv6 source
formats" (the server calls this *sentinel-safe*):

1. **Connect over IPv6.** A session whose TCP connection arrives on an IPv6
   address is treated as v6-capable automatically.
2. **Send `CT_MOD_IP_V6` in `OP_LOGINREQUEST`.** Add a hash tag carrying your
   public IPv6 and bump the login tag count. This is exactly what eMuleAI sends
   (`ServerConnect.cpp`).

Login tag on the wire (classic tag format — the server has not yet parsed your
`SRVCAP_NEWTAGS` when it reads the login tags, so use classic form):

```
01            TAGTYPE_HASH
01 00         name length = 1 (LE uint16)
AE            CT_MOD_IP_V6
<16 bytes>    your public IPv6, network byte order
```

Only send it for a **genuinely public** IPv6 (global unicast, not loopback,
link-local `fe80::/10`, or ULA `fc00::/7`). The server validates and drops a
non-public value, but still treats the tag's presence as the capability signal.

Do **not** set a `CT_SERVER_FLAGS (0x20)` login bit for IPv6. Earlier revisions of
this spec offered an optional `SRVCAP_IPV6 (0x1000)`; it is withdrawn. Lugdunum
eserver reads login bit `0x1000` as support for its NAT callback, so a client that
sets it is given an odd LowID, a longer `OP_IDCHANGE` and callback notices. This
server never read the bit: the `CT_MOD_IP_V6` tag, or a session that arrived over
IPv6, is the capability signal.

> **Hard coordination rule.** Do **not** advertise v6 capability (connect over
> IPv6, or send `CT_MOD_IP_V6`) unless your client also implements the sentinel
> parser in §4. A sentinel-safe session may receive `0xFFFFFFFF` sentinel sources
> inside a classic `OP_FOUNDSOURCES`; a client that advertises capability but
> cannot parse the sentinel will desync its source list.

### ID assignment when there is no usable HighID

An ed2k ClientID is 32 bits and a HighID *is* the packed IPv4, first octet in the
low byte. Two kinds of session therefore cannot be given one, and eNode-go assigns
both a **LowID** unconditionally — without even running the IPv4 dial-back, whose
answer could not change the outcome:

1. **No IPv4 at all** — an IPv6-only session. It is reached via its IPv6, published
   as a v6 source, and can drive and receive **IPv6 LowID callbacks** (§7) — once
   the IPv6 dial-back (§3a) has shown its v6 port is reachable.
2. **An IPv4 ending in `.0`** — `203.0.113.0` packs to `0x007100cb`, at or below
   `0x00ffffff`, which is exactly the range a client reads back as a LowID. eMule
   assumes servers behave this way; the comment above its own `IsLowID` says so
   outright: *"we now know the servers just give `*.*.*.0` users a lowID"*
   (`srchybrid/otherfunctions.h:448`). Such a client is reached by IPv4 LowID
   callback like any other LowID, and its `observedClientIPv4` is `0` (§3a) — the
   field has no encoding for an address in that range.

A dual-stack client with a routable IPv4 still gets a HighID as usual.

---

## 2a. Updating your IPv6 after login — `OP_IPV6_UPDATE (0x63)`

ed2k-server's extension (its issues #34, #43 and #60), taken as is so that aMule,
eMuleQt and both servers speak one protocol. Two `OP_IDCHANGE` flag bits announce it:

| Bit | Set when | Meaning |
|---|---|---|
| `SRV_TCPFLG_IPV6_UPDATE (0x8000)` | `ipv6.publishSources` | the server accepts `OP_IPV6_UPDATE` |
| `SRV_TCPFLG_IPV6_PROBE (0x400000)` | `ipv6.publishSources` and `ipv6.probeReachability` | the server dials your IPv6 back before it publishes it |

Both need a dual-stack server (`SRV_TCPFLG_IPV6 0x4000`).

**Why a client needs it.** The login comes before `OP_IDCHANGE`, so at login a client
cannot know whether this server probes. A server that does not probe publishes the
login's `CT_MOD_IP_V6` on trust (`ST_IPV6_STATUS 0x03`), and if the address does not
take inbound connections, peers get an IPv6 source they cannot dial. So aMule puts
in the login tag only an address already proven (a dial-back or an inbound peer in
the last 24 h, or the user's "always advertise" choice), and sends an unproven one
in `OP_IPV6_UPDATE` right after `OP_IDCHANGE`, and only to a server that set
`0x400000`. On a probing server both ways cost one dial and give the same verdict.
The update also carries later changes without a new login: a late interface, a new
prefix from the ISP, or a withdraw.

eMuleQt deliberately diverges: it sends its address in the login tag always (servers
without `0x8000`, older eNode-go among them, can still probe it), and uses
`OP_IPV6_UPDATE` only for later changes and the pinhole repeat. This server probes the
login tag like an update, so both ways work.

**Packet.** `PR_ED2K`, opcode `0x63`, payload exactly 16 bytes: your new public IPv6
in network byte order, or 16 zero bytes to withdraw it. No reply. Send it only to a
server that set `0x8000`; this server drops it otherwise (with
`ipv6.publishSources` off) and drops any other payload length.

**What the server does.**

- A session that arrived over IPv6 keeps the address it arrived from and ignores
  the update.
- **Zeros** withdraw the address and your v6 capability: you are no longer published
  as an IPv6 source and get no IPv6 records.
- **Any other address** makes you able to receive IPv6 records. Only a public one
  (§2) is stored and published.
- **A new public address** replaces the old one in every source you publish, at
  once, unpublished. With probing on it is dialled back (`[address]:login port`, the
  same hello exchange as the login's dial-back); the verdict arrives in a **fresh
  `OP_SERVERIDENT`** with `ST_IPV6_STATUS` `0x07` (published) or `0x05` (not
  published). With probing off it is published on trust and the fresh ident says
  `0x03` at once.
- **The same address again** starts nothing while its dial-back runs or after one
  passed. After one **failed**, it is dialled again: send the repeat once when you
  believe a pinhole has opened (a UPnP/PCP mapping, a firewall rule).
- **At most 4 dial-backs in a burst**, the login's own included, since each goes
  where the client points it. One spent dial comes back every 30 minutes, up to 4
  (as ed2k-server 0.9.91), so a long session can still re-test after its prefix
  rotates or its pinhole closes and opens again. Past the cap a new address is
  stored but neither dialled nor published (status `0x01`), and no ident is sent.
- **A held address is dialled once a dial comes back**, without you sending it
  again: at the server's next periodic status visit (every
  `tcp.serverStatusInterval`, 5 minutes by default), or at once if you repeat it.
  The verdict arrives in a fresh `OP_SERVERIDENT` as usual. An address whose
  dial-back failed (`0x05`) is not held: it is dialled again only on your repeat.
- While a dial-back runs, `ST_IPV6_STATUS` in any ident is `0x01` (held).
- A verdict for an address you have since replaced or withdrawn is dropped.

---

## 3. Reading the server's IPv6 capability

- **Flags word.** `SRV_TCPFLG_IPV6 (0x4000)` in `OP_IDCHANGE` / `OP_SERVERIDENT`
  and `SRV_UDPFLG_IPV6 (0x4000)` in `OP_GLOBSERVSTATRES` indicate the server
  supports the IPv6 extension. Treat unknown flag bits as reserved and ignore
  them, as eMule does.
- **Server's own IPv6.** `OP_SERVERIDENT` carries a `CT_MOD_SVR_IP_V6 (0xAF)`
  hash tag (16 bytes) when the server has a public IPv6. Parse it position-
  agnostically among the ident tags; unknown tags before/after it must be
  consumed by type and skipped (a `TAGTYPE_HASH` tag is 16 bytes). This is
  informational — you still reach the server on the same address you connected to.
- **NAT-rendezvous capability.** `SRV_TCPFLG_NAT_RENDEZVOUS (0x40000)` (was `0x8000`, which ed2k-server uses for `OP_IPV6_UPDATE`) in the flags
  word (TCP only since 2026-10-26) signals the server offers PR_NAT hole-punch
  rendezvous (§9) to clients logged in to it. Cross-server use is retired; see
  [`pr-nat-rendezvous-spec.md`](pr-nat-rendezvous-spec.md). When set, `OP_SERVERIDENT` also
  carries `ST_NAT_PORT (0x9D)`, a `TAGTYPE_UINT16` tag with the server's NAT-rendezvous
  UDP port (so you need not assume the default `2004`). Both are absent when the
  operator has turned the feature off; then only same-server LowID↔LowID is served.

---

## 3a. Learning your own addresses

The server sees the address you actually reach it from. It reports that back, which
is the only reliable way for you to know it: your local interface addresses are not
what a peer observes, and with RFC 4941 temporary addresses plus multiple delegated
prefixes you cannot tell locally *which* of your IPv6 addresses egressed.

### Your IPv4 — `OP_IDCHANGE`

eNode-go sends `OP_IDCHANGE` in eMule's full documented 16-byte layout, plus one or two
words that clients may skip:

```
uint32  newClientID
uint32  serverTCPFlags
uint32  primaryTCPPort     // the server's own listening port; eMule ignores this word
uint32  observedClientIPv4 // the IPv4 the server sees you on, packed as an ed2k ID
uint32  obfuscatedTCPPort  // only when the server has one (supportCrypt on)
uint32  clientTCPPort      // only with the Lugdunum NAT callback
```

The payload is 16, 20 or 24 bytes. Only 24 announces the NAT callback; 20 says nothing
about it.

Read `observedClientIPv4` only when the packet is at least 16 bytes — older servers
send 8. This is what stock eMule already does (`srchybrid/ServerSocket.cpp:306-315`),
and it matters most on a **LowID**, where the ID tells you nothing about your
address: eMule feeds this word straight to `SetPublicIP()`. On a HighID the value
equals `newClientID`, since a HighID *is* the packed IPv4.

`observedClientIPv4` is `0` when the server has no routable IPv4 for you — an
IPv6-only session, or an address whose packed form would be indistinguishable from a
LowID. Treat `0` as "unknown", never as an address. Both cases are also assigned a
LowID (§2, "ID assignment when there is no usable HighID"), so `newClientID` and this
word always agree about which kind of session you are in.

### Your IPv6 — `CT_MOD_YOUR_IP (0xAD)` in `OP_SERVERIDENT`

A 16-byte `TAGTYPE_HASH` tag carrying the IPv6 the server observed the session
arriving on. Parse it position-agnostically among the ident tags, exactly like
`CT_MOD_SVR_IP_V6` (§3).

**The tag is only ever an observed address.** It is sent only for a session that
actually connected over IPv6, and only when that peer address is public global
unicast. A session that connects over IPv4 and advertises `CT_MOD_IP_V6` receives
**no** tag — echoing your own claim back would tell you nothing you did not already
know. Prefer this value over any locally-guessed source address when you populate
your own `CT_MOD_IP_V6`, and over a value reflected by a peer's client-to-client
`CT_MOD_YOUR_IP`: the server is the more stable observer.

### Your IPv6 status — `ST_IPV6_STATUS (0xAB)` in `OP_SERVERIDENT`

A `TAGTYPE_UINT8` bitfield answering the question reflection cannot answer for a
v4-connected client: *is the IPv6 I advertised actually working?*

| Bit | Meaning |
|---|---|
| `IPV6ST_HAVE (0x01)` | the server holds a public IPv6 for this session (from your `CT_MOD_IP_V6` or `OP_IPV6_UPDATE`, or from a v6 connection) |
| `IPV6ST_REACHABLE (0x02)` | that address is treated as reachable on the port you advertised — you are published as an IPv6 source |
| `IPV6ST_PROBED (0x04)` | the reachability verdict came from an actual dial-back, not a trust default |

Unset bits mean "no", never "unknown": the tag is **omitted entirely** when the
server has no verdict to report, so every bit in a tag you receive is meaningful.
The tag is absent when v6 source publication is off, when the server holds no IPv6
for you, and on an ident sent before you have logged in (an `OP_GETSERVERLIST`
before `OP_LOGINREQUEST` also draws an `OP_SERVERIDENT`).

What the combinations mean:

| Session | Bits | Reading |
|---|---|---|
| dial-back succeeded | `HAVE\|REACHABLE\|PROBED` | verified — you are reachable as an IPv6 source |
| dial-back failed | `HAVE\|PROBED` | verified unreachable — your v6 port is firewalled or the address is wrong, you are **not** published as a v6 source, and nobody is asked to call you back over IPv6 |
| `tcp.probeIPv6` off on the server | `HAVE\|REACHABLE` | assumed, not tested |
| dial-back running (`OP_IPV6_UPDATE`, §2a), or past the 4-dial cap until a dial comes back | `HAVE` | held — not published, no verdict yet |
| (tag absent) | — | the server has no verdict; assume nothing |

The dial-back runs whichever family your session arrived on. Being connected over
IPv6 proves only that you can reach the server: a stateful IPv6 firewall — the
default on most home routers — still drops the unsolicited connection a peer
opens to your eD2K port. The existing session opens no hole for it either, because
the dial-back targets your listen port from a fresh server-side port and so
matches no connection the firewall tracks. The probed address is your
`CT_MOD_IP_V6` when sent, else the address the session arrived from; your client
must accept the server's hello on its v6 listener exactly as it would a peer's.

`IPV6ST_PROBED` is the bit that keeps the signal honest. Without it,
`REACHABLE` may be an assumption, so do not report "IPv6 verified" to a user
unless `PROBED` is also set.

### Compatibility

All three fields are additive and skippable. eMule only lower-bounds the
`OP_IDCHANGE` size and never rejects a longer packet, and its `OP_SERVERIDENT` tag
loop dispatches on the tag *name*, consuming names it does not know. Both tags use
value types the reference reads by fixed length (`TAGTYPE_HASH` = 16 bytes,
`TAGTYPE_UINT8` = 1 byte) and are appended after the classic server tags, so a
client that ignores them parses exactly as before.

---

## 4. Receiving IPv6 sources

Two formats. Implement **both** to be fully interoperable.

### 4a. Sentinel form — inside classic `OP_FOUNDSOURCES` / `OP_FOUNDSOURCES_OBFU`

The server sends this to a sentinel-safe session (see §2). A source whose only
routable address is IPv6 (a v6-only source, or a LowID source with a reachable
IPv6) is encoded with the ClientID sentinel `0xFFFFFFFF` followed by 16 IPv6
bytes. Per-source layout:

```
uint32 clientId                       // 0xFFFFFFFF marks an IPv6 source
uint16 port
[_OBFU only]        uint8  cryptOptions
[_OBFU && (cryptOptions & 0x80)]  uint8[16] userHash
[clientId == 0xFFFFFFFF]          uint8[16] ipv6   // ALWAYS the last field
```

The 16 IPv6 bytes come **after** the obfuscation fields. When you read
`clientId == 0xFFFFFFFF`, read the 16 bytes and create a source with that IPv6 and
the given port. A source with a real HighID (routable IPv4) is never sent as a
sentinel — you get its IPv4 form and should prefer it.

> A client that does not implement this branch **must not** be sentinel-safe (do
> not connect over IPv6 and do not send `CT_MOD_IP_V6`). Skipping the ClientID
> without consuming the 16 bytes desyncs the rest of the source list.

### 4b. Tag-block form — `OP_FOUNDSOURCES_IPV6` (0x25) / `OP_GLOBFOUNDSOURCES_IPV6` (0xA6)

The richer, unconditionally-safe format. You opt in by sending the request opcode;
the server replies in the extended layout only to a client that asked for it, so
there is no desync risk for anyone else.

Request (`OP_GETSOURCES_IPV6 0x24` TCP, `OP_GLOBGETSOURCES_IPV6 0xA5` UDP): same
payload as the classic `OP_GETSOURCES2` — `hash16` + file size (a zero `uint32`
size means a `uint64` size follows). UDP may repeat `hash16 + size` per file.

Reply:

```
hash16 fileHash
uint8  count
per source:
    uint32 clientId       // real ClientID, or 0xFFFFFFFF for a v6-only source
    uint16 port
    uint8  tagCount
    tags…                 // standard eD2K tags, uint8-counted
```

Recognised tags in the block:

| Tag | Value / type | Meaning |
|---|---|---|
| `CT_MOD_IP_V6` | `0xAE`, `TAGTYPE_HASH` (16 bytes) | the source's public IPv6 |

A source with no reachable IPv6 has `tagCount = 0` (just `clientId`+`port`), so the
block is a strict superset of the classic list. **Skip unknown tags by type** —
the block is forward-compatible and may gain tags (e.g. buddy IPv6, crypt options)
later.

> **Tag-type safety.** The block uses only `TAGTYPE_HASH` / `TAGTYPE_UINT8` and
> other length-determinable types — never `TAGTYPE_BOOL (0x05)` or
> `TAGTYPE_BOOLARRAY (0x06)`, which some parsers cannot length-skip.

### UDP framing

The server sends **one file block per datagram** for `OP_GLOBFOUNDSOURCES`. Do not
assume the vanilla `count * (4 + 2)` skip stride when coalescing — a sentinel
source carries extra bytes. The sentinel form is only ever sent over UDP to a
sender whose query arrived over IPv6; the tag-block form is sent only in reply to
`OP_GLOBGETSOURCES_IPV6`.

---

## 5. Choosing an address to connect to a source

When a source offers both an IPv4 (HighID) and an IPv6, prefer the family you have
working connectivity on; the server prefers giving you the IPv4 form when you have
a usable IPv4, and the IPv6 sentinel/tag when the source has no routable IPv4. A
v6-only source (`clientId == 0xFFFFFFFF`) is reachable only over IPv6.

---

## 6. What the server does not do

- Nothing NAT-related is scoped out any more: `PR_NAT` hole-punching is dual-stack —
  see **§9**. (When `natTraversal.ipv6` is set to `false`, the server declines IPv6
  `PR_NAT` datagrams and the family is IPv4-only, exactly as it was before v6 support.)
- Self-address discovery is no longer scoped out either: the server reports the IPv4
  and IPv6 it observes you on, plus its verdict on whether your IPv6 is reachable —
  see **§3a**. What it still does not do is reflect an address it has not observed:
  a v4-connected session gets no `CT_MOD_YOUR_IP`, only the status bitfield.
- The `PR_NAT` `OP_NAT_REGISTER*` acks are **not** a reflection channel. They carry
  the *server's* endpoint so you know where to punch; the observed source of your
  register is recorded server-side as a candidate but never sent back (§9).

---

## 7. IPv6 LowID callbacks

A LowID callback lets a firewalled **target** be reached: a **requester** asks the
server to tell the target to connect *back* to the requester. Classic
`OP_CALLBACKREQUESTED (0x35)` carries `uint32 ip + uint16 port` (the requester's
IPv4), so it only works when the requester is directly reachable over IPv4 (HighID).
The IPv6 callback serves a LowID requester whose IPv6 the server has dialled back:
the target is told to dial that IPv6.

The extension is shared with ed2k-server (andrey23127/ed2k-server#62,
ModderMule/eNode-go#2): opcodes, tag, reason codes and rules are the same on both
servers. Its two rules:

- **The requester asks for it explicitly** with `OP_IPV6_CALLBACK_REQUEST (0x64)`.
  `OP_CALLBACKREQUEST (0x1C)` never ends in a `0x26`: a LowID requester's `0x1C` is
  answered with an empty `OP_CALLBACK_FAIL (0x36)`, as before.
- **The target declares it can take `0x26`** with `OP_IPV6_CALLBACK_OPTIN (0x65)`.
  `CT_MOD_IP_V6` alone is not enough: eMuleAI sends it and has no `0x26` handler, so
  a `0x26` sent to it would be lost without a trace.

### Offer — `ST_IPV6_CALLBACK (0xAA)` in `OP_SERVERIDENT`

A `TAGTYPE_UINT8` feature byte; bit 0 (`IPV6CB_CALLBACK`) offers the callback. The
server sends it only to a v6-capable session (connected over IPv6, or sent
`CT_MOD_IP_V6`) while `ipv6.callback`, `ipv6.publishSources` and
`ipv6.probeReachability` are all on: only an address the server dialled back is
handed to a target. Read it as an integer of any width. It is absent otherwise, and
from every server that does not implement the extension, so its absence means "do
not send `0x64` or `0x65` here". A fresh `OP_SERVERIDENT` (after an
`OP_IPV6_UPDATE` verdict) carries it again, or no longer.

### Opt-in — `OP_IPV6_CALLBACK_OPTIN (0x65)`, target → server

```
uint8  opcode = 0x65
[uint8 features]   // optional; bit 0 set: opt in, clear: opt out. Empty: opt in.
```

Send it after an `OP_SERVERIDENT` with `ST_IPV6_CALLBACK` bit 0, when you can
receive `0x26` and dial out over IPv6; once per session is enough, and repeating it
after each ident that offers the callback (eMuleQt does) is harmless. No reply. The server ignores it
from a session it did not offer the extension to. The opt-in lasts the session; it is
dropped when `OP_IPV6_UPDATE` withdraws your IPv6 (16 zero bytes), so opt in again
after announcing a new address. A new login is a new session.

### Request — `OP_IPV6_CALLBACK_REQUEST (0x64)`, requester → server

```
uint8   opcode = 0x64
uint32  targetID   // the target's LowID (LE)
```

Send it when you are LowID on this server, the server offered `ST_IPV6_CALLBACK`, and
its `ST_IPV6_STATUS` is `0x07` (your IPv6 passed the dial-back), instead of — not as
well as — `0x1C`. A payload under 4 bytes is ignored. The server answers with
`0x26` to the target (and nothing to you), or a 5-byte `0x36` to you.

### `OP_CALLBACKREQUESTED_IPV6 (0x26)` — server → target

```
uint8      opcode = 0x26
uint8[16]  ipv6        // the requester's dialled-back IPv6, network byte order
uint16     port        // the requester's login port (LE)
[uint8     cryptOptions]  // only when both clients announced crypt support:
[uint8[16] userHash]      //   the requester's, exactly as in 0x35's 23-byte form
```

18 bytes, or 35 with the trailer; a parser that reads only the first 18 bytes still
works. Connect to `[ipv6]:port` as you would to the IPv4 of a `0x35`, obfuscated when
the trailer says the requester supports it.

### Refusal — 5-byte `OP_CALLBACK_FAIL (0x36)`, server → requester

```
uint8   opcode = 0x36
uint32  targetID   // as in the request (LE)
uint8   reason
```

The target ID tells which of several outstanding requests failed. The server checks
in this order:

| Reason | Name | When |
|---|---|---|
| 8 | `RateLimited` | the session used up its relay allowance (10/s, burst 200, shared with `0x1C`; checked first) |
| 1 | `NotOffered` | the callback is off, the server is not dialling IPv6 back, or you never announced IPv6 |
| 2 | `RequesterHighId` | you have a HighID: use `0x1C` |
| 3 | `RequesterNotVerified` | your IPv6 has not passed the dial-back (`ST_IPV6_STATUS` is not `0x07`) |
| 5 | `TargetGone` | no logged-in session holds that LowID |
| 4 | `SelfTarget` | the LowID is yours |
| 6 | `TargetNotOptedIn` | the target did not send `0x65` (or withdrew its IPv6) |
| 7 | `TargetUnreachable` | the target's connection could not take the frame |

The classic `0x1C` is refused with the same 5-byte form (ed2k-server#63), with
reasons 8, 5 and 7 only. A `0x1C` from a LowID requester still gets an empty `0x36`,
and other servers send it empty, so match a 5-byte `0x36` to the pending request
for that target (IPv6 or classic) and keep the old rule for an empty one.

On any refusal, go on to the next way to reach the target (the hole punch, Kad) at
once. Reasons 1 and 3 hold until a fresh `OP_SERVERIDENT` changes your status, and 6
until the target logs in again, so do not ask again for them before that.

eNode-go has no check that its host can route IPv6: on such a host the dial-backs
fail, and a request is refused with 3 where ed2k-server, which checks the route,
does not offer the extension at all.

---

## 8. IPv6 peer servers in `OP_SERVERLIST`

`OP_SERVERLIST (0x32)` advertises the other servers this node knows. The classic
packet is `<v4count:uint8>` then `v4count × (<ip:uint32 LE><port:uint16 LE>)`.
eNode-go widens it with a **trailing IPv6 block**, appended after the v4 entries:

```
uint8   v4count
v4count × ( uint32 ip (LE)   + uint16 port (LE) )      // classic block, unchanged
uint8   v6count                                         // present only when appended
v6count × ( uint8[16] ipv6 (network order) + uint16 port (LE) )
```

The trailing block is emitted only when IPv6 publication is on
(`ipv6.publishSources`) **and** at least one configured peer server carries a public
IPv6. When absent, the packet is byte-identical to the classic form — not even a
zero `v6count` byte is added.

### Why this needs no per-session capability gate

Unlike the source sentinel (§4a), which is *inline* and would desync a v4-only
parser, the server-list v6 block is pure **trailing data** after a self-terminating
`uint8` count. A v4-only parser reads exactly `v4count` entries and ignores the
rest (all three surveyed clients simply debug-dump it), so the same widened packet
is safe to send to every session. A v6-aware client, after consuming the `v4count`
entries, checks whether a `<v6count>` byte remains and, if so, reads that many
`<ipv6:16><port:2>` entries and builds each server from the 16-byte address.

### Configuring v6 peer servers

A `servers[].ip` entry in `enode.config.yaml` may be an IPv4 dotted-quad or a
**public** IPv6 literal. Non-public v6 (loopback, link-local `fe80::/10`, ULA
`fc00::/7`) and malformed entries are dropped at load and never advertised.

---

## 9. NAT traversal hole-punching (`PR_NAT`)

`PR_NAT (0xF1)` is a UDP hole-punch rendezvous service: the server relays each of
two firewalled peers the other's public endpoint so they can punch a hole directly
to each other. It covers the cases a direct connect or a callback cannot:

- **LowID ↔ LowID (IPv4).** Two peers both behind NAT with no reachable IPv4. The
  classic callback (`0x35`) needs the *requester* reachable, so it fails when both
  are LowID. Hole-punching does not.
- **Firewalled IPv6 ↔ firewalled IPv6.** Two peers each behind a stateful IPv6
  firewall. Neither can accept an inbound connection, so neither direct-reach nor the
  IPv6 callback (§7) works. This is the v6 analogue of LowID↔LowID.

This protocol exists only in eNode-go today. The full contract for servers and clients,
with costs and a comparison to the other LowID↔LowID schemes, is now
`pr-nat-rendezvous-spec.md`; this section keeps the IPv6 details.

### Framing and byte order

Every `PR_NAT` datagram is `[0xF1][size:4 LE = payloadLen+1][opcode:1][payload]` —
the same envelope as `PR_ED2K`, but with its own opcode namespace (these opcodes are
interpreted only after the `0xF1` byte, so they do **not** collide with the
`PR_ED2K` opcodes `0x24/0x25/0x26`). A bare **1-byte** datagram (any value) is a
legacy keepalive.

> **Byte order is big-endian for every endpoint field in `PR_NAT`** — IP *and*
> port. This is deliberately unlike the LE convention used elsewhere in eD2K
> (including the `0x26` callback's LE port). Keep `PR_NAT` internally BE.

### Opcodes

| Opcode | Value | Dir | Meaning |
|---|---|---|---|
| `OP_NAT_REGISTER` | `0xE4` | c→s / s→c | register request (hash); also the v4 register **ack** |
| `OP_NAT_REGISTER_EX` | `0xE3` | c→s | register request carrying a client version byte |
| `OP_NAT_REGISTER_IPV6` | `0xEC` | s→c | **v6 register ack** (new) |
| `OP_NAT_KEEPALIVE` | `0xE6` | c→s | keepalive (or a bare 1-byte datagram) |
| `OP_NAT_PING` | `0xE2` | s→c | keepalive ack |
| `OP_NAT_SYNC2` | `0xE9` | c→s | pair my hash with a target hash |
| `OP_NAT_SYNC` | `0xE1` | s→c | peer endpoint, v4 |
| `OP_NAT_SYNC_EX` | `0xE7` | s→c | peer endpoint, v4, + peer version |
| `OP_NAT_SYNC_IPV6` | `0xED` | s→c | **peer endpoint, v6** (new) |
| `OP_NAT_FAILED` | `0xE5` | s→c | pairing failed (reason byte) |

`0xE8/0xEA/0xEB/0xEF` (REPING/DATA/ACK/RST) are reserved and unused by eNode-go.

### Payload layouts (byte-exact)

```
REGISTER request  (c→s, 0xE4)   hash:16                       [+ legacy stats, ignored]
REGISTER_EX       (c→s, 0xE3)   hash:16  version:1
REGISTER ack v4   (s→c, 0xE4)   port:2 BE  ipv4:4 BE                              (6 B)
REGISTER ack v6   (s→c, 0xEC)   port:2 BE  ipv6:16                               (18 B)
SYNC2             (c→s, 0xE9)   srcHash:16  connAck:4  dstHash:16                (36 B)
SYNC v4           (s→c, 0xE1)   peerIPv4:4 BE  peerPort:2 BE  peerHash:16  connAck:4       (26 B)
SYNC_EX v4        (s→c, 0xE7)   ( SYNC v4 )  peerVersion:1                       (27 B)
SYNC_IPV6         (s→c, 0xED)   peerIPv6:16  peerPort:2 BE  peerHash:16  connAck:4  peerVersion:1  (39 B)
FAILED            (s→c, 0xE5)   reason:1  targetHash:16                          (17 B)
KEEPALIVE         (c→s, 0xE6)   (empty)          |  or a bare 1-byte datagram
PING              (s→c, 0xE2)   (empty)
```

- The register ack's `ipv4`/`ipv6` is the **server's own** public endpoint; the port
  is the UDP port the client should keep talking to. A client distinguishes the v4
  ack (6 B, opcode `0xE4`) from a register request by direction and length; the v6
  ack has its own opcode `0xEC`. An **all-zero** ack address means the server has no
  public address of that family to announce — keep using the address you dialed.
- `SYNC_IPV6` always carries `peerVersion` (0 if the peer registered without one);
  there is no separate EX form for v6.
- `FAILED` reason codes: `0x01` = target hash not registered; `0x02` = the two peers
  share no address family (e.g. a v4-only peer and a v6-only peer — they cannot
  punch); `0x03` = rendezvous restricted — one of the two peers is not logged into this
  server (see *Cross-server / serverless rendezvous* below).

### Dual-stack candidate model

The server stores, **per user hash, up to two candidates** — one IPv4 and one IPv6 —
each being the source endpoint the server *observed* a register arrive from (it never
trusts a client-supplied address; NAT rewrites the source, and only the server sees
the translated public `ip:port`). A dual-stack client therefore **registers once per
family**: send `OP_NAT_REGISTER` from your IPv4 socket *and* from your IPv6 socket,
each carrying the same user hash. Each keeps its own freshness (TTL, default 90 s; keepalive every 60 s), so
keepalive on every family you registered.

A user hash is public, so the server does not take a REGISTER on its word:

- **Hash logged in to this server:** the REGISTER must come from that eD2K session's
  address — its IPv4 exactly, or for IPv6 the same /64 as the address it connected from
  (or announced in `CT_MOD_IP_V6` when it connected over IPv4). Register from the host
  that holds the session. If the session has no address in the datagram's family, the
  next rule applies.
- **Otherwise:** a live candidate (within the TTL) is never replaced from a *different*
  IP; the same IP may change port, as a NAT rebinding does. Keep it alive and nobody
  else can take it over.

A refused REGISTER gets no ack.

At `SYNC2` time the server picks a **common family, preferring IPv6**: v6 if both
peers have a v6 candidate, else v4 if both have v4, else a TCP wake-up of a logged-in
target for the requester's families (see `pr-nat-rendezvous-spec.md`), else
`FAILED 0x02`. So register
every family you can offer before `SYNC2`; at minimum register on the family of the
target source (which you already know from the source record).

### Sequence

```
target T                         server                        initiator I
  --OP_NAT_REGISTER(hashT)------->  store T.<fam>=src ; ack
  <-------------- REGISTER ack ----
  --OP_NAT_KEEPALIVE------------->  refresh ; <--- OP_NAT_PING
                                                   <--OP_NAT_REGISTER(hashI)--
                                                   store I.<fam>=src ; ack --->
                                                   <--OP_NAT_SYNC2(hashI,connAck,hashT)--
  <-- SYNC/ SYNC_IPV6(peer=I) ----  pick family ; relay ---> SYNC/ SYNC_IPV6(peer=T)
  ============ direct UDP punch between T and I (both mappings now open) ============
```

The **punch payload itself is not part of `PR_NAT`** — once each side has the peer's
endpoint it opens its own eD2K connection to it. (The reference simulator
`internal/natsim` sends `"PING"`/`"PONG"` there purely to prove reachability.)

### Cross-server / serverless rendezvous

The registry above is keyed by **user hash**, not by eD2K login: registering and
pairing are independent of whether the two peers are logged into this server, a
different server, or no server at all. This is what lets `PR_NAT` reach LowID↔LowID
pairs that the classic same-server callback cannot — the two peers on **different
servers or none** rendezvous through a common server that runs `PR_NAT`.

**How a client uses it (client side — the discovery half):**

1. **Detect** a rendezvous-capable server: `SRV_TCPFLG_NAT_RENDEZVOUS (0x40000)` in its
   flags word, and read `ST_NAT_PORT (0x9D)` from `OP_SERVERIDENT` for the UDP port
   (fall back to `2004` if absent). This may be a server you are logged into, or any
   public server you choose as your rendezvous **R**.
2. A firewalled target **T** registers with **R** (`OP_NAT_REGISTER`, keepalive) and
   learns **R**'s public endpoint from the REGISTER ack. T then **publishes** the pair
   `(its user hash, R's ip:port)` to its peers — via Kad or source-exchange, the same
   channel that carries any other contact info. eNode-go does **not** propagate this;
   carrying and reading it is the client's responsibility.
3. An initiator **I** that has learned `(hashT, R)` for a source sends
   `OP_NAT_SYNC2(hashI, connAck, hashT)` to **R** (SYNC2 auto-registers I's endpoint,
   so a prior REGISTER is optional). R pairs them exactly as in the sequence above and
   both punch — regardless of which servers I and T use for file discovery.

This is orthogonal to and independent of the eMuleAI **eServer buddy** relay
(`OP_ESERVER_* 0xB3–0xBB`), which is a client-to-client, **same-server**, IPv4-only
mechanism the eD2K server takes no part in. `PR_NAT` is the server-mediated path that
spans servers and covers IPv6.

**Retired 2026-10-26.** The server now always refuses a `SYNC2` for a registered target
unless **both** hashes are currently logged into it, replying `OP_NAT_FAILED` reason
`0x03`, and a `REGISTER` for a hash not logged in here. `natTraversal.serverIndependent`
is ignored. A cross-server LowID callback uses the foreign callback (UDP flag
`0x100000`, `lugdunum-nat-callback.local.md`). `ST_NAT_PORT` is sent
whenever `0x40000` or the wake-up flag `0x200000` is; same-server
LowID↔LowID still works. The gate is family-agnostic — it applies equally to IPv4 and
IPv6 pairings, before family selection.

### Configuration

- `natTraversal.enabled` — run the service at all.
- `natTraversal.port` — its UDP port (default `2004`). The handler is also reachable
  on the main UDP port (`udp.port`), the obfuscated UDP port and the gossip port.
- `natTraversal.ipv6` — dual-stack hole-punching (default **true**). Effective only
  when `ipv6.enabled` is also on. When off, the server **declines** IPv6 `PR_NAT`
  datagrams (drops them, no ack, nothing stored) and the protocol is IPv4-only.
- `natTraversal.serverIndependent` — retired, ignored with a warning.
- `natTraversal.foreignCallback` — foreign callback (default **true**, UDP flag
  `0x100000`); needs `lugdunumCallback`. `natTraversal.foreignBurst` /
  `foreignPerMinute` limit its requests per source address (default 10, then 60/min).
- `natTraversal.tcpWake` — TCP wake-up of a logged-in target (default **true**, flag
  `0x200000`); see [`pr-nat-rendezvous-spec.md`](pr-nat-rendezvous-spec.md).
- `natTraversal.lugdunumCallback` — Lugdunum's LowID↔LowID callback (default **true**).
- `natTraversal.holePunch` — ed2k-server's LowID↔LowID hole punch (default **true**, TCP
  flag `0x20000`), over IPv4 and IPv6; see [`lowid-hole-punch.md`](lowid-hole-punch.md).

## 10. Dual-stack server links (`v6=`)

The admin page copies the server as an `ed2k://` link. When it advertises both families it offers a
third, dual-stack link next to one link per family:

```
ed2k://|server|203.0.113.7|4661|/                          IPv4
ed2k://|server|[2001:db8::7]|4661|/                        IPv6 (always bracketed)
ed2k://|server|203.0.113.7|4661|/|v6=[2001:db8::7]|/       both
```

- The `v6=` field sits **after the `/` that closes the classic link**. Stock eMule returns the server
  link at that `/` and never reads the tail, so it adds the plain IPv4 server.
- The IPv6 is reached on the link's port; the field carries no port of its own.
- A client that understands it stores the IPv6 as the server's other-family address (one server
  entry), which is the address its IPv4→IPv6 handover dials.

The full grammar and ingest rules are in eMuleQt's `docs/protocol/ipv6-spec.md` §6.4.
