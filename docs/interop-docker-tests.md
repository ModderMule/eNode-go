# Interop tests against the original Lugdunum eserver

`tests/interop` runs eNode-go and the real **eserver 17.14** binary as containers on one
Docker network, so the server-to-server gossip handshake can be checked against ground
truth instead of against a reimplementation.

It exists because of a rig limitation rather than a protocol one. With eserver in a
container and eNode-go on the host, the container has **no route back**: UDP and TCP to
`192.168.65.1`, `192.168.65.254` and `host.docker.internal` are all unreachable on Docker
Desktop. So the binary could never probe us, never reached its admission test, and never
entered us in its own records — and the whole eserver→us direction was unverifiable. On a
shared network both directions are routable.

That paid for itself immediately: **three defects turned up that no unit test could have
caught**, all in §4 below.

---

## 1. Running it

```sh
ENODE_INTEGRATION=1 go test ./tests/interop/ -v -timeout 30m
```

`ENODE_INTEROP_ESERVER=17.15` runs the same cases against the 17.15 build instead (the
default is 17.14, the release every measurement below was taken against). All six cases
pass on both, measured 2026-10-08 with gossip on `tcp+14`. `ENODE_INTEROP_LOGS=1` dumps both servers' logs from
the eserver gossip case even when it passes; they are always dumped when it fails.

`ENODE_INTEROP_GOSSIP_PORT=5567` runs every eNode container with gossip sharing the
`tcp+12` socket (`udp.portGossip` equal to `udp.portObfuscated`) and moves the expected
`{U…}` and `servdescreply(…)` port with it. The three gossip cases pass in that layout on
both builds, same date; see [`server-gossip.md`](server-gossip.md) §1.

Both eserver gossip cases also assert that eserver never logs `Adding server <its own
address>`: our peer lists leave out the server that asked for them.

The suite skips itself unless `ENODE_INTEGRATION=1`, matching
`storage/integration_dockertest_test.go` and the (currently commented-out) line in
`.github/workflows/linux.yml`. It skips again, with a clear message, when Docker is not
running or when `lugdunum-eserver/` is absent — that tree is gitignored, so a fresh clone
will not have it. See its `README.md` for where the binaries come from. Case E is the one
exception: it drives eNode alone, so it runs on a fresh clone with nothing but Docker. Case
F's `enode` subtest runs there too; its `eserver` subtest skips.

The first run builds two images (~1 min); later runs reuse the layer cache. Expect around
4½ minutes for the six cases with the images cached, most of it the two-minute propagation
timeout in §3; case E on its own is about 5 seconds.

The Docker socket is found automatically. `dockertest` only ever looks at
`/var/run/docker.sock`, which does not exist on Docker Desktop for macOS, so the rig also
tries the Desktop, Colima, Rancher and rootless locations; `DOCKER_HOST` always wins. The
client is pinned to API 1.41 because Docker Desktop answers `/_ping` at the library's
default 1.25 and then rejects `BuildImage` on it.

Containers are started with `--init`, `AutoRemove` and restart policy `no`, and are
labelled `org.enode.interop`, as is every rig network. `--init` matters because both
entrypoints `exec` the server as PID 1. PID 1 has no default SIGTERM action, so without
tini the eserver under qemu ignores `docker stop` until the 10 s SIGKILL. A run killed
before `t.Cleanup` (Ctrl-C, `-timeout`) leaves its containers running and its network
holding the pinned subnet. The next run's `reapLeftovers` removes them, or run
`scripts/docker-interop-clean.sh` (`--images` also drops the built images).

---

## 2. How the rig is built

| Piece | Where |
|---|---|
| eNode image (multi-stage, `CGO_ENABLED=0`) | `tests/interop/Dockerfile.enode` |
| eNode config template, rendered at container start | `enode.interop.yaml.tmpl` |
| eserver image, 32-bit under `qemu-i386` | `Dockerfile.eserver` |
| eserver config | `donkey.ini.tmpl` |
| Shared Go helpers | `rig_test.go` |
| Hand-rolled eD2K client | `client_test.go` |

Four decisions are load-bearing.

**Each container resolves its own address.** `dockertest` builds an empty
`EndpointConfig`, so it cannot pin a container IP — addresses come from the network's pool.
Both entrypoints therefore read their own interface and render their config from it. The
test only ever passes in the *peer's* address, which it already knows because that
container started first.

**The subnet is `203.0.113.0/24` (TEST-NET-3).** Docker's default `172.17/172.18` pool is
LAN under `ed2k.IsLANIP`, which would force `gossip.allowPrivatePeers: true` and exercise a
configuration no real server runs. TEST-NET-3 keeps the production default of `false`. It
is also not in eserver's own `conf/ipfilter.srv`, which blocks `172.16.0.0/10` — so a
future run with that filter loaded will not silently deny the peer. The IPv6 case uses
`2001:db8:4661::/64`: a ULA would fail `ed2k.IsPublicIPv6`, since Go's `IsPrivate` covers
`fc00::/7`, and the server would then refuse to advertise any IPv6 at all.

**A container Docker never makes reachable is replaced.** Docker Desktop now and then leaves
a container without its published ports, or never connects the forward, for as long as it
lives. `runReachable` gives each container one minute to publish every port and answer, and
starts up to three; each replacement is logged as `unreachable after 1m0s`. A container that
*stops* fails the test at once, because that is the server and not Docker.

**eserver's console is driven through a FIFO.** Its console is on stdin and it cannot
daemonise, but `dockertest` never sets `OpenStdin`, so `docker attach` is unavailable. The
entrypoint runs `mkfifo /rig/console; sleep infinity > /rig/console & exec ./eserver <
/rig/console`, and the test writes to it with `docker exec`. Replies come back on stdout.
Three commands, found in the binary's string table, turn a five-minute test into a
forty-second one:

| Command | Effect |
|---|---|
| `ask <ip>:<port>` | force an immediate gossip round at that server |
| `saveServers` | write the peer list now, instead of on the fixed ~225 s tick |
| `vs [working]` | dump the **in-memory** server table |

One trap worth knowing if you edit `donkey.ini.tmpl`: eserver splits *every* line
containing `=` on it and does not treat `;` as a comment marker for such a line, so a
comment with an equals sign in it is parsed as a setting. Every comment in that file avoids
the character. Related, and measured: `sverbose=true` is accepted and **silently does
nothing** — it is an undocumented integer, not a boolean, and it is the flag that carries
the entire server-to-server trace. `sverbose=1` works. Everything in that file is set to
`1` for this reason.

---

## 3. The six cases

### A · `TestGossipWithLugdunumEserver` — both directions

eserver starts unseeded; eNode seeds from it; `ask` forces the reverse probe.

The network is dual-stack, although eserver itself only speaks IPv4. With a public IPv6 our
extended `0xa3` also carries `ST_IPV6` (`0xAE`) and `ST_NATT_IPV6` (`0xA7`), the offer of the
foreign callback over IPv6, and eserver has to tolerate both. `requireNattIPv6Tags` checks
up front that they are on the wire; on an IPv4-only network they are left out and the case
would pass without testing that. Case C does the same for enode-b. The callback itself is
covered by unit tests only.

Our side is asserted from `/stats.json` (`gossipVerified`) and from `data/server.met`.
eserver's side is asserted from its **live table**, read with `vs`, and the row proves each
phase independently:

```
[  1]  203.0.113.3:5555 {U5569}{T5565}{Kc588ddd9}  0[0]/1000  0  0/0 …  enode
                        └ portUDPOBF  └ portTCPOBF  └ ServerKey      └ our name
```

`{K…}` is printed only when a ServerKey is on file, so phase 2 produced one, and `{U}`/`{T}`
are the ports we published in our `0x97`. Those three are asserted, and so is the name. Its log must also carry
**none** of its six refusal strings (`continue because portUDPobf`, `bad name:desc`, `sent
a bad challenge`, `from unknown server`, `ignore non obfuscated OP_SERVER_LIST_RES`, `Deny
server`) — each names one decision that has to be right.

The sibling line `ignore non obfuscated OP_SERVER_LIST_REQ` is **logged, not asserted**. It
is eserver dropping the plaintext `0xA0` that phase 1 sends on purpose, and whether it
appears depends on the build rather than on us. The drop is gated by bit `0x200` of the
undocumented `sflags` option, whose compiled-in default differs between builds:

| Build | `sflags` default | Plaintext `0xA0` |
| --- | --- | --- |
| 17.14 i686, Oct 2006 (the rig's default) | `0x5` | accepted silently |
| 17.14 x86_64, Apr 2007 | `0x205` | dropped and logged |
| 17.15 i686 and x86_64, Sep 2007 | `0x205` | dropped and logged |

So the rig's default binary is the lenient outlier, not the norm. Measured both ways: 17.15
logs the line, and `sflags=517` makes the Oct 2006 build log it too. The handshake
completes regardless, because phase 3 repeats the registration obfuscated.

The trailing `dynip=… version=… enode` can only have come from the tags in our `0xa3`, and
the name is **asserted**. Which probe it answered is logged, not asserted: eserver asks in
plaintext on `P+4` while it holds no ServerKey for us and obfuscated on our advertised
`portUDPOBF` afterwards, and it stops asking once either is answered, so a run where the
plain ping reply lands first never shows `servdescreply(<our ip>:5569)`.

The name used to be reported rather than asserted, because it turned up on roughly one run
in three. That was put down to eserver's add/update path overwriting the strings. It was a
defect of ours: with gossip on the `tcp+12` socket eserver could not decrypt the obfuscated
reply at all, and the name arrived only over the plaintext probe, which eserver sends only
while it has no ServerKey for us — see §4.

The case then asserts eserver's own `server.met` contains us, forced with `saveServers
server.met`. That file is written only for peers it has flagged `working`, so it is the
assertion that our `ST_VERSION` tag is still clearing eserver's version gate — see §5. The
`Total : … working servers` line is logged beside it as corroboration.

Finally a client logs in over the published port and fetches `OP_SERVERLIST`, which is the
only assertion that covers the actual point of gossip: a peer learned over the wire has to
reach real clients. That client is hand-rolled from the wire format rather than built from
the server's own packet helpers — encoding a request and decoding the reply with the code
under test would let a byte-order mistake cancel itself out.

### B · `TestGossipBetweenTwoENodes` — our own protocol, dual-stack

Two eNode containers, the first unseeded. This is the **only** way to exercise the
`0xA7`/`0xA8` IPv6 extension, since eserver 17.14 predates IPv6 entirely; both ends of one
exchange are asserted. It also covers our inbound serving side and the `server.met` reload
path, by restarting a container and requiring it to seed from the persisted file.

Run this *and* case A, never one alone: with both halves ours, a symmetric bug — encoding
and decoding a field the same wrong way — passes here and fails against eserver.

### C · `TestGossipPropagatesThroughEserver` — the mesh property

enode-b registers with eserver; enode-a is seeded with eserver only and must learn b
without ever being told about it.

This was a skip until we started advertising a Lugdunum-compatible `ST_VERSION` (§5): a
peer eserver has not flagged `working` is invisible to its peer-list builder, so it sent no
list at all and there was nothing for A to learn.

Two things have to hold, and the test checks each on its own evidence. eserver must flag B
`working`: it logs `servdescreply(<B>:…)` and its `vs` row for B carries B's name. And
eserver must then serve B to A: A's log holds `gossip: peer list from <eserver> names […]`
with B in it. Failures on our side stay hard errors: not sending a `0xA4` is ours, and
receiving a non-empty list and dropping it is ours.

A's `server.met` holding B is not accepted as proof of either. eserver names A to B as
well, B then registers with A directly, and A ends up holding B without eserver having
listed it — which is how this case passed on runs where B was never `working`. eserver's
own `server.met` is not used as the `working` evidence here either: 17.14 was seen writing a
B it had not flagged.

### D · `TestAccessFilterDropsEserverBeforeParsing` — the filter on a live socket

eNode starts with eserver's address in `ipfilter.dat` at level 0. Our outbound frames still
go out — we chose to initiate them, and outbound is not filtered — so eserver answers, and
every one of those answers must die at the first statement of the UDP handler.
`filterBlockedIP` climbs, `gossipVerified` stays 0, and no `server.met` is written. On the
far side eserver still *lists* us, from our own registration, but never logs
`receive cinfo from` or `servdescreply(` for us: nothing we sent was a reply.

### E · `TestVersionSurfaces` — the four version surfaces

One eNode container and no eserver, so this is the only case that runs without the vendored
binary. It pins the four places `ST_VERSION` (`0x91`) can reach a client, which deliberately
do **not** all say the same thing:

| Surface | Probe | Pinned |
|---|---|---|
| TCP `OP_SERVERMESSAGE 0x38` | log in on `5555/tcp` | `server version eNode-go v0.1.0 (17.15)`, i.e. `ed2k.LoginVersionStr` |
| `OP_SERVERIDENT 0x41` | same connection | **no** version tag — eMule ignores one there, so we send none |
| UDP `0xa3`, challenge form | `e3 a2 <challenge:4>` to `5559/udp` | challenge echoed, `ST_VERSION` = `ed2k.GossipVersionStr` (`17.15 (eNode-go v0.1.0)`) |
| UDP `0xa3`, legacy form | `e3 a2`, under 6 bytes | name and description only: no tag block, so no version at all |

The case exists for the **guard on the first row**, which is asserted separately from the
equality so that it still fires if someone updates the expected string to match a changed
server. srchybrid runs `_stscanf("%u.%u")` over the text after `server version` and, when
that *succeeds*, reformats the whole value to a bare `%u.%02u`
(`ServerSocket.cpp:180-181`). So the tempting harmonisation — claiming
`17.15 (eNode-go v0.1.0)` on both transports — would make a real client display a plain
`17.15` with our name discarded, which is precisely what the string form of the tag was
chosen to avoid. So the login line carries the same facts with our name first
(`eNode-go v0.1.0 (17.15)`), and the leading name is what makes that scanf fail. The
line goes only to clients over TCP; eserver peers read nothing but the UDP tag. The test therefore fails on
any version part that parses as two dotted integers, and says why.

Its UDP probe is the only one in the package that crosses a published port rather than a
container-to-container hop, so it retries three times and its failure message separates
"no datagram came back" from "the reply was wrong". Everything is decoded by hand, as in
case A: reading a reply with the encoder under test would let a framing mistake cancel
itself out.

### F · `TestDuplicateLoginSameIP` — re-login while the old session is still open

This is the smart-LowID retry shape (`srchybrid/ServerSocket.cpp:326-338`): LowID session A
stays open, then more logins arrive from the same IP. Every host→container connection
comes from the one gateway address, and none can get a HighID, so every login here is a
same-IP LowID. Each server runs in its own subtest, and the two servers are pinned to
**different** results:

| Login | Hash / client port | eserver 17.14 | eNode-go |
|---|---|---|---|
| B | A's / same | refused, A kept | accepted, A closed |
| C | other / same | refused | accepted |
| D | other / other | refused | accepted |
| E | A's / other | refused | accepted, B closed |

eserver behaves as "one LowID per IP", and ours replaces a same-hash session. The reasoning
is in `docs/port-divergences.local.md`, H1a. The different-IP case can't be built here; it
lives in `ed2k/duplicate_login_test.go`.

Two rig traps turned up writing it:

- **The readiness dial lies for eserver.** Docker Desktop's port proxy accepts the TCP
  connection before eserver, still starting under qemu, listens, then resets it. Login A is
  therefore retried while it gets a reset with no frames.
- **eserver needs `CT_VERSION`.** A login without it is answered with `ERROR : Your edonkey
  client is too old` and closed. `openLogin` (in `client_test.go`) therefore sends eMule
  0.50a's login tags and an eMule-marked user hash. It leaves out `SRVCAP_ZLIB`, because
  `readFrame` only reads plain frames.

### What this rig cannot check — what a client *displays*

Those strings are now pinned on the wire, but *which* of them a user ends up seeing is a
client-side decision no case here can reach. Both eMule trees special-case the login line
and let it overwrite whatever the UDP tag set, so a **connected** user sees
`v0.1.0 (eNode-go)` while someone who merely holds us in a server list sees
`17.15 (eNode-go v0.1.0)` — and the client writes what it last saw into its own
`server.met` and re-shares that. srchybrid is MFC/Windows and not containerizable, so its
half stays a code read (`ServerSocket.cpp:176-183`).

**Recommended, and deliberately not built here: cover the display side in the eMuleQt repo,
<https://github.com/ModderMule/emule-qt>.** The harness already exists there —
`tests/tst_ServerLocalTest.cpp` spawns an eNode server through `SERVER_TEST_CMD` and drives
a real `ServerConnect`/`ServerList` against `127.0.0.1:5555/5565/5559/5567`, the same ports
this rig uses. Asserting `Server::version()` after login, and again after a `0xa2` desc
exchange, is a handful of lines there, needs no Docker, and lands in the tree that owns the
display logic; `tests/tst_Server.cpp` already pins tag-level version parsing. Doing it here
instead would mean a third container running the headless `emulecored` (`src/daemon`,
`docker/Dockerfile`), which drags a full Qt build and an IPC client into this loop for the
sake of one display string.

---

## 4. What the rig found

Three defects, none of which a unit test could have reached, plus one design correction.

**The obfuscated source port must be `tcp+14`, on a socket of its own.** Two of eserver's
rules decide it. It skips a peer whose obfuscated frames do not arrive from the `portUDPOBF`
that peer advertised. And it picks the key for a reply by the reply's source port: from a
peer's `tcp+12` it decrypts with the crypt-ping challenge, from the advertised `portUDPOBF`
with the peer's ServerKey. Our `0xa3` is encrypted with the ServerKey, so from `tcp+12` it
was dropped, silently, on 17.14 and 17.15 alike. We were flagged `working` only when our
plain ping reply reached eserver before the obfuscated one, because it then asked for the
name in plaintext. 17.14 i686 accepts the plaintext `0xA0` and so pings us earlier, which
changed which reply won and made case C fail there far more often than on 17.15.

This corrects an earlier entry in this list, which said the port had to be `tcp+12` because
eserver recovers a peer's TCP port by subtracting 12 from the source port. That was read
off one frame — a `0x97` from our 5569 booked to a nonexistent 5557 — and the frame was the
unsolicited `0x97` described next. With that gone, nothing sent from `tcp+14` is
misattributed: no `unknown server` and no `continue because portUDPobf` line on either
build. `udp.portGossip` defaults to `tcp+14`; see [`server-gossip.md`](server-gossip.md) §1.

**A gossip round must never volunteer an `OP_GLOBSERVSTATRES`.** It used to send one
whenever a peer had registered with us, echoing the challenge from that `0xA0`. A peer
keeps a *separate* per-peer ping challenge, so eserver rejected every one — `server %s:%d
sent a bad challenge %x instead of %x` — and the rejection reset its ping bookkeeping for
us. A `0x97` is only ever correct as a direct reply, because only the reply knows which
challenge was asked; the inbound handler already sends those. The unsolicited echo, and the
`TheirChallenge` state that existed only to feed it, are gone.

Note the ordering: the second bug was **masked** by the first. While our frames were being
attributed to a phantom `:5557`, the bad challenge was never even evaluated.

**The dashboard under-reported peers.** `Servers` came from `Storage.ServersCount()`, which
counts only configured entries and reads 0 for everything gossip learns. It now reports
`AdvertisedServerCount()` — the length of the list a client is actually sent — alongside
new `gossip*` and `filter*` counters, which is also what gives the tests something to poll
instead of sleeping.

---

## 5. The `working` flag, and the version tag that sets it

For a long time eserver held us in its live table — ServerKey, both obfuscation ports,
dynIP, version and name — while refusing to write us to its `server.met`, refusing to name
us to other servers, and reporting `0 working servers`.

Nothing in four minutes of `sverbose` trace explains that, because there is no rejection:
the peer is added, keyed, pinged and updated normally, and one flag stays zero.
Disassembling the binary settled it.

**eserver requires the `ST_VERSION` tag in a peer's `0xA3` name:desc reply to parse as
`>= 17.7`.** The flag that `working` depends on has exactly one writer in the binary, in
the `0xA3` handler, reached only after `sscanf(version, "%d.%d", &major, &minor)` passes
`major > 17 || (major == 17 && minor >= 7)`. The minimum minor is hard-coded at startup
and no `donkey.ini` option reaches it. We used to advertise `ENodeVersionInt = 0x00000003`,
which it renders as `0.3` — visible in the `vs` row — and `0 < 17` fails.

The same flag gates all three symptoms, and the third is why case C was a skip: eserver has
one peer-list builder, shared by `OP_SERVERLIST 0x32` for clients and `OP_SERVER_LIST_RES
0xA1` for servers, and it skips non-`working` entries. With nothing to report the `0xA1`
wrapper sends no datagram at all — which is exactly the silence case C recorded. It was
never a missing reply path.

**We now advertise `ed2k.GossipVersionStr`** — `"17.15 (eNode-go v0.1.0)"`, a *string* tag.
eserver accepts either form: the uint32 branch `sprintf`s `"%d.%d"` into a buffer that the
string branch's parse then reads, so both converge on the same `sscanf`, which stops at the
space and ignores the rest. That is what makes the string worth using — the same reply
answers *clients*, and eMule displays the tag verbatim in its server-list Version column, so
the part eserver discards is where we say who we really are. The `17.15` prefix is a
protocol-compatibility claim, not our version; the trailing part is derived from
`ENodeVersionStr`, so releases carry it (`scripts/publish-release.sh` checks that).

Measured on the rig: `0 working servers` → `1 working servers`, we appear in eserver's own
`server.met` with name and description, and case C stopped being a skip. Both interop cases
now assert eserver's `server.met` rather than reporting it, since that file has the same
`working` gate and is therefore the sharpest check that the tag is still being accepted.
`ed2k.TestServerDescResVersion` is the cheap unit-level guard, because neither side logs
anything when the bar is missed.

Two smaller findings from the same session, both worth knowing before editing the rig:

- **`saveServers` takes a filename.** Bare `saveServers` writes nothing and logs nothing;
  the argument is the `fopen` path, not the configured `autoservlist` name. Use
  `saveServers server.met`.
- **The `sping` counter is not a health probe we were failing.** It advances only when the
  ServerKey in our `0x97` differs from the one eserver already holds, and every
  registration resets it. The `7/0` reading recorded earlier was incidental; a settled row
  reads `0/0`.

The address-level derivation is in `docs/eserver-working-flag-disassembly.local.md`
(gitignored, like the binary it describes), with the raw disassembly and decompiled
functions under `lugdunum-eserver/re/`.

---

## 6. Adding a case

`rig_test.go` has the pieces: `newNetwork`, `startEserver`, `startEnode`, `node.console`,
`node.logs`, `node.stats`, `node.serverMet`, `node.restart`, `waitForStats`, `waitFor`.

Two habits matter here more than in a normal test. **Poll, never sleep-then-read** — the
console, the UDP workers and the gossip rounds all run on separate clocks, and a row that
is present is not necessarily complete: it appears at registration but only gains a name
when a later name:desc probe is answered. And **say which side a failure is about**: these
tests drive a twenty-year-old binary, so a failure message should make clear whether it is
our defect or its behaviour, as case C does.

## 7. Measuring eserver's memory

`tests/interop/membench/run.sh` is not a test. It answers one question: how much memory
does the original eserver hold per indexed file? It is a shell script rather than a Go
case because a full run takes several minutes and its result is a reading, not a
pass or fail.

```sh
tests/interop/membench/run.sh 922000 2500        # files, connected clients
ENODE_INTEROP_ESERVER=17.14 tests/interop/membench/run.sh 100000 271
```

It starts a fresh eserver from the same `Dockerfile.eserver` and entrypoint as the suite,
reads the empty baseline, publishes the files from a second container, waits for the
server to settle, reads it again and removes the containers and the network.

| Variable | Default | Meaning |
|---|---|---|
| `ENODE_INTEROP_ESERVER` | `17.15` | `17.14` or `17.15` |
| `LUGMEM_SETTLE` | `120` | seconds between the last publish and the loaded reading |
| `LUGMEM_CONCURRENCY` | `32` | clients logging in at once |
| `LUGMEM_VERBOSE` | `0` | `1` turns the eserver trace on; only for small runs |
| `LUGMEM_KEEP` | `0` | `1` leaves the containers and network up |

**Workload.** The same as `tests/membench` and the Rust server's `examples/loadgen.rs`:
every file has a unique hash and one source, 70% of the names are distinct, and a name
is 7 words from a vocabulary of 0.72·N followed by `.bin`. `loader.py` ports the
generator exactly, so file *i* has the same hash and name in all three.

**Clients.** Each one has its own source IPv4 (`10.77.16.1` upward, added to the loader
container's interface), so `max_clients_per_ip` and the flood limits never apply. The
loader listens on 4662 and answers the server's connect-back, so every client is HighID.
A client logs in as eMule 0.50a, sends its files in one zlib-packed `OP_OFFERFILES`, and
stays connected, because eserver drops a client's files when it disconnects.

**Readings.** `out/<tag>/measure-baseline.txt` and `measure-loaded.txt` each hold:

- the `nbuser` stats line. eserver writes it to anyone who connects to TCP 5656; no
  request is needed. `memory=` is what its allocator has reserved, and `nbfiles=` and
  `users=` confirm that the load arrived. Check those two before trusting the rest.
- `VmRSS` and `VmHWM` of the QEMU process, which is PID 1 in the container. The empty
  baseline is about 18.6 MB of emulator, so subtract it.
- the replies to the console commands `stats`, `slab` and `debug`. `debug` prints the
  reject counters and the `gmallocmem` line.

`status.json` is the loader's own count of logged-in, published, failed and dropped
clients.

**Limits of the number.** It is the 32-bit build, so a native 64-bit eserver would use
more. The server is idle: no searches or source requests are sent. Every file has one
source. Results from 2026-10-11 are in `ed2k-server-rust-comparison.local.md` §7.6.
