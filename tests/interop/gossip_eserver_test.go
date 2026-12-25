package interop

import (
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"enode/ed2k"
)

// Paths inside the containers. eserver's console `saveServers` resolves its filename
// against its working directory, which the Dockerfile sets to /eserver, so the bare name
// is what the command takes and the absolute path is what we read back.
const (
	enodeServerMet       = "/rig/data/server.met"
	eserverServerMetName = "server.met"
	eserverServerMet     = "/eserver/" + eserverServerMetName
)

// eserverRejections are eserver's own log strings for a refused peer. Each one names a
// specific decision in docs/server-gossip.md that would have failed, so the test reports
// which rather than just "the handshake did not complete":
//
//	portUDPobf      the port we gossip FROM must equal the portUDPOBF we ADVERTISE
//	bad name:desc   our 0xa3 reply failed its name or description sanity check
//	bad challenge   we echoed the wrong challenge back in 0x97
//	unknown server  we sent a list or a desc reply before completing the handshake
//	non obfuscated  we sent a gossip opcode in the clear
//	Deny server     an ipfilter refused us before any of the above
var eserverRejections = []string{
	"continue because portUDPobf",
	"bad name:desc",
	"sent a bad challenge",
	"from unknown server",
	"ignore non obfuscated OP_SERVER_LIST_RES",
	"Deny server",
}

// eserverPlainRegistrationRefusal is the one refusal that is expected rather than a
// fault: eserver dropping the plaintext 0xA0 that sendPhase1 sends on purpose.
//
// Whether it appears depends on the build, not on us. The drop is gated by bit 0x200 of
// the undocumented `sflags` option, and the compiled-in default differs: 0x5 in the
// 17.14 i686 build of Oct 2006 (the rig's default binary, which therefore accepts the
// plaintext registration silently), 0x205 in the 17.14 x86_64 build of Apr 2007 and in
// both 17.15 builds. Measured: `sflags=517` makes the Oct 2006 build log the same line.
// The handshake completes either way, because phase 3 repeats the registration
// obfuscated — so the line is logged here and the peer-table checks stay authoritative.
const eserverPlainRegistrationRefusal = "ignore non obfuscated OP_SERVER_LIST_REQ"

// TestGossipWithLugdunumEserver is the case the host-based rig could not reach: with both
// servers on one Docker network, eserver can route back to us, so its half of the
// handshake runs and it can admit us to its own peer table.
//
// Both directions are asserted, and from both sides' own records — our peer table and
// server.met, its peer table and server.met — because the two are independent. Ours can
// fill in from a reply we merely decoded; only its records prove it accepted us.
func TestGossipWithLugdunumEserver(t *testing.T) {
	pool := requireInterop(t)
	network := newNetwork(t, pool, true) // dual-stack, so our 0xa3 carries 0xAE/0xA7

	// eserver first, so eNode can be handed a seed address. It starts with no seed of its
	// own: everything it learns about us must come from our registration or from `ask`.
	eserver := startEserver(t, pool, network, eserverOptions{})
	enode := startEnode(t, pool, network, enodeOptions{Name: "enode", SeedIP: eserver.ip, SeedPort: eserverTCPPort})
	requireNattIPv6Tags(t, enode)
	defer func() {
		if t.Failed() || os.Getenv("ENODE_INTEROP_LOGS") == "1" {
			t.Logf("output: eserver log:\n%s", eserver.logs())
			t.Logf("output: enode log:\n%s", tail(enode.logs(), 120))
		}
	}()

	// --- direction 1: we verify eserver -------------------------------------------------
	//
	// Reaching "verified" requires all four phases to have completed: the plain bootstrap
	// on P+4, the unencrypted obf-ping on P+12 whose reply carries eserver's ServerKey,
	// the obfuscated registration on its advertised portUDPOBF, and the name:desc probe
	// whose well-formed 0xa3 reply is the admission bar.
	stats := waitForStats(t, enode, 2*time.Minute, "a verified peer", func(s liveStats) bool {
		return s.GossipVerified >= 1
	})
	if stats.Servers < 1 {
		t.Errorf("gossip verified a peer but Servers=%d: the peer is not being advertised to clients", stats.Servers)
	}

	// Persistence runs on its own timer, so this polls rather than reading once: the peer
	// reaches "verified" well before the first write tick.
	ourMet := waitForServerMet(t, enode, enodeServerMet, eserver.ip, eserverTCPPort, 45*time.Second)
	if !containsEntry(ourMet, eserver.ip, eserverTCPPort) {
		t.Errorf("eNode's server.met does not contain %s:%d — persistence did not record the verified peer (got %s)",
			eserver.ip, eserverTCPPort, describeEntries(ourMet))
	}

	// --- direction 2: eserver admits us -------------------------------------------------
	//
	// Our registration should already have prompted eserver to probe back. `ask` forces a
	// round immediately rather than waiting on its own cadence, so a failure here is a
	// protocol failure and not a timing one.
	eserver.console(fmt.Sprintf("ask %s:%d", enode.ip, enodeTCPPort))

	adding := fmt.Sprintf("Adding server %s:%d", enode.ip, enodeTCPPort)
	if !waitFor(t, 90*time.Second, adding, func() bool { return strings.Contains(eserver.logs(), adding) }) {
		t.Errorf("eserver never logged %q — it did not admit us to its peer table", adding)
	}

	logs := eserver.logs()

	// The phase-by-phase trace of eserver probing US. Advisory rather than fatal: these are
	// verbose-mode lines and a future donkey.ini or version could stop emitting one without
	// the protocol having changed. The hard assertions are "Adding server" above and the
	// server.met below.
	for _, phase := range []struct{ what, marker string }{
		{"phase 2 obf-ping sent to us", "Send an OBF ping"},
		// "receive cinfo from %s" prints the peer address with no port, so the bare address
		// is what attributes the line to us.
		{"phase 2 our 0x97 reply parsed", "receive cinfo from " + enode.ip},
		{"phase 4 name:desc probe answered", "servdescreply(" + enode.ip},
	} {
		if strings.Contains(logs, phase.marker) {
			t.Logf("output: eserver %s — found %q", phase.what, phase.marker)
		} else {
			t.Logf("output: NOTE eserver log has no %q (%s); not fatal, the peer-table checks are authoritative",
				phase.marker, phase.what)
		}
	}

	// Which probe eserver's name came from. Reported, not required, because eserver decides:
	// it asks in plaintext on P+4 while it has no ServerKey for us and obfuscated on our
	// advertised portUDPOBF once it does, and it stops asking as soon as either is answered
	// (pingreply re-asks only after 600 s). So a run where the plain ping reply lands first
	// never exercises the obfuscated path at all. What is required is the outcome — the name
	// in the row, below — which gossip on the tcp+12 socket missed whenever the obfuscated
	// probe came first: eserver decrypts a reply from tcp+12 with the crypt-ping challenge,
	// not our ServerKey (servgetrandkey).
	obfDesc := fmt.Sprintf("servdescreply(%s:%d)", enode.ip, enodeUDPObfPort)
	if strings.Contains(logs, obfDesc) {
		t.Logf("output: eserver accepted our obfuscated 0xa3 from portUDPOBF — found %q", obfDesc)
	} else {
		t.Logf("output: NOTE no %q this run: eserver was answered on the plain probe first and did not ask again", obfDesc)
	}

	// Its in-memory table, read through the console — the authoritative record of whether
	// eserver accepted us, and the thing that was impossible to reach from the host.
	//
	// Polled rather than sampled once: the console, the UDP workers and our own gossip
	// rounds all run on separate clocks, so the row fills in over several seconds. Matched
	// on the "IP:port {" form rather than the bare address, so it is not confused with the
	// "Adding server <ip>:<port>" line that also names us.
	//
	// Required markers — present on every run, each proving a different phase completed.
	wanted := []struct{ what, marker string }{
		{"our advertised portUDPOBF, from the 0x97 we answered its ping with", fmt.Sprintf("{U%d}", enodeUDPObfPort)},
		{"our advertised portTCPOBF, from the same reply", fmt.Sprintf("{T%d}", enodeTCPObfPort)},
		{"a ServerKey, which only the obf-ping phase can produce", "{K"},
	}
	// Our name, which can only have come from the tags in our 0xa3: the row ends
	// `dynip=… version=… enode`. Required. It used to turn up on roughly one run in three,
	// which was the same defect as above — the name arrived only over the plain path, and
	// only when that won the race.
	const nameMarker = "enode"
	// The richest row observed is kept rather than the latest. `ask` is issued once, before
	// this loop and never inside it, so the row is filled by eserver's own rounds.
	var row string
	sawName := false
	best := -1
	waitFor(t, 45*time.Second, "a complete `vs` table row for us", func() bool {
		eserver.console("vs")
		current := lineContaining(eserver.logs(), fmt.Sprintf("%s:%d {", enode.ip, enodeTCPPort))
		if current == "" {
			return false
		}
		found := 0
		for _, w := range wanted {
			if strings.Contains(current, w.marker) {
				found++
			}
		}
		if found > best {
			best, row = found, current
		}
		sawName = sawName || strings.Contains(current, nameMarker)
		return found == len(wanted) && sawName
	})

	if row == "" {
		t.Errorf("eserver `vs` has no table row for %s:%d at all", enode.ip, enodeTCPPort)
	} else {
		t.Logf("output: eserver `vs` row: %s", strings.TrimSpace(row))
		for _, w := range wanted {
			if !strings.Contains(row, w.marker) {
				t.Errorf("eserver `vs` row lacks %s (%q)", w.what, w.marker)
			}
		}
		if sawName {
			t.Logf("output: eserver also showed our name %q, so the tags in our 0xa3 were parsed", nameMarker)
		} else {
			t.Errorf("eserver never showed our name %q in its `vs` row: the tags in our 0xa3 did not reach it", nameMarker)
		}
	}

	// eserver's server.met. Its writer (fcn.00430300, `cmp dword [rax+0x18], 1`) emits only
	// peers it has flagged `working`, and the sole writer of that flag is the version gate
	// in its 0xa3 handler — so this file is the sharpest available assertion that our
	// ST_VERSION tag is being accepted. It was a known gap until we started advertising
	// GossipVersionStr; see docs/interop-docker-tests.md §5.
	//
	// The filename argument is mandatory: fcn.0042c3a0 hands the rest of the console line
	// to the writer, which returns -1 on an empty one, so a bare `saveServers` writes
	// nothing and logs nothing. Polled, because the console, its UDP workers and our gossip
	// rounds all run on separate clocks.
	//
	// Read through our own ReadServerMet, so eserver's own entry in it also validates our
	// parser against the 2007 writer.
	var theirMet []ed2k.ServerMetEntry
	waitFor(t, 60*time.Second, "eserver's server.met to contain us", func() bool {
		eserver.console("saveServers " + eserverServerMetName)
		theirMet = eserver.serverMet(eserverServerMet)
		return containsEntry(theirMet, enode.ip, enodeTCPPort)
	})
	t.Logf("output: eserver %s -> %s", eserverServerMet, describeEntries(theirMet))
	if !containsEntry(theirMet, enode.ip, enodeTCPPort) {
		t.Errorf("eserver holds us in its live table but never wrote us to %s: it has not flagged us "+
			"`working`, which means the ST_VERSION tag in our 0xa3 no longer parses as >= 17.7 "+
			"(ed2k.GossipVersionStr). A peer below that bar is never named to a client or to another server",
			eserverServerMet)
	}

	// The working count, as corroboration. Sampled from a `vs` issued *after* the poll
	// above and read from the newest of those lines: the flag can flip several seconds
	// after the row itself is complete, so a total taken any earlier reads `0 working
	// servers` on a run where the peer demonstrably is working. Logged, not asserted — the
	// total is over every peer it holds.
	eserver.console("vs")
	if totals := allLinesMatching(eserver.logs(), "working servers"); len(totals) > 0 {
		t.Logf("output: eserver %s", strings.TrimSpace(totals[len(totals)-1]))
	}

	// --- what a client sees --------------------------------------------------------------
	//
	// The only assertion that covers the actual point of gossip: a peer learned over the
	// wire has to reach real clients through OP_SERVERLIST.
	list := fetchServerList(t, enode.hostIP(), enode.hostPort("5555/tcp"))
	t.Logf("output: OP_SERVERLIST from eNode -> %s", list)
	if !list.has(eserver.ip, eserverTCPPort) {
		t.Errorf("OP_SERVERLIST does not advertise the gossiped peer %s:%d", eserver.ip, eserverTCPPort)
	}

	assertNoRejections(t, eserver, "eserver")
	assertNoSelfEntry(t, eserver)
}

// assertNoRejections fails on any of eserver's refusal messages. Absence is meaningful:
// each string corresponds to one decision that has to be right for the handshake to work,
// so a hit points straight at which one is wrong.
func assertNoRejections(t *testing.T, n *node, label string) {
	t.Helper()
	logs := n.logs()
	hits := 0
	for _, bad := range eserverRejections {
		if strings.Contains(logs, bad) {
			hits++
			t.Errorf("%s log contains the refusal %q: %s", label, bad, strings.TrimSpace(lineContaining(logs, bad)))
		}
	}
	if n := len(allLinesMatching(logs, eserverPlainRegistrationRefusal)); n > 0 {
		t.Logf("output: %s dropped our plaintext phase-1 0xA0 %d time(s) (%q) — expected on builds whose sflags has 0x200",
			label, n, eserverPlainRegistrationRefusal)
	}
	if hits == 0 {
		t.Logf("output: %s log carries none of the %d refusal messages", label, len(eserverRejections))
	}
}

// assertNoSelfEntry fails if eserver entered itself in its own peer table. It has no
// dependable self-check, so that is what it did with every list of ours that named it:
// "Adding server <its own address>", then pinging itself and counting the result among
// its working servers. We leave the requester out of the list we send it.
func assertNoSelfEntry(t *testing.T, eserver *node) {
	t.Helper()
	self := fmt.Sprintf("Adding server %s:%d", eserver.ip, eserverTCPPort)
	if line := lineContaining(eserver.logs(), self); line != "" {
		t.Errorf("eserver added itself to its peer table, so a peer list of ours named the server "+
			"that asked for it: %s", strings.TrimSpace(line))
		return
	}
	t.Logf("output: eserver never logged %q — our lists do not name the requester", self)
}

// waitForServerMet polls until a server.met inside a container holds ip:port, returning
// whatever it last read so a failure can report the actual contents.
func waitForServerMet(t *testing.T, n *node, path, ip string, port uint16, timeout time.Duration) []ed2k.ServerMetEntry {
	t.Helper()
	var entries []ed2k.ServerMetEntry
	waitFor(t, timeout, fmt.Sprintf("%s to contain %s:%d", path, ip, port), func() bool {
		entries = n.serverMet(path)
		return containsEntry(entries, ip, port)
	})
	t.Logf("output: %s %s -> %s", n.label, path, describeEntries(entries))
	return entries
}

// lineContaining returns the first line holding needle, for error messages that should
// quote the evidence rather than just assert on it.
func lineContaining(haystack, needle string) string {
	for _, line := range strings.Split(haystack, "\n") {
		if strings.Contains(line, needle) {
			return line
		}
	}
	return ""
}

// requireNattIPv6Tags fails unless n's extended 0xa3 offers the foreign callback over IPv6:
// ST_IPV6 (0xAE) with the node's own address and ST_NATT_IPV6 (0xA7) with bit 0x04.
//
// The eserver cases call it so that eserver accepting our 0xa3 means it accepted one with
// these tags in it. They are left out without a public IPv6, so on an IPv4-only network
// those cases would pass without eserver ever seeing them.
func requireNattIPv6Tags(t *testing.T, n *node) {
	t.Helper()
	if n.ip6 == "" {
		t.Fatalf("%s has no IPv6 address, so it cannot offer the callback over IPv6: is the network dual-stack?", n.label)
	}
	// <challenge:4> after the opcode is what selects the extended reply.
	req := []byte{ed2k.PrED2K, ed2k.OpServerDescReq, 0x0B, 0xAD, 0xC0, 0xDE}
	addr := net.JoinHostPort(n.hostIP(), n.hostPort("5559/udp"))
	body := expectDescRes(t, "extended 0xa3", probeServerDesc(t, addr, req, "extended OP_SERVER_DESC_REQ"))
	if len(body) < 4 {
		t.Fatalf("extended 0xa3 is %d bytes after the opcode, too short for the echoed challenge", len(body))
	}

	var addr6, features []byte
	for _, tag := range decodeTagBlock(t, "extended 0xa3", body[4:]) {
		switch tag.Code {
		case ed2k.TagModIPv6:
			addr6 = tag.Raw
		case ed2k.TagNattIPv6:
			features = tag.Raw
		}
	}
	t.Logf("output: %s (v6 %s) 0xa3 has ST_IPV6=% x ST_NATT_IPV6=% x", n.label, n.ip6, addr6, features)
	if !net.IP(addr6).Equal(net.ParseIP(n.ip6)) {
		t.Fatalf("ST_IPV6 (0xAE) in the 0xa3 of %s is % x, want %s", n.label, addr6, n.ip6)
	}
	if len(features) != 1 || features[0]&ed2k.NattIPv6Foreign == 0 {
		t.Fatalf("ST_NATT_IPV6 (0xA7) in the 0xa3 of %s is % x, want one byte with bit 0x%02x",
			n.label, features, ed2k.NattIPv6Foreign)
	}
}
