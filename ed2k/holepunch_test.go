package ed2k

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"enode/storage"
)

const holePunchFlags = FlagHolePunch | FlagHolePunchExt | FlagNatCallback

// punchRig is two LowID sessions, A (3) and B (5), on a server with the hole punch.
// Timers are collected instead of armed.
type punchRig struct {
	*natRig
	timers []punchTimer
}

type punchTimer struct {
	d  time.Duration
	fn func()
}

func newPunchRig(t *testing.T, flags uint32, aExt, bExt bool) *punchRig {
	t.Helper()
	r := &punchRig{natRig: newNatRig(t, flags, true)}
	editTCPConfig(r.rt, func(c *TCPRuntimeConfig) {
		c.IPv6, c.SupportCrypt = true, true
		c.Hash = []byte("1111111111111111")
		c.ServerIPv6 = net.ParseIP("2001:db8::53")
	})
	r.rt.holePunch.afterFunc = func(d time.Duration, fn func()) { r.timers = append(r.timers, punchTimer{d, fn}) }
	for i, c := range []*tcpClient{r.a, r.b} {
		c.holePunchExt = []bool{aExt, bExt}[i]
		c.info.Port = uint16(4662 + i)
		c.info.CryptOptions = byte(0x01 + 2*i)
		r.rt.registerSession(c.info.Hash, c)
		r.rt.natCallback.setToken(c, [16]byte{byte(i + 1)})
	}
	return r
}

// editTCPConfig changes the live TCP config.
func editTCPConfig(s *ServerRuntime, edit func(*TCPRuntimeConfig)) {
	cfg := *s.tcpCfg.Load()
	edit(&cfg)
	s.tcpCfg.Store(&cfg)
}

// ask sends 0x60 <target><port> on c's session.
func (r *punchRig) ask(c *tcpClient, target uint32, port uint16) {
	body := binary.LittleEndian.AppendUint32(nil, target)
	c.handleED2K(OpHolePunchRequest, NewBufferFromBytes(binary.LittleEndian.AppendUint16(body, port)))
	r.rt.drainUDPTCPWrites()
}

// fire runs the armed timers, not those they arm, and returns their delays.
func (r *punchRig) fire() []time.Duration {
	timers := r.timers
	r.timers = nil
	var out []time.Duration
	for _, tm := range timers {
		out = append(out, tm.d)
		tm.fn()
	}
	r.rt.drainUDPTCPWrites()
	return out
}

// keepalive sends the proof form of 0x9F for c from remote.
func (r *punchRig) keepalive(c *tcpClient, remote string, counter uint32) {
	addr, _ := net.ResolveUDPAddr("udp", remote)
	var token [16]byte
	copy(token[:], r.rt.natCallback.token(c))
	p := append([]byte{PrED2K, OpNatKeepalive}, c.info.Hash...)
	p = binary.LittleEndian.AppendUint32(p, counter)
	p = append(p, natProofMAC(token, c.info.Hash, counter)...)
	r.handler(p, addr, r.server)
	r.rt.drainUDPTCPWrites()
}

// packetsOf returns the payloads of every packet with opcode in a captured stream.
func packetsOf(raw []byte, opcode byte) [][]byte {
	var out [][]byte
	for off := 0; off+6 <= len(raw); {
		size := int(binary.LittleEndian.Uint32(raw[off+1 : off+5]))
		if size < 1 || off+5+size > len(raw) {
			break
		}
		if raw[off+5] == opcode {
			out = append(out, raw[off+6:off+5+size])
		}
		off += 5 + size
	}
	return out
}

func ipLE(s string) uint32 {
	v, _ := IPv4ToUint32LE(net.ParseIP(s))
	return v
}

// The three sizes of 0x61, byte for byte.
func TestBuildHolePunchInfoPacket(t *testing.T) {
	hash := bytes.Repeat([]byte{0xab}, 16)
	base := HolePunchInfo{PeerIPv4: ipLE("198.51.100.7"), PeerTCP: 4662, PeerUDP: 4672, PeerHash: hash, Role: 1, PeerID: 9, PeerCrypt: 0x0b}
	want := append([]byte{198, 51, 100, 7, 0x36, 0x12, 0x40, 0x12}, hash...)
	want = append(want, 1, 9, 0, 0, 0, 3)
	own := base
	own.OwnIPv4, own.OwnUDP = ipLE("203.0.113.9"), 5000
	v6 := base
	remote, _ := net.ResolveUDPAddr("udp", "[2001:db8::1]:6000")
	v6.PeerUDP6 = remote.AddrPort()
	v6Tail := append(append([]byte{}, net.ParseIP("2001:db8::1")...), 0x70, 0x17)
	for _, tc := range []struct {
		name string
		in   HolePunchInfo
		want []byte
	}{
		{"plain", base, want},
		{"own", own, append(append([]byte{}, want...), 203, 0, 113, 9, 0x88, 0x13)},
		{"ipv6 without own", v6, append(append(append([]byte{}, want...), make([]byte, 6)...), v6Tail...)},
	} {
		p, err := BuildHolePunchInfoPacket(tc.in)
		if err != nil {
			t.Fatal(err)
		}
		got := packetsOf(p.Bytes(), OpHolePunchInfo)
		t.Logf("input: %s, output: % x", tc.name, got)
		if len(got) != 1 || !bytes.Equal(got[0], tc.want) {
			t.Fatalf("%s: % x, want % x", tc.name, got, tc.want)
		}
	}
}

// A pair without the extension gets the 0x61 at once, with announced ports first and
// keepalive ports once known, and two resends.
func TestHolePunchPlainPair(t *testing.T) {
	r := newPunchRig(t, holePunchFlags, true, false)
	r.rt.natCallback.announceUDPPort(r.b, 7005)
	r.ask(r.a, 5, 7003)
	a, b := packetsOf(r.aTCP.written(), OpHolePunchInfo), packetsOf(r.bTCP.written(), OpHolePunchInfo)
	t.Logf("input: 0x60 A->B, output: A % x, B % x", a, b)
	if len(a) != 1 || len(b) != 1 || len(a[0]) != 30 || len(b[0]) != 30 {
		t.Fatalf("0x61 A=%d B=%d, want one of 30 bytes each", len(a), len(b))
	}
	if p := binary.LittleEndian.Uint16(a[0][6:]); p != 7005 || a[0][24] != 0 || a[0][25] != 5 || a[0][29] != 0x03 {
		t.Fatalf("A got port=%d role=%d id=%d crypt=%d", p, a[0][24], a[0][25], a[0][29])
	}
	if p := binary.LittleEndian.Uint16(b[0][6:]); p != 7003 || b[0][24] != 1 || b[0][25] != 3 || !bytes.Equal(b[0][8:24], r.a.info.Hash) {
		t.Fatalf("B got port=%d role=%d id=%d", p, b[0][24], b[0][25])
	}
	// B set 0x1000 but no extension and sent no 0x9F: the bridge.
	if n := natPacketCount(r.bTCP.written(), OpNatCallbackRequested); n != 1 {
		t.Fatalf("bridge 0x37 sent %d times, want 1", n)
	}

	// B's keepalive proves another address; the resend carries it, and B its own.
	r.keepalive(r.b, "198.51.100.5:9005", 1)
	d1 := r.fire()
	a, b = packetsOf(r.aTCP.written(), OpHolePunchInfo), packetsOf(r.bTCP.written(), OpHolePunchInfo)
	if len(a) != 2 || binary.LittleEndian.Uint32(a[1]) != ipLE("198.51.100.5") || binary.LittleEndian.Uint16(a[1][6:]) != 9005 {
		t.Fatalf("resend to A % x", a)
	}
	if len(b[1]) != 36 || binary.LittleEndian.Uint16(b[1][34:]) != 9005 {
		t.Fatalf("resend to B % x, want its own endpoint", b[1])
	}
	d2 := r.fire()
	t.Logf("input: keepalive, timers, output: resends after %v and %v more, %d armed", d1, d2, len(r.timers))
	if len(d1) != 1 || d1[0] != 1200*time.Millisecond || len(d2) != 1 || d2[0] != 1800*time.Millisecond ||
		len(r.timers) != 0 || len(r.rt.holePunch.pending) != 0 {
		t.Fatalf("resends %v %v, left %d timers %d pending", d1, d2, len(r.timers), len(r.rt.holePunch.pending))
	}
	// Now that B sent a 0x9F, no more bridge.
	r.ask(r.a, 5, 7003)
	if n := natPacketCount(r.bTCP.written(), OpNatCallbackRequested); n != 1 {
		t.Fatalf("0x37 sent %d times after a keepalive, want still 1", n)
	}
}

// With the extension on both sides the target is woken and the 0x61 waits for its
// keepalive, or 3 s. A repeated 0x60 adds nothing meanwhile.
func TestHolePunchExtension(t *testing.T) {
	for _, fresh := range []bool{true, false} {
		r := newPunchRig(t, holePunchFlags, true, true)
		r.rt.natCallback.announceUDPPort(r.b, 7005)
		r.ask(r.a, 5, 7003)
		r.ask(r.a, 5, 7003)
		wake := packetsOf(r.bTCP.written(), OpNatCallbackRequested)
		if len(wake) != 1 || binary.LittleEndian.Uint16(wake[0][4:]) != 7003 || binary.LittleEndian.Uint32(wake[0][6:]) != 3 {
			t.Fatalf("0x37 % x, want one naming A", wake)
		}
		if n := natPacketCount(r.aTCP.written(), OpHolePunchInfo); n != 0 {
			t.Fatalf("0x61 sent before the keepalive")
		}
		want := uint16(7005)
		if fresh {
			want = 9005
			// Over IPv6 it releases nothing.
			r.keepalive(r.b, "[2001:db8::5]:6005", 1)
			if n := natPacketCount(r.aTCP.written(), OpHolePunchInfo); n != 0 {
				t.Fatal("IPv6 keepalive released the wait")
			}
			r.keepalive(r.b, "127.0.0.1:9005", 2)
		}
		if n := natPacketCount(r.aTCP.written(), OpHolePunchInfo); fresh != (n == 1) {
			t.Fatalf("fresh=%t: %d 0x61 before the timeout", fresh, n)
		}
		d := r.fire()
		a := packetsOf(r.aTCP.written(), OpHolePunchInfo)
		t.Logf("input: fresh=%t, output: timers %v, A got %d x 0x61, first % x", fresh, d, len(a), a[0])
		if d[0] != 3*time.Second || binary.LittleEndian.Uint16(a[0][6:]) != want {
			t.Fatalf("fresh=%t: timers %v port %d, want %d", fresh, d, binary.LittleEndian.Uint16(a[0][6:]), want)
		}
		for len(r.timers) > 0 {
			r.fire()
		}
		a = packetsOf(r.aTCP.written(), OpHolePunchInfo)
		if len(a) != 3 || len(r.rt.holePunch.pending) != 0 || len(r.rt.holePunch.waiters) != 0 {
			t.Fatalf("fresh=%t: %d 0x61, want 3; pending=%d waiters=%d", fresh, len(a), len(r.rt.holePunch.pending), len(r.rt.holePunch.waiters))
		}
	}
}

func TestHolePunchRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target uint32
		prep   func(*punchRig)
		want   byte
	}{
		{"self", 3, nil, HolePunchFailBadRequest},
		{"unknown", 99, nil, HolePunchFailNotConnected},
		{"highid not here", ipLE("203.0.113.200"), nil, HolePunchFailNotConnected},
		{"highid here", ipLE("203.0.113.200"), func(r *punchRig) { r.rt.connsPerIP = map[string]int{"203.0.113.200": 1} }, HolePunchFailHighID},
		{"no udp port", 5, nil, HolePunchFailNoUDP},
		{"ipv6 session", 5, func(r *punchRig) { r.b.peerIP = net.ParseIP("2001:db8::5") }, HolePunchFailNoIPv4},
	} {
		r := newPunchRig(t, holePunchFlags, false, false)
		if tc.prep != nil {
			tc.prep(r)
		}
		r.ask(r.a, tc.target, 7003)
		got := packetsOf(r.aTCP.written(), OpHolePunchFail)
		t.Logf("input: %s target=%d, output: % x", tc.name, tc.target, got)
		if len(got) != 1 || len(got[0]) != 5 || binary.LittleEndian.Uint32(got[0]) != tc.target || got[0][4] != tc.want {
			t.Fatalf("%s: 0x62 % x, want reason %d", tc.name, got, tc.want)
		}
		if len(r.timers) != 0 || natPacketCount(r.bTCP.written(), OpHolePunchInfo) != 0 {
			t.Fatalf("%s: refused, but %d timers armed or B told", tc.name, len(r.timers))
		}
	}
}

// Both sides with a proven IPv6 endpoint get the 54-byte form, also when one has no IPv4.
func TestHolePunchIPv6(t *testing.T) {
	r := newPunchRig(t, holePunchFlags, true, true)
	r.b.peerIP = net.ParseIP("2001:db8::5")
	r.keepalive(r.b, "[2001:db8::5]:6005", 1)
	r.ask(r.a, 5, 7003)
	if got := packetsOf(r.aTCP.written(), OpHolePunchFail); len(got) != 1 || got[0][4] != HolePunchFailNoIPv4 {
		t.Fatalf("one-sided IPv6: % x, want reason 5", got)
	}
	r.keepalive(r.a, "[2001:db8::3]:6003", 7)
	r.keepalive(r.a, "[2001:db8::bad]:1", 7) // replay
	r.ask(r.a, 5, 7003)
	a, b := packetsOf(r.aTCP.written(), OpHolePunchInfo), packetsOf(r.bTCP.written(), OpHolePunchInfo)
	t.Logf("input: both proved IPv6, B has no IPv4, output: A % x, B % x", a, b)
	if len(a) != 1 || len(b) != 1 || len(a[0]) != 54 || len(b[0]) != 54 {
		t.Fatalf("0x61 % x / % x, want 54 bytes each", a, b)
	}
	if binary.LittleEndian.Uint32(a[0]) != 0 || !bytes.Equal(a[0][30:36], make([]byte, 6)) ||
		!net.IP(a[0][36:52]).Equal(net.ParseIP("2001:db8::5")) || binary.LittleEndian.Uint16(a[0][52:]) != 6005 {
		t.Fatalf("A got % x", a[0])
	}
	if !net.IP(b[0][36:52]).Equal(net.ParseIP("2001:db8::3")) || binary.LittleEndian.Uint16(b[0][52:]) != 6003 {
		t.Fatalf("B got % x", b[0])
	}
}

// Off, or over the session's relay allowance, a 0x60 is ignored.
func TestHolePunchOffAndRateLimited(t *testing.T) {
	r := newPunchRig(t, FlagNatCallback, true, true)
	r.ask(r.a, 99, 7003)
	off := natPacketCount(r.aTCP.written(), OpHolePunchFail)
	r = newPunchRig(t, holePunchFlags, true, true)
	for range relayBurst + 5 {
		r.ask(r.a, 99, 7003)
	}
	got := natPacketCount(r.aTCP.written(), OpHolePunchFail)
	t.Logf("input: off / %d requests, output: %d / %d answers", relayBurst+5, off, got)
	if off != 0 || got < relayBurst || got > relayBurst+2 {
		t.Fatalf("answers off=%d burst=%d", off, got)
	}
}

// A requester that logged out ends its pair: the target hears nothing more.
func TestHolePunchRequesterGone(t *testing.T) {
	r := newPunchRig(t, holePunchFlags, true, true)
	r.rt.natCallback.announceUDPPort(r.b, 7005)
	r.ask(r.a, 5, 7003)
	r.a.releaseSession()
	r.fire()
	n := natPacketCount(r.bTCP.written(), OpHolePunchInfo)
	t.Logf("input: A gone before the wait ended, output: B got %d x 0x61, pending=%d", n, len(r.rt.holePunch.pending))
	if n != 0 || len(r.rt.holePunch.pending) != 0 || len(r.timers) != 0 {
		t.Fatalf("B told %d times, pending=%d timers=%d", n, len(r.rt.holePunch.pending), len(r.timers))
	}
}

// The pending cap falls back to one plain 0x61 per request.
func TestHolePunchPendingCap(t *testing.T) {
	r := newPunchRig(t, holePunchFlags, true, true)
	r.rt.natCallback.announceUDPPort(r.b, 7005)
	for i := range uint32(holePunchMaxPending) {
		r.rt.holePunch.begin(holePunchPair{r.b, 1000 + i}, punchEnds{})
	}
	r.ask(r.a, 5, 7003)
	n, wakes := natPacketCount(r.aTCP.written(), OpHolePunchInfo), natPacketCount(r.bTCP.written(), OpNatCallbackRequested)
	t.Logf("input: cap reached, output: %d x 0x61, %d wakes, %d timers", n, wakes, len(r.timers))
	if n != 1 || wakes != 0 || len(r.timers) != 0 {
		t.Fatalf("0x61=%d wakes=%d timers=%d, want 1/0/0", n, wakes, len(r.timers))
	}
}

// TagNattIPv6 follows the server's own IPv6; the ident also names it as ST_IPV6 0xae.
func TestServerIdentNattIPv6(t *testing.T) {
	r := newPunchRig(t, holePunchFlags, true, true)
	read := func() map[string]any { return parseServerIdentTags(t, r.a.buildServerIdent(nil)) }
	plain := read()
	u := *r.rt.udpCfg.Load()
	u.UDPPortObf = 4675
	r.rt.udpCfg.Store(&u)
	obf := read()
	editTCPConfig(r.rt, func(c *TCPRuntimeConfig) { c.ServerIPv6 = nil })
	none := read()
	t.Logf("input: IPv6 / +obfuscated port / no IPv6, output: 0xa7 = %v / %v / %v, 0xae=%x", plain["0xa7"], obf["0xa7"], none["0xa7"], plain["ipv6"])
	if tagUint(plain["0xa7"]) != 1 || tagUint(obf["0xa7"]) != 3 || none["0xa7"] != nil || none["ipv6"] != nil {
		t.Fatalf("0xa7 %v / %v / %v", plain["0xa7"], obf["0xa7"], none["0xa7"])
	}
	if b, _ := plain["ipv6"].([]byte); !net.IP(b).Equal(net.ParseIP("2001:db8::53")) {
		t.Fatalf("ST_IPV6 %x", b)
	}
}

// The login's 0xf9 tag names the client's UDP port in its low half.
func TestLoginUDPPort(t *testing.T) {
	got := loginUDPPort([]NamedTag{{Name: "udpports", Value: uint64(4673)<<16 | 4672}})
	none := loginUDPPort(nil)
	t.Logf("input: 0xf9 = 4673<<16|4672 / none, output: %d / %d", got, none)
	if got != 4672 || none != 0 {
		t.Fatalf("port %d / %d", got, none)
	}
}

// Token, counter and announced port survive a process handover, so the proofs the
// client keeps sending stay valid and old ones stay refused.
func TestHolePunchStateHandover(t *testing.T) {
	r := newPunchRig(t, holePunchFlags, true, true)
	r.rt.natCallback.announceUDPPort(r.b, 7005)
	r.keepalive(r.b, "127.0.0.1:9005", 4)
	raw, err := EncodeSessionState(r.b.exportState())
	if err != nil {
		t.Fatal(err)
	}
	st, err := DecodeSessionState(raw)
	if err != nil {
		t.Fatal(err)
	}
	rt := NewServerRuntime(TCPRuntimeConfig{Port: 4661, AllowLowIDs: true, Flags: holePunchFlags}, UDPRuntimeConfig{}, storage.NewMemoryEngine())
	c, _ := newReflectClient(t, rt, "127.0.0.1")
	c.applyState(st)
	proof := func(n uint32) []byte {
		return append(binary.LittleEndian.AppendUint32(nil, n), natProofMAC(st.Nat.Token, st.Info.Hash, n)...)
	}
	oldOK, _, why := rt.natCallback.checkKeepalive(c, st.Info.Hash, proof(4), false, true)
	newOK, _, _ := rt.natCallback.checkKeepalive(c, st.Info.Hash, proof(5), false, true)
	t.Logf("input: proof 4 / 5 after the handover, output: %t (%s) / %t, port %d", oldOK, why, newOK, rt.natCallback.announcedUDPPort(c))
	if oldOK || !newOK || rt.natCallback.announcedUDPPort(c) != 7005 || !rt.natCallback.sentKeepalive(c) {
		t.Fatalf("handover lost state: old=%t new=%t", oldOK, newOK)
	}
}
