package ed2k

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"
)

// foreign6Rig is a foreignRig on a server that offers the callback over IPv6, whose
// target T (5) proved the IPv6 endpoint [2001:db8:cafe::42]:51234.
type foreign6Rig struct {
	*foreignRig
	conn *recordConn
	hash []byte
}

// recordConn is a UDPReplyConn that keeps what is sent instead of sending it.
type recordConn struct {
	data [][]byte
	to   []*net.UDPAddr
}

func (r *recordConn) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	r.data = append(r.data, append([]byte(nil), b...))
	r.to = append(r.to, addr)
	return len(b), nil
}

func (r *recordConn) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv6loopback, Port: 4675} }

func newForeign6Rig(t *testing.T) *foreign6Rig {
	t.Helper()
	f := newForeignRig(t, FlagNatCallback|FlagHolePunch|FlagHolePunchExt, FlagForeignCallback)
	editTCPConfig(f.rt, func(c *TCPRuntimeConfig) {
		c.IPv6, c.SupportCrypt = true, true
		c.ServerIPv6 = net.ParseIP("2001:db8::53")
	})
	u := *f.rt.udpCfg.Load()
	u.UDPPortObf = 4675
	f.rt.udpCfg.Store(&u)
	f.rt.natCallback.setToken(f.b, [16]byte{1, 2, 3})
	f.proof(udp6("2001:db8:cafe::42", 51234), 1, true)
	return &foreign6Rig{f, &recordConn{}, bytes.Repeat([]byte{0xaa}, 16)}
}

func udp6(ip string, port int) *net.UDPAddr { return &net.UDPAddr{IP: net.ParseIP(ip), Port: port} }

// ask sends 0xa6 <target><requester><extra> from remote and returns how many answers and
// wakes it caused.
func (f *foreign6Rig) ask(remote *net.UDPAddr, target, requester uint32, plain bool, extra ...byte) (answers, wakes int) {
	a, w := len(f.conn.data), natPacketCount(f.bTCP.written(), OpHolePunchInfo)
	p := binary.LittleEndian.AppendUint32([]byte{PrED2K, OpNatCallbackRequest}, target)
	p = append(binary.LittleEndian.AppendUint32(p, requester), extra...)
	if !plain {
		p = encryptClientToServer(p, natCallbackKey(remote.IP))
	}
	f.handler(p, remote, f.conn)
	f.rt.drainUDPTCPWrites()
	return len(f.conn.data) - a, natPacketCount(f.bTCP.written(), OpHolePunchInfo) - w
}

func (f *foreign6Rig) tail(crypt byte) []byte { return append([]byte{crypt}, f.hash...) }

// The wake and the answer byte for byte, the answer at once and with its two resends.
func TestForeignCallbackIPv6(t *testing.T) {
	f := newForeign6Rig(t)
	remote := udp6("2001:db8:beef::99", 41234)
	answers, wakes := f.ask(remote, 5, 0, false, f.tail(0x07)...)
	if answers != 1 || wakes != 1 {
		t.Fatalf("answers=%d wakes=%d, want 1/1", answers, wakes)
	}
	wake := packetsOf(f.bTCP.written(), OpHolePunchInfo)[0]
	want := append(make([]byte, 8), f.hash...)
	want = append(want, 1, 0xff, 0xff, 0xff, 0xff, 0x07)
	want = append(want, make([]byte, 6)...)
	want = append(append(want, remote.IP.To16()...), 0x12, 0xa1)
	t.Logf("input: 0xa6 over IPv6 from %s for 5, output: T gets 0x61 % x", remote, wake)
	if len(wake) != 54 || !bytes.Equal(wake, want) {
		t.Fatalf("0x61 % x, want % x", wake, want)
	}

	for _, fn := range f.resendFns {
		fn()
	}
	if len(f.conn.data) != 3 || f.resends[0] != 1200*time.Millisecond || f.resends[1] != 3*time.Second {
		t.Fatalf("%d copies, resends at %v", len(f.conn.data), f.resends)
	}
	answer := append([]byte{PrED2K, OpNatCallbackRequestedUDP}, make([]byte, 6)...)
	answer = append(append(answer, 5, 0, 0, 0, 0x03|0x80), f.b.info.Hash...)
	answer = append(append(answer, net.ParseIP("2001:db8:cafe::42")...), 0x22, 0xc8)
	for i, d := range f.conn.data {
		got := decryptServerReply(t, d, natCallbackKey(remote.IP))
		t.Logf("output: copy %d to %s: % x", i, f.conn.to[i], got)
		if len(got) != 47 || !bytes.Equal(got, answer) || f.conn.to[i].String() != remote.String() {
			t.Fatalf("0xa7 % x, want % x", got, answer)
		}
	}
	if n := natPacketCount(f.bTCP.written(), OpNatCallbackRequested); n != 0 {
		t.Fatalf("T also got %d x 0x37", n)
	}
}

// A target with a fresh IPv4 0x9F finds its own endpoint in the wake.
func TestForeignCallbackIPv6OwnEndpoint(t *testing.T) {
	f := newForeign6Rig(t)
	f.proof(&net.UDPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 45678}, 2, true)
	f.ask(udp6("2001:db8:beef::99", 41234), 5, 0, false, f.tail(0x03)...)
	wake := packetsOf(f.bTCP.written(), OpHolePunchInfo)
	t.Logf("input: T proved 203.0.113.7:45678, output: % x", wake)
	if len(wake) != 1 || !bytes.Equal(wake[0][:8], make([]byte, 8)) || !bytes.Equal(wake[0][30:36], []byte{203, 0, 113, 7, 0x6e, 0xb2}) {
		t.Fatalf("0x61 % x", wake)
	}
}

// Every refusal is silent on both sides.
func TestForeignCallbackIPv6Refusals(t *testing.T) {
	setCrypt := func(c byte) func(*foreign6Rig) { return func(f *foreign6Rig) { f.b.info.CryptOptions = c } }
	for _, tc := range []struct {
		name      string
		edit      func(*foreign6Rig)
		target    uint32
		requester uint32
		plain     bool
		extra     func(*foreign6Rig) []byte
		want      int
	}{
		{name: "accepted", target: 5, want: 1},
		{name: "require against support only", edit: setCrypt(0x01), target: 5, want: 1,
			extra: func(f *foreign6Rig) []byte { return f.tail(0x05) }},
		{name: "plain", target: 5, plain: true},
		{name: "own ID, the same-server form", target: 5, requester: 3},
		{name: "no hash", target: 5, extra: func(*foreign6Rig) []byte { return []byte{3} }},
		{name: "15-byte hash", target: 5, extra: func(f *foreign6Rig) []byte { return f.tail(3)[:16] }},
		{name: "zero hash", target: 5, extra: func(*foreign6Rig) []byte { return make([]byte, 17) }},
		{name: "unknown target", target: 77},
		{name: "HighID target", target: 0x05060708},
		{name: "crypt mismatch", edit: setCrypt(0), target: 5, extra: func(f *foreign6Rig) []byte { return f.tail(0x07) }},
		{name: "requester logged in here", target: 5, extra: func(f *foreign6Rig) []byte { return append([]byte{3}, f.b.info.Hash...) }},
		{name: "no IPv6 0x9F", target: 5, edit: func(f *foreign6Rig) { delete(f.rt.natCallback.udp6, f.b) }},
		{name: "old IPv6 0x9F", target: 5, edit: func(f *foreign6Rig) {
			e := f.rt.natCallback.udp6[f.b]
			e.at = e.at.Add(-natKeepaliveTTL - time.Second)
			f.rt.natCallback.udp6[f.b] = e
		}},
		{name: "foreign callback off", target: 5, edit: func(f *foreign6Rig) {
			u := *f.rt.udpCfg.Load()
			u.UDPFlags = 0
			f.rt.udpCfg.Store(&u)
		}},
		{name: "server without IPv6", target: 5, edit: func(f *foreign6Rig) {
			editTCPConfig(f.rt, func(c *TCPRuntimeConfig) { c.ServerIPv6 = nil })
		}},
	} {
		f := newForeign6Rig(t)
		if tc.edit != nil {
			tc.edit(f)
		}
		extra := f.tail(0x03)
		if tc.extra != nil {
			extra = tc.extra(f)
		}
		answers, wakes := f.ask(udp6("2001:db8:beef::1", 40000), tc.target, tc.requester, tc.plain, extra...)
		t.Logf("input: %s, output: %d answers, %d wakes", tc.name, answers, wakes)
		if answers != tc.want || wakes != tc.want {
			t.Errorf("%s: answers=%d wakes=%d, want %d", tc.name, answers, wakes, tc.want)
		}
	}
}

// Requests count per /64, distinct targets per /48 whether they exist or not, and a
// target's wake-ups together with those over IPv4.
func TestForeignCallbackIPv6Limits(t *testing.T) {
	f := newForeign6Rig(t)
	before := f.rt.blocks.rateLimited.Load()
	for i := range 20 {
		f.ask(udp6(fmt.Sprintf("2001:db8:1111:1::%d", i%2+1), 40000), 1000, 0, false, f.tail(3)...)
	}
	limited := f.rt.blocks.rateLimited.Load() - before
	t.Logf("input: 20 requests from two hosts of a /64, output: %d limited", limited)
	if limited < 9 || limited > 10 {
		t.Errorf("%d limited, want 10", limited)
	}

	for i := range natForeignMaxTargetsPerAddress {
		f.ask(udp6(fmt.Sprintf("2001:db8:2222:%x::1", i), 40000), uint32(2001+2*i), 0, false, f.tail(3)...)
	}
	same, _ := f.ask(udp6("2001:db8:2222:ffff::1", 40000), 5, 0, false, f.tail(3)...)
	other, _ := f.ask(udp6("2001:db8:3333::1", 40000), 5, 0, false, f.tail(3)...)
	t.Logf("input: 60 unknown targets from a /48, then 5 from it / another /48, output: %d / %d answers", same, other)
	if same != 0 || other != 1 {
		t.Errorf("same /48 %d, other /48 %d, want 0/1", same, other)
	}

	f = newForeign6Rig(t)
	for range 3 {
		f.foreign(f.rAddr(), 5, false)
	}
	got := 0
	for i := range 5 {
		a, _ := f.ask(udp6(fmt.Sprintf("2001:db8:444%d::1", i), 40000), 5, 0, false, f.tail(3)...)
		got += a
	}
	t.Logf("input: 3 wake-ups over IPv4, 5 requests over IPv6, output: %d answers", got)
	if got != natForeignPerTargetPerMinute-3 {
		t.Errorf("%d answers over IPv6, want %d", got, natForeignPerTargetPerMinute-3)
	}
}

// The offer: bit 0x04 in OP_SERVERIDENT and, with the server's IPv6, in the extended
// OP_SERVER_DESC_RES; neither tag is there without it.
func TestForeignCallbackIPv6Offer(t *testing.T) {
	f := newForeign6Rig(t)
	desc := func() map[string]any {
		f.conn.data = nil
		req := binary.LittleEndian.AppendUint32([]byte{PrED2K, OpServerDescReq}, 0x1234F0FF)
		remote := udp6("2001:db8:beef::1", 40000)
		f.rt.UDPHandler(false)(req, remote, f.conn)
		if len(f.conn.data) != 1 {
			t.Fatalf("%d description replies", len(f.conn.data))
		}
		if d, err := ParseServerDesc(NewBufferFromBytes(f.conn.data[0][2:])); err != nil {
			t.Fatalf("gossip reader: %+v, %v", d, err)
		}
		tags, err := NewBufferFromBytes(f.conn.data[0][6:]).GetTags()
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]any{}
		for _, tg := range tags {
			out[tg.Name] = tg.Value
		}
		return out
	}
	on := desc()
	bits := f.rt.holePunchIPv6Features()
	u := *f.rt.udpCfg.Load()
	u.UDPFlags = 0
	f.rt.udpCfg.Store(&u)
	off := desc()
	t.Logf("input: foreign callback on / off, output: ident bits %#x / %#x, 0xa3 0xa7=%v 0xae=%x / %v %v",
		bits, f.rt.holePunchIPv6Features(), on["0xa7"], on["ipv6"], off["0xa7"], off["ipv6"])
	ip, _ := on["ipv6"].([]byte)
	if bits != 0x07 || tagUint(on["0xa7"]) != 0x07 || !net.IP(ip).Equal(net.ParseIP("2001:db8::53")) {
		t.Errorf("offer: bits %#x, tags %v", bits, on)
	}
	if f.rt.holePunchIPv6Features() != 0x03 || off["0xa7"] != nil || off["ipv6"] != nil {
		t.Errorf("not offered: %v", off)
	}
}
