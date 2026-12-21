package netbind

import (
	"context"
	"errors"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestSetSource(t *testing.T) {
	t.Cleanup(func() { SetSource("") })
	cases := []struct {
		in   string
		want string
	}{
		{"", "<nil>"},
		{"0.0.0.0", "<nil>"},
		{"::", "<nil>"},
		{"not-an-ip", "<nil>"},
		{"127.0.0.1", "<nil>"},
		{"::1", "<nil>"},
		{" 192.0.2.7 ", "192.0.2.7"},
		{"2001:db8::7", "2001:db8::7"},
		{"::ffff:192.0.2.8", "192.0.2.8"},
	}
	for _, c := range cases {
		SetSource(c.in)
		got := Source().String()
		t.Logf("SetSource(%q) -> Source()=%s", c.in, got)
		if got != c.want {
			t.Errorf("SetSource(%q): Source()=%s, want %s", c.in, got, c.want)
		}
	}
}

func TestLocalAddrFor(t *testing.T) {
	v4 := net.ParseIP("192.0.2.7").To4()
	v6 := net.ParseIP("2001:db8::7")
	cases := []struct {
		network, addr string
		src           net.IP
		want          string
	}{
		{"tcp", "example.com:443", nil, "<nil>"},
		{"tcp", "example.com:443", v4, "192.0.2.7:0"},
		{"tcp", "example.com:443", v6, "[2001:db8::7]:0"},
		{"tcp4", "example.com:443", v4, "192.0.2.7:0"},
		{"tcp6", "example.com:443", v4, "<nil>"},
		{"tcp4", "example.com:443", v6, "<nil>"},
		{"tcp6", "example.com:443", v6, "[2001:db8::7]:0"},
		{"tcp", "198.51.100.1:4661", v4, "192.0.2.7:0"},
		{"tcp", "[2001:db8::1]:4661", v4, "<nil>"},
		{"tcp", "198.51.100.1:4661", v6, "<nil>"},
		{"tcp", "127.0.0.1:9701", v4, "<nil>"},
		{"tcp", "[::1]:9701", v6, "<nil>"},
		{"tcp", "localhost:9701", v4, "<nil>"},
		{"tcp", "LOCALHOST:9701", v4, "<nil>"},
		{"udp", "198.51.100.1:4665", v4, "<nil>"},
	}
	for _, c := range cases {
		got := "<nil>"
		if a := localAddrFor(c.network, c.addr, c.src); a != nil {
			got = a.String()
		}
		t.Logf("localAddrFor(%s, %s, src=%v) -> %s", c.network, c.addr, c.src, got)
		if got != c.want {
			t.Errorf("localAddrFor(%s, %s, src=%v) = %s, want %s", c.network, c.addr, c.src, got, c.want)
		}
	}
}

// A loopback destination is dialled unbound, so a local meta daemon stays reachable
// whatever the bind address is.
func TestDialContextLoopbackUnbound(t *testing.T) {
	t.Cleanup(func() { SetSource("") })
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			c.Close()
		}
	}()
	// A source this host does not own: a bound dial would fail with
	// "can't assign requested address", so success proves loopback stays unbound.
	SetSource("192.0.2.7")
	dial := DialContext(&net.Dialer{Timeout: 2 * time.Second})
	conn, err := dial(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial %s: %v", ln.Addr(), err)
	}
	defer conn.Close()
	t.Logf("dial %s with source %s -> local %s", ln.Addr(), Source(), conn.LocalAddr())
}

func TestDialContextBoundSourceIsUsed(t *testing.T) {
	t.Cleanup(func() { SetSource("") })
	// A non-loopback destination with a source this host does not own: the bind
	// must be attempted, so the dial fails before any packet leaves.
	SetSource("192.0.2.7")
	dial := DialContext(&net.Dialer{Timeout: 2 * time.Second})
	_, err := dial(context.Background(), "tcp4", "198.51.100.1:9")
	t.Logf("dial 198.51.100.1:9 with source %s -> err=%v", Source(), err)
	if err == nil {
		t.Fatalf("dial succeeded, want the bind of the foreign source to fail")
	}
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Op != "dial" {
		t.Fatalf("err = %v, want a dial OpError", err)
	}
	if opErr.Source == nil || opErr.Source.String() != "192.0.2.7:0" {
		t.Fatalf("OpError.Source = %v, want 192.0.2.7:0", opErr.Source)
	}
}

func TestPinIPv4(t *testing.T) {
	t.Cleanup(func() { SetSource(""); PinIPv4(nil) })
	cases := []struct {
		address, pin           string
		wantPinned, wantSource string
	}{
		{"", "176.116.0.51", "176.116.0.51", "176.116.0.51"},           // wildcard bind: dials follow the pin
		{"192.0.2.7", "192.0.2.7", "192.0.2.7", "192.0.2.7"},           // bind address and pin agree
		{"2001:db8::7", "176.116.0.51", "176.116.0.51", "2001:db8::7"}, // the bind address stays the source
		{"", "127.0.0.1", "<nil>", "<nil>"},                            // loopback never pins
		{"", "0.0.0.0", "<nil>", "<nil>"},
		{"", "2001:db8::1", "<nil>", "<nil>"}, // not an IPv4
		{"", "", "<nil>", "<nil>"},
	}
	for _, c := range cases {
		SetSource(c.address)
		PinIPv4(net.ParseIP(c.pin))
		pinned, src := PinnedIPv4().String(), Source().String()
		t.Logf("SetSource(%q) PinIPv4(%q) -> pinned=%s source=%s", c.address, c.pin, pinned, src)
		if pinned != c.wantPinned || src != c.wantSource {
			t.Errorf("SetSource(%q) PinIPv4(%q) = pinned %s source %s, want %s %s",
				c.address, c.pin, pinned, src, c.wantPinned, c.wantSource)
		}
	}
}

func TestForeignLocalIPv4(t *testing.T) {
	pin := net.ParseIP("176.116.0.51")
	cases := []struct {
		dst  string
		pin  net.IP
		want bool
	}{
		{"176.116.0.51", pin, false},
		{"::ffff:176.116.0.51", pin, false}, // IPv4 on a dual-stack socket
		{"176.116.0.62", pin, true},
		{"10.0.0.5", pin, true},
		{"127.0.0.1", pin, false},
		{"2a0f:5f40:0:9::133", pin, false},
		{"176.116.0.62", nil, false},
	}
	for _, c := range cases {
		got := ForeignLocalIPv4(net.ParseIP(c.dst), c.pin)
		t.Logf("ForeignLocalIPv4(dst=%s, pin=%s) = %v", c.dst, c.pin, got)
		if got != c.want {
			t.Errorf("ForeignLocalIPv4(dst=%s, pin=%s) = %v, want %v", c.dst, c.pin, got, c.want)
		}
	}
}

// TestPinListener accepts over loopback and refuses over another local IPv4, the
// first non-loopback one this host has.
func TestPinListener(t *testing.T) {
	t.Cleanup(func() { SetSource(""); PinIPv4(nil) })
	var other net.IP
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
				other = n.IP.To4()
				break
			}
		}
	}
	raw, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ln := PinListener(raw)
	defer ln.Close()
	port := raw.Addr().(*net.TCPAddr).Port
	accepted := make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c.LocalAddr().String()
			c.Close()
		}
	}()
	PinIPv4(net.ParseIP("192.0.2.99")) // an address nothing arrives on

	try := func(ip string) bool {
		c, err := net.DialTimeout("tcp4", net.JoinHostPort(ip, strconv.Itoa(port)), 2*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", ip, err)
		}
		defer c.Close()
		select {
		case local := <-accepted:
			t.Logf("dial %s -> accepted on %s", ip, local)
			return true
		case <-time.After(300 * time.Millisecond):
			t.Logf("dial %s -> refused", ip)
			return false
		}
	}
	if !try("127.0.0.1") {
		t.Errorf("loopback connection refused")
	}
	if other == nil {
		t.Logf("no non-loopback IPv4 on this host, skipping the refusal check")
		return
	}
	if try(other.String()) {
		t.Errorf("connection on %s accepted, want refused: the pin is 192.0.2.99", other)
	}
	PinIPv4(other)
	if !try(other.String()) {
		t.Errorf("connection on the pinned %s refused", other)
	}
}
