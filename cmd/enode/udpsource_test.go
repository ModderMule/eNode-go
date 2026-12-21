package main

import (
	"net"
	"testing"

	"enode/ed2k"
)

// TestUDPSourceIPv4 covers the choice of the listeners' IPv4 source at startup: the
// advertised IP, only on a wildcard bind and only when an interface holds it.
func TestUDPSourceIPv4(t *testing.T) {
	if !ed2k.IPv4SourcePinning {
		t.Skip("IPv4 source pinning is Linux only")
	}
	local := []net.IP{net.ParseIP("176.116.0.51"), net.ParseIP("176.116.0.62"), net.ParseIP("2a0f:5f40:0:9::133")}
	cases := []struct {
		bind, advertised, want string
	}{
		{"", "176.116.0.62", "176.116.0.62"},
		{"0.0.0.0", "176.116.0.62", "176.116.0.62"},
		{"::", "176.116.0.62", "176.116.0.62"},
		{"176.116.0.62", "176.116.0.62", "<nil>"}, // a bound socket sends from its address
		{"", "203.0.113.7", "<nil>"},              // behind 1:1 NAT: not ours to send from
		{"", "", "<nil>"},
	}
	for _, c := range cases {
		got := udpSourceIPv4(c.bind, ownIPv4(c.bind, c.advertised, local)).String()
		t.Logf("udpSourceIPv4(bind=%q, advertised=%q) = %s", c.bind, c.advertised, got)
		if got != c.want {
			t.Errorf("udpSourceIPv4(bind=%q, advertised=%q) = %s, want %s", c.bind, c.advertised, got, c.want)
		}
	}
}

// TestOwnIPv4 covers the server's own IPv4, which outbound dials leave from and the
// HTTP and gRPC listeners are pinned to: the bind address when it is an IPv4, the
// advertised IP on a wildcard bind when an interface holds it, never loopback.
func TestOwnIPv4(t *testing.T) {
	local := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("176.116.0.51"), net.ParseIP("176.116.0.62"), net.ParseIP("2a0f:5f40:0:9::133")}
	cases := []struct {
		bind, advertised, want string
	}{
		{"", "176.116.0.51", "176.116.0.51"},
		{"0.0.0.0", "176.116.0.62", "176.116.0.62"},
		{"::", "176.116.0.62", "176.116.0.62"},
		{"176.116.0.62", "176.116.0.62", "176.116.0.62"}, // the bind address itself
		{"192.0.2.9", "176.116.0.62", "192.0.2.9"},       // bind address wins, held or not
		{"127.0.0.1", "127.0.0.1", "<nil>"},              // loopback reaches nothing
		{"", "127.0.0.1", "<nil>"},                       // loopback dynIp on a wildcard bind
		{"2a0f:5f40:0:9::133", "176.116.0.62", "<nil>"},  // an IPv6 bind has no own IPv4
		{"", "203.0.113.7", "<nil>"},                     // behind 1:1 NAT: not ours
		{"", "", "<nil>"},
		{"not-an-ip", "176.116.0.62", "<nil>"},
	}
	for _, c := range cases {
		got := ownIPv4(c.bind, c.advertised, local).String()
		t.Logf("ownIPv4(bind=%q, advertised=%q) = %s", c.bind, c.advertised, got)
		if got != c.want {
			t.Errorf("ownIPv4(bind=%q, advertised=%q) = %s, want %s", c.bind, c.advertised, got, c.want)
		}
	}
}
