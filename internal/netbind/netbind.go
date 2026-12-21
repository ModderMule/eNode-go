// Package netbind makes the server's outbound TCP dials leave from the configured
// bind address (the top-level `address`), so a host with several addresses reaches
// the internet from the address its listeners use. The dyn-IP probe, server links,
// the meta daemons, the account steps and the filter updates all dial through it.
//
// The source is set once at boot: `address` needs a restart anyway, because the
// listeners bind it. An empty or wildcard address leaves every dial to the OS, as
// before, and so does a loopback one: it cannot reach anything off the host. A dial
// is left to the OS, too, when the source cannot carry it:
//   - the destination is loopback ("localhost", 127.0.0.0/8, ::1), so a local meta
//     daemon stays reachable whatever the bind address is;
//   - the network or a literal destination is of the other family, such as the
//     forced tcp6 dyn-IP probe of a server bound to an IPv4 address.
//
// A host name dialled over "tcp" gets the source, and the dialer then only tries
// the name's addresses of the source's family.
//
// With an empty or wildcard `address` the server still has one IPv4 of its own, the
// advertised one, on a host running several servers on their own IPs. PinIPv4 makes
// dials leave from it, and PinListener makes the wildcard HTTP and gRPC listeners
// (meta API, server links) drop connections that arrived on another local IPv4, the
// way the ed2k listeners do (ed2k.ForeignLocalIPv4).
package netbind

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"enode/logging"
)

var (
	source atomic.Pointer[net.IP]
	pin    atomic.Pointer[net.IP]
)

// SetSource sets the source address of later dials from a bind address. An empty,
// wildcard, loopback or unparsable value clears it, so the OS picks the source.
func SetSource(address string) {
	ip := net.ParseIP(strings.TrimSpace(address))
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() {
		source.Store(nil)
		return
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	source.Store(&ip)
}

// Source returns the source address dials leave from, or nil when the OS picks it.
func Source() net.IP {
	if p := source.Load(); p != nil {
		return *p
	}
	return nil
}

// PinIPv4 sets the server's own IPv4: the IPv4 PinListener accepts connections on,
// and the source of dials when SetSource left them to the OS. A nil, non-IPv4,
// wildcard or loopback ip clears the pin and leaves the source alone.
func PinIPv4(ip net.IP) {
	v4 := ip.To4()
	if v4 == nil || v4.IsUnspecified() || v4.IsLoopback() {
		pin.Store(nil)
		return
	}
	v4 = append(net.IP(nil), v4...)
	pin.Store(&v4)
	if Source() == nil {
		source.Store(&v4)
	}
}

// PinnedIPv4 returns the IPv4 set by PinIPv4, or nil.
func PinnedIPv4() net.IP {
	if p := pin.Load(); p != nil {
		return *p
	}
	return nil
}

// PinListener wraps ln so that Accept closes and skips connections that arrived on
// a local IPv4 other than the pinned one: they were meant for another server on this
// host. Loopback, IPv6 and every connection while nothing is pinned pass. The pin is
// read per connection.
func PinListener(ln net.Listener) net.Listener {
	return pinnedListener{ln}
}

// ForeignLocalIPv4 reports whether a connection that arrived on local address dst
// was meant for another IPv4 of this host than pinned. Loopback stays allowed; a nil
// pinned or a non-IPv4 dst is never foreign.
func ForeignLocalIPv4(dst, pinned net.IP) bool {
	pinned, dst = pinned.To4(), dst.To4()
	return pinned != nil && dst != nil && !dst.IsUnspecified() && !dst.IsLoopback() && !dst.Equal(pinned)
}

// DialContext returns base.DialContext with the source address applied per dial.
// base is copied for each bound dial and never changed.
func DialContext(base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		local := localAddrFor(network, addr, Source())
		if local == nil {
			return base.DialContext(ctx, network, addr)
		}
		d := *base
		d.LocalAddr = local
		return d.DialContext(ctx, network, addr)
	}
}

// Transport returns a clone of http.DefaultTransport whose dials go through
// DialContext, for clients that would otherwise use the default transport.
func Transport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = DialContext(&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second})
	return t
}

// localAddrFor returns the local address a dial of addr over network binds, or nil
// to leave the choice to the OS.
func localAddrFor(network, addr string, src net.IP) net.Addr {
	if src == nil {
		return nil
	}
	srcV4 := src.To4() != nil
	switch network {
	case "tcp":
	case "tcp4":
		if !srcV4 {
			return nil
		}
	case "tcp6":
		if srcV4 {
			return nil
		}
	default:
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || (ip.To4() != nil) != srcV4 {
			return nil
		}
	}
	return &net.TCPAddr{IP: src}
}

type pinnedListener struct{ net.Listener }

// Accept returns the next connection that arrived on an address of ours.
func (l pinnedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		local, ok := c.LocalAddr().(*net.TCPAddr)
		pinned := PinnedIPv4()
		if !ok || !ForeignLocalIPv4(local.IP, pinned) {
			return c, nil
		}
		logging.Debugf("connection refused remote=%s local=%s: not our address %s", c.RemoteAddr(), local, pinned)
		_ = c.Close()
	}
}
