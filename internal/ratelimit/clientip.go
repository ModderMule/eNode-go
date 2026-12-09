package ratelimit

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ClientIP returns the address to rate-limit or authorize a request by: the
// connection's peer, or with trustForwardedFor the right-most untrusted
// X-Forwarded-For entry when the peer itself is a trusted proxy (loopback,
// RFC1918/ULA private, or link-local).
func ClientIP(r *http.Request, trustForwardedFor bool) string {
	return ResolveClientIP(r.RemoteAddr, r.Header.Values("X-Forwarded-For"), trustForwardedFor, nil)
}

// ResolveClientIP extracts a validated client IP from peerAddr and optional
// X-Forwarded-For header values. X-Forwarded-For is consulted only when
// trustForwardedFor is true AND peerAddr belongs to a trusted proxy (matching
// trustedProxies if non-empty, else loopback/private/link-local). Headers are
// walked right-to-left peeling trusted proxy hops; unparseable entries stop the
// walk so untrusted header strings are never returned verbatim.
func ResolveClientIP(peerAddr string, xffValues []string, trustForwardedFor bool, trustedProxies []netip.Prefix) string {
	rawPeer := PeerIP(peerAddr)
	peer, err := netip.ParseAddr(rawPeer)
	if err != nil {
		return sanitizeFallbackPeer(rawPeer)
	}
	peer = peer.Unmap()
	if !trustForwardedFor || !isTrustedProxy(peer, trustedProxies) {
		return peer.String()
	}

	var hops []string
	for _, hdr := range xffValues {
		for _, part := range strings.Split(hdr, ",") {
			if s := strings.TrimSpace(part); s != "" {
				hops = append(hops, s)
			}
		}
	}
	if len(hops) == 0 {
		return peer.String()
	}

	resolved := peer
	for i := len(hops) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(hops[i])
		if err != nil {
			// Stop at the first malformed hop instead of trusting garbage or
			// attacker-injected strings.
			break
		}
		addr = addr.Unmap()
		resolved = addr
		if !isTrustedProxy(addr, trustedProxies) {
			break
		}
	}
	return resolved.String()
}

func isTrustedProxy(addr netip.Addr, trusted []netip.Prefix) bool {
	if len(trusted) > 0 {
		for _, p := range trusted {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast()
}

func sanitizeFallbackPeer(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 64 {
		s = s[:64]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// PeerIP strips the port from a host:port peer address.
func PeerIP(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}
