package admin

import (
	"crypto/sha256"
	"crypto/subtle"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"enode/internal/ratelimit"
	"enode/logging"
)

// Access rules. A request from loopback is the operator on the machine itself and
// always gets in. Any other request needs the configured Basic-auth credentials; with
// none configured it may still see the status page, as before this gate existed, but
// never account data or account actions.
//
// "From loopback" means the TCP peer is loopback and, when a reverse proxy on the
// same machine relayed the request, the client the proxy names is loopback too.
// Only a verified loopback peer's forwarding headers are read at all. The proxy
// must append the client to X-Forwarded-For (nginx proxy_add_x_forwarded_for) or
// Forwarded; the right-most hop is the one the local proxy added, so a visitor
// cannot forge it. Every other client header present must name loopback as well.
// Headers that say a request was relayed but not for whom (Via,
// X-Forwarded-Proto, X-Forwarded-Host) never vouch for anyone: a local proxy that
// sends only those could be relaying any visitor from the internet.
//
// The Host must be localhost or an IP address too. A web page can re-point its own
// DNS name at 127.0.0.1 (DNS rebinding); the browser on this machine then sends the
// page's requests here from loopback, same-origin, so neither the peer address nor
// the Origin check tells them from the operator. The Host still carries the page's
// name. A request under any other name is treated like one from another machine: it
// needs the credentials, which a browser never sends for a foreign name by itself.

// appendedClientHeaders name the relayed client, the local proxy's hop last.
var appendedClientHeaders = []string{"X-Forwarded-For", "Forwarded"}

// setClientHeaders name the relayed client in a single value.
var setClientHeaders = []string{"X-Real-Ip", "CF-Connecting-IP", "True-Client-IP"}

// relayOnlyHeaders mark a relayed request without naming its client.
var relayOnlyHeaders = []string{"X-Forwarded-Host", "X-Forwarded-Proto", "Via"}

// adminWriteHeader must accompany every state-changing request. A cross-site form
// cannot set a custom header, and a cross-site script would need a CORS preflight
// the dashboard never answers, so this blocks CSRF even for the unauthenticated
// loopback case.
const adminWriteHeader = "X-Enode-Admin"

// IsLocalRequest reports whether r comes from loopback: straight, or through a
// reverse proxy on this machine that names a loopback client. See Access rules.
func IsLocalRequest(r *http.Request) bool {
	ip := net.ParseIP(ratelimit.PeerIP(r.RemoteAddr))
	if ip == nil || !ip.IsLoopback() {
		return false
	}
	if !isLocalHostName(r.Host) {
		return false
	}
	// A local proxy may send its own address as Host and the visitor's here.
	for _, h := range r.Header.Values("X-Forwarded-Host") {
		if !isLocalHostName(h) {
			return false
		}
	}
	named := false
	for _, h := range appendedClientHeaders {
		values := r.Header.Values(h)
		if len(values) == 0 {
			continue
		}
		client, ok := lastForwardedClient(h, values)
		if !ok || !client.IsLoopback() {
			return false
		}
		named = true
	}
	for _, h := range setClientHeaders {
		v := r.Header.Get(h)
		if v == "" {
			continue
		}
		// Single-valued headers a proxy may pass through from the visitor: they can
		// only take trust away, never grant it without an appended hop.
		client, ok := parseForwardedAddr(v)
		if !ok || !client.IsLoopback() {
			return false
		}
	}
	if named {
		return true
	}
	for _, h := range setClientHeaders {
		if r.Header.Get(h) != "" {
			return false
		}
	}
	for _, h := range relayOnlyHeaders {
		if r.Header.Get(h) != "" {
			return false
		}
	}
	return true
}

// isPrivileged reports whether a request that already passed guard() is an
// operator session (loopback or Basic-authenticated) rather than an
// unauthenticated public dashboard visitor.
func (s *Server) isPrivileged(r *http.Request) bool {
	if IsLocalRequest(r) {
		return true
	}
	username, _ := s.credentials()
	return username != ""
}

// guard applies the access rules. sensitive routes (accounts) need loopback or
// credentials; the others need credentials only when some are configured.
func (s *Server) guard(sensitive bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")
		if !IsLocalRequest(r) {
			username, password := s.credentials()
			if !s.authLimit.Allow(ratelimit.PeerIP(r.RemoteAddr)) {
				http.Error(w, "too many requests", http.StatusTooManyRequests)
				return
			}
			switch {
			case username != "":
				if !checkBasic(r, username, password) {
					w.Header().Set("WWW-Authenticate", `Basic realm="eNode admin", charset="UTF-8"`)
					http.Error(w, "authentication required", http.StatusUnauthorized)
					return
				}
			case sensitive:
				http.Error(w, "administration is available from loopback (opened as localhost or 127.0.0.1), or with admin.username and admin.password configured",
					http.StatusForbidden)
				return
			}
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !sameOriginWrite(r) {
			http.Error(w, "missing "+adminWriteHeader+" header or cross-origin request", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func checkBasic(r *http.Request, username, password string) bool {
	user, pass, ok := r.BasicAuth()
	if !ok {
		return false
	}
	// Hashing first makes the comparison constant-time regardless of length.
	u1, u2 := sha256.Sum256([]byte(user)), sha256.Sum256([]byte(username))
	p1, p2 := sha256.Sum256([]byte(pass)), sha256.Sum256([]byte(password))
	good := subtle.ConstantTimeCompare(u1[:], u2[:]) & subtle.ConstantTimeCompare(p1[:], p2[:])
	if good != 1 {
		logging.Warnf("admin dashboard: failed login from %s", r.RemoteAddr)
	}
	return good == 1
}

// sameOriginWrite checks a state-changing request carries the admin header and, if
// the browser sent an Origin, that it is this dashboard.
func sameOriginWrite(r *http.Request) bool {
	if r.Header.Get(adminWriteHeader) != "1" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host == r.Host
}

// isLocalHostName reports whether a Host header names this machine in a way no DNS
// record can fake: localhost, or an IP address. An empty one is no browser's.
func isLocalHostName(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" {
		return true
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	_, ok := parseForwardedAddr(host)
	return ok
}

// lastForwardedClient is the right-most client an appended header names: the
// hop the proxy closest to us added.
func lastForwardedClient(header string, values []string) (netip.Addr, bool) {
	last := values[len(values)-1]
	if header == "Forwarded" {
		elems := strings.Split(last, ",")
		for _, pair := range strings.Split(elems[len(elems)-1], ";") {
			key, val, ok := strings.Cut(strings.TrimSpace(pair), "=")
			if ok && strings.EqualFold(key, "for") {
				return parseForwardedAddr(strings.Trim(val, `"`))
			}
		}
		return netip.Addr{}, false
	}
	hops := strings.Split(last, ",")
	return parseForwardedAddr(hops[len(hops)-1])
}

// parseForwardedAddr reads an address as forwarding headers spell it: bare,
// with a port, or bracketed IPv6 with or without one.
func parseForwardedAddr(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), true
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}
