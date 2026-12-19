package ed2k

import (
	"errors"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"enode/internal/handoff"
	"enode/logging"
)

type TCPServerConfig struct {
	Address        string
	Port           uint16
	MaxConnections int
	AuxiliarPort   bool
	RequireCrypt   bool
	RequestCrypt   bool
	SupportCrypt   bool
	IPInLogin      bool
	// DualStack selects the "tcp" network (accepts IPv4 and IPv6, honouring the
	// bind address) instead of the IPv4-only "tcp4", and drives the SRV_TCPFLG_IPV6
	// advertisement — a dual-stack server is exactly the one that supports IPv6.
	// False reproduces the original IPv4-only behaviour exactly.
	DualStack bool
	// NatRendezvous advertises FlagNatRendezvous (0x40000): this server offers PR_NAT
	// hole-punch rendezvous to clients logged in to it.
	NatRendezvous bool
	// NatCallback advertises FlagNatCallback (0x1000): this server speaks
	// Lugdunum's UDP 0xA6 NAT callback. See docs/lugdunum-nat-callback.local.md.
	NatCallback bool
	// HolePunch advertises FlagHolePunch (0x20000): this server answers ed2k-server's
	// LowID hole punch request. With NatCallback also FlagHolePunchExt (0x100000),
	// since the extension wakes its target with Lugdunum's 0x37.
	HolePunch bool
	// NatWake advertises FlagNatWake (0x200000): this server wakes a logged-in PR_NAT
	// target over TCP (OpNatWake). See docs/pr-nat-rendezvous-spec.md.
	NatWake bool
	// RelatedSearch advertises FlagRelatedSearch (0x40): this server answers
	// Lugdunum's related search (config tcp.relatedSearch).
	RelatedSearch bool
	// FirewallRecheck advertises FlagFirewallRecheck (0x800000): a logged-in client
	// may ask for its port to be re-tested (OpRecheckFirewall, tcp.firewallRecheck).
	FirewallRecheck bool
	// IPv6Update advertises FlagIPv6Update (0x8000): OP_IPV6_UPDATE is accepted.
	// IPv6Probe advertises FlagIPv6Probe (0x400000): a client's IPv6 is dialled back
	// before it is published. Both need DualStack.
	IPv6Update bool
	IPv6Probe  bool
	// Gate holds the accept loop while closed; nil accepts from the start. See Gate.
	Gate *Gate
	// PinIPv4 is our advertised IPv4 on a wildcard bind (UDPServerConfig.SourceIPv4).
	// Connections to any other local IPv4 are closed: they were meant for another
	// server on this host. nil accepts all.
	PinIPv4 net.IP
	// ActiveConns, when non-nil, is shared across plain + obfuscated TCP listeners
	// (and restored sessions) so MaxConnections is enforced globally rather than per listener.
	ActiveConns *atomic.Int64
	// MaxConnectionsFunc, when non-nil, overrides static MaxConnections so config
	// reloads apply live.
	MaxConnectionsFunc func() int
}

// BuildTCPFlags builds the SRV_TCPFLG_* capability word sent in OP_IDCHANGE and
// OP_SERVERIDENT.
//
// Only bits eMule actually defines for the *server* word are emitted
// (srchybrid/Server.h): COMPRESSION 0x01, NEWTAGS 0x08, UNICODE 0x10,
// RELATEDSEARCH 0x40 (when enabled), LARGEFILES 0x100, TCPOBFUSCATION 0x400, the IPv6 extension bit 0x4000
// and ed2k-server's IPv6 update 0x8000 and probe 0x400000 bits. The
// previous build packed client-side SRVCAP_* meanings (IP-in-login 0x02, aux-port
// 0x04, support-crypt 0x200, require-crypt 0x800) into this word — bits eMule
// reads as undefined and ignores. TCP obfuscation is advertised from SupportCrypt
// (the obfuscated listener actually running), not RequestCrypt, which only set
// 0x400 by coincidence and left it clear for a support-but-not-request server.
func BuildTCPFlags(cfg TCPServerConfig) uint32 {
	flags := FlagZlib + FlagNewTags + FlagUnicode + FlagLargeFiles
	if cfg.SupportCrypt {
		flags += FlagTcpObfusc
	}
	if cfg.DualStack {
		flags += FlagIPv6
		if cfg.IPv6Update {
			flags += FlagIPv6Update
		}
		if cfg.IPv6Probe {
			flags += FlagIPv6Probe
		}
	}
	if cfg.NatRendezvous {
		flags += FlagNatRendezvous
	}
	if cfg.NatCallback {
		flags += FlagNatCallback
	}
	if cfg.HolePunch {
		flags += FlagHolePunch
		if cfg.NatCallback {
			flags += FlagHolePunchExt
		}
	}
	if cfg.NatWake {
		flags += FlagNatWake
	}
	if cfg.RelatedSearch {
		flags += FlagRelatedSearch
	}
	if cfg.FirewallRecheck {
		flags += FlagFirewallRecheck
	}
	return flags
}

// RunTCPServer accepts connections until the listener is closed, enforcing
// cfg.MaxConnections.
//
// A non-positive MaxConnections means unlimited. That is deliberate rather than
// defensive: config.setDefaults leaves the field at zero when the YAML omits it,
// so treating zero as a limit would refuse every connection on a default config.
func RunTCPServer(cfg TCPServerConfig, handler func(net.Conn)) (net.Listener, error) {
	addr := net.JoinHostPort(cfg.Address, strconv.Itoa(int(cfg.Port)))
	// Through the handoff registry, so a successor process is handed this socket
	// and a process that is one gets its predecessor's back.
	ln, err := handoff.Listen(tcpNetwork(cfg.DualStack), addr)
	if err != nil {
		return nil, err
	}
	if tl, ok := ln.(interface{ SetDeadline(time.Time) error }); ok {
		cfg.Gate.attach(tl.SetDeadline)
	}
	go acceptTCP(ln, cfg, handler)
	return ln, nil
}

// tcpNetwork selects the listen network. "tcp" binds dual-stack (both families,
// governed by the bind address); "tcp4" is the original IPv4-only behaviour.
func tcpNetwork(dualStack bool) string {
	if dualStack {
		return "tcp"
	}
	return "tcp4"
}

// logAccept logs a new connection, outside the session goroutine's lasting frame.
//
//go:noinline
func logAccept(conn net.Conn) {
	logging.Debugf("tcp accept remote=%s local=%s", conn.RemoteAddr(), conn.LocalAddr())
}

// acceptTCP accepts connections until the listener is closed. A temporary error
// (EMFILE when the process is out of file descriptors, ENFILE, ENOBUFS) is retried
// after a pause instead of ending the loop: at 10k+ sockets a moment at the fd
// limit is normal, and the loop used to stop accepting for good on the first one.
func acceptTCP(ln net.Listener, cfg TCPServerConfig, handler func(net.Conn)) {
	active := cfg.ActiveConns
	if active == nil {
		active = &atomic.Int64{}
	}
	maxConns := func() int {
		if cfg.MaxConnectionsFunc != nil {
			return cfg.MaxConnectionsFunc()
		}
		return cfg.MaxConnections
	}
	var delay time.Duration
	for {
		cfg.Gate.wait()
		conn, err := ln.Accept()
		if err != nil {
			if cfg.Gate.interrupted(err) {
				continue
			}
			if !acceptTemporary(err) {
				return
			}
			if delay == 0 {
				logging.Warnf("tcp accept paused on %s: %v (raise the file descriptor limit if it is EMFILE)",
					ln.Addr(), err)
			}
			delay = nextAcceptDelay(delay)
			time.Sleep(delay)
			continue
		}
		delay = 0
		if local, ok := conn.LocalAddr().(*net.TCPAddr); ok && ForeignLocalIPv4(local.IP, cfg.PinIPv4) {
			logging.Debugf("tcp connection refused remote=%s local=%s: not our address %s",
				conn.RemoteAddr(), local, cfg.PinIPv4)
			_ = conn.Close()
			continue
		}
		limit := maxConns()
		if limit > 0 && active.Add(1) > int64(limit) {
			active.Add(-1)
			logging.Warnf("tcp connection refused remote=%s: at maxConnections=%d",
				conn.RemoteAddr(), limit)
			_ = conn.Close()
			continue
		}
		// The goroutine's own frame stays under the session for its whole life, so
		// it holds nothing but the call; see tcpClient.run on the 2 KiB stack.
		counted := limit > 0
		go func() {
			if counted {
				defer active.Add(-1)
			}
			logAccept(conn)
			handler(conn)
		}()
	}
}

// acceptTemporary reports whether an Accept error is worth retrying: the listener
// is still open and the error says a resource ran out for now.
func acceptTemporary(err error) bool {
	var t interface{ Temporary() bool }
	return errors.As(err, &t) && t.Temporary()
}

// nextAcceptDelay doubles the pause between retries, from 5 ms up to 1 s, like
// net/http's Server.Serve.
func nextAcceptDelay(d time.Duration) time.Duration {
	if d == 0 {
		return 5 * time.Millisecond
	}
	return min(2*d, time.Second)
}
