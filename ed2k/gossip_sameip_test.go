package ed2k

import (
	"net"
	"testing"
)

// peerAt returns the peer at an address holding one server.
func peerAt(g *GossipHandler, ip net.IP) (PeerServer, bool) {
	peers := g.PeersAt(ip)
	if len(peers) == 0 {
		return PeerServer{}, false
	}
	return peers[0], true
}

// twoServersOneIP is a runtime whose table holds two servers at 203.0.113.9.
func twoServersOneIP(t *testing.T) (*ServerRuntime, *GossipHandler, PeerAddr, PeerAddr) {
	t.Helper()
	rt, g := dispatchRuntime(t, true, nil)
	ip := net.ParseIP("203.0.113.9")
	a, b := PeerAddr{IP: ip, Port: 4661}, PeerAddr{IP: ip, Port: 5661}
	g.mu.Lock()
	g.peers[a.String()] = &PeerServer{Addr: a, State: peerSeen, OurChallenge: 0xA1A1A1A1}
	g.peers[b.String()] = &PeerServer{Addr: b, State: peerSeen, OurChallenge: 0xB2B2B2B2}
	g.mu.Unlock()
	return rt, g, a, b
}

func peerCopy(g *GossipHandler, addr PeerAddr) PeerServer {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return *g.peers[addr.String()]
}

// TestGossipKeepsServersOnOneIPApart feeds the obfuscated replies of two servers behind
// one address through the dispatcher. Each must fill its own entry: the table used to
// pick either of them for every reply.
func TestGossipKeepsServersOnOneIPApart(t *testing.T) {
	rt, g, a, b := twoServersOneIP(t)
	conn := dispatchConn(t)
	handle := rt.UDPHandler(true)
	for _, sv := range []struct {
		addr      PeerAddr
		challenge uint32
		key       uint32
		name      string
	}{{b, 0xB2B2B2B2, 0xBBBB0001, "server B"}, {a, 0xA1A1A1A1, 0xAAAA0001, "server A"}} {
		from := &net.UDPAddr{IP: sv.addr.IP, Port: int(sv.addr.Port) + peerGossipOffset}
		stat, err := BuildGlobServStatResPacket(sv.challenge, UDPConfig{UDPServerKey: sv.key, UDPPortObf: uint16(from.Port), TCPPortObf: 1}, 1, 2, 0)
		if err != nil {
			t.Fatal(err)
		}
		handle(NewUDPCrypt(true, sv.challenge).Encrypt(stat.Bytes()), from, conn)
		desc, err := BuildServerDescResPacket(sv.challenge, UDPConfig{Name: sv.name, Description: "d"})
		if err != nil {
			t.Fatal(err)
		}
		// Keyed on the server's own key, as eserver answers phase 4.
		handle(NewUDPCrypt(true, sv.key).Encrypt(desc.Bytes()), from, conn)
		t.Logf("input: 0x97 key=0x%08x and 0xA3 name=%q from %s", sv.key, sv.name, from)
	}
	pa, pb := peerCopy(g, a), peerCopy(g, b)
	t.Logf("output: %s key=0x%08x name=%q state=%s; %s key=0x%08x name=%q state=%s",
		a, pa.ServerKey, pa.Name, pa.State, b, pb.ServerKey, pb.Name, pb.State)
	if pa.ServerKey != 0xAAAA0001 || pa.Name != "server A" || pa.State != peerDescribed {
		t.Errorf("server A holds %+v", pa)
	}
	if pb.ServerKey != 0xBBBB0001 || pb.Name != "server B" || pb.State != peerDescribed {
		t.Errorf("server B holds %+v", pb)
	}
}

// TestPeerFromSourcePort covers the frames without a challenge.
func TestPeerFromSourcePort(t *testing.T) {
	_, g, a, b := twoServersOneIP(t)
	g.mu.Lock()
	g.peers[b.String()].UDPPortObf = 7000
	g.mu.Unlock()
	for _, c := range []struct {
		port int
		want string
	}{{4665, a.String()}, {4673, a.String()}, {4675, a.String()}, {5665, b.String()}, {7000, b.String()}, {5675, ""}, {40000, ""}} {
		p, ok := g.PeerFrom(&net.UDPAddr{IP: a.IP, Port: c.port})
		got := ""
		if ok {
			got = p.Addr.String()
		}
		t.Logf("input: source port %d output: %q", c.port, got)
		if got != c.want {
			t.Errorf("port %d resolved to %q, want %q", c.port, got, c.want)
		}
	}
	// A single server at an address is found whatever a NAT did to its port.
	g.mu.Lock()
	delete(g.peers, b.String())
	g.mu.Unlock()
	if p, ok := g.PeerFrom(&net.UDPAddr{IP: a.IP, Port: 40000}); !ok || p.Addr.Port != a.Port {
		t.Errorf("single server not found by address: %v %v", p.Addr, ok)
	}
	list := withoutPeer([]PeerAddr{a, b}, a)
	all := withoutPeer([]PeerAddr{a, b}, PeerAddr{IP: a.IP})
	t.Logf("list for A: %v, for an unknown requester there: %v", list, all)
	if len(list) != 1 || list[0].Port != b.Port || len(all) != 0 {
		t.Errorf("peer list: got %v and %v", list, all)
	}
}

// TestInboundPingChallengePerPort: the second server's crypt-ping must not replace the
// key the first one's replies need.
func TestInboundPingChallengePerPort(t *testing.T) {
	_, g, a, _ := twoServersOneIP(t)
	g.mu.Lock()
	g.cfg.UDPPortObf = g.cfg.SelfPort + peerObfPingOffset
	g.mu.Unlock()
	from := func(port int) *net.UDPAddr { return &net.UDPAddr{IP: a.IP, Port: port} }
	g.NoteInboundPingChallenge(from(4675), 0x11)
	g.NoteInboundPingChallenge(from(5675), 0x22)
	for port, want := range map[int]uint32{4675: 0x11, 5675: 0x22, 9999: 0x22} {
		got, ok := g.ReplyKeyFor(from(port))
		t.Logf("input: reply to port %d output: key=0x%x ok=%v", port, got, ok)
		if !ok || got != want {
			t.Errorf("port %d: key 0x%x, want 0x%x", port, got, want)
		}
	}
}
