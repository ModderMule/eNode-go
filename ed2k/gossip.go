package ed2k

import (
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"enode/ed3k/ident"
	"enode/logging"
)

// Server-to-server gossip: the peer table, its admission state machine, and the merge
// policy. The wire codec is in gossipoperations.go and the outbound loop in
// gossipclient.go. See docs/server-gossip.md.
//
// The table lives here rather than behind storage.Engine deliberately. MySQLEngine and
// MongoDBEngine implement AddServer/ServersAll as unsynchronized slice operations
// (storage/engine_mysql.go, storage/engine_mongodb.go) — safe today only because
// seedServers() is their single caller and runs before any listener binds. Gossip
// writes from the UDP worker pool, so routing it through Engine would introduce a data
// race in two of the three engines. GossipHandler carries its own lock instead, and
// the client-facing OP_SERVERLIST merges the two sources at send time.
//
// The two tables deduplicate independently: gossip keys g.peers by address, and the
// engines deduplicate on storage.ServerAddrKey, with advertisableServers collapsing
// what is left across both sources when it builds the reply.

// peerState is a peer's position in the admission sequence. Advancing past peerKeyed
// requires the peer to answer a frame we encrypted with the ServerKey it issued for our
// address, which is what eserver requires before it will list a peer or echo it to third
// parties. See advertisableState for where the admission bar sits and why.
type peerState uint8

const (
	// peerSeen means we know an address but have proved nothing about it. Reached by a
	// plaintext 0xA0, or by an entry harvested from someone else's list.
	peerSeen peerState = iota
	// peerKeyed means the obfuscated bootstrap ping came back and we hold the peer's
	// ServerKey, so we can now talk to it on the obfuscated channel.
	peerKeyed
	// peerDescribed means it answered OP_SERVERDESCREQ, obfuscated, with a usable
	// name/description. This is the admission bar — see advertisableState.
	peerDescribed
	// peerVerified means it *also* answered an obfuscated list request. Strictly better
	// evidence than peerDescribed, but not required to advertise a peer.
	peerVerified
)

// advertisableState is the lowest state at which a peer may be advertised to clients and
// echoed to other servers.
//
// peerDescribed, not peerVerified, and that is a correction from real interop. Requiring a
// list reply looked right on paper but is unsatisfiable in practice: a peer with an empty
// peer table — the first two servers in any new mesh, or a lone eserver — has no 0xA1 to
// send, so it would stay unadvertisable forever and the mesh could never bootstrap.
// Verified against eserver 17.14: it answers our obfuscated 0xA2 with its name and
// description but sends no list, and its own admission test is exactly that reply
// ("Adding server %s:%d name=%s desc=%s").
//
// The security property is unaffected. Reaching peerDescribed already required the peer to
// answer a frame we encrypted with the ServerKey *it* issued for our address, which is the
// thing a client masquerading as a server cannot do (§7.1.7). The list reply only adds
// evidence that it has peers, which says nothing about whether it is a server.
const advertisableState = peerDescribed

func (s peerState) String() string {
	switch s {
	case peerSeen:
		return "seen"
	case peerKeyed:
		return "keyed"
	case peerDescribed:
		return "described"
	case peerVerified:
		return "verified"
	}
	return "unknown"
}

// PeerServer is one known server. Values learned from the peer itself (ServerKey, the
// obfuscation ports, name) are only ever written from a frame that arrived from that
// peer's own address, never from a third party's list.
type PeerServer struct {
	Addr PeerAddr
	Name string
	Desc string

	// ServerKey is the key WE must use to talk to this peer, read from its extended
	// 0x97 at +36. The peer derives it from its own secret plus our IP and expects it
	// echoed back, so it is opaque to us — see deriveUDPKey for the same property on
	// the client-facing side.
	ServerKey uint32
	// UDPPortObf and TCPPortObf are the peer's advertised obfuscation ports, from the
	// same reply. UDPPortObf is where phase 3 sends; zero means "fall back to +14".
	UDPPortObf uint16
	TCPPortObf uint16
	UDPFlags   uint32
	// ServerSearch is where the peer says its server-to-server search service is,
	// from its last description reply. Empty when it advertises none.
	ServerSearch ServerSearchAdvert
	// Ed3k is the ed3k:node link of the peer's index node (ST_ED3K), from its last
	// description reply. Informational: ed3k has no server list, so nothing dials it.
	Ed3k string

	// OurChallenge is the random_part we used for this peer's phase-2 bootstrap ping. Its
	// reply is RC4-keyed on exactly this value, so it must survive until the reply
	// arrives.
	OurChallenge uint32
	// PrevChallenge is the phase-2 challenge before OurChallenge. A peer whose gossip
	// shares its tcp+12 socket keys its replies on the last ping it saw from us, and its
	// workers can answer a frame of this round before they have seen this round's ping.
	PrevChallenge uint32
	// PlainChallenge is the separate 0x55AA-prefixed challenge sent with the phase-1
	// plain 0x96.
	//
	// Kept apart from OurChallenge because both are outstanding at once: a round sends the
	// plain probe and the obfuscated ping back to back, and the two replies arrive
	// independently on different sockets. Sharing one field meant phase 2 overwrote phase
	// 1's value, and every plain 0x97 was then rejected as "sent a bad challenge" —
	// observed against the real eserver.
	PlainChallenge uint32
	// RefererIP is who told us about this peer, matching eserver's IP_referer console
	// column. Kept for diagnostics: it is how a run of bogus entries is traced back to
	// the peer injecting them.
	RefererIP net.IP

	State        peerState
	Users        uint32
	Files        uint32
	LastSeen     time.Time
	LastVerified time.Time
	// Failures counts consecutive rounds that produced no inbound frame. At
	// maxFailures the peer is parked (see Parked).
	Failures int
}

// Parked reports whether the peer has failed too many consecutive rounds to keep
// contacting. A parked peer is retained rather than deleted so that an inbound frame
// from it can revive it — a server that was down for an afternoon should not have to be
// rediscovered.
func (p *PeerServer) Parked(maxFailures int) bool {
	return maxFailures > 0 && p.Failures >= maxFailures
}

// GossipConfig is what the handler needs from config.GossipConfig, restated here so
// the ed2k package does not import config (which imports storage, which would make the
// dependency direction awkward).
type GossipConfig struct {
	// SelfIPv4 and SelfPort identify us, for the self-rejection rule and for the
	// address announced in 0xA0.
	SelfIPv4 net.IP
	SelfPort uint16
	// SelfIPv6 is our public IPv6, if any, also self-rejected.
	SelfIPv6 net.IP
	// Name and Desc answer a peer's OP_SERVERDESCREQ.
	Name string
	Desc string
	// MaxServers caps the table. MaxFailures parks a peer.
	MaxServers  int
	MaxFailures int
	// AllowPrivatePeers permits LAN/loopback peers — eMule's FilterLANIPs, inverted.
	AllowPrivatePeers bool
	// PublishIPv6 enables the 0xa7/0xa8 extension.
	PublishIPv6 bool
	// UDPPortObf and TCPPortObf are our own advertised ports, echoed in our 0x97.
	UDPPortObf uint16
	TCPPortObf uint16
}

// recentClientWindow is how long an IP that was a connected client stays untrusted as
// a peer. It catches the case the Rust implementation documents: an mldonkey that
// registered itself with real seeds, disconnected from us, and then comes back inside
// someone else's 0xA1. Without the window it would be admitted as a server the moment
// its session closed.
const recentClientWindow = 30 * time.Minute

// parkedRetryRounds is how often a round also probes the parked peers: every Nth one,
// about 20 minutes at the default 150 s interval. Parking exists so a dead peer stops
// costing a round's worth of datagrams, but a peer that is only ever revived by its own
// inbound frame stays lost if it comes back without contacting us first.
const parkedRetryRounds = 8

// maxInboundChallenges caps the crypt-ping challenges kept for the shared-socket layout.
// Anyone can send a crypt-ping, so the map must not grow with the traffic.
// Every sender takes two entries, see NoteInboundPingChallenge.
const maxInboundChallenges = 2048

// maxClientIPs and clientIPSweepCooldown bound GossipHandler.NoteClient so heavy
// TCP accept traffic never triggers an O(N) global-lock scan on every accept.
const (
	maxClientIPs          = 65536
	clientIPSweepCooldown = 30 * time.Second
)

// GossipHandler owns the peer table and every decision about what enters it.
type GossipHandler struct {
	mu    sync.RWMutex
	cfg   GossipConfig
	peers map[string]*PeerServer

	// clientIPs tracks addresses that are, or recently were, connected clients. A
	// client is not a server: admitting one would publish an address that answers no
	// server protocol, and it is the standard way a peer list gets poisoned.
	clientIPs       map[string]time.Time
	lastClientSweep time.Time

	// localIPs are our own bind addresses, so a peer echoing our address back is
	// recognised as us even when it is not the configured advertised IP. Re-ingesting
	// those is what recreates the phantom self-entries the reference implementation
	// kept fighting.
	localIPs map[string]struct{}

	// inboundChallenges holds the last crypt-ping challenge each address sent us, filled
	// only while gossip shares the tcp+12 socket; see NoteInboundPingChallenge.
	inboundChallenges map[string]uint32

	// stats are cumulative counters for the admin surface and the logs.
	stats GossipStats

	// round counts outbound rounds, so every parkedRetryRounds-th one can include the
	// parked peers.
	round uint64

	// pin caches whether SelfIPv6 can be used as a source; see sendFromSelf.
	pin gossipSourcePin
}

// GossipStats is a snapshot of what gossip has done. Counters only ever increase.
type GossipStats struct {
	Known int
	// Verified counts the peers currently advertisable, which excludes parked ones.
	Verified     int
	Parked       int
	Admitted     uint64
	RejectedSelf uint64
	RejectedBad  uint64
	RejectedFull uint64
	RejectedPeer uint64
	// RejectedUnsolicited counts lists from a sender we never handshook with, the case
	// eserver logs as "received a servlist from unknown server".
	RejectedUnsolicited uint64
	// RejectedPlaintext counts gossip opcodes that arrived unobfuscated, which eserver
	// logs as "ignore non obfuscated OP_SERVER_LIST_REQ/_RES".
	RejectedPlaintext uint64
}

// NewGossipHandler builds a handler. Seeds are entered at peerSeen so the first round
// contacts them; they earn peerVerified the same way any other peer does, because a
// seed we cannot complete a handshake with is not a peer worth advertising.
func NewGossipHandler(cfg GossipConfig, seeds []PeerAddr) *GossipHandler {
	g := &GossipHandler{
		cfg:       cfg,
		peers:     make(map[string]*PeerServer),
		clientIPs: make(map[string]time.Time),
		localIPs:  make(map[string]struct{}),

		inboundChallenges: make(map[string]uint32),
	}
	for _, s := range seeds {
		if s.IP == nil || s.Port == 0 {
			continue
		}
		key := s.String()
		g.peers[key] = &PeerServer{Addr: s, State: peerSeen}
	}
	return g
}

// AddLocalIP registers one of our own addresses for self-rejection. Called for each
// bind address and for the advertised IP.
func (g *GossipHandler) AddLocalIP(ip net.IP) {
	if g == nil || ip == nil || ip.IsUnspecified() {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.localIPs[NormalizeIP(ip).String()] = struct{}{}
}

// NoteClient records that an address is a connected client, so it cannot be admitted
// as a peer for recentClientWindow after it disconnects. Called from the TCP accept
// path; cheap enough to run per connection (one map write under a lock held for the
// duration of that write only).
func (g *GossipHandler) NoteClient(ip net.IP) {
	if g == nil || ip == nil {
		return
	}
	key := NormalizeIP(ip).String()
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, exists := g.clientIPs[key]; !exists && len(g.clientIPs) >= maxClientIPs {
		if now.Sub(g.lastClientSweep) >= clientIPSweepCooldown {
			g.sweepClientIPsLocked(now)
		}
		if len(g.clientIPs) >= maxClientIPs {
			return
		}
	}
	g.clientIPs[key] = now
	// Opportunistic expiry with a cooldown so >4096 active clients never turn
	// every TCP accept into a full O(N) scan under g.mu.
	if len(g.clientIPs) > 4096 && now.Sub(g.lastClientSweep) >= clientIPSweepCooldown {
		g.sweepClientIPsLocked(now)
	}
}

func (g *GossipHandler) sweepClientIPsLocked(now time.Time) {
	g.lastClientSweep = now
	cutoff := now.Add(-recentClientWindow)
	for k, seen := range g.clientIPs {
		if seen.Before(cutoff) {
			delete(g.clientIPs, k)
		}
	}
}

// Verified returns the peers that may be advertised to clients and echoed to other
// servers, newest-verified first so a truncated list carries the freshest entries.
// Parked peers are left out: see advertisableLocked.
func (g *GossipHandler) Verified() []PeerAddr {
	if g == nil {
		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]*PeerServer, 0, len(g.peers))
	for _, p := range g.peers {
		if g.advertisableLocked(p) {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastVerified.After(out[j].LastVerified) })
	addrs := make([]PeerAddr, 0, len(out))
	for _, p := range out {
		addrs = append(addrs, p.Addr)
	}
	return addrs
}

// VerifiedEntries returns verified peers as server.met entries, for persistence.
func (g *GossipHandler) VerifiedEntries() []ServerMetEntry {
	if g == nil {
		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]ServerMetEntry, 0, len(g.peers))
	for _, p := range g.peers {
		if !g.advertisableLocked(p) {
			continue
		}
		out = append(out, ServerMetEntry{
			IP: p.Addr.IP, Port: p.Addr.Port, Name: p.Name, Description: p.Desc,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP.String() < out[j].IP.String() })
	return out
}

// Stats returns a snapshot with the live table sizes filled in.
func (g *GossipHandler) Stats() GossipStats {
	if g == nil {
		return GossipStats{}
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	s := g.stats
	s.Known = len(g.peers)
	for _, p := range g.peers {
		if g.advertisableLocked(p) {
			s.Verified++
		}
		if p.Parked(g.cfg.MaxFailures) {
			s.Parked++
		}
	}
	return s
}

// Snapshot returns copies of every peer, for the admin surface. Copies rather than
// pointers so a reader cannot observe the table mutating underneath it.
func (g *GossipHandler) Snapshot() []PeerServer {
	if g == nil {
		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]PeerServer, 0, len(g.peers))
	for _, p := range g.peers {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr.String() < out[j].Addr.String() })
	return out
}

// MergePeerList admits entries harvested from a peer's 0xA1/0xA8, applying the full
// policy. Returns how many were admitted.
//
// from is the sender's address — the peer that served the list. obfuscated reports
// whether the frame arrived on the obfuscated channel. Both matter: an unobfuscated
// list is refused outright (eserver: "ignore non obfuscated OP_SERVER_LIST_RES"), and a
// list from a sender we have not handshaken with is refused too ("received a servlist
// from unknown server %s:%d"). Together those two rules are what stop anyone who can
// send a UDP packet from injecting peers.
func (g *GossipHandler) MergePeerList(from net.IP, entries []PeerAddr, obfuscated bool) int {
	if g == nil {
		return 0
	}
	if !obfuscated {
		g.mu.Lock()
		g.stats.RejectedPlaintext++
		g.mu.Unlock()
		logging.Debugf("gossip: ignoring non-obfuscated peer list from %s (%d entries)", from, len(entries))
		return 0
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	// The sender must be a peer we have at least keyed, i.e. one that answered our
	// bootstrap ping. peerSeen is not enough: anyone can be at peerSeen simply by
	// appearing in someone else's list.
	if !g.senderIsKnownLocked(from) {
		g.stats.RejectedUnsolicited++
		logging.Debugf("gossip: received a peer list from unknown server %s, dropping %d entries",
			from, len(entries))
		return 0
	}

	// Logged whether or not anything is new: which peers a server names is what shows a
	// peer was learned through it rather than from that peer's own registration.
	logging.Debugf("gossip: peer list from %s names %v", from, entries)

	admitted := 0
	for _, e := range entries {
		if g.admitLocked(e, from) {
			admitted++
		}
	}
	if admitted > 0 {
		logging.Debugf("gossip: merged %d/%d peer(s) from %s (table=%d)",
			admitted, len(entries), from, len(g.peers))
	}
	return admitted
}

// NoteRegistration handles an inbound OP_SERVER_LIST_REQ (0xA0): a peer announcing
// itself. The announced port is used, but the *observed source IP* always wins over
// the announced address — a sender cannot register a third party.
//
// obfuscated gates verification, not admission. A plaintext 0xA0 is recorded as a hint
// (peerSeen) so the outbound loop will probe the sender, but it can never promote a
// peer, because completing the obfuscated round-trip is the only thing that proves the
// sender holds a ServerKey we issued.
//
// The challenge in the 0xA0 payload is deliberately ignored. It is *not* the challenge a
// peer expects echoed in a 0x97: eserver keeps a separate per-peer ping challenge and
// rejects anything else with "server %s:%d sent a bad challenge %x instead of %x" —
// measured, having tried exactly that. The only correct echo is the one the inbound-ping
// handler sends back in direct reply, which is where it belongs.
func (g *GossipHandler) NoteRegistration(from net.IP, announcedPort uint16, obfuscated bool) {
	if g == nil || from == nil {
		return
	}
	addr := PeerAddr{IP: NormalizeIP(from), Port: announcedPort}

	g.mu.Lock()
	defer g.mu.Unlock()

	if !obfuscated {
		g.stats.RejectedPlaintext++
		logging.Debugf("gossip: non-obfuscated OP_SERVER_LIST_REQ from %s, recording as a hint only", from)
	}
	if !g.admitLocked(addr, nil) {
		return
	}
	p := g.peers[addr.String()]
	if p == nil {
		return
	}
	p.LastSeen = time.Now()
	p.Failures = 0
	// Do NOT promote directly to peerVerified on inbound 0xA0 alone: any host can
	// obtain our per-IP ServerKey in one unauthenticated crypt-ping, so an inbound
	// obfuscated 0xA0 only proves reachability to us, not that the sender runs an
	// eD2K server on announcedPort. Promotion to peerKeyed/peerDescribed requires
	// our outbound challenge-response probes (0x97 + 0xA3).
	if obfuscated && p.State >= advertisableState {
		p.LastVerified = time.Now()
	}
}

// The Note functions below take the peer a reply came from as its eD2K endpoint, which
// PeerFrom or the echoed challenge resolves from the datagram.

// NoteStatRes records what a peer's OP_GLOBSERVSTATRES told us and advances it to
// peerKeyed once we hold a ServerKey.
//
// challengeMatches must be the caller's verdict on whether the reply echoed the
// challenge we sent. A reply that does not match is dropped: it is either a stale
// datagram or a spoof, and adopting a ServerKey from it would make every later
// obfuscated frame undecryptable at the far end.
func (g *GossipHandler) NoteStatRes(from PeerAddr, fields StatResFields, challengeMatches bool) {
	if g == nil || from.IP == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	p := g.peerLocked(from)
	if p == nil {
		logging.Debugf("gossip: received a pong from unknown server %s, ignoring", from)
		return
	}
	if !challengeMatches {
		logging.Debugf("gossip: %s sent a bad challenge 0x%08x instead of 0x%08x or 0x%08x",
			p.Addr, fields.Challenge, p.OurChallenge, p.PlainChallenge)
		return
	}
	p.LastSeen = time.Now()
	p.Failures = 0
	p.Users, p.Files = fields.Users, fields.Files
	if !fields.Extended {
		// Lugdunum answers a *plain* 0x96 with the short form, which carries no
		// ServerKey. Normal, not an error — the obfuscated channel is where the key
		// comes from — so the peer stays at peerSeen and the next round pings it there.
		logging.Debugf("gossip: %s answered with the short stat form, no ServerKey yet", p.Addr)
		return
	}
	p.ServerKey = fields.ServerKey
	p.UDPPortObf = fields.UDPPortObf
	p.TCPPortObf = fields.TCPPortObf
	p.UDPFlags = fields.UDPFlags
	g.promoteLocked(p, peerKeyed)
	logging.Debugf("gossip: cinfo from %s ServerKey=0x%08x UDPobf=%d TCPobf=%d flags=0x%08x",
		p.Addr, fields.ServerKey, fields.UDPPortObf, fields.TCPPortObf, fields.UDPFlags)
}

// NoteDescription records a peer's name/description reply and advances it to
// peerDescribed. A reply failing the sanity check leaves the peer where it is, matching
// eserver's "received a bad name:desc reply from server %s:%d (bad name)/(bad desc)".
func (g *GossipHandler) NoteDescription(from PeerAddr, name, desc string) bool {
	if g == nil || from.IP == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	p := g.peerLocked(from)
	if p == nil {
		logging.Debugf("gossip: received a name:desc reply from unknown server %s", from)
		return false
	}
	if !validServerName(name) {
		logging.Debugf("gossip: received a bad name:desc reply from server %s (bad name)", p.Addr)
		return false
	}
	if !validServerDesc(desc) {
		logging.Debugf("gossip: received a bad name:desc reply from server %s (bad desc)", p.Addr)
		return false
	}
	updating := p.Name != ""
	p.Name, p.Desc = name, desc
	p.LastSeen = time.Now()
	p.Failures = 0
	g.promoteLocked(p, peerDescribed)
	if updating {
		logging.Infof("gossip: updating server %s name=%q desc=%q", p.Addr, name, desc)
	} else {
		logging.Infof("gossip: adding server %s name=%q desc=%q", p.Addr, name, desc)
	}
	return true
}

// NoteServerSearch records where a peer says its server-to-server search service is.
// An advert that is not a plain http(s) URL of a sane length is taken as none: the
// value comes from the peer and is later dialled.
func (g *GossipHandler) NoteServerSearch(from PeerAddr, advert ServerSearchAdvert) {
	if g == nil || from.IP == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !validServerSearchAdvertWith(advert, g.cfg.AllowPrivatePeers) {
		advert = ServerSearchAdvert{}
	}
	p := g.peerLocked(from)
	if p == nil || p.ServerSearch == advert {
		return
	}
	if advert.URL != "" {
		logging.Infof("gossip: server %s offers server search at %s", p.Addr, advert.URL)
	}
	p.ServerSearch = advert
}

// NoteEd3k records the ed3k index node a peer advertises. A value that is not a
// valid ed3k:node link is taken as none.
func (g *GossipHandler) NoteEd3k(from PeerAddr, link string) {
	if g == nil || from.IP == nil {
		return
	}
	if link != "" {
		if _, err := ident.ParseNodeLink(link, false); err != nil || len(link) > 256 {
			link = ""
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.peerLocked(from)
	if p == nil || p.Ed3k == link {
		return
	}
	if link != "" {
		logging.Infof("gossip: server %s runs an ed3k index node %s", p.Addr, link)
	}
	p.Ed3k = link
}

// Ed3kPeers returns copies of the admitted peers that advertise an ed3k index node.
func (g *GossipHandler) Ed3kPeers() []PeerServer {
	if g == nil {
		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	var out []PeerServer
	for _, p := range g.peers {
		if p.Ed3k != "" && g.advertisableLocked(p) {
			out = append(out, *p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr.String() < out[j].Addr.String() })
	return out
}

// IsServer reports whether ip is a peer that passed the admission test and is not
// parked: the servers this one would itself advertise.
func (g *GossipHandler) IsServer(ip net.IP) bool {
	if g == nil || ip == nil {
		return false
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, p := range g.peersAtLocked(ip) {
		if g.advertisableLocked(p) {
			return true
		}
	}
	return false
}

// SearchPeers returns copies of the admitted peers that advertise a server-to-server
// search service: those whose description reply carried its URL. The flags word is
// not consulted, since the service is never advertised there (see FlagServerSearch).
func (g *GossipHandler) SearchPeers() []PeerServer {
	if g == nil {
		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	var out []PeerServer
	for _, p := range g.peers {
		if p.ServerSearch.URL != "" && g.advertisableLocked(p) {
			out = append(out, *p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr.String() < out[j].Addr.String() })
	return out
}

// NoteVerified marks a peer as having completed the obfuscated list exchange, the last
// step before it may be advertised.
func (g *GossipHandler) NoteVerified(from PeerAddr) {
	if g == nil || from.IP == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if p := g.peerLocked(from); p != nil {
		p.LastSeen = time.Now()
		p.Failures = 0
		g.promoteLocked(p, peerVerified)
	}
}

// SetOurChallenge records the random_part used for a peer's phase-2 bootstrap ping, so the
// reply can be decrypted and its echoed challenge checked.
func (g *GossipHandler) SetOurChallenge(addr PeerAddr, challenge uint32) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if p := g.peers[addr.String()]; p != nil {
		p.PrevChallenge = p.OurChallenge
		p.OurChallenge = challenge
	}
}

// NoteInboundPingChallenge records the challenge of a crypt-ping that arrived from an
// address, while gossip shares the tcp+12 socket. A no-op in the default layout.
//
// A Lugdunum peer picks the key for a datagram by its source port. From our tcp+12 it
// uses the challenge of the crypt-ping it last sent us, not the ServerKey we issued
// (eserver's servgetrandkey), so a reply sent from that socket has to be keyed on this
// value or it is dropped unread. eserver pings once and then again only every 3599 s,
// with its ServerKey as the challenge; recording whatever arrives follows that.
//
// Recorded for addresses not in the table yet as well, because a peer's first ping and
// its first registration race and it will not ping again for an hour. That makes the map
// writable by anyone, so it is capped; ReplyKeyFor only ever reads it for a known peer.
//
// Held per sender port as well as per address: two servers behind one address each ping
// with their own challenge, and the second must not replace the first's.
func (g *GossipHandler) NoteInboundPingChallenge(from *net.UDPAddr, challenge uint32) {
	if g == nil || from == nil || from.IP == nil || challenge == 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.sharesPingPortLocked() {
		return
	}
	ip := NormalizeIP(from.IP)
	for _, key := range []string{ip.String(), udpEndpoint(ip, from.Port)} {
		if _, held := g.inboundChallenges[key]; !held && len(g.inboundChallenges) >= maxInboundChallenges {
			for victim := range g.inboundChallenges {
				delete(g.inboundChallenges, victim)
				break
			}
		}
		g.inboundChallenges[key] = challenge
	}
}

// ReplyKeyFor returns the key a reply to a peer server must be encrypted with when it
// leaves the shared tcp+12 socket: that peer's last crypt-ping challenge. False in the
// default layout, for an address that is not a peer, and for a peer that has not pinged.
// The challenge the same port sent wins over the address's last one.
func (g *GossipHandler) ReplyKeyFor(to *net.UDPAddr) (uint32, bool) {
	if g == nil || to == nil || to.IP == nil {
		return 0, false
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	ip := NormalizeIP(to.IP)
	if !g.sharesPingPortLocked() || len(g.peersAtLocked(ip)) == 0 {
		return 0, false
	}
	if challenge, ok := g.inboundChallenges[udpEndpoint(ip, to.Port)]; ok {
		return challenge, true
	}
	challenge, ok := g.inboundChallenges[ip.String()]
	return challenge, ok
}

// SetPlainChallenge records the challenge sent with the phase-1 plain 0x96. Separate from
// SetOurChallenge because both probes are outstanding simultaneously.
func (g *GossipHandler) SetPlainChallenge(addr PeerAddr, challenge uint32) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if p := g.peers[addr.String()]; p != nil {
		p.PlainChallenge = challenge
	}
}

// PeersAt returns copies of the peers at an address, lowest port first. Usually one;
// an operator can run several servers behind one address.
func (g *GossipHandler) PeersAt(ip net.IP) []PeerServer {
	if g == nil || ip == nil {
		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	found := g.peersAtLocked(ip)
	out := make([]PeerServer, 0, len(found))
	for _, p := range found {
		out = append(out, *p)
	}
	return out
}

// PeerFrom returns a copy of the peer a datagram came from. The only peer at an address
// is taken whatever the source port, as a NAT may have changed it. Between several the
// source port decides, by the ports each server sends from; none matching means the
// sender is not known.
func (g *GossipHandler) PeerFrom(from *net.UDPAddr) (PeerServer, bool) {
	if g == nil || from == nil {
		return PeerServer{}, false
	}
	peers := g.PeersAt(from.IP)
	if len(peers) == 1 {
		return peers[0], true
	}
	best, bestRank := PeerServer{}, 0
	for i := range peers {
		if rank := peers[i].sendsFrom(from.Port); rank > bestRank {
			best, bestRank = peers[i], rank
		}
	}
	return best, bestRank > 0
}

// Contactable returns copies of the peers that are not parked. Copies so a caller can
// use them without holding the lock. The outbound loop uses contactableForRound, which
// also retries the parked ones periodically.
func (g *GossipHandler) Contactable() []PeerServer {
	if g == nil {
		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]PeerServer, 0, len(g.peers))
	for _, p := range g.peers {
		if p.Parked(g.cfg.MaxFailures) {
			continue
		}
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr.String() < out[j].Addr.String() })
	return out
}

// NoteRoundFailure increments the failure counter for peers that produced nothing this
// round. Called by the loop after a round elapses.
func (g *GossipHandler) NoteRoundFailure(addr PeerAddr) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.peers[addr.String()]
	if p == nil {
		return
	}
	p.Failures++
	// Logged on the transition only: a parked peer is still probed every
	// parkedRetryRounds-th round and keeps counting failures there.
	if g.cfg.MaxFailures > 0 && p.Failures == g.cfg.MaxFailures {
		logging.Debugf("gossip: parking %s after %d consecutive failures", p.Addr, p.Failures)
	}
}

// Config returns the handler's configuration, for the outbound loop.
func (g *GossipHandler) Config() GossipConfig {
	if g == nil {
		return GossipConfig{}
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.cfg
}

// UpdateConfig replaces the handler's configuration while it is running, for a config
// reload. The peer table is kept: a lower MaxServers stops new admissions but evicts
// nobody, and a changed MaxFailures takes effect on the next round.
func (g *GossipHandler) UpdateConfig(cfg GossipConfig) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.cfg = cfg
}

// AddSeeds enters operator-configured seeds that are not in the table yet, at peerSeen
// like the seeds NewGossipHandler takes, and returns how many were new. Our own
// addresses are skipped.
func (g *GossipHandler) AddSeeds(seeds []PeerAddr) int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	added := 0
	for _, s := range seeds {
		if s.IP == nil || s.Port == 0 {
			continue
		}
		s.IP = NormalizeIP(s.IP)
		key := s.String()
		if _, exists := g.peers[key]; exists || g.isSelfLocked(s) {
			continue
		}
		g.peers[key] = &PeerServer{Addr: s, State: peerSeen}
		added++
	}
	return added
}

// contactableForRound returns the peers the outbound loop should work on in the round
// that is starting: everything not parked, plus the parked peers on every
// parkedRetryRounds-th round. A parked peer that answers is revived by the inbound
// handlers like any other; one that does not simply stays parked.
func (g *GossipHandler) contactableForRound() []PeerServer {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.round++
	retryParked := g.round%parkedRetryRounds == 0
	out := make([]PeerServer, 0, len(g.peers))
	for _, p := range g.peers {
		if !retryParked && p.Parked(g.cfg.MaxFailures) {
			continue
		}
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr.String() < out[j].Addr.String() })
	return out
}

// advertisableLocked reports whether a peer may be advertised to clients, echoed to
// other servers and persisted: it has passed the admission bar and is not parked.
//
// Parking has to count because state never regresses. Without it a peer that verified
// once and then went away would be handed out for as long as the process runs. The
// peer keeps its state, key and name while parked, so the first inbound frame from it
// puts it straight back.
func (g *GossipHandler) advertisableLocked(p *PeerServer) bool {
	return p.State >= advertisableState && !p.Parked(g.cfg.MaxFailures)
}

// admitLocked applies the merge policy to one address and inserts it at peerSeen if it
// passes. An address already in the table is accepted without re-checking, so a peer
// that was admitted before an operator's ipfilter changed is not silently dropped
// mid-handshake; the periodic round will fail it out instead.
//
// Rejection reasons, in the order they are cheapest to test:
//
//   - malformed, or an address/port eMule's IsGoodServerEntry refuses (private,
//     loopback, multicast, reserved, port 0) unless AllowPrivatePeers
//   - it is us, by advertised address or by any local bind address
//   - it is, or recently was, a connected client
//   - the table is full
func (g *GossipHandler) admitLocked(addr PeerAddr, referer net.IP) bool {
	if addr.IP == nil || addr.Port == 0 {
		g.stats.RejectedBad++
		return false
	}
	addr.IP = NormalizeIP(addr.IP)
	key := addr.String()
	if _, exists := g.peers[key]; exists {
		return true
	}

	if !IsGoodServerEntry(addr.IP, addr.Port, false, g.cfg.AllowPrivatePeers) {
		g.stats.RejectedBad++
		logging.Debugf("gossip: refusing %s: not a usable server address", key)
		return false
	}
	if g.isSelfLocked(addr) {
		g.stats.RejectedSelf++
		logging.Debugf("gossip: refusing %s: that is us", key)
		return false
	}
	if seen, ok := g.clientIPs[addr.IP.String()]; ok && time.Since(seen) < recentClientWindow {
		g.stats.RejectedPeer++
		logging.Debugf("gossip: refusing %s: it is a client, not a server (last seen %s ago)",
			key, time.Since(seen).Round(time.Second))
		return false
	}
	if g.cfg.MaxServers > 0 && len(g.peers) >= g.cfg.MaxServers {
		g.stats.RejectedFull++
		logging.Debugf("gossip: refusing %s: table is full (%d)", key, len(g.peers))
		return false
	}

	g.peers[key] = &PeerServer{Addr: addr, State: peerSeen, RefererIP: referer, LastSeen: time.Now()}
	g.stats.Admitted++
	return true
}

// sharesPingPortLocked reports whether gossip runs on the tcp+12 socket, i.e. whether the
// portUDPOBF we advertise is the port eMule's crypt-ping is hardwired to.
func (g *GossipHandler) sharesPingPortLocked() bool {
	return g.cfg.UDPPortObf != 0 && int(g.cfg.UDPPortObf) == int(g.cfg.SelfPort)+peerObfPingOffset
}

// isSelfLocked reports whether an address is one of ours. Checked against the
// advertised endpoint *and* every bind address, because a peer echoes back whatever it
// observed — which on a multi-homed or NATed host need not be the advertised IP. The
// port is not compared: a second server of ours on another port is still not a peer to
// gossip with, and admitting it would have us handshake with ourselves.
func (g *GossipHandler) isSelfLocked(addr PeerAddr) bool {
	ip := addr.IP.String()
	if g.cfg.SelfIPv4 != nil && NormalizeIP(g.cfg.SelfIPv4).String() == ip {
		return true
	}
	if g.cfg.SelfIPv6 != nil && NormalizeIP(g.cfg.SelfIPv6).String() == ip {
		return true
	}
	_, ok := g.localIPs[ip]
	return ok
}

// senderIsKnownLocked reports whether we have at least exchanged a bootstrap ping with
// this address, which is the bar for trusting a peer list from it.
func (g *GossipHandler) senderIsKnownLocked(ip net.IP) bool {
	for _, p := range g.peersAtLocked(ip) {
		if p.State >= peerKeyed {
			return true
		}
	}
	return false
}

// peerLocked returns the peer with an eD2K endpoint, or nil.
func (g *GossipHandler) peerLocked(addr PeerAddr) *PeerServer {
	addr.IP = NormalizeIP(addr.IP)
	return g.peers[addr.String()]
}

// peersAtLocked returns the peers at an address, lowest port first.
func (g *GossipHandler) peersAtLocked(ip net.IP) []*PeerServer {
	want := NormalizeIP(ip)
	var out []*PeerServer
	for _, p := range g.peers {
		if p.Addr.IP.Equal(want) {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr.Port < out[j].Addr.Port })
	return out
}

// udpEndpoint is the inboundChallenges key of one sender port.
func udpEndpoint(ip net.IP, port int) string {
	return net.JoinHostPort(ip.String(), strconv.Itoa(port))
}

// sendsFrom ranks how surely a server sends from a UDP port, 0 for not at all: the
// obfuscated port it advertised, then the defaults derived from its eD2K port. Servers
// a few ports apart overlap (one's tcp+12 is another's tcp+4), hence a rank.
func (p *PeerServer) sendsFrom(port int) int {
	base := int(p.Addr.Port)
	switch {
	case p.UDPPortObf != 0 && port == int(p.UDPPortObf):
		return 4
	case p.UDPPortObf == 0 && port == base+peerGossipOffset:
		return 3
	case port == base+peerObfPingOffset:
		return 2
	case port == base+peerMainUDPOffset:
		return 1
	}
	return 0
}

// challenges are the phase-2 pings a reply of this peer may be keyed on: the
// outstanding one, then the one before it.
func (p *PeerServer) challenges() []uint32 {
	out := make([]uint32, 0, 2)
	for _, c := range []uint32{p.OurChallenge, p.PrevChallenge} {
		if c != 0 {
			out = append(out, c)
		}
	}
	return out
}

// promoteLocked advances a peer's state, never regressing it. Monotonic because the
// phases complete out of order in practice — a peer may answer our description probe
// before its list reply arrives — and a later-arriving earlier phase must not undo
// progress.
func (g *GossipHandler) promoteLocked(p *PeerServer, to peerState) {
	if to > p.State {
		logging.Debugf("gossip: %s %s -> %s", p.Addr, p.State, to)
		p.State = to
	}
	// Stamped on reaching the admission bar, not only the top state, because Verified()
	// sorts on it — a peer at peerDescribed with a zero timestamp would always sort last
	// and be the first dropped when a list is truncated to 255.
	if to >= advertisableState {
		p.LastVerified = time.Now()
	}
}

// validServerName screens a peer's advertised name, as eserver does before adding it.
// A name is required, bounded, and must not contain control characters — it reaches
// logs, the admin page and other servers' lists, so an unbounded or control-laden
// string from an unauthenticated source is not something to store.
func validServerName(name string) bool {
	if name == "" || len(name) > 255 {
		return false
	}
	return !hasControlChars(name)
}

// validServerDesc screens the description. Empty is allowed — plenty of real servers
// set no description — but the same length and control-character limits apply.
func validServerDesc(desc string) bool {
	if len(desc) > 512 {
		return false
	}
	return !hasControlChars(desc)
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// maxServerSearchURL bounds an advertised search URL.
const maxServerSearchURL = 255

// validServerSearchAdvert reports whether an advert is usable for public peers.
func validServerSearchAdvert(a ServerSearchAdvert) bool {
	return validServerSearchAdvertWith(a, false)
}

func validServerSearchAdvertWith(a ServerSearchAdvert, allowPrivate bool) bool {
	if a.URL == "" || len(a.URL) > maxServerSearchURL || len(a.Fingerprint) > 64 {
		return false
	}
	u, err := url.Parse(a.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if !allowPrivate {
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
			strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
			return false
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			ip = ip.Unmap()
			if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
				ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() ||
				isCGNATAddr(ip) {
				return false
			}
		}
	}
	return a.Fingerprint == "" || strings.HasPrefix(a.Fingerprint, "sha256/")
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isCGNATAddr(ip netip.Addr) bool {
	return ip.Is4() && cgnatPrefix.Contains(ip)
}
