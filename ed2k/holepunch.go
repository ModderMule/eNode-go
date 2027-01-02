package ed2k

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"enode/logging"
)

// ed2k-server's server-coordinated LowID hole punch (andrey23127/ed2k-server README
// "Implementing a compatible client", src/server/holepunch.rs), also spoken by eMuleQt
// and aMule. Rules, values and refusal order are ed2k-server's, so a client sees one
// protocol on both servers.
//
// LowID A sends OpHolePunchRequest naming LowID B over TCP. The server sends both
// OpHolePunchInfo with the other's UDP endpoint, and both punch. It relays nothing.
// The UDP port handed out is the source of the client's last OpNatKeepalive, else the
// one it announced (login tag 0xf9, or its 0x60). ed2k-server also tries the last UDP
// port seen from the address; it is not copied, since eMule sends global queries from
// another socket than the one that punches.
//
// Extension (TCP flag 0x100000, login bits 0x100000 and 0x1000 on both sides): B is
// first woken with Lugdunum's 0x37 and bursts OpNatKeepalive, so the 0x61 carries a
// fresh port. It goes out on that keepalive, or after holePunchWait without one.
//
// Bridge: a B with login bit 0x1000 only, that sent no OpNatKeepalive this session, may
// not know 0x61, so it gets a 0x37 besides.
//
// IPv6 (TagNattIPv6, andrey23127/ed2k-server#69): a proof OpNatKeepalive over IPv6 fills
// a slot of its own. When both sides have a fresh one the 0x61 also carries the peer's.
const (
	// holePunchWait is how long an extension request waits for the target's keepalive.
	holePunchWait = 3 * time.Second
	// holePunchMaxPending caps the (requester, target) pairs with a timer running. Past
	// it a request is coordinated once, without wake and resends.
	holePunchMaxPending = 1024
)

// holePunchResends are the gaps before the extra copies of a 0x61: +1.2 s and +3 s after
// the first. A copy lost or late on one side's TCP would leave the bursts apart.
var holePunchResends = [...]time.Duration{1200 * time.Millisecond, 1800 * time.Millisecond}

// HolePunchInfo is the body of OpHolePunchInfo: the peer described, the recipient's role
// and, when known, the recipient's own endpoint and the peer's IPv6 one.
type HolePunchInfo struct {
	// PeerIPv4 is in ed2k ID form, 0 for a pair that meets over IPv6 only.
	PeerIPv4  uint32
	PeerTCP   uint16
	PeerUDP   uint16
	PeerHash  []byte
	Role      uint8
	PeerID    uint32
	PeerCrypt uint8
	// OwnIPv4 and OwnUDP are the recipient's UDP endpoint as last seen; OwnUDP 0 is none.
	OwnIPv4 uint32
	OwnUDP  uint16
	// PeerUDP6 is the peer's IPv6 UDP endpoint; the zero value omits it.
	PeerUDP6 netip.AddrPort
}

// BuildHolePunchInfoPacket builds OpHolePunchInfo: 30 bytes of payload, 36 with the
// recipient's own endpoint, 54 with the peer's IPv6 one. In the last form a missing own
// endpoint is six zero bytes, so the IPv6 address always starts at offset 36.
func BuildHolePunchInfoPacket(info HolePunchInfo) (*Buffer, error) {
	pack := []PacketItem{
		{Type: TypeUint8, Value: OpHolePunchInfo},
		{Type: TypeUint32, Value: info.PeerIPv4},
		{Type: TypeUint16, Value: info.PeerTCP},
		{Type: TypeUint16, Value: info.PeerUDP},
		{Type: TypeHash, Value: info.PeerHash},
		{Type: TypeUint8, Value: info.Role},
		{Type: TypeUint32, Value: info.PeerID},
		{Type: TypeUint8, Value: info.PeerCrypt & 0x07},
	}
	if info.OwnUDP != 0 || info.PeerUDP6.IsValid() {
		ownIPv4 := info.OwnIPv4
		if info.OwnUDP == 0 {
			ownIPv4 = 0
		}
		pack = append(pack,
			PacketItem{Type: TypeUint32, Value: ownIPv4},
			PacketItem{Type: TypeUint16, Value: info.OwnUDP})
	}
	if info.PeerUDP6.IsValid() {
		ip := info.PeerUDP6.Addr().As16()
		pack = append(pack,
			PacketItem{Type: TypeHash, Value: ip[:]},
			PacketItem{Type: TypeUint16, Value: info.PeerUDP6.Port()})
	}
	return MakePacket(PrED2K, pack)
}

// BuildHolePunchFailPacket builds OpHolePunchFail <target ID 4><reason 1>.
func BuildHolePunchFailPacket(targetID uint32, reason uint8) (*Buffer, error) {
	return MakePacket(PrED2K, []PacketItem{
		{Type: TypeUint8, Value: OpHolePunchFail},
		{Type: TypeUint32, Value: targetID},
		{Type: TypeUint8, Value: reason},
	})
}

// holePunchState is the server-wide state: the pairs with a timer running and the
// extension requests waiting for their target's keepalive. The zero value is ready.
// Everything in it goes with its timers, within holePunchWait plus the resends.
type holePunchState struct {
	mu sync.Mutex
	// pending is the pairs running, with the endpoints their last 0x61 carried.
	pending map[holePunchPair]punchEnds
	waiters map[*tcpClient][]*holePunchWaiter
	// afterFunc arms a timer; nil is time.AfterFunc. Tests replace it.
	afterFunc func(time.Duration, func())
}

type holePunchPair struct {
	requester *tcpClient
	targetID  uint32
}

// punchEnd is the IPv4 UDP endpoint one side was described with. at is when its keepalive
// arrived, zero for a port the client only announced; udp is 0 when none is known.
type punchEnd struct {
	ipv4 uint32
	udp  uint16
	at   time.Time
}

// punchEnds are both sides of a coordinated pair, for the statistics. v6 is set when
// each was also given the other's IPv6 endpoint.
type punchEnds struct {
	requester, target punchEnd
	v6                bool
}

// moved reports whether the endpoint changed since e.
func (e punchEnd) moved(now punchEnd) bool {
	return e.udp != 0 && (e.ipv4 != now.ipv4 || e.udp != now.udp)
}

// holePunchWaiter releases one extension request, once: on the target's keepalive or on
// the timeout, whichever is first.
type holePunchWaiter struct {
	once sync.Once
	run  func(fresh bool)
}

// holePunchPeer is what the hole punch reads from a session: the endpoint to hand out
// (proven or the session's own address) and the one its keepalive came from.
type holePunchPeer struct {
	natCallbackPeerView
	id   uint32
	tcp  uint16
	ipv4 uint32 // 0 when the server knows none
	udp  uint16 // 0 when the server knows none
	own  natCallbackRecent
	udp6 netip.AddrPort
}

// holePunchEnabled reports whether this server answers OpHolePunchRequest. The
// advertised TCP flag is the switch.
func (s *ServerRuntime) holePunchEnabled() bool {
	return s.tcp().Flags&FlagHolePunch != 0
}

// holePunchExtEnabled reports whether targets are woken first. The wake is Lugdunum's
// 0x37, so it needs that callback.
func (s *ServerRuntime) holePunchExtEnabled() bool {
	return s.holePunchEnabled() && s.natCallbackEnabled() && s.tcp().Flags&FlagHolePunchExt != 0
}

// holePunchIPv6Features is the TagNattIPv6 byte, 0 to omit the tag: only a server that
// announces its own IPv6 can be sent a keepalive there.
func (s *ServerRuntime) holePunchIPv6Features() uint8 {
	cfg := s.tcp()
	if !s.holePunchEnabled() || !cfg.IPv6 || len(cfg.ServerIPv6) != 16 {
		return 0
	}
	features := NattIPv6Keepalive
	if cfg.SupportCrypt && s.udp().UDPPortObf != 0 {
		features |= NattIPv6Obfuscated
		if s.foreignCallbackEnabled() {
			features |= NattIPv6Foreign
		}
	}
	return features
}

// handleHolePunchRequest answers OpHolePunchRequest <target ID 4><requester UDP port 2>.
// A short payload is ignored, and so is a request over the session's relay allowance:
// the client's own timeout handles it, as on ed2k-server.
func (c *tcpClient) handleHolePunchRequest(data *Buffer) {
	if !c.server.holePunchEnabled() {
		logging.Debugf("tcp hole punch ignored remote=%s: off", c.remoteHost())
		return
	}
	targetID, err := data.GetUInt32LE()
	if err != nil {
		return
	}
	port, err := data.GetUInt16LE()
	if err != nil {
		return
	}
	if !c.relayAllow() {
		c.server.blocks.rateLimited.Add(1)
		logging.Debugf("tcp hole punch rate limited remote=%s target=%d", c.remoteHost(), targetID)
		return
	}
	c.server.stats.punch.requests.Add(1)
	// Last resort of the port choice, also for when this client is the target later.
	c.server.natCallback.announceUDPPort(c, port)
	c.server.requestHolePunch(c, targetID)
}

// requestHolePunch runs one request: the extension when both sides use it, else the
// 0x61 at once with the bridge, and the resends either way.
func (s *ServerRuntime) requestHolePunch(c *tcpClient, targetID uint32) {
	pair := holePunchPair{c, targetID}
	requester := s.holePunchPeerOf(c)
	view, ok := s.natCallbackPeer(targetID)
	var target holePunchPeer
	if ok = ok && view.client != c && !view.client.closing(); ok {
		target = s.holePunchPeerOf(view.client)
	}
	// Only a pair with IPv4 endpoints is woken: 0x37 carries IPv4.
	wakeable := ok && requester.ipv4 != 0 && target.ipv4 != 0
	if wakeable && s.usesHolePunchExt(requester) && s.usesHolePunchExt(target) {
		if wake := holePunchWake(requester, target); wake != nil {
			started, busy := s.holePunch.begin(pair, punchEnds{})
			if !started && !busy {
				s.stats.punch.repeats.Add(1)
				return // already running for this pair
			}
			if started {
				s.wakeForHolePunch(pair, target.client, wake)
				return
			}
		}
	}
	ends, reason := s.coordinateHolePunch(c, targetID, nil)
	if wakeable && target.natt && s.natCallbackEnabled() && !s.usesHolePunchExt(target) &&
		!s.natCallback.sentKeepalive(target.client) {
		if wake := holePunchWake(requester, target); wake != nil {
			s.enqueueUDPTCPWrite(target.client, wake)
		}
	}
	if reason != 0 {
		s.stats.punch.refused[reason].Add(1)
		return
	}
	started, busy := s.holePunch.begin(pair, ends)
	if started || busy {
		s.stats.punch.began(ends, time.Now())
	} else {
		s.stats.punch.repeats.Add(1)
	}
	if started {
		s.resendHolePunch(pair, view.client, 0)
	}
}

// wakeForHolePunch sends the target the 0x37 and coordinates on its keepalive. The
// waiter is in place before the wake, so a quick keepalive cannot slip past.
func (s *ServerRuntime) wakeForHolePunch(pair holePunchPair, target *tcpClient, wake *Buffer) {
	woken := time.Now()
	s.stats.punch.woken.Add(1)
	w := &holePunchWaiter{run: func(fresh bool) {
		if fresh {
			s.stats.punch.fresh.Add(1)
			s.stats.punch.wakeTime.observe(time.Since(woken))
		} else {
			s.stats.punch.timedOut.Add(1)
		}
		logging.Debugf("hole punch wake done requester=%s target=%d fresh=%t", pair.requester.remoteHost(), pair.targetID, fresh)
		s.repeatHolePunch(pair, target, 0)
	}}
	s.holePunch.wait(target, w)
	s.enqueueUDPTCPWrite(target, wake)
	s.holePunch.after(holePunchWait, func() {
		s.holePunch.unwait(target, w)
		w.once.Do(func() { w.run(false) })
	})
}

// resendHolePunch arms resend n of a pair, or ends the pair when none is left. Each copy runs every check again, so it carries
// the freshest port, or tells the requester that the target left.
func (s *ServerRuntime) resendHolePunch(pair holePunchPair, target *tcpClient, n int) {
	if n >= len(holePunchResends) {
		s.holePunch.end(pair)
		return
	}
	s.holePunch.after(holePunchResends[n], func() {
		s.repeatHolePunch(pair, target, n+1)
	})
}

// repeatHolePunch coordinates a pair from a timer or a keepalive and arms resend next.
// It ends the pair when the requester is gone or was just refused.
func (s *ServerRuntime) repeatHolePunch(pair holePunchPair, target *tcpClient, next int) {
	c := pair.requester
	if c.closing() || s.sessionByHash(c.snapshotInfo().Hash) != c {
		s.stats.punch.lost.Add(1)
		s.holePunch.end(pair)
		return
	}
	ends, reason := s.coordinateHolePunch(c, pair.targetID, target)
	if reason != 0 {
		if next == 0 {
			s.stats.punch.refused[reason].Add(1)
		} else {
			s.stats.punch.lost.Add(1)
		}
		s.holePunch.end(pair)
		return
	}
	if prev := s.holePunch.swap(pair, ends); next == 0 {
		s.stats.punch.began(ends, time.Now())
	} else {
		s.stats.punch.resent(prev, ends)
	}
	s.resendHolePunch(pair, target, next)
}

// coordinateHolePunch sends both sides their 0x61 and returns the endpoints and 0, or sends the requester a
// 0x62 and returns its reason. want, when
// not nil, is the session the ID named at first: a LowID handed to someone else since
// counts as not connected.
func (s *ServerRuntime) coordinateHolePunch(c *tcpClient, targetID uint32, want *tcpClient) (punchEnds, uint8) {
	requester := s.holePunchPeerOf(c)
	target, reason := s.holePunchTarget(requester, targetID, want)
	if reason != 0 {
		s.blocks.holePunchRefused.Add(1)
		logging.Debugf("hole punch refused remote=%s target=%d reason=%d", c.remoteHost(), targetID, reason)
		if packet, err := BuildHolePunchFailPacket(targetID, reason); err == nil {
			s.enqueueUDPTCPWrite(c, packet)
		}
		return punchEnds{}, reason
	}
	// Role 0 is the side with the lower ID, so both agree who starts.
	requesterRole, targetRole := uint8(1), uint8(0)
	if requester.id < targetID {
		requesterRole, targetRole = 0, 1
	}
	toTarget, err := BuildHolePunchInfoPacket(holePunchInfoFor(target, requester, targetRole))
	if err != nil {
		return punchEnds{}, 0
	}
	toRequester, err := BuildHolePunchInfoPacket(holePunchInfoFor(requester, target, requesterRole))
	if err != nil {
		return punchEnds{}, 0
	}
	writes := &punchWrites{stats: &s.stats.punch, queued: time.Now()}
	s.enqueueTCPJob(udpTCPJob{client: target.client, packet: toTarget, punch: writes})
	s.enqueueTCPJob(udpTCPJob{client: c, packet: toRequester, punch: writes})
	s.blocks.holePunchSent.Add(1)
	logging.Debugf("hole punch coordinated requester=%d %s:%d target=%d %s:%d ipv6=%t", requester.id,
		v4FromUint32(requester.ipv4), requester.udp, targetID, v4FromUint32(target.ipv4), target.udp,
		requester.udp6.IsValid() && target.udp6.IsValid())
	return punchEnds{
		requester: requester.end(), target: target.end(),
		v6: requester.udp6.IsValid() && target.udp6.IsValid(),
	}, 0
}

// holePunchTarget finds the target, or the OpHolePunchFail reason, in ed2k-server's order.
func (s *ServerRuntime) holePunchTarget(requester holePunchPeer, targetID uint32, want *tcpClient) (holePunchPeer, uint8) {
	if targetID == requester.id {
		return holePunchPeer{}, HolePunchFailBadRequest
	}
	if HasHighID(targetID) {
		// A HighID is its client's IPv4, so a connection from there is the client.
		if s.hasConnectionFrom(v4FromUint32(targetID)) {
			return holePunchPeer{}, HolePunchFailHighID
		}
		return holePunchPeer{}, HolePunchFailNotConnected
	}
	view, ok := s.natCallbackPeer(targetID)
	if !ok || view.client.closing() || want != nil && view.client != want {
		return holePunchPeer{}, HolePunchFailNotConnected
	}
	target := s.holePunchPeerOf(view.client)
	if requester.udp6.IsValid() && target.udp6.IsValid() {
		return target, 0
	}
	if requester.ipv4 == 0 || target.ipv4 == 0 {
		return holePunchPeer{}, HolePunchFailNoIPv4
	}
	if target.udp == 0 {
		return holePunchPeer{}, HolePunchFailNoUDP
	}
	return target, 0
}

// holePunchPeerOf reads a session of either ID kind. Its IPv4 is the one its keepalive
// proved, else the session's own; one a client merely claims is never handed out, or it
// could aim a peer's punches at a stranger.
func (s *ServerRuntime) holePunchPeerOf(c *tcpClient) holePunchPeer {
	c.infoMu.RLock()
	p := holePunchPeer{natCallbackPeerView: c.natCallbackViewLocked(), id: c.info.ID, tcp: c.info.Port}
	c.infoMu.RUnlock()
	if ip, ok := IPv4ToUint32LE(p.sessionIP); ok {
		p.ipv4 = ip
	}
	now := time.Now()
	if k, ok := s.natCallback.keepaliveFor(p.id, now); ok && k.owner == c && (k.proven || k.ipv4 == p.ipv4) {
		p.own = k
		p.ipv4, p.udp = k.ipv4, k.port
	} else {
		p.udp = s.natCallback.announcedUDPPort(c)
	}
	if s.holePunchIPv6Features() != 0 {
		p.udp6 = s.natCallback.udp6For(c, now)
	}
	return p
}

// end is the IPv4 endpoint p is described with.
func (p holePunchPeer) end() punchEnd {
	return punchEnd{ipv4: p.ipv4, udp: p.udp, at: p.own.at}
}

// usesHolePunchExt reports whether p set both extension login bits and the server
// offers it now.
func (s *ServerRuntime) usesHolePunchExt(p holePunchPeer) bool {
	return p.holePunch && p.natt && s.holePunchExtEnabled()
}

// holePunchWake is the 0x37 that wakes target for requester, the body Lugdunum sends for
// a 0xa6. nil when the crypt settings rule it out, which rules out nothing in 0x61.
func holePunchWake(requester, target holePunchPeer) *Buffer {
	flags, withHash, ok := NatCallbackCrypt(requester.crypt, target.crypt)
	if !ok {
		return nil
	}
	var hash []byte
	if withHash {
		hash = requester.hash
	}
	packet, err := BuildNatCallbackRequestedPacket(requester.ipv4, requester.udp, requester.id, flags, hash)
	if err != nil {
		return nil
	}
	return packet
}

// holePunchInfoFor is what to is told about peer.
func holePunchInfoFor(to, peer holePunchPeer, role uint8) HolePunchInfo {
	info := HolePunchInfo{
		PeerIPv4: peer.ipv4, PeerTCP: peer.tcp, PeerUDP: peer.udp, PeerHash: peer.hash,
		Role: role, PeerID: peer.id, PeerCrypt: peer.crypt,
		OwnIPv4: to.own.ipv4, OwnUDP: to.own.port,
	}
	if to.udp6.IsValid() {
		info.PeerUDP6 = peer.udp6
	}
	return info
}

// begin marks a pair as running, last described with ends. busy is the cap reached; neither means that the pair
// runs already.
func (h *holePunchState) begin(pair holePunchPair, ends punchEnds) (started, busy bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.pending[pair]; ok {
		return false, false
	}
	if len(h.pending) >= holePunchMaxPending {
		return false, true
	}
	if h.pending == nil {
		h.pending = map[holePunchPair]punchEnds{}
	}
	h.pending[pair] = ends
	return true, false
}

// swap keeps what a running pair was described with now and returns what it was before.
func (h *holePunchState) swap(pair holePunchPair, ends punchEnds) punchEnds {
	h.mu.Lock()
	defer h.mu.Unlock()
	prev, ok := h.pending[pair]
	if ok {
		h.pending[pair] = ends
	}
	return prev
}

func (h *holePunchState) end(pair holePunchPair) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.pending, pair)
}

func (h *holePunchState) wait(target *tcpClient, w *holePunchWaiter) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.waiters == nil {
		h.waiters = map[*tcpClient][]*holePunchWaiter{}
	}
	h.waiters[target] = append(h.waiters[target], w)
}

func (h *holePunchState) unwait(target *tcpClient, w *holePunchWaiter) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var left []*holePunchWaiter
	for _, e := range h.waiters[target] {
		if e != w {
			left = append(left, e)
		}
	}
	if len(left) == 0 {
		delete(h.waiters, target)
		return
	}
	h.waiters[target] = left
}

// keepaliveArrived releases the requests waiting for c's IPv4 keepalive.
func (h *holePunchState) keepaliveArrived(c *tcpClient) {
	h.mu.Lock()
	waiters := h.waiters[c]
	delete(h.waiters, c)
	h.mu.Unlock()
	for _, w := range waiters {
		w.once.Do(func() { w.run(true) })
	}
}

func (h *holePunchState) after(d time.Duration, f func()) {
	h.mu.Lock()
	af := h.afterFunc
	h.mu.Unlock()
	if af == nil {
		time.AfterFunc(d, f)
		return
	}
	af(d, f)
}

// loginUDPPort is the client UDP port of the login tag CT_EMULE_UDPPORTS
// (kad port << 16 | client port), 0 when absent.
func loginUDPPort(tags []NamedTag) uint16 {
	for _, t := range tags {
		if t.Name == "udpports" {
			v, _ := t.Value.(uint64)
			return uint16(v)
		}
	}
	return 0
}

// natUDP6 is a session's IPv6 UDP endpoint, from its last proof keepalive over IPv6.
type natUDP6 struct {
	addr netip.AddrPort
	at   time.Time
}

// rememberUDP6 keeps the source of an accepted IPv6 keepalive.
func (n *natCallbackState) rememberUDP6(c *tcpClient, remote *net.UDPAddr, now time.Time) {
	addr, ok := netip.AddrFromSlice(remote.IP.To16())
	if !ok {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, live := n.sessions[c]; !live {
		return // released meanwhile
	}
	if n.udp6 == nil {
		n.udp6 = map[*tcpClient]natUDP6{}
	}
	n.udp6[c] = natUDP6{addr: netip.AddrPortFrom(addr, uint16(remote.Port)), at: now}
}

// udp6For is the session's IPv6 UDP endpoint, invalid when it has no fresh one.
func (n *natCallbackState) udp6For(c *tcpClient, now time.Time) netip.AddrPort {
	n.mu.Lock()
	defer n.mu.Unlock()
	if e, ok := n.udp6[c]; ok && now.Sub(e.at) <= natKeepaliveTTL {
		return e.addr
	}
	return netip.AddrPort{}
}

// announceUDPPort keeps the UDP port a client names itself; 0 changes nothing. Only for a
// session that has its token, so a refused login leaves nothing behind.
func (n *natCallbackState) announceUDPPort(c *tcpClient, port uint16) {
	if port == 0 {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if st, ok := n.sessions[c]; ok {
		st.announced = port
		n.sessions[c] = st
	}
}

func (n *natCallbackState) announcedUDPPort(c *tcpClient) uint16 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.sessions[c].announced
}

// sentKeepalive reports whether c's session had an IPv4 keepalive accepted, which shows
// that the client knows ed2k-server's hole punch.
func (n *natCallbackState) sentKeepalive(c *tcpClient) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.sessions[c].keepalive
}
