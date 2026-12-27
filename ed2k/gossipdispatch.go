package ed2k

import (
	"net"
	"slices"

	"enode/logging"
	"enode/storage"
)

// Inbound gossip: the handlers the UDP dispatcher routes the 0xA0/0xA1/0xA4/0xA7/0xA8
// opcodes to, plus the 0x97 and 0xA3 replies that advance a peer's state.
//
// Every one of these is reachable by anyone who can send a datagram, so the obfuscated
// flag threaded in from the dispatcher is load-bearing rather than informational: it is
// what separates "a peer holding a ServerKey we issued" from "anyone at all".

// SetGossipHandler attaches the peer table. nil leaves gossip disabled, and every
// dispatch case is gated on it, so a server with gossip off behaves exactly as before.
// Each handler below loads the handler once and returns if it is gone, because a reload
// can detach it between the dispatcher's gate and the handler. Safe to call with the listeners live: a config reload turns gossip on and off this way.
func (s *ServerRuntime) SetGossipHandler(h *GossipHandler) {
	s.gossipHandler.Store(h)
}

// GossipStats returns the peer table's counters, all zero while gossip is disabled.
func (s *ServerRuntime) GossipStats() GossipStats {
	return s.gossip().Stats()
}

// IsGossipServer reports whether ip is a server the peer table has admitted. False
// while gossip is disabled. Read through the runtime because a config reload can
// replace the handler.
func (s *ServerRuntime) IsGossipServer(ip net.IP) bool {
	return s.gossip().IsServer(ip)
}

// GossipSearchPeers returns the admitted peers that advertise a server-to-server
// search service; none while gossip is disabled.
func (s *ServerRuntime) GossipSearchPeers() []PeerServer {
	return s.gossip().SearchPeers()
}

// decryptPeerReply makes the two extra decryption attempts a reply from a *peer server*
// needs, returning the plaintext frame or the input unchanged.
//
// The ordinary receive path (UDPCrypt.Decrypt) reads a frame sent to us in the client role:
// keyed on the ServerKey we published to that address, direction 0x6B. A peer *answering*
// our gossip is in neither of those positions, and both of its shapes were determined by
// brute-forcing every plausible (key, direction) pair against eserver 17.14:
//
//  1. reply to a phase-3/4 frame — key = the peer's OWN published ServerKey, direction
//     0xA5. Measured: for a 0xA2 probe, only (peerServerKey, 0xA5) yielded a valid magic;
//     our derived key failed in both directions. So the key belongs to the relationship as
//     the peer defines it, and the direction byte alone says who is speaking. That is the
//     same opacity property deriveUDPKey documents for the client case, seen from the other
//     side.
//  2. reply to the phase-2 bootstrap ping — key = the challenge we sent, direction 0xA5.
//     No ServerKey exists yet at that point; obtaining one is the purpose of the exchange
//     (srchybrid/UDPSocket.cpp:159-171). A peer whose gossip shares its tcp+12 socket
//     keys every reply this way (ReplyKeyFor), possibly on the previous round's value.
//
// Without these, both replies fell through to the crypt-ping heuristic or the
// unsupported-protocol log and were silently dropped — so a peer never got past phase 2
// and gossip could not complete against a real eserver.
//
// Every server at the address is tried: which one sent it is only known once a key fits.
func (s *ServerRuntime) decryptPeerReply(data []byte, from net.IP) []byte {
	g := s.gossip()
	if g == nil {
		return data
	}
	peers := g.PeersAt(from)
	try := func(key uint32) []byte {
		if reply := NewUDPCrypt(true, key).DecryptFromServer(data); len(reply) > 0 && reply[0] == PrED2K {
			return reply
		}
		return nil
	}
	for i := range peers {
		if peers[i].ServerKey == 0 {
			continue
		}
		if reply := try(peers[i].ServerKey); reply != nil {
			return reply
		}
	}
	for i := range peers {
		for _, challenge := range peers[i].challenges() {
			if reply := try(challenge); reply != nil {
				return reply
			}
		}
	}
	return data
}

// udpServerListReq handles OP_SERVER_LIST_REQ (0xA0): a peer registering itself. It is
// also an implicit list request — Lugdunum falls through to the 0xA4 path — so we answer
// with our list, but only over the obfuscated channel.
func (s *ServerRuntime) udpServerListReq(b *Buffer, remote *net.UDPAddr, conn UDPReplyConn, obfuscated bool, module string) {
	announcedIP, port, _, _, err := ParseServerListReq(b)
	if err != nil {
		logging.Debugf("[module=%s] malformed OP_SERVER_LIST_REQ from %s: %v", module, remote, err)
		return
	}
	// The observed source address wins over the announced one: otherwise a sender could
	// register a third party, which is the cheapest possible way to poison a peer list.
	// Only the port is taken from the payload, since a listening port cannot be observed.
	if !announcedIP.Equal(NormalizeIP(remote.IP)) {
		logging.Debugf("[module=%s] %s announced %s in OP_SERVER_LIST_REQ; using the observed address",
			module, remote, announcedIP)
	}
	// The payload's challenge is parsed but discarded: it is not the value a peer expects
	// echoed in a 0x97 (see NoteRegistration).
	g := s.gossip()
	if g == nil {
		return
	}
	g.NoteRegistration(remote.IP, port, obfuscated)

	if obfuscated {
		s.sendPeerList(remote, PeerAddr{IP: NormalizeIP(remote.IP), Port: port}, conn, false, module)
	}
}

// udpServerListReq2 handles OP_SERVER_LIST_REQ2 (0xA4) and its IPv6 twin 0xA7: an
// explicit "send me your list".
//
// Answered only over the obfuscated channel. A plaintext request is dropped for the same
// reason eserver drops one: serving our peer table to an unauthenticated sender hands a
// scanner the whole mesh for the cost of one datagram.
func (s *ServerRuntime) udpServerListReq2(remote *net.UDPAddr, conn UDPReplyConn, wantIPv6, obfuscated bool, module string) {
	if !obfuscated {
		logging.Debugf("[module=%s] ignoring non-obfuscated peer-list request from %s", module, remote)
		return
	}
	var requester PeerAddr
	if p, ok := s.gossip().PeerFrom(remote); ok {
		requester = p.Addr
	}
	s.sendPeerList(remote, requester, conn, wantIPv6, module)
}

// udpServerListRes handles OP_SERVER_LIST_RES (0xA1) and OP_SERVER_LIST_RES_IPV6 (0xA8):
// a peer's list, to be merged under the full policy.
func (s *ServerRuntime) udpServerListRes(b *Buffer, remote *net.UDPAddr, isIPv6, obfuscated bool, module string) {
	var entries []PeerAddr
	var err error
	if isIPv6 {
		entries, err = ParseServerListResIPv6(b)
	} else {
		entries, err = ParseServerListRes(b)
	}
	if err != nil {
		// 0xA1 is overloaded — mldonkey clients emit it with an unrelated payload — so a
		// parse failure here is expected traffic rather than a peer misbehaving.
		logging.Debugf("[module=%s] unparseable peer list from %s: %v", module, remote, err)
		return
	}
	// Logged distinctly for the v6 extension because 0xA7/0xA8 are ours, not Lugdunum's:
	// no reference implementation exercises them, so the interop suite has to be able to
	// see that the exchange actually happened rather than infer it from a peer count.
	if isIPv6 {
		logging.Debugf("[module=%s] gossip: received an IPv6 peer list (0xA8) from %s with %d entr(ies)",
			module, remote, len(entries))
	}
	if g := s.gossip(); g != nil {
		g.MergePeerList(remote.IP, entries, obfuscated)
	}
}

// udpGlobServStatRes handles an inbound 0x97 — a peer answering our probe.
//
// Only meaningful on an obfuscated socket, because that is the only channel Lugdunum
// puts a ServerKey on: measured against the real binary, a plain 0x96 comes back as a
// 32-byte payload with no key. A plaintext 0x97 is still recorded as a successful
// contact, since it does prove the peer is alive.
func (s *ServerRuntime) udpGlobServStatRes(b *Buffer, remote *net.UDPAddr, obfuscated bool, module string) {
	fields, err := ParseGlobServStatRes(b)
	if err != nil {
		logging.Debugf("[module=%s] malformed OP_GLOBSERVSTATRES from %s: %v", module, remote, err)
		return
	}
	g := s.gossip()
	if g == nil {
		return
	}
	if !obfuscated {
		// Plaintext 0x97 cannot establish a ServerKey or advance a peer to peerKeyed;
		// only a matching plain phase-1 challenge counts as a liveness pong.
		fields.Extended = false
		fields.ServerKey = 0
	}
	// The echoed challenge names the server among several at one address, whatever port
	// the reply came from: each was sent its own.
	matches := func(p *PeerServer) bool {
		return obfuscated && fields.Challenge == p.OurChallenge ||
			p.PlainChallenge != 0 && fields.Challenge == p.PlainChallenge
	}
	peers := g.PeersAt(remote.IP)
	for i := range peers {
		if matches(&peers[i]) {
			g.NoteStatRes(peers[i].Addr, fields, true)
			return
		}
	}
	if len(peers) == 0 {
		logging.Debugf("[module=%s] received a pong from unknown server %s chl=%x %d users, %d files",
			module, remote, fields.Challenge, fields.Users, fields.Files)
		return
	}
	if p, ok := g.PeerFrom(remote); ok {
		g.NoteStatRes(p.Addr, fields, false)
	}
}

// udpServerDescRes handles an inbound 0xA3 — a peer answering our name/description
// probe. Requires an obfuscated reply from a keyed peer, and when the extended
// form carries a challenge it must match one we sent to that peer.
func (s *ServerRuntime) udpServerDescRes(b *Buffer, remote *net.UDPAddr, obfuscated bool, module string) {
	if !obfuscated {
		logging.Debugf("[module=%s] ignoring non-obfuscated OP_SERVER_DESC_RES from %s", module, remote)
		return
	}
	d, err := ParseServerDesc(b)
	if err != nil {
		logging.Debugf("[module=%s] malformed OP_SERVER_DESC_RES from %s: %v", module, remote, err)
		return
	}
	g := s.gossip()
	if g == nil {
		return
	}
	peer, known := g.PeerFrom(remote)
	if d.HasChallenge {
		// As in udpGlobServStatRes, the challenge names the server.
		for _, p := range g.PeersAt(remote.IP) {
			if slices.Contains(p.challenges(), d.Challenge) {
				peer, known = p, true
				break
			}
		}
	}
	if !known || peer.State < peerKeyed {
		logging.Debugf("[module=%s] ignoring OP_SERVER_DESC_RES from unkeyed server %s", module, remote)
		return
	}
	if sent := peer.challenges(); d.HasChallenge && len(sent) > 0 && !slices.Contains(sent, d.Challenge) {
		logging.Debugf("[module=%s] ignoring OP_SERVER_DESC_RES from %s: challenge 0x%08x mismatch",
			module, remote, d.Challenge)
		return
	}
	// Only a reply that passed the admission test may say where the peer's search
	// service is, and every reply says it afresh: a peer that stops advertising
	// stops being called.
	if g.NoteDescription(peer.Addr, d.Name, d.Desc) {
		g.NoteServerSearch(peer.Addr, d.ServerSearch)
		g.NoteEd3k(peer.Addr, d.Ed3k)
	}
}

// sendPeerList answers a list request with our verified peers.
//
// Verified only. An unverified entry is one we have not completed a handshake with, so
// propagating it would spread addresses we cannot vouch for — precisely the behaviour
// that makes a stale peer list circulate around a mesh forever.
//
// The requester itself is left out. It learns nothing from its own address, and a peer
// without a dependable self-check takes the entry at face value: eserver added itself to
// its table, pinged itself and counted the result among its working servers. requester is
// its eD2K endpoint, so another server at the same address stays listed; without a port
// the requester is not known and every entry at the address is left out.
func (s *ServerRuntime) sendPeerList(remote *net.UDPAddr, requester PeerAddr, conn UDPReplyConn, wantIPv6 bool, module string) {
	g := s.gossip()
	if g == nil {
		return
	}
	requester.IP = remote.IP
	peers := withoutPeer(g.Verified(), requester)
	var packet *Buffer
	var err error
	if wantIPv6 {
		packet, err = BuildServerListResIPv6Packet(peers)
	} else {
		packet, err = BuildServerListResPacket(peers)
	}
	if err != nil {
		logging.Debugf("[module=%s] cannot build a peer list for %s: %v", module, remote, err)
		return
	}
	if wantIPv6 {
		logging.Debugf("[module=%s] gossip: answering an IPv6 peer list request (0xA7) from %s with %d peer(s)",
			module, remote, len(peers))
	}
	// Sent through the same crypt the peer used to reach us: it holds the ServerKey we
	// published for its address, so this is the key it will decrypt with. Direction 0xA5
	// here, since on this frame we are the server answering. peerReplyCrypt swaps the key
	// when the reply leaves the shared tcp+12 socket.
	crypt := s.peerReplyCrypt(remote, NewUDPCrypt(true, deriveUDPKey(s.udpSecret(), remote.IP)))
	_ = udpSend(conn, remote, packet.Bytes(), crypt, module)
}

// gossipSeedsFromServers converts configured peer entries into gossip seeds, skipping
// anything that is not a usable address. Shared by main.go and the server.met loader so
// both apply the same filter.
func GossipSeedsFromServers(servers []storage.Server) []PeerAddr {
	out := make([]PeerAddr, 0, len(servers))
	for _, sv := range servers {
		ip := net.ParseIP(sv.IP)
		if ip == nil || sv.Port == 0 {
			continue
		}
		out = append(out, PeerAddr{IP: NormalizeIP(ip), Port: sv.Port})
	}
	return out
}

// ServerDesc is what an OP_SERVER_DESC_RES said of the server that sent it.
type ServerDesc struct {
	Name string
	Desc string
	// Challenge is the echoed 32-bit challenge from an extended 0xA3 reply.
	Challenge    uint32
	HasChallenge bool
	// ServerSearch is where its server-to-server search service is, when the reply
	// carried the tags. Only the extended form can.
	ServerSearch ServerSearchAdvert
	// Ed3k is the ed3k:node link of the server's index node (ST_ED3K), when the
	// extended reply carried it.
	Ed3k string
}

// ParseServerDescRes decodes the name and the description of an OP_SERVER_DESC_RES.
// See ParseServerDesc.
func ParseServerDescRes(b *Buffer) (name, desc string, err error) {
	d, err := ParseServerDesc(b)
	return d.Name, d.Desc, err
}

// ParseServerDesc decodes OP_SERVER_DESC_RES (0xA3) in either form.
//
// Two shapes exist and a peer chooses without announcing which:
//
//	old:      <name: uint16-prefixed string><desc: uint16-prefixed string>
//	extended: <challenge: uint32><tag block>   with ST_SERVERNAME / ST_DESCRIPTION
//
// The extended form is tried first and accepted only if it yields a name, because its
// failure modes are unambiguous: an old-form payload read as extended puts the two
// string-length bytes into the challenge and then reads a tag count from name bytes,
// which is essentially never a small plausible count. Trying the old form first would be
// worse — an extended payload's challenge can look like a valid short string length.
func ParseServerDesc(b *Buffer) (ServerDesc, error) {
	start := b.Pos()

	if b.Remaining() >= 8 {
		if ch, e := b.GetUInt32LE(); e == nil {
			if tags, e := b.GetTags(); e == nil {
				d := ServerDesc{Challenge: ch, HasChallenge: true}
				var gotName bool
				for _, t := range tags {
					s, ok := t.Value.(string)
					if !ok {
						continue
					}
					switch t.Name {
					case "name":
						d.Name, gotName = s, true
					case "description":
						d.Desc = s
					case tagName(TagServerSearch):
						d.ServerSearch.URL = s
					case tagName(TagServerSearchFingerprint):
						d.ServerSearch.Fingerprint = s
					case tagName(TagEd3k):
						d.Ed3k = s
					}
				}
				if gotName {
					return d, nil
				}
			}
		}
	}

	// Fall back to the old form.
	b.Pos(start)
	name, err := b.GetString()
	if err != nil {
		return ServerDesc{}, err
	}
	// A missing description is tolerated: plenty of servers set none, and the name alone
	// is what the admission test actually requires.
	desc, _ := b.GetString()
	return ServerDesc{Name: name, Desc: desc}, nil
}

// withoutPeer returns peers minus self, or minus every entry at its address when its port
// is 0.
func withoutPeer(peers []PeerAddr, self PeerAddr) []PeerAddr {
	ip := NormalizeIP(self.IP)
	out := make([]PeerAddr, 0, len(peers))
	for _, p := range peers {
		if !p.IP.Equal(ip) || self.Port != 0 && p.Port != self.Port {
			out = append(out, p)
		}
	}
	return out
}
