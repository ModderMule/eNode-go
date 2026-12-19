package ed2k

import (
	"bytes"
	"encoding/gob"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"enode/logging"
	"enode/storage"
)

// A handover moves every TCP session to a successor process (internal/handoff).
// This file is the runtime's part of it: park the sessions between two reads,
// write out what each one holds, and on the other side rebuild them around the
// same sockets. See docs/server-handoff.md.

// SessionState is everything a TCP session holds beyond its socket, as it crosses
// to the successor. Gob-encoded: a field added later decodes as its zero value from
// an older predecessor, and one removed is skipped.
type SessionState struct {
	// Obfuscated says which listener accepted the session: it decides whether a
	// crypt state machine exists at all.
	Obfuscated bool
	Crypt      *CryptState
	Packet     PacketState
	// HeaderBuf is the start of a packet header that arrived without the rest.
	HeaderBuf []byte

	Logged   bool
	HasLowID bool
	Info     storage.ClientInfo
	Nick     string
	Software string
	Mod      string

	ConnectedAt time.Time
	IPv6Capable bool
	// IPv6Dials, IPv6RefillAt and IPv6Probed are tcpClient.v6Dials, v6RefillAt and
	// v6Probed. A dial-back still running is not carried: the successor reports the
	// address as held (0x01) until the client repeats it in OP_IPV6_UPDATE or its
	// status loop dials it (redialHeldIPv6). A state from a build before
	// OP_IPV6_UPDATE has both counts zero; applyState then infers the login's
	// dial-back. One from a build before the refill has IPv6RefillAt zero; applyState
	// starts the clock at the handover then.
	IPv6Dials    uint8
	IPv6RefillAt uint16
	IPv6Probed   bool
	// IPv6CallbackOptIn is tcpClient.v6CallbackOptIn: the client opts in once per
	// session, so the successor must remember it. False in a state from an older
	// build, which never took the opt-in.
	IPv6CallbackOptIn bool
	MetaCapable       bool
	// NoZlib is tcpClient.noZlib. False in a state from an older build, which
	// compressed for every client, so such a session keeps being sent PR_ZLIB.
	NoZlib bool
	// NattCapable is tcpClient.nattCapable. A state from a build before the Lugdunum
	// callback has it false, and its LowID may be odd: such a session is never named
	// as a callback target, so a client that tries costs one timed-out attempt.
	NattCapable bool
	// NatWakeCapable is tcpClient.natWakeCapable. False in a state from an older
	// build: such a client keeps its standing PR_NAT registration anyway, because
	// it only drops it on a server that advertised FlagNatWake at its login.
	NatWakeCapable bool
	// HolePunchExt is tcpClient.holePunchExt (SrvCapHolePunchExt 0x100000).
	HolePunchExt bool
	// Nat is the session's token and 0x9F state, nil in a state from an older build:
	// its proofs are refused until it logs in again.
	Nat *NatSessionState
	// Ed3kID is the CT_ED3K node ID of the login, nil when the client sent none.
	Ed3kID []byte
	// PendingResults is the rest of the last search, for OP_QUERY_MORE_RESULT.
	PendingResults []storage.File

	SoftLimitWarned  bool
	HardLimitHit     bool
	BanlistDropped   bool
	LoginGateTripped bool
	BanlistHits      [][16]byte
	KeywordHits      [][16]byte
	// IDChangePending and IdentPending are tcpClient.idNoticePending and
	// identNoticePending: an async recheck changed the session after its last
	// OP_IDCHANGE / OP_SERVERIDENT, and the successor sends it. False in a state
	// from an older build.
	IDChangePending bool
	IdentPending    bool
	// OfferV1 is the OFFERFILES v1 policy the session was advertised at login, nil
	// for a legacy session and in a state from an older build. Its pacing bucket is
	// not handed over: the successor starts it full.
	OfferV1 *OfferV1State
}

// NatSessionState is natSessionState for a handover.
type NatSessionState struct {
	Token                             [16]byte
	Counter                           uint32
	HasCounter, Obfuscated, Keepalive bool
	Announced                         uint16
}

// OfferV1State is tcpClient.offerV1 for a handover.
type OfferV1State struct {
	Soft, Hard, BatchMax uint32
	Interval             time.Duration
}

// CryptState is the obfuscation state machine of one session. The RC4 keys carry
// the keystream position, so the successor continues the stream at the exact byte
// the predecessor stopped at; anything else garbles it for good.
type CryptState struct {
	State   int
	Pending []byte
	SendKey *RC4Key
	RecvKey *RC4Key
}

// PacketState is a packet half received when the session parked.
type PacketState struct {
	Status   int
	Protocol uint8
	Code     uint8
	Size     uint32
	Recv     []byte
}

// EncodeSessionState and DecodeSessionState are the wire form of a SessionState.
func EncodeSessionState(st SessionState) ([]byte, error) {
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(st); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func DecodeSessionState(raw []byte) (SessionState, error) {
	var st SessionState
	err := gob.NewDecoder(bytes.NewReader(raw)).Decode(&st)
	return st, err
}

// parkPoll is how often ParkSessions looks for sessions still to park, and
// interrupts their reads again.
const parkPoll = 20 * time.Millisecond

// handoffReleaseWait bounds how long a handover waits for the sessions it drops to
// be released. Releasing takes the session's storeMu, which a handler stuck in a
// storage call can hold forever; waiting on it unbounded froze the whole server
// mid-handover, every session parked and no login accepted.
var handoffReleaseWait = 5 * time.Second

// parkRound is one handover's parking. Sessions park into it and wait on resume;
// handoff says, when resume closes, whether they moved to the successor.
type parkRound struct {
	resume  chan struct{}
	handoff bool
	mu      sync.Mutex
	parked  map[*tcpClient]struct{}
}

// ParkedSessions are the sessions a handover holds still. Exactly one of Resume
// and HandOff ends it.
type ParkedSessions struct {
	rt    *ServerRuntime
	round *parkRound
	// clients are the parked sessions, each with its writeMu held so nothing is
	// written to it — the status loop, a peer's callback request — while its
	// RC4 state is read out and after.
	clients []*tcpClient
	// exported are the ones Export handed out; the rest were closed.
	exported []*tcpClient
	// Stragglers counts the sessions that did not park in time and were dropped.
	Stragglers int
}

// ParkSessions stops every TCP session at its next read and waits, up to timeout,
// for all of them to get there. The caller should already have closed the TCP
// gates, so no new session joins.
//
// A session busy in a handler — a login waiting on its firewall probe, an offer
// writing to a slow database — parks when the handler returns. One that does not
// within timeout is closed and released as if it had disconnected: its client
// reconnects, which is what every client did on a restart before.
func (s *ServerRuntime) ParkSessions(timeout time.Duration) *ParkedSessions {
	round := &parkRound{resume: make(chan struct{}), parked: map[*tcpClient]struct{}{}}
	s.parking.Store(round)
	deadline := time.Now().Add(timeout)
	// Two clean passes in a row: a session accepted just before the gates closed
	// may be tracked a moment after the first pass found nothing to wait for.
	clean := 0
	for clean < 2 && time.Now().Before(deadline) {
		pending := 0
		for _, c := range s.liveSessions() {
			if round.isParked(c) {
				continue
			}
			pending++
			// Again every pass: the read loop sets its own deadline before each read,
			// and may have overwritten this one in between.
			_ = c.conn.SetReadDeadline(gatePast)
		}
		if pending == 0 {
			clean++
		} else {
			clean = 0
		}
		time.Sleep(parkPoll)
	}
	p := &ParkedSessions{rt: s, round: round}
	lockDeadline := time.Now().Add(max(timeout, 250*time.Millisecond))
	var dropped []*tcpClient
	for _, c := range s.liveSessions() {
		if !round.isParked(c) {
			p.Stragglers++
			info := c.snapshotInfo()
			logging.Warnf("handoff: session did not park in %s, dropping it remote=%s id=%d", timeout, c.remoteHost(), info.ID)
			c.closeWithReason("handoff-park-timeout")
			dropped = append(dropped, c)
			continue
		}
		locked := c.writeMu.TryLock()
		for !locked && time.Now().Before(lockDeadline) {
			time.Sleep(5 * time.Millisecond)
			locked = c.writeMu.TryLock()
		}
		if !locked {
			p.Stragglers++
			info := c.snapshotInfo()
			logging.Warnf("handoff: session write lock busy past %s, dropping it remote=%s id=%d", timeout, c.remoteHost(), info.ID)
			c.closeWithReason("handoff-park-timeout")
			dropped = append(dropped, c)
			continue
		}
		p.clients = append(p.clients, c)
	}
	// A straggler is busy in a handler by definition, and that handler may hold the
	// storeMu its release needs.
	releaseBounded(dropped, handoffReleaseWait)
	return p
}

// Export returns each parked session's state and a duplicate of its socket, in the
// same order. A session whose socket is gone by now — closed by its client between
// parking and here — is released instead, so the storage written next no longer
// holds it.
func (p *ParkedSessions) Export() ([]SessionState, []*os.File, error) {
	states := make([]SessionState, 0, len(p.clients))
	files := make([]*os.File, 0, len(p.clients))
	var dropped []*tcpClient
	for _, c := range p.clients {
		f, err := connFile(c.conn)
		if err != nil {
			logging.Debugf("handoff: session not handed over remote=%s: %v", c.remoteHost(), err)
			dropped = append(dropped, c)
			continue
		}
		states = append(states, c.exportState())
		files = append(files, f)
		p.exported = append(p.exported, c)
	}
	// A session that was tracked only after ParkSessions made its list — accepted a
	// moment before the gates closed — is not handed over. It is released now, before
	// the storage export, so the successor does not inherit a row nobody serves.
	held := make(map[*tcpClient]struct{}, len(p.clients))
	for _, c := range p.clients {
		held[c] = struct{}{}
	}
	for _, c := range p.rt.liveSessions() {
		if _, ok := held[c]; !ok {
			c.closeWithReason("handoff-late-session")
			dropped = append(dropped, c)
		}
	}
	releaseBounded(dropped, handoffReleaseWait)
	return states, files, nil
}

// Resume puts every parked session back to serving, after a handover that failed.
func (p *ParkedSessions) Resume() {
	for _, c := range p.clients {
		c.writeMu.Unlock()
	}
	p.rt.parking.Store(nil)
	close(p.round.resume)
}

// HandOff ends the sessions in this process without ending them for the client:
// each read loop exits, closing only this process's copy of its socket. The write
// locks stay held, so a stray writer blocks rather than advancing a keystream the
// successor now owns, and parking stays set, so nothing reads either.
func (p *ParkedSessions) HandOff() {
	for _, c := range p.exported {
		c.handedOff.Store(true)
	}
	p.round.handoff = true
	close(p.round.resume)
}

// RestoredSessions are the sessions a successor rebuilt from its predecessor's
// states. They are not served until Start.
type RestoredSessions struct {
	rt      *ServerRuntime
	clients []*tcpClient
}

// RestoreSessions rebuilds sessions around the sockets the predecessor passed, in
// the order Export produced them, and registers them — LowID, hash index — so they
// can be reached the moment they start. Storage must already hold their rows. It
// takes ownership of files.
func (s *ServerRuntime) RestoreSessions(states []SessionState, files []*os.File) (*RestoredSessions, error) {
	if len(states) != len(files) {
		for _, f := range files {
			_ = f.Close()
		}
		return nil, fmt.Errorf("handoff: %d session states for %d sockets", len(states), len(files))
	}
	r := &RestoredSessions{rt: s}
	for i, st := range states {
		conn, err := net.FileConn(files[i])
		_ = files[i].Close()
		if err != nil {
			logging.Warnf("handoff: session %d not restored: %v", i, err)
			s.Storage.Disconnect(st.Info)
			continue
		}
		c := newTCPClient(s, conn, st.Obfuscated)
		c.applyState(st)
		if st.HasLowID && st.Info.ID != 0 && !s.LowIDs.Restore(st.Info.ID, c) {
			// Cannot happen with a fresh table, but if it did, two sessions answering
			// to one LowID would get each other's callbacks. Drop this one, without
			// freeing the LowID the other holds.
			logging.Warnf("handoff: LowID %d taken twice, dropping remote=%s", st.Info.ID, c.remoteHost())
			c.hasLowID = false
			c.closeWithReason("handoff-lowid-conflict")
			c.releaseSession()
			continue
		}
		if st.Logged {
			s.registerSession(st.Info.Hash, c)
		}
		r.clients = append(r.clients, c)
	}
	return r, nil
}

// Len is how many sessions were restored.
func (r *RestoredSessions) Len() int { return len(r.clients) }

// Start serves the restored sessions.
func (r *RestoredSessions) Start() {
	for _, c := range r.clients {
		r.rt.trackSession(c)
		go r.rt.serveRestored(c)
	}
}

// Close drops the restored sessions without touching storage or the client: the
// predecessor still owns both. Only for a successor that is giving up.
func (r *RestoredSessions) Close() {
	for _, c := range r.clients {
		_ = c.conn.Close()
	}
}

// LiveSessions is how many TCP sessions have a running read loop.
func (s *ServerRuntime) LiveSessions() int {
	s.liveMu.Lock()
	defer s.liveMu.Unlock()
	return len(s.live)
}

// trackSession and untrackSession maintain the set ParkSessions and the status loop walk.
func (s *ServerRuntime) trackSession(c *tcpClient) {
	s.liveMu.Lock()
	defer s.liveMu.Unlock()
	if s.live == nil {
		s.live = map[*tcpClient]struct{}{}
	}
	s.live[c] = struct{}{}
	s.statusSlotLocked(c)
}

func (s *ServerRuntime) untrackSession(c *tcpClient) {
	s.liveMu.Lock()
	defer s.liveMu.Unlock()
	delete(s.live, c)
	if int(c.statusSlot) < len(s.statusBuckets) && s.statusBuckets[c.statusSlot] != nil {
		delete(s.statusBuckets[c.statusSlot], c)
	}
}

func (s *ServerRuntime) liveSessions() []*tcpClient {
	s.liveMu.Lock()
	defer s.liveMu.Unlock()
	out := make([]*tcpClient, 0, len(s.live))
	for c := range s.live {
		out = append(out, c)
	}
	return out
}

// serveRestored is TCPHandler for a session that arrived by handover: the same
// bookkeeping around the read loop, minus what only a new connection needs. The
// per-IP slot is taken without the limit — the session was admitted already. Start
// tracked the session, which puts it in the status loop again.
//
// Like TCPHandler, it keeps its own frame small, since the frame stays on the
// session's stack under the read loop.
func (s *ServerRuntime) serveRestored(c *tcpClient) {
	var slot string
	offStack(func() { slot = s.admitRestored(c) })
	defer s.endTCP(c, slot)
	c.sendPendingNotices()
	c.run()
}

// park holds the session's read loop until the round ends, and reports whether it
// is to go on serving. Called only from the session's own goroutine.
func (c *tcpClient) park(round *parkRound) bool {
	round.mu.Lock()
	round.parked[c] = struct{}{}
	round.mu.Unlock()
	<-round.resume
	if round.handoff {
		c.setCloseReason("handed-off")
		return false
	}
	// ParkSessions left a deadline in the past, and the read loop sets none of its
	// own when no idle timeout is configured.
	_ = c.conn.SetReadDeadline(time.Time{})
	return true
}

// exportState reads the session out. The session is parked and its writeMu held,
// so nothing else touches the fields read here.
func (c *tcpClient) exportState() SessionState {
	c.infoMu.RLock()
	st := SessionState{
		Logged:      c.logged,
		HasLowID:    c.hasLowID,
		Info:        c.info,
		Nick:        c.nick,
		Software:    c.software,
		Mod:         c.mod,
		IPv6Capable: c.ipv6Capable,
		IPv6Dials:   c.v6Dials,
		IPv6Probed:  c.v6Probed,

		IPv6RefillAt: c.v6RefillAt,

		IPv6CallbackOptIn: c.v6CallbackOptIn,
		IDChangePending:   c.idNoticePending,
		IdentPending:      c.identNoticePending,
	}
	c.infoMu.RUnlock()
	st.Info.Hash = append([]byte(nil), st.Info.Hash...)
	st.Info.IPv6 = append([]byte(nil), st.Info.IPv6...)
	st.Obfuscated = c.crypt != nil
	if c.crypt != nil {
		st.Crypt = c.crypt.exportState()
	}
	st.Packet = PacketState{
		Status:   c.packet.Status,
		Protocol: c.packet.Protocol,
		Code:     c.packet.Code,
		Size:     c.packet.Size,
		Recv:     append([]byte(nil), c.packet.recv...),
	}
	st.HeaderBuf = append([]byte(nil), c.headerBuf...)
	st.ConnectedAt = c.connectedAt
	st.MetaCapable = c.metaCapable
	st.NoZlib = c.noZlib
	c.infoMu.Lock()
	st.NattCapable = c.nattCapable
	st.NatWakeCapable = c.natWakeCapable
	st.HolePunchExt = c.holePunchExt
	st.Ed3kID = append([]byte(nil), c.ed3kID...)
	c.infoMu.Unlock()
	st.Nat = c.server.natCallback.exportSession(c)
	st.PendingResults = c.pendingRows()
	st.SoftLimitWarned = c.softLimitWarned
	st.HardLimitHit = c.hardLimitHit
	st.BanlistDropped = c.banlistDropped
	st.LoginGateTripped = c.loginGateTripped
	st.BanlistHits = hashSetList(c.banlistHits)
	st.KeywordHits = hashSetList(c.keywordHits)
	if p := c.offerV1; p != nil {
		st.OfferV1 = &OfferV1State{Soft: p.Soft, Hard: p.Hard, BatchMax: p.BatchMax, Interval: p.Interval}
	}
	return st
}

// applyState is exportState's inverse, on a session newTCPClient has just built.
func (c *tcpClient) applyState(st SessionState) {
	c.infoMu.Lock()
	c.logged = st.Logged
	c.hasLowID = st.HasLowID
	c.info = st.Info
	c.nick, c.software, c.mod = st.Nick, st.Software, st.Mod
	c.ipv6Capable = st.IPv6Capable
	c.v6Dials, c.v6Probed = st.IPv6Dials, st.IPv6Probed
	c.v6RefillAt = st.IPv6RefillAt
	c.v6CallbackOptIn = st.IPv6CallbackOptIn
	c.idNoticePending, c.identNoticePending = st.IDChangePending, st.IdentPending
	if st.IPv6Dials == 0 && st.IPv6RefillAt == 0 && st.Info.IPv6Reachable && c.v6ProbeRequired(len(st.Info.IPv6)) {
		// An older build: the login dialled whenever probing was on and marked it reachable.
		c.v6Dials, c.v6Probed = 1, true
	}
	if len(st.Ed3kID) == 16 {
		c.ed3kID = st.Ed3kID
	}
	c.infoMu.Unlock()
	if c.crypt != nil && st.Crypt != nil {
		c.crypt.importState(st.Crypt)
	}
	c.packet.Status = st.Packet.Status
	c.packet.Protocol = st.Packet.Protocol
	c.packet.Code = st.Packet.Code
	c.packet.Size = st.Packet.Size
	c.packet.recv = st.Packet.Recv
	if len(st.HeaderBuf) > 0 {
		c.headerBuf = st.HeaderBuf
	}
	if !st.ConnectedAt.IsZero() {
		c.connectedAt = st.ConnectedAt
	}
	if st.IPv6RefillAt == 0 {
		// A build before the refill: its spent dials start coming back from the
		// handover rather than all at once. After connectedAt, which the clock
		// counts from. No other goroutine has the session yet.
		c.infoMu.Lock()
		c.v6RefillAt = c.v6DialClock()
		c.infoMu.Unlock()
	}
	c.metaCapable = st.MetaCapable
	c.noZlib = st.NoZlib
	c.infoMu.Lock()
	c.nattCapable = st.NattCapable
	c.natWakeCapable = st.NatWakeCapable
	c.holePunchExt = st.HolePunchExt
	c.infoMu.Unlock()
	c.server.natCallback.importSession(c, st.Nat)
	// The deadline is not handed over; the new process grants a fresh one.
	c.keepPendingResults(st.PendingResults, time.Now().Add(c.server.tcp().MoreResultsTTL))
	c.softLimitWarned = st.SoftLimitWarned
	c.hardLimitHit = st.HardLimitHit
	c.banlistDropped = st.BanlistDropped
	c.loginGateTripped = st.LoginGateTripped
	c.banlistHits = hashSetOf(st.BanlistHits)
	c.keywordHits = hashSetOf(st.KeywordHits)
	if v := st.OfferV1; v != nil {
		c.offerV1 = &offerV1Session{offerV1Policy: offerV1Policy{Soft: v.Soft, Hard: v.Hard, BatchMax: v.BatchMax, Interval: v.Interval}}
	}
}

// connFile duplicates a session's socket for the successor.
func connFile(conn net.Conn) (*os.File, error) {
	fc, ok := conn.(interface{ File() (*os.File, error) })
	if !ok {
		return nil, fmt.Errorf("%T has no socket to hand over", conn)
	}
	return fc.File()
}

func hashSetList(set map[[16]byte]struct{}) [][16]byte {
	if len(set) == 0 {
		return nil
	}
	out := make([][16]byte, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	return out
}

func hashSetOf(list [][16]byte) map[[16]byte]struct{} {
	if len(list) == 0 {
		return nil
	}
	out := make(map[[16]byte]struct{}, len(list))
	for _, h := range list {
		out[h] = struct{}{}
	}
	return out
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

func (r *parkRound) isParked(c *tcpClient) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.parked[c]
	return ok
}

// admitRestored takes the per-IP slot of a restored session, without the limit, and
// returns its key for endTCP ("" when the session has no address).
//
//go:noinline
func (s *ServerRuntime) admitRestored(c *tcpClient) string {
	if c.peerIP == nil {
		return ""
	}
	key := addressKey(c.peerIP)
	s.connsMu.Lock()
	if s.connsPerIP == nil {
		s.connsPerIP = map[string]int{}
	}
	s.connsPerIP[key]++
	s.connsMu.Unlock()
	if g := s.gossip(); g != nil {
		g.NoteClient(c.peerIP)
	}
	return key
}

// releaseBounded releases the sessions concurrently and waits for them at most
// wait. A release still blocked then — its storeMu held by a handler stuck in
// storage — finishes on its own if that handler ever returns; the handover goes on
// without it, and the session's storage row may outlive it.
func releaseBounded(clients []*tcpClient, wait time.Duration) {
	if len(clients) == 0 {
		return
	}
	var pending atomic.Int64
	pending.Store(int64(len(clients)))
	done := make(chan struct{})
	for _, c := range clients {
		go func() {
			c.releaseSession()
			if pending.Add(-1) == 0 {
				close(done)
			}
		}()
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		logging.Warnf("handoff: %d dropped session(s) still not released after %s (a handler is stuck, probably in storage); handing over without waiting for them",
			pending.Load(), wait)
	}
}
