package ed2k

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Server statistics for the dashboard's Stats tab: memory only, they start at zero with
// the process (a seamless handover included).
//
// What runs per packet is a few atomic adds: no lock, no allocation, no storage call.
// Reading them out (Stats) and the minute history (RunStats) cost the serving paths
// nothing. See docs/server-stats.md.

const (
	// statsHistoryMinutes is how far back the history goes, one sample per minute.
	statsHistoryMinutes = 24 * 60
	// statsHistoryPoints caps the points of one history answer; a longer range is averaged.
	statsHistoryPoints = 120
)

// udpIO counts the datagrams of every UDP listener of the process: the sockets belong to
// RunUDPServer, which has no ServerRuntime.
var udpIO struct {
	inPackets, inBytes, outPackets, outBytes, dropped atomic.Uint64
}

// latencyBounds are the upper bounds of a latencyHist's buckets; the last bucket is open.
var latencyBounds = [...]time.Duration{
	time.Millisecond, 5 * time.Millisecond, 20 * time.Millisecond, 50 * time.Millisecond,
	100 * time.Millisecond, 250 * time.Millisecond, 500 * time.Millisecond,
	time.Second, 3 * time.Second,
}

// ageBounds are the same for the age of an endpoint; older ones are not kept (natKeepaliveTTL).
var ageBounds = [...]time.Duration{
	time.Second, 5 * time.Second, 30 * time.Second, 2 * time.Minute, natKeepaliveTTL,
}

// latencyHist is a lock-free histogram of durations.
type latencyHist struct {
	buckets [len(latencyBounds) + 1]atomic.Uint64
	sumNs   atomic.Uint64
	maxNs   atomic.Uint64
}

// runtimeStats are the counters of a ServerRuntime. The zero value is ready.
type runtimeStats struct {
	tcpInBytes, tcpOutBytes, tcpOutPackets atomic.Uint64
	// tcpOps and udpOps count the accepted requests by opcode.
	tcpOps, udpOps [256]atomic.Uint64

	connections                              atomic.Uint64
	logins, loginsLowID, loginsV6, loginsObf atomic.Uint64
	sessionsEnded, sessionSeconds            atomic.Uint64
	tcpSearch, udpSearch                     queryStats
	tcpSources, udpSources                   queryStats
	searchTime                               latencyHist
	filesOffered, filesIndexed               atomic.Uint64
	callbacksSent, callbacksRefused          atomic.Uint64
	foreignWoken, foreignFresh, foreignOld   atomic.Uint64

	punch punchStats

	// peakClients and peakClientsAt (Unix seconds) are written under sessionsMu.
	peakClients, peakClientsAt atomic.Int64

	// closeMu guards closed, touched once per ended connection.
	closeMu sync.Mutex
	closed  map[string]uint64

	// historyMu guards the ring, written once a minute.
	historyMu sync.Mutex
	history   []StatsSample
	next      int
}

// queryStats counts searches or source requests, those without a result and the rows.
type queryStats struct {
	asked, empty, rows atomic.Uint64
}

// punchStats measures ed2k-server's hole punch as far as the server sees it. Whether the
// peers then connected, only they know.
type punchStats struct {
	// requests are OpHolePunchRequest within the relay allowance, repeats those for a
	// pair whose resends were still running, pairs the distinct rounds coordinated.
	requests, repeats, pairs, pairsV6 atomic.Uint64
	// woken are rounds that waited for the target, fresh and timedOut how that ended.
	woken, fresh, timedOut atomic.Uint64
	wakeTime               latencyHist
	// refused is by HolePunchFail reason; lost are rounds refused at a resend.
	refused [HolePunchFailNoIPv4 + 1]atomic.Uint64
	lost    atomic.Uint64
	resends atomic.Uint64
	// moved are resends that carried another endpoint than the copy before.
	moved atomic.Uint64
	// endpointAge is each side's IPv4 endpoint at the first 0x61, by ageBounds; announced
	// are endpoints with a port the client only named.
	endpointAge [len(ageBounds)]atomic.Uint64
	announced   atomic.Uint64
	// queued is the time from coordinating to the socket write of each 0x61, and skew the
	// time between the two writes of a pair.
	queued, skew latencyHist
}

// natStats counts the PR_NAT rendezvous, a cohort of its own.
type natStats struct {
	in, out              [256]atomic.Uint64
	woken, paired, unmet atomic.Uint64
	wakeTime             latencyHist
}

// punchWrites follows the two 0x61 of one copy through the write queue.
type punchWrites struct {
	stats  *punchStats
	queued time.Time
	// first is nanoseconds from queued to the first write, 0 before it.
	first atomic.Int64
}

// StatsSample is one minute of the history; the counts are per minute.
type StatsSample struct {
	At                     time.Time
	Clients                uint64
	TCPIn, TCPOut          uint64
	UDPIn, UDPOut          uint64
	Logins                 uint64
	Searches, SourceAsks   uint64
	HolePunches, UDPPacket uint64
}

// HistView is a histogram read out: Counts has one more entry than Bounds.
type HistView struct {
	Bounds []time.Duration
	Counts []uint64
	Total  uint64
	Mean   time.Duration
	Max    time.Duration
}

// QueryView is queryStats read out.
type QueryView struct{ Asked, Empty, Rows uint64 }

// NamedCount is one counter of an open list, such as the opcodes.
type NamedCount struct {
	Name  string
	Count uint64
}

// PunchView is punchStats read out. Refused is by HolePunchFail reason.
type PunchView struct {
	Requests, Repeats, Pairs, PairsV6 uint64
	Woken, Fresh, TimedOut            uint64
	Resends, Moved, Lost              uint64
	Refused                           []uint64
	EndpointAge                       HistView
	Announced                         uint64
	WakeTime, Queued, Skew            HistView
}

// NatView is natStats read out.
type NatView struct {
	In, Out              []NamedCount
	Woken, Paired, Unmet uint64
	WakeTime             HistView
}

// StatsView is every counter read out. The counters are read one by one, so two of them
// can be a packet apart.
type StatsView struct {
	TCPInBytes, TCPOutBytes, TCPInPackets, TCPOutPackets uint64
	UDPInBytes, UDPOutBytes, UDPInPackets, UDPOutPackets uint64
	UDPDropped                                           uint64

	Clients, PeakClients                     int
	PeakClientsAt                            time.Time
	OpenConnections                          int
	Connections                              uint64
	Logins, LoginsLowID, LoginsV6, LoginsObf uint64
	SessionsEnded                            uint64
	SessionMean                              time.Duration
	Closed                                   []NamedCount
	TCPSearch, UDPSearch                     QueryView
	TCPSources, UDPSources                   QueryView
	SearchTime                               HistView
	FilesOffered, FilesIndexed               uint64
	CallbacksSent, CallbacksRefused          uint64
	ForeignWoken, ForeignFresh, ForeignOld   uint64
	TCPRequests, UDPRequests                 []NamedCount
	Punch                                    PunchView
	// Nat is nil while the PR_NAT rendezvous is off.
	Nat *NatView
}

// RunStats samples the history once a minute until ctx ends. Without it the counters
// still count and the history stays empty.
func (s *ServerRuntime) RunStats(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	last, lastAt := s.statsTotals(), time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			cur := s.statsTotals()
			s.stats.addSample(sampleBetween(last, cur, now, now.Sub(lastAt)))
			last, lastAt = cur, now
		}
	}
}

// StatsHistory returns the last minutes of the history, oldest first, averaged down to
// statsHistoryPoints.
func (s *ServerRuntime) StatsHistory(minutes int) []StatsSample {
	return averageSamples(s.stats.lastSamples(minutes), statsHistoryPoints)
}

// Stats reads every counter out.
func (s *ServerRuntime) Stats() StatsView {
	st := &s.stats
	v := StatsView{
		TCPInBytes: st.tcpInBytes.Load(), TCPOutBytes: st.tcpOutBytes.Load(), TCPOutPackets: st.tcpOutPackets.Load(),
		UDPInBytes: udpIO.inBytes.Load(), UDPOutBytes: udpIO.outBytes.Load(),
		UDPInPackets: udpIO.inPackets.Load(), UDPOutPackets: udpIO.outPackets.Load(), UDPDropped: udpIO.dropped.Load(),

		Clients: s.sessionCount(), PeakClients: int(st.peakClients.Load()),
		OpenConnections: s.liveCount(),
		Connections:     st.connections.Load(),
		Logins:          st.logins.Load(), LoginsLowID: st.loginsLowID.Load(), LoginsV6: st.loginsV6.Load(), LoginsObf: st.loginsObf.Load(),
		SessionsEnded: st.sessionsEnded.Load(), Closed: st.closeReasons(),
		TCPSearch: st.tcpSearch.view(), UDPSearch: st.udpSearch.view(),
		TCPSources: st.tcpSources.view(), UDPSources: st.udpSources.view(),
		SearchTime:   st.searchTime.view(),
		FilesOffered: st.filesOffered.Load(), FilesIndexed: st.filesIndexed.Load(),
		CallbacksSent: st.callbacksSent.Load(), CallbacksRefused: st.callbacksRefused.Load(),
		ForeignWoken: st.foreignWoken.Load(), ForeignFresh: st.foreignFresh.Load(), ForeignOld: st.foreignOld.Load(),
		TCPRequests: opcodeCounts(&st.tcpOps, tcpRequestNames), UDPRequests: opcodeCounts(&st.udpOps, udpRequestNames),
		Punch: st.punch.view(),
	}
	if at := st.peakClientsAt.Load(); at != 0 {
		v.PeakClientsAt = time.Unix(at, 0)
	}
	for _, r := range v.TCPRequests {
		v.TCPInPackets += r.Count
	}
	if v.SessionsEnded > 0 {
		v.SessionMean = time.Duration(st.sessionSeconds.Load()/v.SessionsEnded) * time.Second
	}
	if s.NAT != nil {
		nat := s.NAT.stats.view()
		v.Nat = &nat
	}
	return v
}

var tcpRequestNames = map[uint8]string{
	OpLoginRequest: "Login", OpDisconnect: "Disconnect", OpOfferFiles: "Offer files",
	OpGetServerList: "Server list", OpGetSources: "Sources", OpGetSourcesObfu: "Sources (obfuscated)",
	OpGetSourcesIPv6: "Sources (IPv6)", OpSearchRequest: "Search", OpQueryMoreResult: "More results",
	OpCallbackRequest: "LowID callback", OpRecheckFirewall: "Firewall recheck", OpIPv6Update: "IPv6 update",
	OpIPv6CallbackRequest: "IPv6 callback", OpIPv6CallbackOptIn: "IPv6 callback opt-in",
	OpHolePunchRequest: "LowID hole punch",
}

var udpRequestNames = map[uint8]string{
	OpGlobGetSources: "Sources", OpGlobGetSources2: "Sources (with size)", OpGlobGetSourcesIPv6: "Sources (IPv6)",
	OpGlobServStatReq: "Server status", OpServerDescReq: "Server description",
	OpGlobSearchReq: "Search", OpGlobSearchReq2: "Search (ext)", OpGlobSearchReq3: "Search (large files)",
	OpNatCallbackRequest: "NAT callback", OpNatKeepalive: "NAT keepalive",
	OpServerListReq: "Gossip list request", OpServerListReq2: "Gossip list request 2",
	OpServerListReqIPv6: "Gossip list request (IPv6)", OpServerListRes: "Gossip list answer",
	OpServerListResIPv6: "Gossip list answer (IPv6)", OpGlobServStatRes: "Peer status answer",
	OpServerDescRes: "Peer description answer",
}

var natPacketNames = map[uint8]string{
	OpNatRegister: "REGISTER", OpNatRegisterEx: "REGISTER_EX", OpNatRegisterIPv6: "REGISTER (IPv6)",
	OpNatKeepAlive: "KEEPALIVE", OpNatPing: "PING", OpNatSync2: "SYNC2", OpNatSync: "SYNC",
	OpNatSyncEx: "SYNC_EX", OpNatSyncIPv6: "SYNC (IPv6)", OpNatFailed: "FAILED",
}

// observe adds one duration.
func (h *latencyHist) observe(d time.Duration) {
	d = max(d, 0)
	i := 0
	for i < len(latencyBounds) && d > latencyBounds[i] {
		i++
	}
	h.buckets[i].Add(1)
	h.sumNs.Add(uint64(d))
	for {
		old := h.maxNs.Load()
		if uint64(d) <= old || h.maxNs.CompareAndSwap(old, uint64(d)) {
			return
		}
	}
}

func (h *latencyHist) view() HistView {
	v := HistView{Bounds: latencyBounds[:], Counts: make([]uint64, len(h.buckets)), Max: time.Duration(h.maxNs.Load())}
	for i := range h.buckets {
		v.Counts[i] = h.buckets[i].Load()
		v.Total += v.Counts[i]
	}
	if v.Total > 0 {
		v.Mean = time.Duration(h.sumNs.Load() / v.Total)
	}
	return v
}

// answered counts one search or source request that got rows results.
func (q *queryStats) answered(rows int) {
	q.asked.Add(1)
	if rows == 0 {
		q.empty.Add(1)
		return
	}
	q.rows.Add(uint64(rows))
}

func (q *queryStats) view() QueryView {
	return QueryView{Asked: q.asked.Load(), Empty: q.empty.Load(), Rows: q.rows.Load()}
}

// loggedIn counts a completed login.
func (st *runtimeStats) loggedIn(lowID, v6, obfuscated bool) {
	st.logins.Add(1)
	if lowID {
		st.loginsLowID.Add(1)
	}
	if v6 {
		st.loginsV6.Add(1)
	}
	if obfuscated {
		st.loginsObf.Add(1)
	}
}

// notePeak keeps the most clients logged in at once. Callers hold sessionsMu.
func (st *runtimeStats) notePeak(clients int) {
	if int64(clients) > st.peakClients.Load() {
		st.peakClients.Store(int64(clients))
		st.peakClientsAt.Store(time.Now().Unix())
	}
}

// ended counts a closed connection under its reason without the detail, so the reasons
// stay the fixed set in the code.
func (st *runtimeStats) ended(reason string, loggedIn bool, lasted time.Duration) {
	if loggedIn {
		st.sessionsEnded.Add(1)
		st.sessionSeconds.Add(uint64(max(lasted, 0) / time.Second))
	}
	if i := strings.IndexAny(reason, "(:"); i > 0 {
		reason = reason[:i]
	}
	st.closeMu.Lock()
	defer st.closeMu.Unlock()
	if st.closed == nil {
		st.closed = map[string]uint64{}
	}
	st.closed[reason]++
}

func (st *runtimeStats) closeReasons() []NamedCount {
	st.closeMu.Lock()
	out := make([]NamedCount, 0, len(st.closed))
	for name, n := range st.closed {
		out = append(out, NamedCount{Name: name, Count: n})
	}
	st.closeMu.Unlock()
	return sortCounts(out)
}

func (st *runtimeStats) addSample(sample StatsSample) {
	st.historyMu.Lock()
	defer st.historyMu.Unlock()
	if len(st.history) < statsHistoryMinutes {
		st.history = append(st.history, sample)
		return
	}
	st.history[st.next] = sample
	st.next = (st.next + 1) % len(st.history)
}

// lastSamples copies the newest n samples, oldest first.
func (st *runtimeStats) lastSamples(n int) []StatsSample {
	st.historyMu.Lock()
	defer st.historyMu.Unlock()
	size := len(st.history)
	n = min(max(n, 0), size)
	out := make([]StatsSample, 0, n)
	for i := size - n; i < size; i++ {
		out = append(out, st.history[(st.next+i)%size])
	}
	return out
}

// began counts a coordinated round and the endpoints its first 0x61 handed out.
func (p *punchStats) began(ends punchEnds, now time.Time) {
	p.pairs.Add(1)
	if ends.v6 {
		p.pairsV6.Add(1)
	}
	for _, e := range [...]punchEnd{ends.requester, ends.target} {
		switch {
		case e.udp == 0: // none known: the pair meets over IPv6
		case e.at.IsZero():
			p.announced.Add(1)
		default:
			i := 0
			for i < len(ageBounds)-1 && now.Sub(e.at) > ageBounds[i] {
				i++
			}
			p.endpointAge[i].Add(1)
		}
	}
}

// resent counts a later copy. prev is what the copy before handed out.
func (p *punchStats) resent(prev, ends punchEnds) {
	p.resends.Add(1)
	if prev.requester.moved(ends.requester) || prev.target.moved(ends.target) {
		p.moved.Add(1)
	}
}

func (p *punchStats) view() PunchView {
	v := PunchView{
		Requests: p.requests.Load(), Repeats: p.repeats.Load(), Pairs: p.pairs.Load(), PairsV6: p.pairsV6.Load(),
		Woken: p.woken.Load(), Fresh: p.fresh.Load(), TimedOut: p.timedOut.Load(),
		Resends: p.resends.Load(), Moved: p.moved.Load(), Lost: p.lost.Load(),
		Refused: make([]uint64, len(p.refused)), Announced: p.announced.Load(),
		EndpointAge: HistView{Bounds: ageBounds[:], Counts: make([]uint64, len(p.endpointAge))},
		WakeTime:    p.wakeTime.view(), Queued: p.queued.view(), Skew: p.skew.view(),
	}
	for i := range p.refused {
		v.Refused[i] = p.refused[i].Load()
	}
	for i := range p.endpointAge {
		v.EndpointAge.Counts[i] = p.endpointAge[i].Load()
		v.EndpointAge.Total += v.EndpointAge.Counts[i]
	}
	return v
}

// written is called after one of the two writes.
func (w *punchWrites) written() {
	d := max(time.Since(w.queued), 1)
	w.stats.queued.observe(d)
	if !w.first.CompareAndSwap(0, int64(d)) {
		w.stats.skew.observe((d - time.Duration(w.first.Load())).Abs())
	}
}

func (n *natStats) view() NatView {
	return NatView{
		In: opcodeCounts(&n.in, natPacketNames), Out: opcodeCounts(&n.out, natPacketNames),
		Woken: n.woken.Load(), Paired: n.paired.Load(), Unmet: n.unmet.Load(), WakeTime: n.wakeTime.view(),
	}
}

// opcodeCounts lists the opcodes seen at all, most frequent first.
func opcodeCounts(ops *[256]atomic.Uint64, names map[uint8]string) []NamedCount {
	var out []NamedCount
	var unknown uint64
	for i := range ops {
		n := ops[i].Load()
		if n == 0 {
			continue
		}
		if name, ok := names[uint8(i)]; ok {
			out = append(out, NamedCount{Name: fmt.Sprintf("%s 0x%02x", name, i), Count: n})
		} else {
			unknown += n
		}
	}
	if unknown > 0 {
		out = append(out, NamedCount{Name: "Unknown", Count: unknown})
	}
	return sortCounts(out)
}

func sortCounts(rows []NamedCount) []NamedCount {
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		return rows[i].Name < rows[j].Name
	})
	return rows
}

func (s *ServerRuntime) sessionCount() int {
	s.sessionsMu.RLock()
	defer s.sessionsMu.RUnlock()
	return len(s.sessionsByHash)
}

func (s *ServerRuntime) liveCount() int {
	s.liveMu.Lock()
	defer s.liveMu.Unlock()
	return len(s.live)
}

// statsTotals are the running totals the history is cut from.
func (s *ServerRuntime) statsTotals() StatsSample {
	st := &s.stats
	return StatsSample{
		Clients: uint64(s.sessionCount()),
		TCPIn:   st.tcpInBytes.Load(), TCPOut: st.tcpOutBytes.Load(),
		UDPIn: udpIO.inBytes.Load(), UDPOut: udpIO.outBytes.Load(), UDPPacket: udpIO.inPackets.Load(),
		Logins:      st.logins.Load(),
		Searches:    st.tcpSearch.asked.Load() + st.udpSearch.asked.Load(),
		SourceAsks:  st.tcpSources.asked.Load() + st.udpSources.asked.Load(),
		HolePunches: st.punch.pairs.Load(),
	}
}

// sampleBetween is what happened from last to cur, per minute.
func sampleBetween(last, cur StatsSample, at time.Time, took time.Duration) StatsSample {
	perMinute := func(a, b uint64) uint64 {
		if took <= 0 {
			return 0
		}
		return uint64(float64(b-a)*float64(time.Minute)/float64(took) + 0.5)
	}
	return StatsSample{
		At: at, Clients: cur.Clients,
		TCPIn: perMinute(last.TCPIn, cur.TCPIn), TCPOut: perMinute(last.TCPOut, cur.TCPOut),
		UDPIn: perMinute(last.UDPIn, cur.UDPIn), UDPOut: perMinute(last.UDPOut, cur.UDPOut),
		UDPPacket: perMinute(last.UDPPacket, cur.UDPPacket),
		Logins:    perMinute(last.Logins, cur.Logins), Searches: perMinute(last.Searches, cur.Searches),
		SourceAsks: perMinute(last.SourceAsks, cur.SourceAsks), HolePunches: perMinute(last.HolePunches, cur.HolePunches),
	}
}

// averageSamples averages neighbours until at most points are left. Each keeps the time
// of its last sample.
func averageSamples(in []StatsSample, points int) []StatsSample {
	if len(in) <= points {
		return in
	}
	step := (len(in) + points - 1) / points
	out := make([]StatsSample, 0, points)
	for len(in) > 0 {
		part := in[:min(step, len(in))]
		in = in[len(part):]
		mean := func(get func(*StatsSample) uint64) uint64 {
			var sum uint64
			for i := range part {
				sum += get(&part[i])
			}
			return (sum + uint64(len(part))/2) / uint64(len(part))
		}
		out = append(out, StatsSample{
			At:          part[len(part)-1].At,
			Clients:     mean(func(s *StatsSample) uint64 { return s.Clients }),
			TCPIn:       mean(func(s *StatsSample) uint64 { return s.TCPIn }),
			TCPOut:      mean(func(s *StatsSample) uint64 { return s.TCPOut }),
			UDPIn:       mean(func(s *StatsSample) uint64 { return s.UDPIn }),
			UDPOut:      mean(func(s *StatsSample) uint64 { return s.UDPOut }),
			UDPPacket:   mean(func(s *StatsSample) uint64 { return s.UDPPacket }),
			Logins:      mean(func(s *StatsSample) uint64 { return s.Logins }),
			Searches:    mean(func(s *StatsSample) uint64 { return s.Searches }),
			SourceAsks:  mean(func(s *StatsSample) uint64 { return s.SourceAsks }),
			HolePunches: mean(func(s *StatsSample) uint64 { return s.HolePunches }),
		})
	}
	return out
}
