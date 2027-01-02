package ed2k

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unique"

	"enode/ed3k/ident"
	"enode/internal/ratelimit"
	"enode/logging"
	"enode/storage"

	"github.com/ModderMule/enodemeta/metahash"
)

type TCPRuntimeConfig struct {
	Name        string
	Description string
	// Address is the bind address, and may be the 0.0.0.0 wildcard.
	Address string
	// AdvertisedIP is the address published to clients in OP_SERVERIDENT. It is
	// separate from Address because the wildcard is a valid thing to bind but
	// encodes as IP 0, which tells a client nothing. Empty falls back to Address.
	AdvertisedIP      string
	Port              uint16
	Flags             uint32
	Hash              []byte
	MessageLogin      string
	MessageLowID      string
	ConnectionTimeout time.Duration
	DisconnectTimeout time.Duration
	// LoginTimeout bounds the time from accept to a completed login, however the
	// bytes trickle in; zero leaves only DisconnectTimeout. MaxConnsPerIP caps
	// concurrent connections per address (IPv6 per /64); zero is unlimited.
	LoginTimeout  time.Duration
	MaxConnsPerIP int
	// MaxDialBacks caps the dial-backs (IPv4 HighID test, IPv6 reachability) in
	// flight at once; zero is unlimited. Past it a login gets a LowID at once and an
	// IPv6 address is held for a later dial. See acquireDialBack.
	MaxDialBacks         int
	ServerStatusInterval time.Duration
	// CounterCacheTTL bounds how stale the advertised client/file counts may be.
	// Zero uses defaultCounterCacheTTL.
	CounterCacheTTL time.Duration
	AllowLowIDs     bool
	SupportCrypt    bool
	// MinLowID and MaxLowID bound the LowID allocation range (tcp.minLowID /
	// tcp.maxLowID). Zero means "use the default", resolved in NewLowIDClients.
	MinLowID uint32
	MaxLowID uint32
	// IPv6 is the master switch: dual-stack accept, CT_MOD_IP_V6 parsing, the
	// SRV_*FLG_IPV6 advertisement, and CT_MOD_SVR_IP_V6. PublishV6Sources
	// additionally gates whether IPv6 sources are emitted (the sentinel and
	// tag-block formats) — a server can accept v6 clients without publishing them.
	// ProbeIPv6 verifies a client's advertised IPv6 is reachable before publishing;
	// when off, a known IPv6 is trusted as reachable. ServerIPv6 is the server's own
	// public IPv6 (16 bytes) for CT_MOD_SVR_IP_V6.
	IPv6             bool
	PublishV6Sources bool
	ProbeIPv6        bool
	ServerIPv6       []byte
	// IPv6Callback offers the IPv6 callback (ipv6.callback): OpIPv6CallbackRequest,
	// OpIPv6CallbackOptIn and TagIPv6Callback. Effective only with PublishV6Sources
	// and ProbeIPv6, since only a dialled-back address may be handed to a target.
	IPv6Callback bool
	// NatRendezvousPort is advertised as the TagNatPort (0x9d) tag in OP_SERVERIDENT
	// when FlagNatRendezvous or FlagNatWake is set. Zero omits the tag.
	NatRendezvousPort uint16
	// MetaAPI is advertised in OP_SERVERIDENT when the Meta API is on.
	MetaAPI MetaAPIAdvert
	// Ed3k is the ed3k:node link of the index node, advertised in OP_SERVERIDENT as
	// ST_ED3K when ed3k is on. Empty omits the tag.
	Ed3k string
	// SoftFileLimit and HardFileLimit cap what one session may publish. The soft
	// limit is how many distinct files it may source at once: a new file past it is
	// ignored and the client is warned once. The hard limit is how many records one
	// OP_OFFERFILES may declare: a packet that reaches it gets the client told why
	// and disconnected. Zero means unlimited. Both are enforced in
	// handleOfferFiles, and advertised through UDPRuntimeConfig so that a
	// client is held to the numbers it was given. See docs/server-client-communication.md.
	SoftFileLimit int
	HardFileLimit int
	// OfferFilesV1 is files.offerFilesV1: the batch size and pace advertised to, and
	// enforced on, a client that asks for OFFERFILES v1 at login. See offerfiles_v1.go.
	OfferFilesV1 OfferFilesV1Config
	// MoreResultsMax is how many rows of a search a session keeps after the first page
	// for OP_QUERY_MORE_RESULT; zero is defaultMoreResultsMax, negative turns paging off.
	// MoreResultsTTL is how long they are kept; zero is defaultMoreResultsTTL. See
	// config tcp.moreResults.
	MoreResultsMax int
	MoreResultsTTL time.Duration
	// RelatedSearch answers `related::HASH` searches; RelatedMinClients is how many
	// online users must share the searched files first (zero is
	// defaultRelatedMinClients). See config tcp.relatedSearch.
	RelatedSearch     bool
	RelatedMinClients int
	// FirewallRecheck answers OpRecheckFirewall; FirewallRecheckInterval is the least
	// time between two on one session (zero is defaultFirewallRecheckInterval). See
	// config tcp.firewallRecheck.
	FirewallRecheck         bool
	FirewallRecheckInterval time.Duration
	// SearchRateLimitPerMinute caps TCP OP_SEARCHREQUEST packets per session per
	// minute. Zero uses defaultTCPSearchRateLimitPerMinute (60); negative disables.
	SearchRateLimitPerMinute int
}

type UDPRuntimeConfig struct {
	Name        string
	Description string
	DynIP       string
	UDPFlags    uint32
	// GetSources and GetFiles gate the extended UDP opcodes. Previously they
	// existed only on UDPServerConfig, where BuildUDPFlags used them to *advertise*
	// support — so a server with getSources disabled cleared the flag and then
	// answered anyway. Conforming clients respect the advertised flag, so the
	// exposure was precisely to the abusive ones the option exists to stop.
	GetSources bool
	GetFiles   bool
	UDPPortObf uint16
	TCPPortObf uint16
	// UDPSecret derives each client's UDP obfuscation key (deriveUDPKey). When empty,
	// UDPServerKey stands in as a legacy 4-byte secret.
	UDPSecret      []byte
	UDPServerKey   uint32
	MaxConnections uint32
	// SoftFiles and HardFiles are the advertised halves of TCPRuntimeConfig's
	// SoftFileLimit / HardFileLimit — the same values, emitted at OP_GLOBSERVSTATRES
	// offsets +16/+20. main.go fills both from one config key each, so they cannot
	// drift apart.
	SoftFiles uint32
	HardFiles uint32
	// RateLimitPerIPPerMinute caps UDP searches and source requests per address
	// (IPv6 per /64); 0 is off. See config udp.rateLimitPerIPPerMinute.
	RateLimitPerIPPerMinute int
	// BotDetection is udp.botDetection: which queriers are listed as bots.
	BotDetection BotDetectionConfig
	// ForeignPerMinute and ForeignBurst limit foreign callback requests per address
	// (natTraversal.foreignPerMinute / foreignBurst); ForeignPerMinute 0 is off.
	ForeignPerMinute int
	ForeignBurst     int
	// ServerSearch is advertised in the extended OP_SERVER_DESC_RES when
	// serverSearch.mode is "gossip". An empty URL omits the tags.
	ServerSearch ServerSearchAdvert
	// Ed3k is the index node's ed3k:node link for the extended OP_SERVER_DESC_RES
	// when ed3k is on. Empty omits the tag.
	Ed3k string
	// TrackClientUDPPorts is udp.trackClientPorts: record each address's
	// server-UDP source port for the admin client list (udpports.go). Off by
	// default; off, no table is allocated.
	TrackClientUDPPorts bool
}

type ServerRuntime struct {
	// tcpCfg and udpCfg are the settings every connection and datagram reads. They are
	// immutable snapshots swapped whole by ApplyRuntimeConfig, so a config reload can
	// replace them while the listeners are live; read them through tcp() and udp().
	tcpCfg  atomic.Pointer[TCPRuntimeConfig]
	udpCfg  atomic.Pointer[UDPRuntimeConfig]
	Storage storage.Engine
	LowIDs  *LowIDClients
	NAT     *NATTraversalHandler
	// gossipHandler is the server-to-server peer table, or nil when gossip is disabled.
	// Every dispatch case that touches it is gated on nil, so a server with gossip off
	// has exactly its previous behaviour. Swapped by SetGossipHandler, which a config
	// reload may call with the listeners live; read it through gossip().
	gossipHandler atomic.Pointer[GossipHandler]
	// Filter refuses blocked addresses before any parsing, or nil to filter nothing.
	Filter AccessFilter
	// Content refuses files by hash list and keyword; nil when no content filter is
	// configured. See SetContentFilter.
	Content ContentFilter
	// Spam scores offered files and observes only; nil when spam detection is off.
	Spam     SpamObserver
	counters *counterCache
	// udpLimiter applies UDPRuntimeConfig.RateLimitPerIPPerMinute.
	udpLimiter *ratelimit.Limiter
	// connsPerIP counts open TCP connections per addressKey, for MaxConnsPerIP.
	connsMu    sync.Mutex
	connsPerIP map[string]int
	// dialBacks counts dial-backs in flight, for MaxDialBacks.
	dialBacks atomic.Int64
	// sessionsMu guards sessionsByHash, which indexes logged-in connections by user hash
	// so a PR_NAT keepalive can extend the matching eD2K session's idle deadline. Keyed on
	// hash rather than ID because that is what the NAT registry knows; the LowIDs table is
	// keyed on the assigned ID and so cannot answer this lookup.
	sessionsMu     sync.RWMutex
	sessionsByHash map[[16]byte]*tcpClient
	// sessionsByEd3k indexes the same sessions by the ed3k node ID of their CT_ED3K
	// login tag, for the ed3k bridge (Ed3kPairing). Under sessionsMu.
	sessionsByEd3k map[[16]byte][]*tcpClient
	// handshaking counts the handshakes per user hash between Storage.Connect and
	// registerSession, for hashHeldLocally. Under sessionsMu.
	handshaking map[[16]byte]int
	// loginGate serializes concurrent handshakes for the same user hash so two
	// simultaneous logins cannot both pass IsConnected and race Connect/Disconnect.
	loginGate loginHashGate
	// firewallProbe indirects the IPv4 dial-back so a test can drive both branches
	// of the login ID decision without a reachable listener, and can assert that
	// the decision short-circuits before dialling at all. nil selects the real
	// probe; nothing outside tests sets it.
	firewallProbe func(*tcpClient) bool
	// ipv6Probe indirects the IPv6 reachability dial-back the same way, so a test
	// can drive a v6 login to either verdict without a dialable public IPv6. nil
	// selects the real probe; nothing outside tests sets it.
	ipv6Probe func(*tcpClient) bool
	// staleProbeWait bounds how long a duplicate login waits for the session it
	// collides with to die after probeStaleSession pokes it. Zero selects
	// staleSessionProbeWait; tests shorten it so a refused duplicate costs no time.
	staleProbeWait time.Duration
	// meta supplies torrent/Usenet/Kad/web rows merged into search answers, or nil when no
	// catalogue daemon is configured. Set once by SetMetaSearcher before the listeners
	// bind, then only read. metaAdvertiseLegacy sends them to clients that did not ask;
	// a config reload may flip it with the listeners live.
	meta                MetaSearcher
	metaAdvertiseLegacy atomic.Bool
	// boost is added to the counts in both status packets. Swapped by SetStatsBoost,
	// which a config reload may call with the listeners live. nil advertises real counts.
	boost atomic.Pointer[StatsBoost]
	// usersCeilingWarned is when warnUsersOverCeiling last logged, in Unix nanoseconds.
	usersCeilingWarned atomic.Int64
	// bots lists the queriers that look automated; it observes and refuses nothing.
	bots *botDetector
	// asks counts source requests over TCP and UDP for the bot rules in botsources.go.
	asks *askDetector
	// blocks counts what the runtime itself refused, for the admin surface.
	blocks blockCounters
	// stats are the counters of the dashboard's Stats tab (stats.go).
	stats runtimeStats
	// liveMu guards live, every TCP session with a running read loop, logged in or
	// not: what a handover has to park. sessionsByHash holds only logged-in ones.
	liveMu sync.Mutex
	live   map[*tcpClient]struct{}
	// statusBuckets partitions live sessions into statusSlices buckets so each
	// status tick visits only 1/60 of live sessions instead of scanning s.live.
	statusBuckets [statusSlices]map[*tcpClient]struct{}
	// statusLoopOn is whether runStatusLoop is running, and statusNextSlot the slice
	// the next session joins; see statusloop.go. Both under liveMu.
	statusLoopOn   bool
	statusNextSlot uint32
	// pendingBytes tracks total bytes held across all sessions' pendingResults
	// compressed buffers, for memguard shedding.
	pendingBytes atomic.Int64
	// udpTCPOnce / udpTCPJobs dispatch NAT callback & wake TCP sends off UDP workers.
	udpTCPOnce sync.Once
	udpTCPJobs chan udpTCPJob
	udpTCPWG   sync.WaitGroup
	// activeConns is shared across TCP listeners so MaxConnections is enforced globally.
	activeConns atomic.Int64
	// parking is the handover round in progress, or nil. While it is set every
	// session parks at its next read; see ParkSessions.
	parking atomic.Pointer[parkRound]
	// natCallback is the state of Lugdunum's NAT callback (natcallback.go).
	natCallback natCallbackState
	// holePunch is the state of ed2k-server's LowID hole punch (holepunch.go).
	holePunch holePunchState
	// sessionTokens holds the tokens logins claim (sessiontakeover.go), outside tcpClient
	// so an idle session stays the same size.
	sessionTokens sessionTokenState
	// udpPorts is the last-seen server-UDP source port per address, or nil while
	// UDPRuntimeConfig.TrackClientUDPPorts is off; see udpports.go. The client's
	// server-UDP listener binds an ephemeral port the TCP login never reveals, so
	// this is the only place it is known.
	udpPorts atomic.Pointer[udpPortTable]
	// readCache caches hot source lookups, searches, and related-file queries in
	// front of remote DB/indexer engines with singleflight coalescing.
	readCache *readCache
	// asyncDisconnect offloads Storage.Disconnect on remote DB engines to a
	// bounded per-hash-serialized worker pool so client teardown frees local slots
	// immediately without waiting on WAN RTTs.
	asyncDisconnect bool
	disconnectOnce  sync.Once
	disconnectCh    chan disconnectJob
	disconnectWG    sync.WaitGroup
	pendingDiscMu   sync.Mutex
	pendingDisc     map[[16]byte]*pendingDisconnect
}

type disconnectJob struct {
	info storage.ClientInfo
	key  [16]byte
	p    *pendingDisconnect
	prev *pendingDisconnect
}

type pendingDisconnect struct {
	done chan struct{}
}

const (
	defaultTCPSearchRateLimitPerMinute = 60
	disconnectWorkers                  = 4
	disconnectQueueSize                = 4096
)

// ipv6Enabled reports whether IPv6 is on at all (dual-stack accept, CT_MOD_IP_V6
// parsing, advertisement). publishV6Sources reports whether IPv6 sources are
// emitted. Both the TCP and UDP handlers read these accessors rather than poking
// the TCP runtime config directly, so the two stacks share one source of truth.
func (s *ServerRuntime) ipv6Enabled() bool      { return s.tcp().IPv6 }
func (s *ServerRuntime) publishV6Sources() bool { return s.tcp().PublishV6Sources }

// ActiveTCPConns returns the shared counter across plain + obfuscated TCP listeners.
func (s *ServerRuntime) ActiveTCPConns() *atomic.Int64 { return &s.activeConns }

// DrainDisconnects waits up to timeout for queued async Storage.Disconnect jobs
// to finish (used during graceful shutdown and handoff before closing storage).
func (s *ServerRuntime) DrainDisconnects(timeout time.Duration) {
	if !s.asyncDisconnect {
		return
	}
	done := make(chan struct{})
	go func() {
		s.disconnectWG.Wait()
		close(done)
	}()
	if timeout <= 0 {
		<-done
		return
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

func (s *ServerRuntime) cachedCounts() (int, int) { return s.counters.Counts() }

func NewServerRuntime(tcp TCPRuntimeConfig, udp UDPRuntimeConfig, store storage.Engine) *ServerRuntime {
	tcp.setDefaults()
	s := &ServerRuntime{
		Storage:  store,
		LowIDs:   NewLowIDClients(tcp.AllowLowIDs, tcp.MinLowID, tcp.MaxLowID),
		counters: newCounterCache(store, tcp.CounterCacheTTL),
		// A disabled limiter allows everything, so a zero config costs one branch.
		udpLimiter:      ratelimit.New(udp.RateLimitPerIPPerMinute),
		bots:            newBotDetector(),
		asks:            newAskDetector(),
		readCache:       newReadCache(store),
		asyncDisconnect: isRemoteStorage(store),
	}
	s.tcpCfg.Store(&tcp)
	s.udpCfg.Store(&udp)
	s.setUDPPortTracking(udp.TrackClientUDPPorts)
	return s
}

// ApplyRuntimeConfig replaces the TCP and UDP settings while the server is running.
// Connections and datagrams already in flight finish on the snapshot they loaded; the
// next read sees the new one. The counter cache TTL and the UDP rate limit are handed on
// to the objects that hold them. The LowID range is consumed only at construction and
// is not affected.
func (s *ServerRuntime) ApplyRuntimeConfig(tcp TCPRuntimeConfig, udp UDPRuntimeConfig) {
	tcp.setDefaults()
	s.tcpCfg.Store(&tcp)
	s.udpCfg.Store(&udp)
	s.counters.setTTL(tcp.CounterCacheTTL)
	s.udpLimiter.SetRate(udp.RateLimitPerIPPerMinute)
	s.setUDPPortTracking(udp.TrackClientUDPPorts)
}

// TCPConfig and UDPConfig return copies of the current settings.
func (s *ServerRuntime) TCPConfig() TCPRuntimeConfig { return *s.tcp() }
func (s *ServerRuntime) UDPConfig() UDPRuntimeConfig { return *s.udp() }

// tcp, udp and gossip load the current snapshots. The returned configs must not be
// modified; gossip() is nil when gossip is disabled.
func (s *ServerRuntime) tcp() *TCPRuntimeConfig { return s.tcpCfg.Load() }
func (s *ServerRuntime) udp() *UDPRuntimeConfig { return s.udpCfg.Load() }
func (s *ServerRuntime) gossip() *GossipHandler { return s.gossipHandler.Load() }

// AccessFilter decides whether a peer address may talk to this server at all. The
// interface is declared here rather than imported so the protocol package gains no
// dependency on the filter implementation (netfilter, which pulls in MaxMind) and so a
// test can substitute a stub.
//
// Blocked is called before any wire parsing on both transports, so implementations must
// be cheap and safe for concurrent use from every UDP worker and accept goroutine.
type AccessFilter interface {
	Blocked(ip net.IP) (bool, string)
}

// SetAccessFilter attaches the ipfilter/GeoIP layer. nil disables filtering, and both
// call sites are nil-guarded, so an unfiltered server pays one interface comparison.
func (s *ServerRuntime) SetAccessFilter(f AccessFilter) {
	s.Filter = f
}

// blockedPeer reports whether an address is refused, with a reason for the log.
func (s *ServerRuntime) blockedPeer(ip net.IP) (bool, string) {
	if s.Filter == nil || ip == nil {
		return false, ""
	}
	return s.Filter.Blocked(ip)
}

// CloseBlockedSessions closes every TCP session whose address the access filter refuses
// now, and returns how many. Accepting is the only other place the filter meets a TCP
// client, so without this a newly listed address stays on until it reconnects. Called
// when the filter's lists change.
func (s *ServerRuntime) CloseBlockedSessions() int {
	closed := 0
	for _, c := range s.liveSessions() {
		blocked, reason := s.blockedPeer(c.peerIP)
		if !blocked {
			continue
		}
		logging.Debugf("tcp session closed remote=%s reason=%s", c.remoteHost(), reason)
		c.closeWithReason("access-filter")
		closed++
	}
	if closed > 0 {
		logging.Infof("access filter: closed %d session(s) from addresses it now blocks", closed)
	}
	return closed
}

// TCPHandler serves one accepted connection until it ends.
//
// Its frame stays on the session goroutine's stack for the whole session, under the
// read loop's, so everything that runs once is in admitTCP and endTCP: see
// tcpClient.run on why an idle session must fit in 2 KiB of stack.
func (s *ServerRuntime) TCPHandler(enableCrypt bool) func(net.Conn) {
	return func(conn net.Conn) {
		// Off the session's stack: the checks, the session's construction and the
		// socket options are deep enough to grow it for good.
		var client *tcpClient
		var slot string
		offStack(func() { client, slot = s.admitTCP(conn, enableCrypt) })
		if client == nil {
			return
		}
		defer s.endTCP(client, slot)
		client.run()
	}
}

// acquireConnSlot counts a new connection from key, refusing it past MaxConnsPerIP.
func (s *ServerRuntime) acquireConnSlot(key string) bool {
	// Counted even while the limit is off: a config reload can turn the limit on with
	// connections already open, and their slots must be there to release.
	limit := s.tcp().MaxConnsPerIP
	s.connsMu.Lock()
	defer s.connsMu.Unlock()
	if limit > 0 && s.connsPerIP[key] >= limit {
		return false
	}
	if s.connsPerIP == nil {
		s.connsPerIP = map[string]int{}
	}
	s.connsPerIP[key]++
	return true
}

// releaseConnSlot undoes acquireConnSlot when the connection ends.
func (s *ServerRuntime) releaseConnSlot(key string) {
	s.connsMu.Lock()
	defer s.connsMu.Unlock()
	if s.connsPerIP[key] <= 1 {
		delete(s.connsPerIP, key)
		return
	}
	s.connsPerIP[key]--
}

// advertisedAddress is the address published to clients, falling back to the
// bind address when none was configured. Callers that need the *bind* address
// (probeClient's LocalAddr) must keep using tcp().Address.
func (s *ServerRuntime) advertisedAddress() string {
	cfg := s.tcp()
	if cfg.AdvertisedIP != "" {
		return cfg.AdvertisedIP
	}
	return cfg.Address
}

func (s *ServerRuntime) SetNATHandler(handler *NATTraversalHandler) {
	s.NAT = handler
	// Bridge PR_NAT keepalives to eD2K session liveness. Registered here rather than in
	// main.go so the wiring cannot be forgotten when a NAT handler is attached.
	handler.SetSessionTouch(s.TouchSessionByHash)
	handler.SetSessionAddrs(s.sessionAddrs)
	handler.SetSessionWake(s.wakeNatSession)
	// PR_NAT pairs only clients logged in here.
	handler.SetLocalMembership(func(h [16]byte) bool { return s.sessionByHash(h[:]) != nil })
}

// sessionAddrs reports the addresses of the session logged in under hash: the
// address it connected from, plus the IPv6 it announced when it connected over IPv4.
func (s *ServerRuntime) sessionAddrs(hash [16]byte) (v4, v6 net.IP, local bool) {
	c := s.sessionByHash(hash[:])
	if c == nil {
		return nil, nil, false
	}
	if c.connectedV6 {
		return nil, c.peerIP, true
	}
	if info := c.snapshotInfo(); len(info.IPv6) == 16 {
		v6 = net.IP(info.IPv6)
	}
	return c.peerIP.To4(), v6, true
}

// registerSession indexes a logged-in connection by user hash. Called from handShake, so
// only a session that actually completed login can be found.
func (s *ServerRuntime) registerSession(hash []byte, client *tcpClient) {
	if len(hash) != 16 {
		return
	}
	var key [16]byte
	copy(key[:], hash)
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	if s.sessionsByHash == nil {
		s.sessionsByHash = make(map[[16]byte]*tcpClient)
	}
	s.sessionsByHash[key] = client
	s.stats.notePeak(len(s.sessionsByHash))
	if id, ok := client.ed3kNodeID(); ok {
		if s.sessionsByEd3k == nil {
			s.sessionsByEd3k = make(map[[16]byte][]*tcpClient)
		}
		// Every live login that claims the node ID is kept, so a forged claim
		// from elsewhere sits beside the node's own login instead of replacing
		// it; Ed3kPairing picks by address and hash.
		list := s.sessionsByEd3k[id]
		if !slices.Contains(list, client) {
			if len(list) >= maxEd3kClaims {
				list = list[1:]
			}
			s.sessionsByEd3k[id] = append(list, client)
		}
	}
}

// unregisterSession removes the index entry, but only when it still points at this
// connection.
//
// The identity check matters: a duplicate login is rejected rather than allowed unless it
// comes from the live session's IP (see handleLoginRequest), and a reconnect after a stale
// session finally times out can have the two overlap briefly. Deleting unconditionally would then let the departing
// session unregister the live one, and the live client would silently lose keepalive-based
// liveness for the rest of its session.
func (s *ServerRuntime) unregisterSession(hash []byte, client *tcpClient) {
	if len(hash) != 16 {
		return
	}
	var key [16]byte
	copy(key[:], hash)
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	if s.sessionsByHash[key] == client {
		delete(s.sessionsByHash, key)
	}
	if id, ok := client.ed3kNodeID(); ok {
		list := slices.DeleteFunc(s.sessionsByEd3k[id], func(c *tcpClient) bool { return c == client })
		if len(list) == 0 {
			delete(s.sessionsByEd3k, id)
		} else {
			s.sessionsByEd3k[id] = list
		}
	}
}

// Ed3kPairing returns the user hash and crypt options of the eD2K session that
// may be paired with this ed3k node (spec docs/ed2k-tags.md §6): its CT_ED3K
// login tag named the node ID, it logged in with the user hash derived from that
// node ID (§14.2), and it comes from ipv4, the address observed on the node's
// ed3k connection. The tag is not authenticated, hence both checks.
func (s *ServerRuntime) Ed3kPairing(nodeID [16]byte, ipv4 net.IP) (hash [16]byte, crypt byte, ok bool) {
	if ipv4 = ipv4.To4(); ipv4 == nil {
		return hash, 0, false
	}
	want := ident.DerivedUserHash(nodeID)
	s.sessionsMu.RLock()
	list := slices.Clone(s.sessionsByEd3k[nodeID])
	s.sessionsMu.RUnlock()
	for i := len(list) - 1; i >= 0; i-- { // the newest login first
		c := list[i]
		if !c.peerIP.To4().Equal(ipv4) {
			continue
		}
		c.infoMu.Lock()
		match := len(c.info.Hash) == 16 && [16]byte(c.info.Hash) == want
		crypt = c.info.CryptOptions
		c.infoMu.Unlock()
		if match {
			return want, crypt, true
		}
	}
	return hash, 0, false
}

// ed3kNodeID is the session's CT_ED3K node ID.
func (c *tcpClient) ed3kNodeID() ([16]byte, bool) {
	var id [16]byte
	c.infoMu.Lock()
	defer c.infoMu.Unlock()
	if len(c.ed3kID) != 16 {
		return id, false
	}
	copy(id[:], c.ed3kID)
	return id, true
}

// TouchSessionByHash extends the idle deadline of the eD2K session belonging to a user
// hash. Invoked when that user's PR_NAT keepalive arrives.
//
// This is what stops a share-only LowID client from being reaped: such a client publishes
// its files, keeps its PR_NAT registration fresh so it stays punchable, and then sends no
// TCP traffic at all. The read deadline (disconnectTimeout, 3600 s by default) would close
// it and drop every source it offered, even though the keepalives prove it is reachable.
//
// Refreshing lastSeen in the NAT registry alone was not enough — that governs whether the
// client can be *paired*, not whether its eD2K session survives.
func (s *ServerRuntime) TouchSessionByHash(hash [16]byte) {
	s.sessionsMu.RLock()
	client := s.sessionsByHash[hash]
	s.sessionsMu.RUnlock()
	if client == nil {
		return
	}
	client.touchDeadline()
}

// Counts returns the cached online-client and file totals — the same briefly
// cached reading that backs OP_SERVERSTATUS and OP_GLOBSERVSTATRES. Callers such
// as the admin dashboard read this rather than Storage.ClientsCount/FilesCount so
// that frequent polling cannot turn into a flood of COUNT(*) queries.
func (s *ServerRuntime) Counts() (clients, files int) {
	return s.counters.Counts()
}

// CountsFailure reports whether the latest count refresh failed, with its error
// and when the failures began; Counts meanwhile returns the last good reading.
// Zero values mean the counts are live.
func (s *ServerRuntime) CountsFailure() (since time.Time, err error) {
	return s.counters.Failure()
}

// AdvertisedServerCount reports how many peer servers a client would receive in
// OP_SERVERLIST right now.
//
// The admin dashboard reads this rather than Storage.ServersCount(), which counts only
// the configured entries and so reports 0 for every peer gossip learns. Delegating to
// advertisableServers keeps one definition of "a peer we are willing to publish" — the
// count and the wire list cannot drift apart, including the deduplication between a
// configured seed and the same address arriving over gossip.
func (s *ServerRuntime) AdvertisedServerCount() int {
	return len(s.advertisableServers())
}

func (s *ServerRuntime) UDPHandler(enableCrypt bool) func([]byte, *net.UDPAddr, UDPReplyConn) {
	module := "udp"
	if enableCrypt {
		module = "udp-obfs"
	}
	return func(data []byte, remote *net.UDPAddr, conn UDPReplyConn) {
		if len(data) == 0 {
			return
		}
		// Filtered first, ahead of NewUDPCrypt and any decryption or parsing. A blocked
		// address therefore costs one binary search and nothing else — which is the whole
		// point on a socket that can be flooded.
		if blocked, reason := s.blockedPeer(NormalizeIP(remote.IP)); blocked {
			logging.Debugf("udp datagram dropped remote=%s len=%d reason=%s", remote, len(data), reason)
			return
		}
		// PR_NAT is plaintext. On the obfuscated listener, random marker bytes equal
		// PrNat (0xF1) ~1/253 of the time, so only intercept before Decrypt when the
		// datagram is a 1-byte keepalive or a strictly framed PR_NAT packet (exact
		// length + recognized PR_NAT opcode); otherwise let crypt.Decrypt handle it.
		if s.NAT != nil && (len(data) == 1 || (data[0] == PrNat && (!enableCrypt || isValidNATFrame(data)))) {
			s.NAT.HandlePacket(data, remote, conn)
			return
		}
		// The obfuscation key is per-client, derived from the source IP (see
		// deriveUDPKey). Built per datagram, not once per listener: the handler
		// runs concurrently across a worker pool (udpserver.go), so a shared crypt
		// whose key varied per client would race. crypt.ServerKey is the key we
		// also advertise to this client at reply offset +36, so both directions
		// agree. On the plaintext listener the crypt does no crypto but still
		// carries the derived key for the stat reply to advertise.
		crypt := NewUDPCrypt(enableCrypt, deriveUDPKey(s.udpSecret(), remote.IP))
		// Whether the datagram genuinely arrived obfuscated, recorded before Decrypt
		// replaces the buffer. This is not the same question as "which listener is this":
		// Decrypt deliberately passes a plaintext PR_ED2K frame straight through (so a
		// plaintext login on the obfuscated port still works, the H4 fix), and it also
		// returns the input unchanged when decryption fails. So a plaintext 0xA0 aimed at
		// the gossip port would otherwise be indistinguishable from a properly obfuscated
		// one — and for gossip that distinction *is* the authentication. A frame counts as
		// obfuscated only if the listener does crypto, the first byte was not a protocol
		// constant, and what came out is a well-formed eD2K frame.
		arrivedPlaintext := data[0] == PrED2K
		if crypt.Status == CsEncrypting {
			data = crypt.Decrypt(data)
		}
		// Neither of a *peer server's* two reply shapes can be read by the decrypt above,
		// so gossip needs two more attempts. Both key/direction pairs below were measured
		// against eserver 17.14 rather than inferred — see docs/server-gossip.md.
		if enableCrypt && !arrivedPlaintext && (len(data) == 0 || data[0] != PrED2K) && s.gossip() != nil {
			data = s.decryptPeerReply(data, remote.IP)
		}
		obfuscated := enableCrypt && !arrivedPlaintext && len(data) > 0 && data[0] == PrED2K
		if logging.DebugEnabled() {
			LogUDPRaw(module, "recv", remote.String(), data)
		}
		b := NewBufferFromBytes(data)
		protocol, err := b.GetUInt8()
		if err != nil {
			return
		}
		code, err := b.GetUInt8()
		if err != nil {
			return
		}
		if protocol != PrED2K {
			// Server-UDP crypt-ping: a client without our UDP key yet sends a raw
			// 32-bit challenge (+ up to 15 padding bytes) to the obfuscated port
			// before it can obfuscate anything. It fails the fixed-key Decrypt above
			// (no SYNC_SERVER), so `data` is still the raw bytes and its first byte
			// is not PR_ED2K. Answer with the stat reply keyed on the challenge so
			// the client learns our real UDP key. Only on the obfuscated listener,
			// where such a probe is expected. See docs/server-udp-crypt-ping.md.
			if enableCrypt && isCryptPing(data) {
				s.udpCryptPingReply(data, remote, conn, crypt.ServerKey, module)
				return
			}
			logging.Debugf("udp unsupported protocol remote=%s proto=0x%x", remote, protocol)
			return
		}
		// A well-formed eD2K-protocol frame: this datagram came from the
		// sender's server-UDP socket — the listener server-UDP replies are
		// delivered to, on a port nothing else tells us (udpports.go). Record
		// the source port before any per-opcode gating, so even a refused
		// opcode still identifies where its sender listens. A no-op unless
		// udp.trackClientPorts is on.
		s.NoteClientUDPPort(remote)
		s.stats.udpOps[code].Add(1)
		// Gated per opcode, not by one shared switch: each is advertised by its
		// own flag, and the two below are deliberately ungated because they carry
		// no such flag — refusing them would make the server invisible in server
		// lists.
		switch code {
		case OpGlobGetSources:
			if !s.udpOpcodeEnabled(s.udp().GetSources, code, remote) {
				return
			}
			s.udpGlobGetSources(b, remote, conn, crypt, module)
		case OpGlobGetSources2:
			if !s.udpOpcodeEnabled(s.udp().GetSources, code, remote) {
				return
			}
			s.udpGlobGetSources2(b, remote, conn, crypt, module)
		case OpGlobGetSourcesIPv6:
			if !s.tcp().IPv6 || !s.udpOpcodeEnabled(s.udp().GetSources, code, remote) {
				return
			}
			s.udpGlobGetSourcesIPv6(b, remote, conn, crypt, module)
		case OpGlobServStatReq:
			s.udpGlobServStatReq(b, remote, conn, crypt, module)
		// Lugdunum's NAT callback request. 0xa6 is also OpGlobFoundSourcesIPv6, but
		// that one only ever goes from this server to a client.
		case OpNatCallbackRequest:
			s.udpNatCallbackRequest(b, remote, conn, obfuscated, module)
		// A foreign callback target's keepalive burst after a TCP 0x37.
		case OpNatKeepalive:
			s.udpNatKeepalive(b, remote, obfuscated, module)
		case OpServerDescReq:
			if len(data) < 6 {
				s.udpServDescResOld(remote, conn, crypt, module)
			} else {
				s.udpServDescRes(b, remote, conn, crypt, module)
			}
		// 0x92 is 0x98 with a different client belief about the server: both carry
		// a bare search tree and no tag block (srchybrid/Opcodes.h:191,194). eMule
		// picks 0x92 when it thinks we do ext-get-files but not large files
		// (SearchExprParser.cpp:999-1000) — never true of the flags we advertise,
		// since BuildUDPFlags always sets FlagLargeFiles, but a stale or
		// third-party server.met entry can say it. 0x92 had no case here at all
		// and fell through to `default:`, so those clients got no reply of any
		// kind — a gap inherited from the Node original (udpoperations.js:32-35).
		case OpGlobSearchReq, OpGlobSearchReq2:
			if !s.udpOpcodeEnabled(s.udp().GetFiles, code, remote) {
				return
			}
			s.udpGlobSearchReq(b, remote, conn, crypt, module)
		case OpGlobSearchReq3:
			if !s.udpOpcodeEnabled(s.udp().GetFiles, code, remote) {
				return
			}
			s.udpGlobSearchReq3(b, remote, conn, crypt, module)

		// Server-to-server gossip, each gated on the handler being present so a server
		// with gossip disabled behaves exactly as before. The obfuscated flag is threaded
		// down rather than inferred from the listener — see where it is computed above.
		case OpServerListReq:
			if !s.gossipOpcodeEnabled(code, remote, false) || !s.gossipRateAllowed(code, remote) {
				return
			}
			s.udpServerListReq(b, remote, conn, obfuscated, module)
		case OpServerListRes:
			if !s.gossipOpcodeEnabled(code, remote, false) {
				return
			}
			s.udpServerListRes(b, remote, false, obfuscated, module)
		case OpServerListReq2:
			if !s.gossipOpcodeEnabled(code, remote, false) || !s.gossipRateAllowed(code, remote) {
				return
			}
			s.udpServerListReq2(remote, conn, false, obfuscated, module)
		case OpServerListReqIPv6:
			if !s.gossipOpcodeEnabled(code, remote, true) || !s.gossipRateAllowed(code, remote) {
				return
			}
			s.udpServerListReq2(remote, conn, true, obfuscated, module)
		case OpServerListResIPv6:
			if !s.gossipOpcodeEnabled(code, remote, true) {
				return
			}
			s.udpServerListRes(b, remote, true, obfuscated, module)
		case OpGlobServStatRes:
			// A peer answering our probe. Clients never send this, so it is only ever
			// server-to-server traffic.
			if !s.gossipOpcodeEnabled(code, remote, false) {
				return
			}
			s.udpGlobServStatRes(b, remote, obfuscated, module)
		case OpServerDescRes:
			// A peer answering our name/description probe — the admission test.
			if !s.gossipOpcodeEnabled(code, remote, false) {
				return
			}
			s.udpServerDescRes(b, remote, obfuscated, module)
		default:
			logging.Debugf("udp unknown opcode remote=%s opcode=0x%x", remote, code)
		}
	}
}

// gossipOpcodeEnabled gates a gossip opcode on the handler being attached, and on the
// IPv6 extension being on for the 0xa7/0xa8 pair. Mirrors udpOpcodeEnabled: the decision
// and its log line live in one place rather than being repeated at each case.
func (s *ServerRuntime) gossipOpcodeEnabled(code uint8, remote *net.UDPAddr, needIPv6 bool) bool {
	g := s.gossip()
	if g == nil {
		logging.Debugf("udp gossip opcode ignored, gossip disabled remote=%s opcode=0x%x", remote, code)
		return false
	}
	if needIPv6 && !g.Config().PublishIPv6 {
		logging.Debugf("udp gossip opcode ignored, publishIPv6 off remote=%s opcode=0x%x", remote, code)
		return false
	}
	return true
}

func (s *ServerRuntime) gossipRateAllowed(code uint8, remote *net.UDPAddr) bool {
	if s.udpLimiter == nil {
		return true
	}
	key := addressKey(remote.IP)
	if !s.udpLimiter.Allow(key) {
		s.blocks.rateLimited.Add(1)
		logging.Debugf("udp gossip opcode rate limited remote=%s opcode=0x%x", remote, code)
		return false
	}
	return true
}

type tcpClient struct {
	server  *ServerRuntime
	conn    net.Conn
	packet  *Packet
	crypt   *TCPCrypt
	writeMu sync.Mutex
	closeMu sync.Mutex
	// There is no module or remoteHost field: the methods of the same names derive
	// them from crypt and peerIP. The two strings cost every session 32 bytes and
	// remoteHost an allocation of its own, though only log lines read them; without
	// them a session fits Go's 448-byte size class instead of 480
	// (TestTCPClientSizeClass).
	// writeTimeout bounds one write to the socket; see tcpWriteTimeout. Set once,
	// before the session's goroutines start.
	writeTimeout time.Duration

	// peerIP is the connecting address, family-normalised (mapped v4 collapsed to
	// plain IPv4). connectedV6 is true when the session itself is IPv6 — one of the
	// two signals that make it safe to send this client IPv6 sources (the other is
	// a CT_MOD_IP_V6 tag in login). Both are set once at construction / login and
	// then only read.
	peerIP      net.IP
	connectedV6 bool
	// ipv6Capable is set at login to connectedV6 || the client sent a CT_MOD_IP_V6
	// tag. Only read by this connection's own request handlers, so it needs no
	// lock. It gates whether this session may receive IPv6 sentinel sources.
	ipv6Capable bool
	// metaCapable is set at login when the client sent SrvCapMetaSearch in
	// CT_SERVER_FLAGS: it can act on torrent/Usenet/web rows. Written once on this
	// connection's goroutine before its first search, and read only by it.
	metaCapable bool
	// nattCapable is set at login when the Lugdunum NAT callback is on and the client
	// sent SrvCapNatTraversal (0x1000): it got an odd LowID and may be named as a
	// callback target. A UDP worker reads it through the LowIDs table, so it is
	// written and read under infoMu. It sits in the padding after metaCapable, so it
	// adds nothing to the size of a session.
	nattCapable bool
	// natWakeCapable is set at login when the PR_NAT wake-up is on and the client sent
	// SrvCapNatWake (0x200000): a SYNC2 for it may wake it with OpNatWake. Read by a
	// UDP worker through sessionsByHash, so written and read under infoMu. Also in the
	// padding, so a session stays the same size.
	natWakeCapable bool
	// holePunchExt is set at login when the foreign callback or the hole punch extension
	// is on and the client sent SrvCapHolePunchExt (0x100000): it bursts UDP
	// OpNatKeepalive after a TCP 0x37, so a foreign requester of it gets an 0xa7. Under infoMu; in the padding too.
	holePunchExt bool
	// noZlib is set at login when the client did not send SRVCAP_ZLIB (FlagZlib) in
	// CT_SERVER_FLAGS: writePacket then sends a PR_ZLIB frame unpacked. Negative, so
	// the zero value keeps compressing, as before login and in a handed-over state
	// from an older build. Written under infoMu before registerSession and the status
	// ticker make the session reachable from other goroutines, so the writers on those
	// goroutines read it without a lock. In the padding, so a session stays the same size.
	noZlib bool
	// statusSlot is the slice of the status loop this session belongs to (see
	// statusloop.go). Set under liveMu by trackSession, before the session is in the
	// set the loop reads; never changed after. Fills the last byte of the padding.
	statusSlot uint8
	// ed3kID is the ed3k node ID the client sent as CT_ED3K at login, or nil. Read
	// and written under infoMu.
	ed3kID []byte

	// infoMu guards info, logged and hasLowID. The connection's own goroutine
	// writes them during login, but two other goroutines read them: the periodic
	// status loop (logged) and any peer handling OP_CALLBACKREQUEST, which
	// reaches this client through the shared LowIDs table.
	infoMu   sync.RWMutex
	info     storage.ClientInfo
	logged   bool
	hasLowID bool
	// recheckBusy is set while an OpRecheckFirewall probe runs; under infoMu.
	// lastRecheck is when the last one was taken on, in seconds since connectedAt
	// plus one (0: never); own goroutine only. Both sit in the padding here.
	recheckBusy bool
	// idNoticePending and identNoticePending are set, under infoMu, when an async
	// firewall recheck or IPv6 dial-back has changed the session's ID or IPv6
	// verdict but not yet written OP_IDCHANGE / OP_SERVERIDENT. A handover that
	// freezes the session in between carries them, and the successor sends the
	// notice (sendPendingNotices), so the client never keeps a stale ID.
	idNoticePending    bool
	identNoticePending bool
	// v6Probing is set while an IPv6 dial-back runs for the session's current
	// address; under infoMu, in the padding here. See v6Dials.
	v6Probing   bool
	lastRecheck uint32
	// nick and software are what the client called itself at login, kept for the
	// admin client list only. Written once under infoMu.
	nick     string
	software string
	// mod is the CT_MOD_VERSION from the answer to a dial-back probe, so only a
	// client that answered one (a HighID, or a reachable IPv6) has it. Admin
	// display only, never persisted. Written under infoMu by the probes, the IPv6
	// one on its own goroutine.
	mod string
	// connectedAt is when the connection was accepted; set at construction.
	connectedAt time.Time

	// pendingResults holds the tail of a search whose first page has been sent, so
	// OP_QUERY_MORE_RESULT can deliver the rest. Search and the More request both arrive
	// on this socket, but the status loop drops expired rows from its own goroutine,
	// hence the atomic pointer.
	//
	// Held rather than re-queried because eMule's More request carries no payload at all
	// (srchybrid/SearchResultsWnd.cpp:1282): there is nothing to re-run the query from.
	// Every session that searched holds these rows, which made them the largest
	// per-session cost on a busy server, so they are capped at MoreResultsMax rows, kept
	// in a copy of their own (not a slice pinning the whole result), and dropped after
	// MoreResultsTTL.
	pendingResults atomic.Pointer[pendingSearch]

	// headerBuf holds the start of a packet header that arrived without the rest of
	// its six bytes. TCP owes us no alignment between reads and packet boundaries, so
	// a burst of small pipelined packets crossing a read or MSS boundary splits a
	// header; dropping the fragment desynced the stream. Only this connection's own
	// goroutine touches it, so it needs no lock.
	headerBuf []byte

	// softLimitWarned keeps the soft-limit warning to one per session, and
	// hardLimitHit makes the offer handler inert once the session has been dropped.
	// Like pendingResults these are touched only by this connection's own goroutine —
	// offers arrive on this socket and nowhere else — so they need no lock.
	//
	// There is no count of offered files here. The soft limit is on the distinct
	// files the session sources now, and storage already keeps that set per session
	// to release its sources on disconnect, so handleOfferFiles asks storage
	// (Engine.OfferedCount, Engine.HasOffered) instead of keeping a second copy. A
	// counter of records sent, which this used to be, charged a re-offered file again
	// each time: a client republishing a finished download, or one whose share list
	// was reloaded, ran into the limit with far fewer files than it allows.
	softLimitWarned bool
	hardLimitHit    bool
	// banlistDropped latches the handler once offering ban-list files got the
	// session dropped, as hardLimitHit does. Kept beside the two bools above so the
	// three share one word (see TestNatCallbackAddsNoSessionMemory).
	banlistDropped bool
	// v6Dials counts this session's IPv6 dial-backs not yet given back, the login's
	// included (capped at maxIPv6Dials, refilled by refillV6DialsLocked); v6Probed is set once one finished for the current address, so
	// info.IPv6Reachable is a dial-back verdict. Under infoMu, in the padding before
	// offerV1 (docs/ipv6-client-implementation-spec.md §2a).
	v6Dials  uint8
	v6Probed bool
	// v6CallbackOptIn is set by OpIPv6CallbackOptIn: the session may be named as an
	// OpCallbackReqdIPv6 target. Cleared when OP_IPV6_UPDATE withdraws the IPv6; a
	// new login is a new tcpClient and so starts without it. Read by a requester's
	// goroutine, so under infoMu. relayAt is the relay allowance's clock (relayAllow),
	// own goroutine only. Both fill the padding before offerV1.
	v6CallbackOptIn bool
	relayAt         uint16
	// offerV1 is the OFFERFILES v1 policy this session asked for at login and was
	// advertised in its post-login OP_SERVERIDENT, with its pacing bucket; nil for a
	// legacy session. Every file limit applied to a v1 session comes from it, not
	// from the live config. Own goroutine only.
	offerV1 *offerV1Session
	// banlistHits holds the distinct ban-list files this session has offered. Nil
	// until the first hit, which most sessions never have. keywordHits is the same
	// set for files refused by a keyword.
	banlistHits map[[16]byte]struct{}
	keywordHits map[[16]byte]struct{}
	// spamSession is the spam observer's state for this session; see SpamObserver.
	spamSession any

	// loginGateTripped makes requireLogin inert once it has dropped the session, for
	// exactly the reason hardLimitHit exists above: closeWithReason closes the socket
	// but does not stop dispatch of bytes that already arrived. Same-goroutine only,
	// like the counters above, so it needs no lock.
	loginGateTripped bool
	// relaySpent is how much of the relay allowance is used (relayAllow); zero is a
	// full allowance. Own goroutine only; in the padding after loginGateTripped.
	relaySpent uint8
	// v6RefillAt is v6Dials' refill clock (refillV6DialsLocked), in v6DialClock
	// minutes. Under infoMu; in the padding after relaySpent.
	v6RefillAt uint16
	// searchWinMin and searchWinCnt track per-session TCP OP_SEARCHREQUEST rate
	// (own goroutine only). Fits in the 4-byte alignment padding before releaseOnce.
	searchWinMin uint16
	searchWinCnt uint16

	// releaseOnce makes releaseSession run exactly once. It has two callers: run()'s
	// defer, and a same-IP re-login that takes this session over (handleLoginRequest)
	// and must finish releasing it before the new session connects to storage.
	releaseOnce sync.Once
	// storeMu orders this session's storage writes against its release. A same-IP
	// re-login releases the session from the new session's goroutine, possibly
	// while this one is still inside handleOfferFiles; an AddFiles landing after
	// Storage.Disconnect would publish sources for a session that is gone.
	// released is set under storeMu, before Disconnect, and checked by addFiles.
	storeMu  sync.Mutex
	released bool
	// handedOff is set when the session has moved to a successor process: releasing
	// it then closes this process's copy of the socket and nothing else, since the
	// LowID, the hash index and the storage row all live on over there.
	handedOff atomic.Bool
	// deadlineArmed tracks whether a non-zero read deadline was armed on c.conn so
	// armReadDeadline clears it after login when DisconnectTimeout == 0. Own goroutine
	// only; fits in alignment padding before closeReason.
	deadlineArmed bool
	// v6ProbeGen versions IPv6 probes (under infoMu) to prevent ABA races when an
	// address changes A -> B -> A while a dial-back is in flight.
	v6ProbeGen uint32

	closeReason string
}

// snapshotInfo returns a copy of the client's identity, safe to read from any
// goroutine. Hash is copied too: returning the slice header would let the caller
// alias a field the owning goroutine may still rewrite.
func (c *tcpClient) snapshotInfo() storage.ClientInfo {
	c.infoMu.RLock()
	defer c.infoMu.RUnlock()
	info := c.info
	if info.Hash != nil {
		info.Hash = append([]byte(nil), info.Hash...)
	}
	return info
}

func (c *tcpClient) isLogged() bool {
	c.infoMu.RLock()
	defer c.infoMu.RUnlock()
	return c.logged
}

// isV6Capable reports whether this session can parse the IPv6 wire forms (it
// connected over IPv6 or sent a CT_MOD_IP_V6 login tag). Unlike the same-goroutine
// direct reads of ipv6Capable in this connection's own handlers, the callback path
// reaches a target through the shared LowIDs table and reads it from another
// goroutine, so it goes through the infoMu lock the login writer now holds.
func (c *tcpClient) isV6Capable() bool {
	c.infoMu.RLock()
	defer c.infoMu.RUnlock()
	return c.ipv6Capable
}

func newTCPClient(server *ServerRuntime, conn net.Conn, enableCrypt bool) *tcpClient {
	var peerIP net.IP
	if addr := conn.RemoteAddr(); addr != nil {
		if tcpAddr, ok := addr.(*net.TCPAddr); ok {
			peerIP = NormalizeIP(tcpAddr.IP)
		}
	}
	// Take the address straight from net.Addr rather than re-parsing the host
	// string: on a dual-stack listener an IPv4 peer arrives as ::ffff:a.b.c.d,
	// which NormalizeIP collapses to plain IPv4, and a genuine v6 peer keeps its
	// 16 bytes. ipv4 is 0 for a v6-only peer (no HighID exists for it); connectedV6
	// records that the session itself is IPv6, one of the two v6-capability signals.
	ipv4, _ := IPv4ToUint32LE(peerIP)
	connectedV6 := false
	if _, ok := IPv6Bytes(peerIP); ok {
		connectedV6 = true
	}
	packet := NewPacket()
	var crypt *TCPCrypt
	if enableCrypt {
		crypt = NewTCPCrypt(packet, true)
	}
	enableTCPKeepAlive(conn, defaultTCPKeepAlivePeriod)
	return &tcpClient{
		connectedAt:  time.Now(),
		server:       server,
		conn:         conn,
		packet:       packet,
		crypt:        crypt,
		hasLowID:     true,
		writeTimeout: tcpWriteTimeout,
		peerIP:       peerIP,
		connectedV6:  connectedV6,
		info: storage.ClientInfo{
			IPv4:  ipv4,
			ID:    0,
			Port:  0,
			LowID: true,
		},
	}
}

const defaultTCPKeepAlivePeriod = 2 * time.Minute

// maxEd3kClaims is how many live logins per ed3k node ID the bridge index keeps;
// the oldest goes first.
const maxEd3kClaims = 8

// tcpWriteTimeout bounds one write to a client socket. A healthy client drains even
// a full 255-result search page in well under a second; one that has stopped reading
// for this long is not coming back. Each session carries its own copy, which a test
// can shorten without touching other sessions.
const tcpWriteTimeout = 30 * time.Second

const (
	// maxUDPGetSourcesHashes is how many files one UDP source request is answered
	// for. eMule packs at most 35 (DownloadQueue.cpp MAX_REQUESTS_PER_SERVER, and
	// fewer by its 510-byte payload limit); a 64 KB datagram holds ~4000, each
	// answered with up to 1.5 KB.
	maxUDPGetSourcesHashes = 35
	// maxUDPSearchResults caps a UDP search's answer. A one-letter query is ten
	// bytes and matched MaxSearchResults (1000) files, each its own datagram.
	maxUDPSearchResults = 100
)

// errHelloHashMismatch is a dial-back answered by a client other than the one probed.
var errHelloHashMismatch = errors.New("hello answer from another user hash")

const defaultServerStatusInterval = 5 * time.Minute

// Defaults of the "More" retention, matching config tcp.moreResults: two more pages,
// kept for five minutes.
const (
	defaultMoreResultsMax = 2 * storage.MaxSearchPage
	defaultMoreResultsTTL = 5 * time.Minute
)

func enableTCPKeepAlive(conn net.Conn, period time.Duration) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	if err := tcp.SetKeepAlive(true); err != nil {
		return
	}
	if period > 0 {
		_ = tcp.SetKeepAlivePeriod(period)
	}
}

// run is the session's read loop.
//
// An idle session costs what its goroutine holds while it waits, and Go's stacks make
// that more than it looks. A stack starts at 2 KiB and doubles when a call needs more,
// but the runtime halves it again only while less than a quarter of it, plus an
// 800-byte margin, is in use: a session parked in a read never gets that low on
// 4 KiB. So a single deep call on this goroutine (a handler, a syscall, even setting
// the read deadline under the frames of the accept path) left it holding 4 KiB for
// good.
//
// On a plain TCP socket the goroutine therefore does nothing but wait: waitReadable
// blocks until data has arrived, without a buffer, and the read, the handlers and
// arming the next deadline run on a short-lived goroutine (offStack) while this one
// waits for it. Their stack and the pooled read buffer go back when they return.
// The session's bytes are still handled one chunk at a time and in order. See
// docs/memory-footprint.local.md §2.5.
func (c *tcpClient) run() {
	c.setCloseReason("read-loop-ended")
	defer c.releaseSession()

	// The idle deadline below is pushed out by every read, so on its own a socket
	// that trickles a byte at a time never completes a login and is never reaped.
	// Until login, the deadline is also capped at accept + LoginTimeout.
	var loginDeadline time.Time
	if c.server.tcp().LoginTimeout > 0 {
		loginDeadline = time.Now().Add(c.server.tcp().LoginTimeout)
	}
	rc := readWaiterFor(c.conn)
	var preLogin, armed bool
	var err error
	for {
		// Checked before every read, so a session that was busy in a handler when a
		// handover began parks as soon as it is done. ParkSessions also keeps
		// interrupting the wait itself, below.
		if round := c.server.parking.Load(); round != nil {
			if !c.park(round) {
				return
			}
			armed = false
			continue
		}
		if rc == nil {
			// No way to wait without reading: block in Read, with a buffer in hand.
			preLogin = c.armReadDeadline(loginDeadline)
			err = c.readAndHandle()
		} else {
			if !armed {
				offStack(func() { preLogin = c.armReadDeadline(loginDeadline) })
			}
			armed = false
			if err = waitReadable(rc); err == nil {
				offStack(func() {
					if err = c.readAndHandle(); err == nil {
						preLogin = c.armReadDeadline(loginDeadline)
						armed = true
					}
				})
			}
		}
		if err != nil && !c.readFailed(err, preLogin) {
			return
		}
	}
}

func (c *tcpClient) handleBytes(data []byte) {
	if c.crypt != nil {
		state := c.crypt.State()
		switch state {
		case CsUnknown, CsNegotiating:
			// Inspect the protocol byte before assuming obfuscation. A plaintext
			// client may legitimately connect to the obfuscated port; feeding its
			// login straight into negotiate() would consume the payload as
			// [marker][96-byte DH A][pad], derive keys from it, and wedge the
			// session. The original checks the protocol byte first for this
			// reason (eNode/ed2k/packet.js:105-129).
			// Only the stream's first byte decides: a later piece of a split key
			// exchange may start with any value.
			if state == CsUnknown && len(data) > 0 && IsProtocol(data[0]) && c.crypt.Buffered() == 0 {
				logging.Debugf("tcp plaintext on obfuscated port remote=%s proto=0x%x", c.remoteHost(), data[0])
				c.crypt.SetState(CsNone)
				break
			}
			rest, err := c.crypt.ProcessData(NewBufferFromBytes(data))
			if err != nil {
				// The stream is unrecoverable once negotiation fails: state stays
				// CsNegotiating and every later chunk fails the same way, so the
				// peer would linger until disconnectTimeout (3600s by default).
				logging.Warnf("tcp crypt error remote=%s err=%v", c.remoteHost(), err)
				c.closeWithReason(fmt.Sprintf("crypt-handshake-failed: %v", err))
				return
			}
			if state == CsUnknown {
				if len(rest) > 0 {
					_ = c.writeRaw(rest)
				}
				return
			}
			if len(rest) == 0 {
				return
			}
			data = rest
		case CsEncrypting:
			data = c.crypt.Decrypt(data)
		}
	}
	c.processPacketData(data)
}

func (c *tcpClient) processPacketData(data []byte) {
	for len(data) > 0 && !c.closing() {
		if c.packet.Status == PsNew && len(c.headerBuf) > 0 {
			data = append(c.headerBuf, data...)
			c.headerBuf = nil
		}
		buf := NewBufferFromBytes(data)
		switch c.packet.Status {
		case PsNew:
			// Reject a bad protocol byte before waiting for the rest of the header:
			// the stream has lost its framing and nothing later can resync it.
			if !IsProtocol(data[0]) {
				logging.Warnf("tcp unknown protocol remote=%s proto=0x%x", c.remoteHost(), data[0])
				c.closeWithReason("unknown-protocol")
				return
			}
			if len(data) < PacketHeaderSize {
				c.headerBuf = append([]byte(nil), data...)
				return
			}
			if !c.preLoginHeaderAllowed(data) {
				return
			}
			if err := c.packet.Init(buf); err != nil {
				// With a full header in hand every Init error is fatal: an oversized
				// declaration would allocate the declared size, and a zero size leaves
				// no way to find the next packet boundary.
				if errors.Is(err, ErrPacketTooLarge) {
					logging.Warnf("tcp packet too large remote=%s err=%v", c.remoteHost(), err)
					c.closeWithReason("packet-too-large")
					return
				}
				logging.Warnf("tcp bad packet header remote=%s err=%v", c.remoteHost(), err)
				c.closeWithReason(fmt.Sprintf("bad-packet-header: %v", err))
				return
			}
		case PsWaitingData:
			c.packet.Append(buf.Get())
		default:
			return
		}

		if c.packet.Status != PsReady {
			return
		}

		var excess []byte
		if c.packet.HasExcess && len(c.packet.Excess) > 0 {
			excess = c.packet.Excess
			c.packet.HasExcess = false
			c.packet.Excess = nil
		}

		c.handlePacket(c.packet)
		c.packet.Status = PsNew
		c.packet.release()
		data = excess
	}
}

func (c *tcpClient) handlePacket(packet *Packet) {
	switch packet.Protocol {
	case PrED2K:
		c.logPacket("recv", packet.Protocol, packet.Code, packet.Data.Bytes())
		c.handleED2K(packet.Code, packet.Data)
	case PrZlib:
		c.logPacket("recv", packet.Protocol, packet.Code, packet.Data.Bytes())
		maxInflated := int64(MaxTCPPacketSize)
		if !c.isLogged() {
			maxInflated = maxPreLoginPacket
		}
		payload, err := InflateZlibPayloadMax(packet.Data.Bytes(), maxInflated)
		if err != nil {
			logging.Warnf("tcp zlib inflate failed remote=%s err=%v", c.remoteHost(), err)
			// A compression ratio that overshoots the ceiling is a zlib bomb, not
			// a corrupt stream: drop the peer instead of waiting for the next one.
			if errors.Is(err, ErrInflatedTooLarge) {
				c.closeWithReason("zlib-bomb")
			}
			return
		}
		c.logPacket("recv-decompressed", PrED2K, packet.Code, payload)
		c.handleED2K(packet.Code, NewBufferFromBytes(payload))
	default:
		c.logPacket("recv", packet.Protocol, packet.Code, packet.Data.Bytes())
		logging.Debugf("tcp unsupported protocol remote=%s proto=0x%x", c.remoteHost(), packet.Protocol)
	}
}

func (c *tcpClient) handleED2K(opcode uint8, data *Buffer) {
	data.Pos(0)
	// Deny by default: everything that is not the opcode creating a session or the one
	// ending it needs an identity, and there is none before handShake. Written as an
	// exemption list rather than a list of gated opcodes so that an opcode added to the
	// switch below is gated unless someone deliberately exempts it — including the ones
	// that fall through to the default branch, since a pre-login client has no business
	// sending those either. See requireLogin.
	switch opcode {
	case OpLoginRequest, OpDisconnect:
	default:
		if !c.requireLogin(opcode) {
			return
		}
	}
	c.server.stats.tcpOps[opcode].Add(1)
	switch opcode {
	case OpLoginRequest:
		c.handleLoginRequest(data)
	case OpOfferFiles:
		c.handleOfferFiles(data)
	case OpGetServerList:
		c.handleGetServerList()
	case OpGetSources:
		c.handleGetSources(data, false)
	case OpGetSourcesObfu:
		c.handleGetSources(data, true)
	case OpGetSourcesIPv6:
		// SRVCAP_IPV6 is advertised whenever the server is dual-stack, so the request
		// is answered even with ipv6.publishSources off — in the IPv6 form, carrying
		// no addresses — rather than leaving the client waiting on silence.
		if c.server.tcp().IPv6 {
			c.handleGetSourcesIPv6(data)
		} else {
			logging.Debugf("tcp unhandled opcode remote=%s opcode=0x%x (ipv6 off)", c.remoteHost(), opcode)
		}
	case OpSearchRequest:
		c.handleSearchRequest(data)
	case OpQueryMoreResult:
		c.handleQueryMoreResult()
	case OpCallbackRequest:
		c.handleCallbackRequest(data)
	case OpRecheckFirewall:
		c.handleRecheckFirewall(data)
	case OpIPv6Update:
		c.handleIPv6Update(data)
	case OpIPv6CallbackRequest:
		c.handleIPv6CallbackRequest(data)
	case OpIPv6CallbackOptIn:
		c.handleIPv6CallbackOptIn(data)
	case OpHolePunchRequest:
		c.handleHolePunchRequest(data)
	case OpDisconnect:
		// eMule sends this before closing. Acting on it releases the session, its LowID
		// and its storage row immediately instead of after the read loop notices the FIN —
		// and, more usefully, instead of after disconnectTimeout for a client whose socket
		// dies without one. Empty payload.
		c.closeWithReason("client-disconnect")
	default:
		logging.Debugf("tcp unhandled opcode remote=%s opcode=0x%x", c.remoteHost(), opcode)
	}
}

func (c *tcpClient) handleLoginRequest(data *Buffer) {
	req, err := ParseLoginRequest(data)
	if err != nil {
		logging.Warnf("login request parse failed remote=%s err=%v", c.remoteHost(), err)
		return
	}
	if logging.DebugEnabled() {
		c.debugPayloadf("tcp payload parsed remote=%s opcode=OP_LOGINREQUEST hash=%x id=%d port=%d tags=%s",
			c.remoteHost(), req.Hash, req.ID, req.Port, formatNamedTags(req.Tags, 32))
	}

	// One login per connection. OP_LOGINREQUEST is dispatched at any point in the
	// session, and a repeat used to overwrite c.info.ID while the previously
	// allocated LowID stayed in the table pointing at this client — the cleanup
	// path frees only the last one, so a socket looping logins drained the pool.
	if c.isLogged() {
		logging.Warnf("duplicate login on an established session remote=%s", c.remoteHost())
		c.closeWithReason("already-logged-in")
		return
	}

	// A publisher banned for offering ban-list files is refused before anything is
	// allocated for the session. Told why, or the client just sees a server that
	// drops it and retries forever.
	if c.server.Content != nil && c.server.Content.Banned(req.Hash, c.peerIP) {
		c.server.blocks.bannedLogins.Add(1)
		logging.Warnf("login rejected remote=%s hash=%x: banned by the content filter", c.remoteHost(), req.Hash)
		c.sendServerMessage(msgBanned)
		c.closeWithReason("content-ban")
		return
	}

	// A database that stopped answering refuses the login here, before the dial-back
	// and the storage round-trips it would only wait on. The guard in front of the
	// database decides (docs/storage-guard.md); the client is told and retries later,
	// rather than holding a session, its goroutine and its buffers for as long as
	// the database is gone.
	if !storage.StoreAvailable(c.server.Storage) {
		c.server.blocks.storageLogins.Add(1)
		logging.Debugf("login rejected remote=%s: storage unavailable", c.remoteHost())
		c.sendServerMessage(msgStorageUnavailable)
		c.closeWithReason("storage-unavailable")
		return
	}

	// Reject the new connection when this user hash is already online, rather
	// than evicting the existing session. The hash is public — it is broadcast in
	// OP_HELLO and handed out in OP_FOUNDSOURCES_OBFU — so eviction let any peer
	// disconnect any user at will. The original rejects too
	// (eNode/ed2k/tcpoperations.js:233-243), and checks before the firewall probe
	// so a duplicate does not cost a dial-back.
	//
	// One exception: a re-login from the same IP as the live session replaces it.
	// eMule's smart-LowID retry abandons its connection without closing it
	// (srchybrid/ServerSocket.cpp:326-338) and reconnects before its own 25 s
	// CONSERVTIMEOUT reaps the socket, so a plain reject locks it out — the client
	// reads the close as "server full" and loops. Taking over needs the victim's
	// source IP, which a remote attacker does not have; only hosts sharing that IP,
	// such as CGNAT neighbours, could still use it. Lugdunum eserver 17.14 does not
	// do this — it refuses every further LowID login from the IP instead — see
	// docs/port-divergences.local.md, H1a.
	//
	// A second exception: a dual-stack client moving its session from IPv4 to IPv6
	// connects from the IPv6 its live IPv4 session advertised (CT_MOD_IP_V6), with
	// the same listen port. That address is the victim's own claim, so it proves the
	// same host as well as a same-IP match does. The old session stays up until this
	// login is accepted, so the client never goes offline — see handShake.
	//
	// A third: the login sends back the TagNatToken the live session was issued
	// over its own TCP. Any address and family, so also IPv6 → IPv4 (HighID recheck)
	// and IPv4 → IPv6 behind NAT66 — see takeoverFrom.
	//
	// Anything else first probes the live session (probeStaleSession): a client that
	// crashed and came back on another address family — its last session was IPv6,
	// the restart logs in over IPv4 — matches neither exception, and its dead session
	// would otherwise hold the hash until the idle timeout. Only a session whose
	// socket is dead goes, so the probe gives a remote attacker nothing.
	//
	// A storage row with no session in this process behind it is stale: one server
	// owns its database (Init resets every online flag at boot), so nobody serves
	// it. A Disconnect that failed, or a session a handover did not carry over,
	// leaves one. It is released and the login goes on; refused, it locked its user
	// out until the next cold restart (emule-qt#137). A hash in the middle of its
	// own handshake counts as held, so a parallel login cannot free a row Connect
	// has just written.
	if len(req.Hash) == 16 && c.server.isHashConnected(req.Hash) {
		c.replaceSameIPSession(req.Hash)
		if old, how := c.takeoverFrom(req.Hash, req.Port, loginSessionToken(req.Tags)); old != nil {
			logging.Infof("login takes over live session after acceptance remote=%s hash=%x by=%s oldRemote=%s",
				c.remoteHost(), req.Hash, how, old.remoteHost())
		} else {
			c.probeStaleSession(req.Hash)
			switch {
			case !c.server.isHashConnected(req.Hash):
				// The probe freed it.
			case !c.server.hashHeldLocally(req.Hash):
				logging.Warnf("login releases orphaned storage row remote=%s hash=%x: no session holds it", c.remoteHost(), req.Hash)
				c.server.Storage.Disconnect(storage.ClientInfo{Hash: req.Hash})
			default:
				logging.Warnf("login rejected remote=%s hash=%x: already connected", c.remoteHost(), req.Hash)
				c.sendServerMessage("Already connected from another session.")
				c.closeWithReason("duplicate-login")
				return
			}
		}
	}

	// Resolve the client's public IPv6 and its capability, but only when IPv6 is
	// enabled — otherwise the session behaves exactly as before, with no v6 parsed,
	// stored, or advertised. The address is the CT_MOD_IP_V6 tag when present (the
	// client's preferred public v6), else the connecting address if the session
	// itself is IPv6. ipv6Capable — used later to gate sentinel sources — is true
	// if either signal is present.
	var v6Bytes []byte
	var v6Capable bool
	if c.server.ipv6Enabled() {
		var sentV6Tag bool
		v6Bytes, sentV6Tag = loginIPv6(req.Tags)
		if v6Bytes == nil && c.connectedV6 {
			if pb, ok := IPv6Bytes(c.peerIP); ok && IsPublicIPv6(c.peerIP) {
				v6Bytes = append([]byte(nil), pb[:]...)
			}
		}
		// A login taking over a session by its token keeps that session's IPv6: an
		// IPv6 session moving to IPv4 (a HighID recheck) often has no address it
		// could advertise itself, NAT66 for one.
		if v6Bytes == nil {
			if old, how := c.takeoverFrom(req.Hash, req.Port, loginSessionToken(req.Tags)); old != nil && how == takeoverByToken {
				if prev := old.snapshotInfo().IPv6; len(prev) == 16 {
					v6Bytes = append([]byte(nil), prev...)
					sentV6Tag = true
					logging.Infof("login keeps ipv6 of the session it takes over remote=%s ipv6=%s",
						c.remoteHost(), net.IP(v6Bytes).String())
				}
			}
		}
		v6Capable = c.connectedV6 || sentV6Tag
	}

	c.infoMu.Lock()
	c.info.Hash = req.Hash
	c.info.ID = req.ID
	c.info.Port = req.Port
	// Record the client's obfuscation capabilities so OP_FOUNDSOURCES_OBFU can
	// re-publish them per source. Absent tag → 0, i.e. no crypt advertised.
	c.info.CryptOptions = cryptOptionsFromLoginFlags(loginFlags(req.Tags))
	c.metaCapable = loginFlags(req.Tags)&SrvCapMetaSearch != 0
	c.noZlib = loginFlags(req.Tags)&FlagZlib == 0
	c.nattCapable = c.server.natCallbackEnabled() && loginFlags(req.Tags)&SrvCapNatTraversal != 0
	c.natWakeCapable = c.server.natWakeEnabled() && loginFlags(req.Tags)&SrvCapNatWake != 0
	c.holePunchExt = (c.server.foreignCallbackEnabled() || c.server.holePunchExtEnabled()) && loginFlags(req.Tags)&SrvCapHolePunchExt != 0
	c.nick = loginNick(req.Tags)
	if sw := loginSoftware(req.Tags); sw != "" {
		c.software = unique.Make(sw).Value()
	} else {
		c.software = ""
	}
	c.ed3kID = loginEd3k(req.Tags)
	c.server.sessionTokens.setClaimed(c, loginSessionToken(req.Tags))
	if LoginRequestsOfferFilesV1(req.Tags) {
		if p := c.offerV1PolicyForLogin(); p != nil {
			c.offerV1 = &offerV1Session{offerV1Policy: *p}
		}
	}
	c.info.IPv6 = v6Bytes
	// ipv6Capable is read cross-goroutine by the callback path (isV6Capable), so it
	// is written under infoMu here rather than as a bare field assignment.
	c.ipv6Capable = v6Capable
	ipv4, port := c.info.IPv4, c.info.Port
	c.infoMu.Unlock()

	// Kick off the IPv6 reachability probe concurrently with the IPv4 firewall
	// probe below. The two are independent blocking dial-backs on the login path,
	// so running them serially doubled worst-case login latency for a dual-stack
	// client — the common eMuleAI case: connects over IPv4, advertises
	// CT_MOD_IP_V6. The probe reads only already-settled info (IPv6, Port), so it
	// races nothing. Only started when an actual dial is needed; with probing
	// turned off the address is trusted as reachable.
	needV6Probe := c.v6ProbeRequired(len(v6Bytes))
	var v6ProbeResult chan v6Verdict
	if needV6Probe {
		v6ProbeResult = make(chan v6Verdict, 1)
		go func() {
			reachable, dialed := c.server.isIPv6Reachable(c)
			v6ProbeResult <- v6Verdict{reachable: reachable, dialed: dialed}
		}()
	}

	// A client whose observed IPv4 cannot be expressed as an ed2k HighID is forced
	// to LowID, and the pointless dial-back is skipped with it (|| short-circuits).
	// The ClientID field *is* the packed IPv4 with the first octet in the low byte,
	// so both 0.0.0.0 — a v6-only session, where isFirewalled would dial
	// 0.0.0.0:port — and any address ending in .0 land at or below 0x00ffffff,
	// which every client reads as a LowID. eMule states the rule from the client
	// side: "we now know the servers just give *.*.*.0 users a lowID"
	// (srchybrid/otherfunctions.h:448).
	//
	// Calling such a client a HighID would leave the server publishing it as
	// directly reachable while the client and every peer handed it as a source
	// treat it as a LowID — and since it was never registered in the LowID pool,
	// the callback they then send cannot be routed, so the source is reachable by
	// nobody.
	usableIPv4 := HasHighID(ipv4)
	firewalled := !usableIPv4 || c.server.isFirewalled(c)
	logging.Debugf("login decision remote=%s requestedID=%d usableIPv4=%t firewalled=%t hasIPv6=%t ipv6Capable=%t",
		c.remoteHost(), req.ID, usableIPv4, firewalled, len(v6Bytes) == 16, c.ipv6Capable)
	if firewalled {
		c.infoMu.Lock()
		c.hasLowID = true
		c.info.LowID = true
		c.infoMu.Unlock()
		c.sendServerMessage(statusBarWarning(c.server.tcp().MessageLowID))

		// AddByAddress publishes this *tcpClient into a table other goroutines
		// read. The address+port seed only affects LowID distribution; keying on
		// the full connecting address rather than the 32-bit IPv4 keeps v6-only
		// clients (all of whom have ipv4 == 0) from colliding on one seed. The ID
		// that comes back is written under infoMu below, so a concurrent reader
		// sees either the old or the new value, never a torn one.
		id, ok := c.server.LowIDs.AddByAddress(c.peerIP, ipv4, port, c, c.lowIDParity())
		if !ok {
			c.closeWithReason("lowid-pool-exhausted")
			return
		}
		c.infoMu.Lock()
		c.info.ID = id
		c.infoMu.Unlock()
	} else {
		c.infoMu.Lock()
		c.hasLowID = false
		c.info.LowID = false
		c.info.ID = c.info.IPv4
		c.infoMu.Unlock()
	}

	// Record the IPv6 reachability verdict, joining the concurrent probe if one was
	// started. With probing turned off the address is trusted as reachable
	// (reachable stays true). The verdict is independent of the IPv4 firewall
	// decision above.
	if c.server.publishV6Sources() && len(v6Bytes) == 16 {
		reachable := true
		if needV6Probe {
			verdict := <-v6ProbeResult
			reachable = verdict.reachable
			// A dial-back shed over tcp.maxDialBacks leaves the address held
			// (not probed), for redialHeldIPv6 to try on a later status visit.
			if !verdict.dialed {
				needV6Probe = false
			}
		}
		c.infoMu.Lock()
		c.info.IPv6Reachable = reachable
		if needV6Probe {
			c.v6Dials, c.v6Probed = 1, true
			c.v6RefillAt = c.v6DialClock()
		}
		c.infoMu.Unlock()
		logging.Debugf("ipv6 reachability remote=%s ipv6=%s reachable=%t connectedV6=%t",
			c.remoteHost(), net.IP(v6Bytes).String(), reachable, c.connectedV6)
	}

	info := c.snapshotInfo()
	logging.Infof("login accepted remote=%s assignedID=%d lowID=%t port=%d ipv6Reachable=%t",
		c.remoteHost(), info.ID, info.LowID, info.Port, info.IPv6Reachable)
	c.handShake()
	c.server.natCallback.announceUDPPort(c, loginUDPPort(req.Tags))
}

func (c *tcpClient) handShake() {
	hash := c.snapshotInfo().Hash
	// Serialize concurrent logins sharing the exact same user hash across takeover,
	// Storage.Connect, and registerSession to eliminate duplicate-login TOCTOU.
	defer c.server.loginGate.lock(hash)()
	if !c.completeTakeover() {
		return
	}
	// From Connect writing the row until registerSession indexes it, the hash is
	// held here all the same; see hashHeldLocally. Wait for any in-flight async
	// Disconnect of the exact same hash so it cannot mark this new login offline.
	c.server.waitPendingDisconnect(hash)
	defer c.server.beginHandshake(hash)()
	storeID, err := c.server.Storage.Connect(c.snapshotInfo())
	if err != nil {
		// Busy (no slot within storage.guard.slotWaitMs) or unavailable (the circuit
		// opened meanwhile): the client is told to come back, as at the login gate,
		// and nothing more is asked of the database for this login.
		// Debug only for these: a burst refuses thousands of logins at once.
		switch {
		case errors.Is(err, storage.ErrStorageBusy):
			c.server.blocks.storageBusyLogins.Add(1)
			c.sendServerMessage(msgStorageBusy)
			logging.Debugf("storage connect refused remote=%s: database busy", c.remoteHost())
		case errors.Is(err, storage.ErrStorageUnavailable):
			c.server.blocks.storageLogins.Add(1)
			c.sendServerMessage(msgStorageUnavailable)
			logging.Debugf("storage connect refused remote=%s: database unavailable", c.remoteHost())
		default:
			logging.Warnf("storage connect failed remote=%s err=%v", c.remoteHost(), err)
		}
		c.closeWithReason(fmt.Sprintf("storage-connect-failed: %v", err))
		return
	}
	c.infoMu.Lock()
	c.logged = true
	c.info.StoreID = storeID
	c.infoMu.Unlock()
	info := c.snapshotInfo()
	logging.Infof("login handshake complete remote=%s storeID=%d id=%d lowID=%t", c.remoteHost(), info.StoreID, info.ID, info.LowID)

	// Indexed by user hash so a PR_NAT keepalive from this client can keep its session
	// alive. Removed in run()'s defer.
	// Before the OP_SERVERIDENT below, which carries it.
	c.issueSessionToken()
	c.server.registerSession(info.Hash, c)
	c.server.stats.loggedIn(info.LowID, c.connectedV6, c.encrypted())

	c.sendServerMessage(c.server.tcp().MessageLogin)
	c.sendServerMessage("server version " + LoginVersionStr)
	c.sendServerStatus()
	c.sendIDChange(info.ID)
	// The one OP_SERVERIDENT that may carry the OFFERFILES v1 advertisement.
	c.sendServerIdent(c.offerV1.advertised())
}

// touchDeadline pushes the read deadline out by DisconnectTimeout, treating out-of-band
// activity (a PR_NAT keepalive) as if a byte had arrived on the socket.
//
// Called from the NAT UDP worker pool, not this connection's own goroutine. It takes no
// lock: net.Conn deadline methods are safe for concurrent use, and taking writeMu here
// let a peer that stopped reading park a UDP worker behind its blocked write for every
// keepalive, until the pool ran dry. A race with the read loop's own SetReadDeadline
// only moves the deadline by the time between the two calls.
func (c *tcpClient) touchDeadline() {
	// A parked session's deadline belongs to ParkSessions; pushing it out would
	// leave the read loop blocked instead of parked.
	if c.server.tcp().DisconnectTimeout <= 0 || c.server.parking.Load() != nil {
		return
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(c.server.tcp().DisconnectTimeout))
}

func (c *tcpClient) setCloseReason(reason string) {
	if reason == "" {
		return
	}
	c.closeMu.Lock()
	if c.closeReason == "" || c.closeReason == "read-loop-ended" {
		c.closeReason = reason
	}
	c.closeMu.Unlock()
}

func (c *tcpClient) getCloseReason() string {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	if c.closeReason == "" {
		return "unknown"
	}
	return c.closeReason
}

// closing reports whether the session has been told to close, by closeWithReason
// or a read/write failure (not the default "read-loop-ended" placeholder set on entry
// to run()).
func (c *tcpClient) closing() bool {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	return c.closeReason != "" && c.closeReason != "read-loop-ended"
}

func (c *tcpClient) closeWithReason(reason string) {
	c.setCloseReason(reason)
	_ = c.conn.Close()
}

// msgNotLoggedIn is sent before the drop, so the user learns why the session ended
// rather than seeing an unexplained close — the same reasoning as msgHardFileLimit.
//
// eserver has no counterpart string, but not because it refuses silently: its refusal
// vocabulary is large (eserver-17.14-strings.txt:20779-20810) and includes two
// protocol-violation lines whose register this copies (":20791-20792"). It has no
// "not logged in" line because a conforming client cannot produce the situation.
//
// "ERROR" is load-bearing, for the same reason as the file-limit messages: both client
// trees divert a message beginning with it to the error log rather than the server-info
// pane. ASCII only, deliberately — this session has had no OP_IDCHANGE, so the client
// has not been told SRV_TCPFLG_UNICODE and reads the text as ANSI.
const msgNotLoggedIn = "ERROR : You must log in before sending requests to this server."

// requireLogin reports whether a session may be served an opcode that needs an identity.
// When it may not, it explains, drops the session and returns false — the same shape as
// udpOpcodeEnabled, which likewise logs its own refusal.
//
// Everything but OP_LOGINREQUEST and OP_DISCONNECT goes through here, because before
// handShake runs there is no identity to serve anything against: handShake is the only
// place c.logged and c.info.StoreID are ever set, so snapshotInfo returns
// {ID: 0, Port: 0, Hash: nil, StoreID: 0}.
//
// OP_OFFERFILES is what made this urgent. Publishing under that identity is not merely
// useless, it is unreclaimable: sources dedupe on (ID, Port), so every pre-login offer
// from every socket collapses into one {0, 0} row per hash; run()'s teardown calls
// Storage.Disconnect only for a session that was logged in; and MemoryEngine.CleanupStale
// cannot expire a source at all, because Source carries no timestamp
// (storage/storage.go:193-216). Those rows are then served to real clients, which can do
// nothing with an address of 0:0, and they occupy slots in the 255-entry wire cap.
// MongoDB is the same story keyed on a nil client_hash, and also writes source_id: 0,
// source_port: 0 into the files document (storage/engine_mongodb.go:310-319). MySQL is
// the mild case: the source INSERT fails on the sources_ibfk_2 foreign key and returns
// before the counter refresh, leaving one error line per offered record and an orphan
// files row that CleanupStale reaps.
//
// A fourth consequence has since been closed at the storage layer rather than here: the
// memory engine used to key a file on its hash alone and overwrite the whole record, so
// any offer — anonymous or not — could rewrite the Size of a hash already in the index
// and blackhole every later source lookup for it. Files are keyed on (hash, size) now;
// see storage.fileMapKey.
//
// No conforming client is refused. Both reference trees send their first request only
// once login has completed: srchybrid/ServerConnect.cpp:227-228 calls SendListToServer
// from the CS_CONNECTED branch, and eMuleQt/src/core/files/SharedFileList.cpp:652-653
// returns early unless ServerConnect::isConnected(), whose flag is set at the single site
// ServerConnect.cpp:425, in the ServerConnState::Connected branch. Both send
// OP_GETSERVERLIST from that same post-login branch. A client that pipelines its login
// and its first request into one segment is fine too: dispatch is sequential on this
// connection's goroutine, and processPacketData recurses into packet.Excess only after
// handlePacket has returned, so the login is complete before the next opcode is read.
//
// The session is dropped rather than the packet ignored because nothing a pre-login
// socket can legitimately do needs any of these opcodes, and ignoring would leave it free
// to keep sending full frames — each one parsed in full, and zlib-inflated first if it
// arrived as PR_ZLIB — for the whole of DisconnectTimeout.
func (c *tcpClient) requireLogin(opcode uint8) bool {
	if c.isLogged() {
		return true
	}
	// closeWithReason only closes the socket; every packet already buffered behind the
	// offending one still reaches this function. Without the latch a segment packed with
	// 10-byte empty offers would produce a warning, an OP_SERVERMESSAGE and a redundant
	// Close for each. Same latch, same reason, as hardLimitHit.
	if c.loginGateTripped {
		return false
	}
	c.loginGateTripped = true
	logging.Warnf("tcp request before login remote=%s opcode=0x%x: closing", c.remoteHost(), opcode)
	c.sendServerMessage(msgNotLoggedIn)
	c.closeWithReason("not-logged-in")
	return false
}

// maxPreLoginPacket is the largest payload accepted before login. A login request is
// a few hundred bytes.
const maxPreLoginPacket = 64 << 10

// preLoginHeaderAllowed judges a packet from its header alone before login, before
// anything is buffered for it: only a login or disconnect of plausible size may
// follow. requireLogin applies the same opcode rule after the fact; this spares
// buffering (up to MaxTCPPacketSize) and inflating what it would refuse anyway.
func (c *tcpClient) preLoginHeaderAllowed(header []byte) bool {
	if c.isLogged() {
		return true
	}
	if size := binary.LittleEndian.Uint32(header[1:5]); size > maxPreLoginPacket+1 {
		logging.Warnf("tcp oversized packet before login remote=%s size=%d: closing", c.remoteHost(), size)
		c.closeWithReason("prelogin-packet-too-large")
		return false
	}
	if header[0] == PrEMule {
		logging.Warnf("tcp PrEMule packet before login remote=%s: closing", c.remoteHost())
		c.closeWithReason("prelogin-emule-protocol")
		return false
	}
	if code := header[5]; code != OpLoginRequest && code != OpDisconnect {
		return c.requireLogin(code)
	}
	return true
}

// msgSoftFileLimit is eserver's own wording, verbatim from
// lugdunum-eserver/docs/eserver-17.14-strings.txt:20786. The "WARNING" prefix is
// load-bearing rather than decorative: both client trees divert a server message
// starting with it to the warning log instead of the server-info pane
// (srchybrid/ServerSocket.cpp:195-201, eMuleQt/src/core/server/ServerConnect.cpp:1208-1210).
//
// msgHardFileLimit has no eserver counterpart — there is a MsgSOFTLIMIT keyword in the
// 17.14 strings but no MsgHARDLIMIT, because eserver drops silently and only bumps its
// `hardlimit` reject counter. Sending one is a deliberate divergence: the client cannot
// otherwise distinguish this from any other mid-session close, so the user has no way to
// learn why. "ERROR" for the same routing reason as above.
const (
	msgSoftFileLimit = "WARNING : This server accepts %d shares per client. Some of your shares are ignored."
	msgHardFileLimit = "ERROR : This server accepts at most %d shares per client. Closing the connection."
)

// statusBarWarning prefixes every line of message with "WARNING : " so both client trees
// show it in the status bar + log instead of the server-info pane (same routing as
// msgSoftFileLimit). Config text stays plain; a line already opening with WARNING or
// ERROR (case-sensitive, as the clients match) is left alone.
func statusBarWarning(message string) string {
	if message == "" {
		return ""
	}
	lines := strings.Split(message, "\n")
	for i, line := range lines {
		if line == "" || strings.HasPrefix(line, "WARNING") || strings.HasPrefix(line, "ERROR") {
			continue
		}
		lines[i] = "WARNING : " + line
	}
	return strings.Join(lines, "\n")
}

// handleOfferFiles registers the files a client publishes, enforcing files.hardLimit
// and files.softLimit (0 = unlimited).
//
// The hard limit is on one packet: an OP_OFFERFILES declaring that many records or
// more is refused whole and the session closed, which is what Lugdunum's "disconnects
// him (before receiving the whole list)" describes. Both client trees send at most
// 200 records per packet (srchybrid/SharedFileList.cpp:832-834,
// eMuleQt/src/core/files/SharedFileList.cpp:54,880), so only a broken or abusive
// client reaches it. It used to be the session's running total, which dropped an honest
// client sharing more than the limit every time it had republished that many,
// only for it to reconnect and start again.
//
// The soft limit is on the distinct files the session sources at once, which storage
// knows (Engine.OfferedCount). A file the session already sources is always accepted
// and costs nothing, so a re-offer keeps its name and complete flag current; a new
// file past the limit is skipped and the client warned once.
//
// The declared count is read before anything else, so a refused packet is neither
// parsed nor stored. A zlib packet has been inflated by then; MaxTCPPacketSize and the
// inflate cap bound that.
func (c *tcpClient) handleOfferFiles(data *Buffer) {
	// closeWithReason only closes the socket; it does not stop dispatch of bytes that
	// already arrived. processPacketData recurses into packet.Excess after handlePacket
	// returns, so a client that pipelines two offers in one segment reaches this again
	// after the drop — without this latch it would be sent a second message on a closed
	// socket and logged twice.
	if c.hardLimitHit || c.banlistDropped {
		return
	}
	softLimit, hardLimit := c.server.tcp().SoftFileLimit, c.server.tcp().HardFileLimit
	if c.offerV1 != nil {
		// A v1 session is held to what it was advertised, not to a reloaded config.
		softLimit, hardLimit = int(c.offerV1.Soft), int(c.offerV1.Hard)
	}
	declared, declaredOK := declaredFileCount(data)
	if declaredOK && hardLimit > 0 && declared >= uint32(hardLimit) {
		id := c.snapshotInfo().ID
		c.hardLimitHit = true
		c.server.blocks.hardLimit.Add(1)
		logging.Warnf("offer files hard limit remote=%s id=%d declared=%d hardLimit=%d: closing",
			c.remoteHost(), id, declared, hardLimit)
		c.sendServerMessage(fmt.Sprintf(msgHardFileLimit, hardLimit))
		c.closeWithReason("file-hard-limit")
		return
	}
	if c.offerV1 != nil && declaredOK {
		// Over the advertised batch size but under the hard limit: not indexed, and
		// the session stays up — the client broke the contract, not the server's
		// capacity. Not charged against the pace either, as nothing was indexed.
		if declared > c.offerV1.BatchMax {
			c.server.blocks.offerOverBatch.Add(1)
			logging.Warnf("offer files v1 over batch remote=%s id=%d declared=%d batchMax=%d: not indexed",
				c.remoteHost(), c.snapshotInfo().ID, declared, c.offerV1.BatchMax)
			return
		}
		if !c.waitOfferDue(declared) {
			return
		}
	}
	// data.Bytes() is the whole payload regardless of the read pointer (buffer.go:90-92),
	// and GetOfferedFiles below only advances that pointer: every write to b.data lives
	// in a Put* method, none of which it can reach, and each value it returns is copied
	// out — the hash through an explicit append, strings through GetString. So the
	// payload is still intact on the error path below. This used to snapshot the frame
	// into a copy first, duplicating the whole of every offer packet to serve one length
	// and a 96-byte hex preview.
	payloadLen := len(data.Bytes())
	records, err := data.GetOfferedFiles()
	if err != nil {
		previewHex := hex.EncodeToString(data.Bytes()[:min(payloadLen, 96)])
		logging.Warnf("offer files parse failed remote=%s payloadLen=%d previewHex=%s err=%v",
			c.remoteHost(), payloadLen, previewHex, err)
		return
	}
	const maxOfferFilesLog = 50
	logging.Debugf("offer files remote=%s count=%d payloadLen=%d",
		c.remoteHost(), len(records), payloadLen)
	if len(records) > maxOfferFilesLog {
		logging.Debugf("offer files remote=%s truncated=%d", c.remoteHost(), len(records)-maxOfferFilesLog)
	}
	// One snapshot for the whole batch: the identity cannot change mid-batch,
	// and taking it per file would lock once per offered file.
	info := c.snapshotInfo()
	var zeroSize, metaHashes, contentRefused int
	// The whole packet is written in one AddFiles call. Storing record by record cost
	// a fixed set of round-trips per file, so a database outside the host turned one
	// 200-file offer into most of a minute of blocked read loop and held pool
	// connections every other session was waiting on.
	batch := make([]storage.File, 0, len(records))
	for i, record := range records {
		if record.Size == 0 {
			// No size tag at all, or one that did not decode as an integer
			// (FileRecord.SetTag). Such a record is unusable and permanent: a client
			// only ever asks for sources by (hash, size), and eMule discards a
			// zero-size search result outright (srchybrid/SearchList.cpp:355), so it
			// would sit in the index for good — searchable, never servable. eserver
			// has policed published sizes since 17.3 (kiten-20071012.txt:189-190).
			//
			// Dropped before the soft limit, so it is not charged against it: a
			// client is not penalised for a record the server refuses.
			zeroSize++
			continue
		}
		if metahash.RejectOfferedFile(record.Hash) {
			// A torrent/Usenet/web pseudo-hash (docs/meta-search.md). A stock client cannot
			// offer one — a pseudo-hash download never obtains a hashset, so it never
			// enters the shared-file map — but a modified client can, and the row it
			// advertises would then acquire "sources" that serve nothing. Dropped before
			// the soft limit, like a zero size.
			metaHashes++
			continue
		}
		if refused, banlist, keyword := c.server.checkOffer(record.Hash, recordName(record)); refused {
			// On a hash list or holding a filtered keyword. Dropped before the
			// soft limit like the two cases above, so a refused file is not charged
			// against it.
			contentRefused++
			reason, distinct := "", 0
			switch {
			case banlist && c.noteBanlistHit(record.Hash):
				reason, distinct = "ban list", len(c.banlistHits)
			case keyword && c.noteKeywordHit(record.Hash):
				reason, distinct = "keyword", len(c.keywordHits)
			}
			if reason != "" {
				// Nothing of this packet is stored: the session is going away and
				// its sources with it.
				c.banlistDropped = true
				c.server.Content.Ban(info.Hash, c.peerIP, fmt.Sprintf("offered %d %s files", distinct, reason))
				logging.Warnf("offer files %s remote=%s id=%d hash=%x distinct=%d: closing and banning",
					reason, c.remoteHost(), info.ID, info.Hash, distinct)
				c.sendServerMessage(msgBanlisted)
				c.closeWithReason("banlist")
				return
			}
			continue
		}
		file := fileFromRecord(record, info)
		batch = append(batch, file)
		if i < maxOfferFilesLog {
			logging.Debugf("offer file remote=%s idx=%d hash=%x name=%q size=%d type=%q sourceID=%d sourcePort=%d",
				c.remoteHost(), i, record.Hash, file.Name, file.Size, file.Type, info.ID, info.Port)
		}
	}
	// Before the soft limit: what a publisher offers says what its share is, whether
	// or not the server indexes all of it.
	if c.server.Spam != nil && len(batch) > 0 {
		c.spamSession = c.server.Spam.ObserveOffer(c.spamSession, info.Hash, c.peerIP, batch)
	}
	batch, skipped := c.withinSoftLimit(batch, info, softLimit)
	c.server.stats.filesOffered.Add(uint64(len(records)))
	c.server.stats.filesIndexed.Add(uint64(len(batch)))
	if skipped > 0 && !c.softLimitWarned {
		c.softLimitWarned = true
		logging.Warnf("offer files soft limit remote=%s id=%d softLimit=%d skipped=%d of=%d: ignoring excess",
			c.remoteHost(), info.ID, softLimit, skipped, len(records))
		c.sendServerMessage(fmt.Sprintf(msgSoftFileLimit, softLimit))
	}
	if len(batch) > 0 {
		c.addFiles(batch, info)
	}
	// One line for the packet, never one per record: a packet may hold as many
	// records as the hard limit lets through.
	if contentRefused > 0 {
		logging.Infof("offer files content filter remote=%s id=%d refused=%d of=%d",
			c.remoteHost(), info.ID, contentRefused, len(records))
	}
	if zeroSize > 0 {
		logging.Infof("offer files zero size remote=%s id=%d dropped=%d of=%d",
			c.remoteHost(), info.ID, zeroSize, len(records))
	}
	if metaHashes > 0 {
		logging.Warnf("offer files meta hash remote=%s id=%d dropped=%d of=%d",
			c.remoteHost(), info.ID, metaHashes, len(records))
	}
}

func (c *tcpClient) handleGetServerList() {
	c.debugPayloadf("tcp payload parsed remote=%s opcode=OP_GETSERVERLIST payload=empty", c.remoteHost())
	c.sendServerList()
	// Never the v1 advertisement: it goes out once per connection, after login.
	c.sendServerIdent(nil)
}

func (c *tcpClient) handleGetSources(data *Buffer, obfuscated bool) {
	hash, fileSize, ok := c.parseGetSources(data, opNameGetSources(obfuscated))
	if !ok {
		return
	}
	c.server.observeSourceAsk(c.peerIP, hash)
	var sources []storage.Source
	if !c.server.withheldHash(hash) {
		sources = c.lookupGetSources(hash, fileSize)
	}
	c.server.stats.tcpSources.answered(len(sources))
	c.debugPayloadf("tcp payload parsed remote=%s opcode=%s sourcesFound=%d", c.remoteHost(), opNameGetSources(obfuscated), len(sources))
	// A v6-capable session (connected over IPv6, or having sent CT_MOD_IP_V6) can
	// parse the sentinel, so IPv6-only sources are published to it inline. Every
	// other session gets the byte-identical classic layout. Sent even when empty,
	// matching the original's unconditional reply.
	format := FormatClassic
	if c.server.publishV6Sources() && c.ipv6Capable {
		format = FormatSentinel
	}
	c.sendFoundSources(hash, sources, obfuscated, format)
}

// handleGetSourcesIPv6 answers OP_GETSOURCES_IPV6 (0x24) with the richer
// tag-block format. Sending this opcode is itself the opt-in, so the reply is
// safe regardless of the sentinel-capability signals.
func (c *tcpClient) handleGetSourcesIPv6(data *Buffer) {
	hash, fileSize, ok := c.parseGetSources(data, "OP_GETSOURCES_IPV6")
	if !ok {
		return
	}
	c.server.observeSourceAsk(c.peerIP, hash)
	var sources []storage.Source
	if !c.server.withheldHash(hash) {
		sources = c.server.v6PublishableSources(c.lookupGetSources(hash, fileSize))
	}
	c.server.stats.tcpSources.answered(len(sources))
	c.debugPayloadf("tcp payload parsed remote=%s opcode=OP_GETSOURCES_IPV6 sourcesFound=%d", c.remoteHost(), len(sources))
	packet, err := BuildFoundSourcesIPv6Packet(hash, sources)
	if err != nil {
		return
	}
	_ = c.writePacket(packet)
}

// parseGetSources reads the shared OP_GETSOURCES* payload: a 16-byte file hash
// and the file size (a zero uint32 signals a following uint64 for large files).
// The size is optional: clients older than eMule 0.47 and Shareaza send the hash
// alone, which the original server answers by hash. That form returns fileSize 0,
// which lookupGetSources reads as "any size".
func (c *tcpClient) parseGetSources(data *Buffer, opName string) (hash []byte, fileSize uint64, ok bool) {
	hash = append([]byte(nil), data.Get(16)...)
	if len(hash) != 16 {
		logging.Warnf("get sources parse failed remote=%s opcode=%s err=invalid-hash-len", c.remoteHost(), opName)
		return nil, 0, false
	}
	if data.Remaining() == 0 {
		c.debugPayloadf("tcp payload parsed remote=%s opcode=%s hash=%x fileSize=unknown", c.remoteHost(), opName, hash)
		return hash, 0, true
	}
	size, err := data.GetUInt32LE()
	if err != nil {
		logging.Warnf("get sources parse failed remote=%s opcode=%s err=%v", c.remoteHost(), opName, err)
		return nil, 0, false
	}
	fileSize = uint64(size)
	if fileSize == 0 {
		v, err := data.GetUInt64LE()
		if err != nil {
			logging.Warnf("get sources parse failed remote=%s opcode=%s err=%v", c.remoteHost(), opName, err)
			return nil, 0, false
		}
		fileSize = v
	}
	c.debugPayloadf("tcp payload parsed remote=%s opcode=%s hash=%x fileSize=%d", c.remoteHost(), opName, hash, fileSize)
	return hash, fileSize, true
}

// lookupGetSources answers a parsed OP_GETSOURCES*: by hash and size, or by hash
// alone when the request carried no size (fileSize 0, see parseGetSources).
func (c *tcpClient) lookupGetSources(hash []byte, fileSize uint64) []storage.Source {
	if fileSize == 0 {
		return c.server.readCache.getSourcesByHash(c.server.Storage, hash)
	}
	return c.server.readCache.getSources(c.server.Storage, hash, fileSize)
}

func (c *tcpClient) handleSearchRequest(data *Buffer) {
	expr, err := ParseSearchExpr(data)
	if err != nil {
		logging.Warnf("search request parse failed remote=%s err=%v", c.remoteHost(), err)
		// Answered with an empty page for the same reason a zero-result search is
		// (see below): silence leaves the client "Searching…" until its timeout.
		c.sendSearchPage(nil)
		return
	}
	if logging.DebugEnabled() {
		c.debugPayloadf("tcp payload parsed remote=%s opcode=OP_SEARCHREQUEST expr=%s", c.remoteHost(), formatSearchExpr(expr))
	}
	if !c.allowTCPSearch() {
		logging.Debugf("tcp search rate limited remote=%s", c.remoteHost())
		c.sendSearchPage(nil)
		return
	}
	if c.server.queryBlocked(expr) {
		// Answered like any search with no match, and without asking the index or
		// the catalogue daemons.
		c.sendSearchPage(nil)
		return
	}
	// After the content filter, which judges every term the client sent.
	expr = storage.NarrowHashSearch(expr)
	started := time.Now()
	if seeds, ok := storage.FindRelated(expr); ok {
		// Not merged with meta or mirrored rows: those have no users to relate.
		files := c.server.relatedSearch(expr, seeds)
		c.server.stats.tcpSearch.answered(len(files))
		c.server.stats.searchTime.observe(time.Since(started))
		c.debugPayloadf("tcp payload parsed remote=%s opcode=OP_SEARCHREQUEST related resultCount=%d", c.remoteHost(), len(files))
		c.sendSearchPage(files)
		return
	}
	metaCh, cancelMeta := c.server.startMetaSearch(expr, c.metaCapable, false)
	local := c.server.withholdFiles(c.server.readCache.findBySearch(c.server.Storage, expr))
	files := c.server.withholdFiles(mergeMetaResultsCapped(local, metaCh, cancelMeta, storage.MaxSearchResults))
	c.server.stats.tcpSearch.answered(len(files))
	c.server.stats.searchTime.observe(time.Since(started))
	c.debugPayloadf("tcp payload parsed remote=%s opcode=OP_SEARCHREQUEST resultCount=%d", c.remoteHost(), len(files))
	// A zero-result reply must still be sent. OP_SEARCHRESULT is the only packet
	// that reaches eMule's LocalEd2kSearchEnd, which is what cancels the 50 s
	// local-search timer — on silence the client sits in "Searching…" for the
	// full timeout and then gives up without ever showing "0 results".
	c.sendSearchPage(files)
}

// handleQueryMoreResult answers OP_QUERY_MORE_RESULT (0x21) with the next page of the
// last search. Empty payload — eMule's More button sends nothing but the opcode — so the
// remaining results have to have been kept from the original query.
//
// A request with nothing pending gets an empty result page rather than silence. Silence
// would leave the client's search UI waiting on its local timer, which is the same
// failure the zero-result reply above exists to avoid.
//
// Rows past MoreResultsTTL count as nothing pending: the client gets the empty final page.
func (c *tcpClient) handleQueryMoreResult() {
	c.dropExpiredResults(time.Now())
	kept := c.pendingResults.Load()
	if kept == nil || kept.count == 0 {
		c.debugPayloadf("tcp payload parsed remote=%s opcode=OP_QUERY_MORE_RESULT pending=0", c.remoteHost())
		c.sendSearchResult(nil, false)
		return
	}
	c.debugPayloadf("tcp payload parsed remote=%s opcode=OP_QUERY_MORE_RESULT pending=%d",
		c.remoteHost(), kept.count)
	// Filtered again: the pages were cut when the search ran, and a list can have
	// gained a hash since. The deadline stays the one of the search.
	c.sendSearchPageUntil(c.server.withholdFiles(kept.rows()), kept.expires)
}

// sendSearchPage sends the first page of a new search's files; see sendSearchPageUntil.
func (c *tcpClient) sendSearchPage(files []storage.File) {
	c.sendSearchPageUntil(files, time.Now().Add(c.server.tcp().MoreResultsTTL))
}

// sendSearchPageUntil sends the first page of files (see searchPageRows), keeps at most
// MoreResultsMax of the remainder for OP_QUERY_MORE_RESULT until expires, and sets the
// more-results flag accordingly.
func (c *tcpClient) sendSearchPageUntil(files []storage.File, expires time.Time) {
	rows := searchPageRows(files)
	page, rest := files[:rows], files[rows:]
	// Assigned before the send so a write error cannot leave a stale page pending.
	c.keepPendingResults(rest, expires)
	c.sendSearchResult(page, c.pendingCount() > 0)
}

func (c *tcpClient) handleCallbackRequest(data *Buffer) {
	lowID, err := data.GetUInt32LE()
	if err != nil {
		logging.Warnf("callback request parse failed remote=%s err=%v", c.remoteHost(), err)
		return
	}
	c.debugPayloadf("tcp payload parsed remote=%s opcode=OP_CALLBACKREQUEST lowID=%d", c.remoteHost(), lowID)
	// Over the session's relay allowance the requester gets the protocol's own
	// failure reply, as from ed2k-server.
	if !c.relayAllow() {
		c.debugPayloadf("tcp payload parsed remote=%s opcode=OP_CALLBACKREQUEST lowID=%d result=rate-limited", c.remoteHost(), lowID)
		c.sendCallbackRefused(lowID, IPv6CallbackRefusedRateLimited)
		return
	}
	v, ok := c.server.LowIDs.Get(lowID)
	if !ok {
		c.debugPayloadf("tcp payload parsed remote=%s opcode=OP_CALLBACKREQUEST lowID=%d result=not-found", c.remoteHost(), lowID)
		c.sendCallbackRefused(lowID, IPv6CallbackRefusedTargetGone)
		return
	}
	target, ok := v.(*tcpClient)
	if !ok {
		c.debugPayloadf("tcp payload parsed remote=%s opcode=OP_CALLBACKREQUEST lowID=%d result=invalid-target-type", c.remoteHost(), lowID)
		c.sendCallbackRefused(lowID, IPv6CallbackRefusedTargetGone)
		return
	}
	// The LowID is registered before the target's login completes (the IPv6 probe and
	// storage connect come after), so a target can be found here before it is a
	// session anyone may reach.
	if !target.isLogged() {
		c.debugPayloadf("tcp payload parsed remote=%s opcode=OP_CALLBACKREQUEST lowID=%d result=target-not-logged-in", c.remoteHost(), lowID)
		c.sendCallbackRefused(lowID, IPv6CallbackRefusedTargetGone)
		return
	}
	// target belongs to another connection's goroutine, so its identity is read
	// through the snapshot accessor rather than directly.
	targetInfo := target.snapshotInfo()
	self := c.snapshotInfo()
	c.debugPayloadf("tcp payload parsed remote=%s opcode=OP_CALLBACKREQUEST lowID=%d targetIPv4=%d targetPort=%d",
		c.remoteHost(), lowID, targetInfo.IPv4, targetInfo.Port)

	// Only a HighID requester has a routable IPv4 to hand the target. A LowID one —
	// over IPv4, or v6-only (IPv4 == 0) — is refused rather than pointing the target
	// at 0.0.0.0 or a firewalled IPv4; with a verified IPv6 it asks again with
	// OpIPv6CallbackRequest (ipv6callback.go). The IPv6 form is never picked here:
	// it goes only to a target that opted in, and only for a requester that asked
	// for it, so a 0x1C never ends in a 0x26 that a client such as eMuleAI drops.
	// No reason byte fits this refusal, so it stays the empty 0x36 (ed2k-server sends
	// nothing); stock clients never send 0x1C while LowID.
	if self.LowID || self.IPv4 == 0 {
		c.debugPayloadf("tcp payload parsed remote=%s opcode=OP_CALLBACKREQUEST lowID=%d result=requester-lowid",
			c.remoteHost(), lowID)
		c.sendCallbackFailed()
		return
	}
	c.debugPayloadf("tcp payload parsed remote=%s opcode=OP_CALLBACKREQUEST lowID=%d callbackIPv4=%d callbackPort=%d",
		c.remoteHost(), lowID, self.IPv4, self.Port)
	err = target.sendCallbackRequested(self.IPv4, self.Port, self.CryptOptions, self.Hash)
	if err != nil {
		c.sendCallbackRefused(lowID, IPv6CallbackRefusedTargetUnreachable)
		return
	}
	c.server.stats.callbacksSent.Add(1)
}

func (c *tcpClient) sendFoundSources(hash []byte, sources []storage.Source, obfuscated bool, format SourceFormat) {
	var (
		packet *Buffer
		err    error
	)
	switch {
	case format == FormatSentinel:
		packet, err = BuildFoundSourcesSentinelPacket(hash, sources, obfuscated)
	case obfuscated:
		packet, err = BuildFoundSourcesObfuPacket(hash, sources)
	default:
		packet, err = BuildFoundSourcesPacket(hash, sources)
	}
	if err != nil {
		return
	}
	_ = c.writePacket(packet)
}

func (c *tcpClient) sendSearchResult(files []storage.File, moreAvailable bool) {
	packet, err := buildSearchResultPacketRaw(files, moreAvailable)
	if err != nil {
		return
	}
	if !c.noZlib {
		packet, err = MaybeCompressTCPPacket(packet, minZlibPayloadOnSend)
		if err != nil {
			return
		}
	}
	_ = c.writePacket(packet)
}

func (c *tcpClient) sendServerList() {
	servers := c.server.advertisableServers()
	// Append the IPv6 peer-server block under the same switch that gates every
	// other outbound v6 wire extension (the source sentinel, the 0x26 callback).
	packet, err := BuildServerListPacket(servers, c.server.publishV6Sources())
	if err != nil {
		return
	}
	_ = c.writePacket(packet)
}

// advertisableServers is the peer list clients receive in OP_SERVERLIST: the operator's
// configured entries plus every peer gossip has verified.
//
// Configured entries are always included. An operator who names a peer has asserted it
// exists, and dropping it because a handshake has not completed yet would make the list
// empty for the first few minutes after every restart — and permanently empty for a
// server whose peers are all behind something that blocks the obfuscated ports.
//
// Gossip contributes verified peers only: an unverified entry is one we have proved
// nothing about, and publishing it to clients would spread addresses we cannot vouch
// for. With gossip disabled this returns exactly what it always did.
func (s *ServerRuntime) advertisableServers() []storage.Server {
	configured := s.Storage.ServersAll()
	var verified []PeerAddr
	if g := s.gossip(); g != nil {
		verified = g.Verified()
	}

	out := make([]storage.Server, 0, len(configured)+len(verified))
	seen := make(map[string]struct{}, len(configured)+len(verified))
	// Both sides go through storage.ServerAddrKey, which canonicalizes the address
	// before comparing. Keying the configured entries on their raw config string
	// instead would let the same peer appear twice whenever the operator spelled an
	// IPv6 literal differently from the way gossip reports it ("2001:DB8::1" against
	// 2001:db8::1). Deduplication runs even with gossip disabled, because a repeated
	// entry under `servers:` is just as duplicated on the wire.
	add := func(sv storage.Server) {
		key := storage.ServerAddrKey(sv)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, sv)
	}

	for _, sv := range configured {
		add(sv)
	}
	for _, p := range verified {
		add(storage.Server{IP: p.IP.String(), Port: p.Port})
	}
	return out
}

func (c *tcpClient) sendServerStatus() {
	clients, files := c.server.counters.Counts()
	packet, err := BuildServerStatusPacket(c.server.advertisedUsers(clients), c.server.advertisedFiles(files))
	if err != nil {
		return
	}
	_ = c.writePacket(packet)
}

func (c *tcpClient) sendIDChange(id uint32) {
	if packet := c.buildIDChange(id); packet != nil {
		_ = c.writePacket(packet)
	}
}

// buildIDChange is the OP_IDCHANGE for id, nil when it cannot be built.
func (c *tcpClient) buildIDChange(id uint32) *Buffer {
	// The observed IPv4 is taken from the accepted socket, never from anything the
	// client claimed in OP_LOGINREQUEST. It is what lets a LowID client learn its
	// own public IPv4 — see BuildIDChangePacket. A private or loopback address
	// (LAN, hairpin NAT, docker bridge) is not that: eMule would adopt it as its
	// public IP, so a LowID gets 0, which clients skip. A HighID keeps it: there
	// it equals the ID, clients ignore it, and MFC debug builds assert on 0.
	observed := c.snapshotInfo().IPv4
	if IsLANIP(c.peerIP) && !HasHighID(id) {
		observed = 0
	}
	ports := IDChangePorts{ObfuscationTCPPort: c.server.udp().TCPPortObf}
	if c.wantsLongIDChange() {
		ports = c.idChangeNatPorts(id)
	}
	packet, err := BuildIDChangePacket(id, c.server.tcp().Flags, c.server.tcp().Port, observed, ports)
	if err != nil {
		return nil
	}
	return packet
}

// sendCallbackFailed sends the empty OP_CALLBACK_FAIL, which names no target.
func (c *tcpClient) sendCallbackFailed() {
	c.server.stats.callbacksRefused.Add(1)
	packet, err := BuildCallbackFailedPacket()
	if err != nil {
		return
	}
	_ = c.writePacket(packet)
}

// sendCallbackRefused refuses a classic OP_CALLBACKREQUEST for targetID with the
// 5-byte OP_CALLBACK_FAIL <target LowID><reason>, as ed2k-server does
// (andrey23127/ed2k-server#63), so a requester with several requests out ends the
// right one at once. Old clients ignore the payload; MLDonkey reads the ID. Unlike
// refuseIPv6Callback it does not count as an IPv6 callback refusal.
func (c *tcpClient) sendCallbackRefused(targetID uint32, reason uint8) {
	c.server.stats.callbacksRefused.Add(1)
	packet, err := BuildIPv6CallbackFailPacket(targetID, reason)
	if err != nil {
		return
	}
	_ = c.writePacket(packet)
}

// sendServerIdent sends OP_SERVERIDENT. offerV1, when not nil, adds the OFFERFILES v1
// advertisement, which only the post-login packet of a session that asked carries.
func (c *tcpClient) sendServerIdent(offerV1 *offerV1Policy) {
	_ = c.writePacket(c.buildServerIdent(offerV1))
}

// buildServerIdent is the OP_SERVERIDENT sendServerIdent sends, nil when it cannot be
// built.
func (c *tcpClient) buildServerIdent(offerV1 *offerV1Policy) *Buffer {
	clientV6, v6Status := c.ipv6Reflection()
	cfg := c.server.tcp()
	packet, err := BuildServerIdentPacket(ServerConfig{
		Name:             cfg.Name,
		Description:      cfg.Description,
		Address:          c.server.advertisedAddress(),
		Hash:             cfg.Hash,
		TCPPort:          cfg.Port,
		TCPFlags:         cfg.Flags,
		IPv6:             cfg.ServerIPv6,
		NatPort:          cfg.NatRendezvousPort,
		ClientIPv6:       clientV6,
		ClientIPv6Status: v6Status,
		IPv6Callback:     c.ipv6CallbackFeatures(),
		MetaAPI:          cfg.MetaAPI,
		Ed3k:             cfg.Ed3k,
		UDPFlags:         c.server.udp().UDPFlags,
		NatToken:         c.server.natCallback.token(c),
		NattIPv6:         c.server.holePunchIPv6Features(),
		offerV1:          offerV1,
	})
	if err != nil {
		logging.Warnf("tcp server ident not sent remote=%s err=%v", c.remoteHost(), err)
		return nil
	}
	return packet
}

func (c *tcpClient) sendServerMessage(message string) {
	if message == "" {
		return
	}
	packet, err := BuildServerMessagePacket(message)
	if err != nil {
		return
	}
	_ = c.writePacket(packet)
}

func (c *tcpClient) sendCallbackRequested(ipv4 uint32, port uint16, cryptOptions byte, userHash []byte) error {
	packet, err := BuildCallbackRequestedPacket(ipv4, port, cryptOptions, userHash)
	if err != nil {
		return err
	}
	return c.writePacket(packet)
}

func (c *tcpClient) writePacket(packet *Buffer) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.writePacketLocked(packet)
}

// writePacketIfNotParking rechecks s.parking under writeMu so an asynchronous
// writer (UDP callback/wake dispatcher) cannot advance a session's RC4 keystream
// after ParkSessions started.
func (c *tcpClient) writePacketIfNotParking(packet *Buffer) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.handedOff.Load() || c.server.parking.Load() != nil {
		return nil
	}
	return c.writePacketLocked(packet)
}

// writePacketBounded writes packet unless parking/closing, capping the write
// deadline at maxTimeout so UDP-triggered callbacks cannot tie up an async worker
// for the full tcpWriteTimeout (30 s).
func (c *tcpClient) writePacketBounded(packet *Buffer, maxTimeout time.Duration) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.handedOff.Load() || c.server.parking.Load() != nil || c.closing() {
		return nil
	}
	timeout := c.writeTimeout
	if maxTimeout > 0 && (timeout <= 0 || maxTimeout < timeout) {
		timeout = maxTimeout
	}
	return c.writePacketLockedTimeout(packet, timeout)
}

// writeStatusRaw writes a shared pre-built OP_SERVERSTATUS frame unless a
// handover is parking sessions.
func (c *tcpClient) writeStatusRaw(raw []byte) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.handedOff.Load() || c.server.parking.Load() != nil || c.closing() {
		return
	}
	_ = c.writeRawLocked(raw)
}

// writePacketLocked is writePacket for a caller that holds writeMu.
func (c *tcpClient) writePacketLocked(packet *Buffer) error {
	return c.writePacketLockedTimeout(packet, c.writeTimeout)
}

func (c *tcpClient) writePacketLockedTimeout(packet *Buffer, timeout time.Duration) error {
	if packet == nil {
		return nil
	}
	if c.noZlib {
		unpacked, err := UnpackTCPPacket(packet)
		if err != nil {
			return err
		}
		packet = unpacked
	}
	return c.writeRawLockedTimeout(packet.Bytes(), timeout)
}

func (c *tcpClient) writeRaw(data []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.writeRawLocked(data)
}

// writeRawLocked is writeRaw for a caller that holds writeMu.
func (c *tcpClient) writeRawLocked(data []byte) error {
	return c.writeRawLockedTimeout(data, c.writeTimeout)
}

func (c *tcpClient) writeRawLockedTimeout(data []byte, timeout time.Duration) error {
	if logging.DebugEnabled() {
		LogTCPRaw(c.module(), "send", c.remoteHost().String(), data)
		c.logSendPayload(data)
	}
	// writeRaw is reachable from goroutines other than this connection's own —
	// the status loop and a peer's OP_CALLBACKREQUEST both land here — so the
	// state and the key must be read together, under the crypt lock.
	if c.crypt != nil {
		if key, encrypting := c.crypt.SendCipher(); encrypting {
			data = RC4Crypt(data, len(data), key)
		}
	}
	// Bounded, because writeMu is held across the write and other goroutines take it
	// too: without a deadline a peer that stops reading blocks its own session forever
	// and every peer that sends it OP_CALLBACKREQUESTED along with it.
	_ = c.conn.SetWriteDeadline(time.Now().Add(timeout))
	n, err := c.conn.Write(data)
	c.server.stats.tcpOutBytes.Add(uint64(n))
	c.server.stats.tcpOutPackets.Add(1)
	if err != nil {
		// A partial write leaves the peer mid-packet, and on an obfuscated session the
		// RC4 keystream has already advanced past bytes it never received. Neither can
		// be recovered, so drop the session; the read loop then releases it.
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			c.closeWithReason(fmt.Sprintf("write-timeout(%s)", timeout))
		} else {
			c.closeWithReason(fmt.Sprintf("write-error: %v", err))
		}
	}
	return err
}

func (c *tcpClient) debugPayloadf(format string, args ...any) {
	if !logging.DebugEnabled() {
		return
	}
	all := make([]any, 0, len(args)+1)
	all = append(all, c.module())
	all = append(all, args...)
	logging.Debugf("[module=%s] "+format, all...)
}

func (c *tcpClient) logSendPayload(raw []byte) {
	proto, _, opcode, payload, ok := parseTCPRaw(raw)
	if !ok {
		return
	}
	if proto == PrZlib {
		inflated, err := InflateZlibPayload(payload)
		if err != nil {
			logging.Warnf("tcp payload parse failed remote=%s dir=send protocol=PR_ZLIB opcode=%s err=%v",
				c.remoteHost(), opcodeLabel(opcode), err)
			return
		}
		c.debugPayloadf("tcp payload parsed remote=%s dir=send protocol=PR_ZLIB opcode=%s compressedPayloadLen=%d decompressedPayloadLen=%d",
			c.remoteHost(), opcodeLabel(opcode), len(payload), len(inflated))
		c.logSendPayloadByOpcode(opcode, inflated)
		return
	}
	c.logSendPayloadByOpcode(opcode, payload)
}

func (c *tcpClient) logSendPayloadByOpcode(opcode uint8, payload []byte) {
	b := NewBufferFromBytes(payload)
	switch opcode {
	case OpServerMessage:
		msg, err := b.GetString()
		if err != nil {
			logging.Warnf("tcp payload parse failed remote=%s dir=send opcode=%s err=%v", c.remoteHost(), opcodeLabel(opcode), err)
			return
		}
		c.debugPayloadf("tcp payload parsed remote=%s dir=send opcode=%s message=%q", c.remoteHost(), opcodeLabel(opcode), msg)
	case OpServerStatus:
		users, err := b.GetUInt32LE()
		if err != nil {
			logging.Warnf("tcp payload parse failed remote=%s dir=send opcode=%s err=%v", c.remoteHost(), opcodeLabel(opcode), err)
			return
		}
		files, err := b.GetUInt32LE()
		if err != nil {
			logging.Warnf("tcp payload parse failed remote=%s dir=send opcode=%s err=%v", c.remoteHost(), opcodeLabel(opcode), err)
			return
		}
		c.debugPayloadf("tcp payload parsed remote=%s dir=send opcode=%s users=%d files=%d", c.remoteHost(), opcodeLabel(opcode), users, files)
	case OpIDChange:
		id, err := b.GetUInt32LE()
		if err != nil {
			logging.Warnf("tcp payload parse failed remote=%s dir=send opcode=%s err=%v", c.remoteHost(), opcodeLabel(opcode), err)
			return
		}
		flags, err := b.GetUInt32LE()
		if err != nil {
			logging.Warnf("tcp payload parse failed remote=%s dir=send opcode=%s err=%v", c.remoteHost(), opcodeLabel(opcode), err)
			return
		}
		c.debugPayloadf("tcp payload parsed remote=%s dir=send opcode=%s id=%d flags=%d", c.remoteHost(), opcodeLabel(opcode), id, flags)
	case OpServerList:
		count, err := b.GetUInt8()
		if err != nil {
			logging.Warnf("tcp payload parse failed remote=%s dir=send opcode=%s err=%v", c.remoteHost(), opcodeLabel(opcode), err)
			return
		}
		entries := make([]string, 0, count)
		limit := int(count)
		if limit > 20 {
			limit = 20
		}
		for i := 0; i < int(count); i++ {
			ipv4, err := b.GetUInt32LE()
			if err != nil {
				logging.Warnf("tcp payload parse failed remote=%s dir=send opcode=%s err=%v", c.remoteHost(), opcodeLabel(opcode), err)
				return
			}
			port, err := b.GetUInt16LE()
			if err != nil {
				logging.Warnf("tcp payload parse failed remote=%s dir=send opcode=%s err=%v", c.remoteHost(), opcodeLabel(opcode), err)
				return
			}
			if i < limit {
				entries = append(entries, fmt.Sprintf("{ip=%d,port=%d}", ipv4, port))
			}
		}
		if int(count) > limit {
			entries = append(entries, fmt.Sprintf("...+%d", int(count)-limit))
		}
		c.debugPayloadf("tcp payload parsed remote=%s dir=send opcode=%s serverCount=%d servers=[%s]",
			c.remoteHost(), opcodeLabel(opcode), count, strings.Join(entries, ", "))
	case OpServerIdent:
		hash := b.Get(16)
		if len(hash) != 16 {
			logging.Warnf("tcp payload parse failed remote=%s dir=send opcode=%s err=invalid-hash-len", c.remoteHost(), opcodeLabel(opcode))
			return
		}
		ipv4, err := b.GetUInt32LE()
		if err != nil {
			logging.Warnf("tcp payload parse failed remote=%s dir=send opcode=%s err=%v", c.remoteHost(), opcodeLabel(opcode), err)
			return
		}
		port, err := b.GetUInt16LE()
		if err != nil {
			logging.Warnf("tcp payload parse failed remote=%s dir=send opcode=%s err=%v", c.remoteHost(), opcodeLabel(opcode), err)
			return
		}
		tags, err := b.GetTags()
		if err != nil {
			logging.Warnf("tcp payload parse failed remote=%s dir=send opcode=%s err=%v", c.remoteHost(), opcodeLabel(opcode), err)
			return
		}
		c.debugPayloadf("tcp payload parsed remote=%s dir=send opcode=%s hash=%x ip=%d port=%d tags=%s",
			c.remoteHost(), opcodeLabel(opcode), hash, ipv4, port, formatNamedTags(tags, 24))
	case OpFoundSources:
		hash, count, entries, err := parseFoundSourcesPayload(payload, false, 20)
		if err != nil {
			logging.Warnf("tcp payload parse failed remote=%s dir=send opcode=%s err=%v", c.remoteHost(), opcodeLabel(opcode), err)
			return
		}
		c.debugPayloadf("tcp payload parsed remote=%s dir=send opcode=%s fileHash=%x sourceCount=%d payloadLen=%d sources=%s",
			c.remoteHost(), opcodeLabel(opcode), hash, count, len(payload), entries)
	case OpFoundSourcesObfu:
		hash, count, entries, err := parseFoundSourcesPayload(payload, true, 20)
		if err != nil {
			logging.Warnf("tcp payload parse failed remote=%s dir=send opcode=%s err=%v", c.remoteHost(), opcodeLabel(opcode), err)
			return
		}
		c.debugPayloadf("tcp payload parsed remote=%s dir=send opcode=%s fileHash=%x sourceCount=%d payloadLen=%d sources=%s",
			c.remoteHost(), opcodeLabel(opcode), hash, count, len(payload), entries)
	case OpSearchResult:
		files, err := b.GetFileList()
		if err != nil {
			logging.Warnf("tcp payload parse failed remote=%s dir=send opcode=%s err=%v", c.remoteHost(), opcodeLabel(opcode), err)
			return
		}
		c.debugPayloadf("tcp payload parsed remote=%s dir=send opcode=%s resultCount=%d files=%s",
			c.remoteHost(), opcodeLabel(opcode), len(files), formatFileRecordsForLog(files, 5))
	case OpCallbackReqd:
		ipv4, err := b.GetUInt32LE()
		if err != nil {
			logging.Warnf("tcp payload parse failed remote=%s dir=send opcode=%s err=%v", c.remoteHost(), opcodeLabel(opcode), err)
			return
		}
		port, err := b.GetUInt16LE()
		if err != nil {
			logging.Warnf("tcp payload parse failed remote=%s dir=send opcode=%s err=%v", c.remoteHost(), opcodeLabel(opcode), err)
			return
		}
		c.debugPayloadf("tcp payload parsed remote=%s dir=send opcode=%s targetIP=%d targetPort=%d",
			c.remoteHost(), opcodeLabel(opcode), ipv4, port)
	case OpCallbackReqdIPv6:
		ipv6 := b.Get(16)
		if len(ipv6) != 16 {
			logging.Warnf("tcp payload parse failed remote=%s dir=send opcode=%s err=short-ipv6", c.remoteHost(), opcodeLabel(opcode))
			return
		}
		port, err := b.GetUInt16LE()
		if err != nil {
			logging.Warnf("tcp payload parse failed remote=%s dir=send opcode=%s err=%v", c.remoteHost(), opcodeLabel(opcode), err)
			return
		}
		c.debugPayloadf("tcp payload parsed remote=%s dir=send opcode=%s targetIPv6=%s targetPort=%d",
			c.remoteHost(), opcodeLabel(opcode), net.IP(ipv6).String(), port)
	case OpCallbackFailed:
		c.debugPayloadf("tcp payload parsed remote=%s dir=send opcode=%s payload=empty", c.remoteHost(), opcodeLabel(opcode))
	default:
		previewLen := len(payload)
		if previewLen > 128 {
			previewLen = 128
		}
		c.debugPayloadf("tcp payload parsed remote=%s dir=send opcode=%s payloadLen=%d previewHex=%s",
			c.remoteHost(), opcodeLabel(opcode), len(payload), hex.EncodeToString(payload[:previewLen]))
	}
}

func parseFoundSourcesPayload(payload []byte, withObfu bool, limit int) ([]byte, int, string, error) {
	b := NewBufferFromBytes(payload)
	hash := b.Get(16)
	if len(hash) != 16 {
		return nil, 0, "", fmt.Errorf("invalid-hash-len")
	}
	count, err := b.GetUInt8()
	if err != nil {
		return nil, 0, "", err
	}
	if limit <= 0 {
		limit = 20
	}
	n := int(count)
	if n > limit {
		n = limit
	}
	parts := make([]string, 0, n+1)
	for i := 0; i < int(count); i++ {
		id, err := b.GetUInt32LE()
		if err != nil {
			return nil, 0, "", err
		}
		port, err := b.GetUInt16LE()
		if err != nil {
			return nil, 0, "", err
		}
		if withObfu {
			obf, err := b.GetUInt8()
			if err != nil {
				return nil, 0, "", err
			}
			if (obf & 0x80) != 0 {
				userHash := b.Get(16)
				if len(userHash) != 16 {
					return nil, 0, "", ErrOutOfBounds
				}
				if i < n {
					parts = append(parts, fmt.Sprintf("{id=%d,port=%d,obfSettings=0x%02x,userHash=%x}", id, port, obf, userHash))
				}
				continue
			}
			if i < n {
				parts = append(parts, fmt.Sprintf("{id=%d,port=%d,obfSettings=0x%02x}", id, port, obf))
			}
			continue
		}
		if i < n {
			parts = append(parts, fmt.Sprintf("{id=%d,port=%d}", id, port))
		}
	}
	if int(count) > n {
		parts = append(parts, fmt.Sprintf("...+%d", int(count)-n))
	}
	return hash, int(count), "[" + strings.Join(parts, ", ") + "]", nil
}

func formatFileRecordsForLog(files []FileRecord, limit int) string {
	if len(files) == 0 {
		return "[]"
	}
	if limit <= 0 {
		limit = 5
	}
	n := len(files)
	if n > limit {
		n = limit
	}
	parts := make([]string, 0, n+1)
	for i := 0; i < n; i++ {
		parts = append(parts, fmt.Sprintf("{hash=%x,id=%d,port=%d,size=%d,name=%q}", files[i].Hash, files[i].ID, files[i].Port, files[i].Size, files[i].Name))
	}
	if len(files) > n {
		parts = append(parts, fmt.Sprintf("...+%d", len(files)-n))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func opcodeLabel(opcode uint8) string {
	switch opcode {
	case OpServerMessage:
		return "OP_SERVERMESSAGE"
	case OpServerStatus:
		return "OP_SERVERSTATUS"
	case OpIDChange:
		return "OP_IDCHANGE"
	case OpServerList:
		return "OP_SERVERLIST"
	case OpServerIdent:
		return "OP_SERVERIDENT"
	case OpFoundSources:
		return "OP_FOUNDSOURCES"
	case OpFoundSourcesObfu:
		return "OP_FOUNDSOURCES_OBFU"
	case OpSearchResult:
		return "OP_SEARCHRESULT"
	case OpCallbackReqd:
		return "OP_CALLBACKREQD"
	case OpCallbackReqdIPv6:
		return "OP_CALLBACKREQUESTED_IPV6"
	case OpCallbackFailed:
		return "OP_CALLBACKFAILED"
	default:
		return fmt.Sprintf("0x%02x", opcode)
	}
}

func (s *ServerRuntime) isFirewalled(client *tcpClient) bool {
	return s.isFirewalledAt(client, client.snapshotInfo().Port)
}

// isFirewalledAt is isFirewalled against port instead of the session's own. Past
// tcp.maxDialBacks nothing is dialed and the answer is firewalled: a login gets a
// LowID at once, a recheck leaves the session as it is.
func (s *ServerRuntime) isFirewalledAt(client *tcpClient, port uint16) bool {
	release, ok := s.acquireDialBack(client, "tcp4")
	if !ok {
		return true
	}
	defer release()
	if s.firewallProbe != nil {
		return s.firewallProbe(client)
	}
	return s.probeFirewalled(client, port)
}

// acquireDialBack takes one of tcp.maxDialBacks dial-back slots. Without one the
// dial is shed, counted on the admin Blocks tab, and ok is false. Each dial-back
// holds a socket for up to connectionTimeout, so the cap also bounds the open files
// they take in a reconnect burst (cmd/enode/socketlimits.go reserves them).
func (s *ServerRuntime) acquireDialBack(client *tcpClient, network string) (release func(), ok bool) {
	limit := int64(s.tcp().MaxDialBacks)
	if n := s.dialBacks.Add(1); limit > 0 && n > limit {
		s.dialBacks.Add(-1)
		s.blocks.dialBackShed.Add(1)
		logging.Debugf("dial-back shed remote=%s network=%s: %d in flight (tcp.maxDialBacks)",
			client.remoteHost(), network, limit)
		return nil, false
	}
	return func() { s.dialBacks.Add(-1) }, true
}

func isNonFallbackProbeError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errHelloHashMismatch) {
		return true
	}
	var stepErr *probeStepError
	return errors.As(err, &stepErr) && stepErr.step == "dial"
}

func (s *ServerRuntime) probeFirewalled(client *tcpClient, port uint16) bool {
	if client == nil {
		return true
	}
	if s.tcp().SupportCrypt && client.snapshotInfo().CryptOptions&0x01 != 0 {
		ok, err := s.probeClient(client, port, true, "tcp4", client.remoteHost().String())
		if err == nil && ok {
			return false
		}
		// Skip the redundant plaintext dial-back when TCP connect itself failed
		// (closed port / firewall drop) or when a different user hash answered.
		if isNonFallbackProbeError(err) {
			return true
		}
	}
	ok, err := s.probeClient(client, port, false, "tcp4", client.remoteHost().String())
	return err != nil || !ok
}

// isIPv6Reachable returns the IPv6 dial-back verdict, through the test hook when
// one is set. dialed is false when the dial was shed over tcp.maxDialBacks: then
// reachable is false and says nothing about the address.
func (s *ServerRuntime) isIPv6Reachable(client *tcpClient) (reachable, dialed bool) {
	release, ok := s.acquireDialBack(client, "tcp6")
	if !ok {
		return false, false
	}
	defer release()
	if s.ipv6Probe != nil {
		return s.ipv6Probe(client), true
	}
	return s.probeIPv6Reachable(client), true
}

// probeIPv6Reachable dials the client's advertised public IPv6 and completes a
// hello exchange, mirroring isFirewalled but over tcp6. The verdict is
// independent of the IPv4 firewall state: a client can be IPv4-firewalled and
// still directly reachable over IPv6 (or vice versa). Only a reachable IPv6 is
// published as a source, so an unreachable address does not cost every other peer
// a failed connection attempt.
func (s *ServerRuntime) probeIPv6Reachable(client *tcpClient) bool {
	if client == nil {
		return false
	}
	return s.probeIPv6ReachableAt(client, client.snapshotInfo().IPv6)
}

// isIPv6ReachableAt is isIPv6Reachable for addr rather than the session's current
// address: OP_IPV6_UPDATE dials the address it was given, whatever comes after.
func (s *ServerRuntime) isIPv6ReachableAt(client *tcpClient, addr []byte) (reachable, dialed bool) {
	release, ok := s.acquireDialBack(client, "tcp6")
	if !ok {
		return false, false
	}
	defer release()
	if s.ipv6Probe != nil {
		return s.ipv6Probe(client), true
	}
	return s.probeIPv6ReachableAt(client, addr), true
}

// probeIPv6ReachableAt is probeIPv6Reachable against addr.
func (s *ServerRuntime) probeIPv6ReachableAt(client *tcpClient, addr []byte) bool {
	if client == nil {
		return false
	}
	info := client.snapshotInfo()
	if len(addr) != 16 || info.Port == 0 {
		return false
	}
	host := net.IP(addr).String()
	if s.tcp().SupportCrypt && info.CryptOptions&0x01 != 0 {
		ok, err := s.probeClient(client, info.Port, true, "tcp6", host)
		if err == nil && ok {
			return true
		}
		if isNonFallbackProbeError(err) {
			return false
		}
	}
	ok, err := s.probeClient(client, info.Port, false, "tcp6", host)
	return err == nil && ok
}

// probeClient runs one dial-back and logs how it went: a failed one at info level
// with the step that failed, the source address it left from and how long it took.
// A LowID is decided from these, and without the reason there is no telling a
// closed port from a slow answer or a reply eMule held back because the probe came
// from another IP than the one it logged in to (AwaitingTestFromIP).
func (s *ServerRuntime) probeClient(client *tcpClient, port uint16, enableCrypt bool, network, host string) (bool, error) {
	start := time.Now()
	ok, source, err := s.dialHello(client, port, enableCrypt, network, host)
	elapsed := time.Since(start).Round(time.Millisecond)
	// The target is formatted only for a line that is printed: most logins succeed
	// with debug logging off.
	if ok && err == nil {
		if logging.DebugEnabled() {
			logging.Debugf("dial-back ok remote=%s network=%s target=%s crypt=%t source=%s elapsed=%s",
				client.remoteHost(), network, probeTarget(host, port), enableCrypt, source, elapsed)
		}
	} else {
		logging.Infof("dial-back failed remote=%s network=%s target=%s crypt=%t source=%s elapsed=%s timeout=%s err=%v",
			client.remoteHost(), network, probeTarget(host, port), enableCrypt, source, elapsed,
			s.tcp().ConnectionTimeout, err)
	}
	return ok, err
}

// dialHello dials the client and completes a hello exchange. It returns the local
// address the dial left from ("" when the dial failed) and errors that name the
// step that failed.
func (s *ServerRuntime) dialHello(client *tcpClient, port uint16, enableCrypt bool, network, host string) (bool, string, error) {
	if port == 0 {
		return false, "", errProbePortZero
	}
	addr := probeTarget(host, port)
	dialer := net.Dialer{Timeout: s.tcp().ConnectionTimeout, Control: dialBackControl}
	// Only bind a local source address whose family matches the dial network;
	// binding a v4 LocalAddr to a tcp6 dial (or vice versa) fails outright.
	var inbound net.Addr
	if client.conn != nil {
		inbound = client.conn.LocalAddr()
	}
	if local := dialBackSource(network, s.tcp().Address, inbound); local != nil {
		dialer.LocalAddr = &net.TCPAddr{IP: local}
	}
	conn, err := dialer.Dial(network, addr)
	if err != nil {
		return false, "", &probeStepError{step: "dial", err: err}
	}
	defer conn.Close()
	source := conn.LocalAddr().String()

	cli := NewClient(ClientConfig{
		EnableCrypt:       enableCrypt,
		Address:           s.advertisedAddress(),
		TCPPort:           s.tcp().Port,
		ConnectionTimeout: int(s.tcp().ConnectionTimeout / time.Millisecond),
		Hash:              s.tcp().Hash,
	})
	cli.Hash = client.snapshotInfo().Hash

	var leftover []byte
	if enableCrypt {
		pad, err := RandBuf(Rand(0xff))
		if err != nil {
			return false, source, err
		}
		handshake, err := cli.BuildHandshake(RandProtocol(), RandUint32(), pad)
		if err != nil {
			return false, source, err
		}
		if err := writeWithDeadline(conn, handshake, s.tcp().ConnectionTimeout); err != nil {
			return false, source, &probeStepError{step: "send crypt handshake", err: err}
		}
		if leftover, err = readHandshake(cli, conn, s.tcp().ConnectionTimeout); err != nil {
			return false, source, &probeStepError{step: "read crypt handshake answer", err: err}
		}
	}

	hello, err := cli.BuildHelloPacket()
	if err != nil {
		return false, source, err
	}
	helloBytes := hello.Bytes()
	if enableCrypt && cli.CryptStatus == CsEncrypting {
		helloBytes = RC4Crypt(helloBytes, len(helloBytes), cli.SendKey)
	}
	if err := writeWithDeadline(conn, helloBytes, s.tcp().ConnectionTimeout); err != nil {
		return false, source, &probeStepError{step: "send hello", err: err}
	}
	answer, ok, err := readHelloAnswer(cli, conn, s.tcp().ConnectionTimeout, cli.Hash, leftover)
	// The probe is a client-to-client hello, the one place a client names its mod;
	// OP_LOGINREQUEST never carries CT_MOD_VERSION.
	if ok {
		if mod := helloModVersion(answer.Tags); mod != "" {
			client.infoMu.Lock()
			client.mod = mod
			client.infoMu.Unlock()
		}
	}
	if err != nil {
		err = &probeStepError{step: "read hello answer", err: err}
	}
	return ok, source, err
}

// readHandshake reads the obfuscation handshake answer, however TCP splits it, and
// returns what followed it, decrypted. The read buffer comes from readBufPool:
// Decrypt copies what it keeps (RC4Crypt allocates its output), so nothing returned
// points into it.
func readHandshake(cli *Client, conn net.Conn, timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	bp := readBufPool.Get().(*[]byte)
	defer readBufPool.Put(bp)
	buf := *bp
	for {
		_ = conn.SetReadDeadline(deadline)
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		data, done, err := cli.Decrypt(buf[:n])
		if err != nil {
			return nil, err
		}
		if done {
			return data, nil
		}
	}
}

// readHelloAnswer waits for the probed client's OP_HELLOANSWER. It counts only when
// the answer carries wantHash, the user hash the client logged in with: another
// client on the same (CGNAT) IP answering that port must not earn this one a HighID.
// buffer holds bytes already read past the crypt handshake. The parsed answer is
// returned with ok, for the tags it carries.
func readHelloAnswer(cli *Client, conn net.Conn, timeout time.Duration, wantHash, buffer []byte) (HelloAnswer, bool, error) {
	deadline := time.Now().Add(timeout)
	// Each read is appended to buffer (decrypted into a new slice first), so the
	// parsed answer never points into the pooled read buffer.
	bp := readBufPool.Get().(*[]byte)
	defer readBufPool.Put(bp)
	buf := *bp

	totalRead := len(buffer)
	for first := true; ; first = false {
		if !first || len(buffer) == 0 {
			_ = conn.SetReadDeadline(deadline)
			n, err := conn.Read(buf)
			if err != nil {
				return HelloAnswer{}, false, err
			}
			totalRead += n
			if totalRead > maxHelloAnswerBytes {
				return HelloAnswer{}, false, fmt.Errorf("hello answer exceeded %d total bytes", maxHelloAnswerBytes)
			}
			data := buf[:n]
			if cli.CryptStatus == CsEncrypting {
				data, _, err = cli.Decrypt(data)
				if err != nil {
					return HelloAnswer{}, false, err
				}
			}
			buffer = append(buffer, data...)
		}
		// The peer here is the client being probed: it chose the address we
		// dialed and it controls every byte coming back. Without this ceiling it
		// can declare a huge size, then dribble bytes until the deadline while
		// the loop below never completes a packet and this slice grows unbounded.
		if len(buffer) > maxHelloAnswerBytes {
			return HelloAnswer{}, false, fmt.Errorf("hello answer exceeded %d bytes", maxHelloAnswerBytes)
		}

		for {
			if len(buffer) < 6 {
				break
			}
			if buffer[0] != PrED2K {
				return HelloAnswer{}, false, fmt.Errorf("bad protocol 0x%x", buffer[0])
			}
			size := int(binary.LittleEndian.Uint32(buffer[1:5]))
			// Same ceiling Packet.Init applies on the inbound path; this reader
			// reimplements the framing and so needs it too.
			if size > 0 && size-1 > MaxTCPPacketSize {
				return HelloAnswer{}, false, fmt.Errorf("%w: declared=%d max=%d", ErrPacketTooLarge, size-1, MaxTCPPacketSize)
			}
			if size <= 0 || len(buffer) < 5+size {
				break
			}
			payload := buffer[5 : 5+size]
			opcode := payload[0]
			if opcode == OpHelloAnswer {
				// Only the hash matters here; a tag this parser rejects further on
				// does not make the peer any less reachable.
				answer, _ := ReadOpHelloAnswer(NewBufferFromBytes(payload[1:]))
				if !sameUserHash(answer.Hash, wantHash) {
					return HelloAnswer{}, false, errHelloHashMismatch
				}
				return answer, true, nil
			}
			buffer = buffer[5+size:]
		}
	}
}

func writeWithDeadline(conn net.Conn, data []byte, timeout time.Duration) error {
	if timeout > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	}
	_, err := conn.Write(data)
	return err
}

// sameUserHash reports whether a probe answer's user hash is the one the client
// logged in with, ignoring bytes 5 and 14. Those are the fixed eMule markers
// (0x0e, 0x6f; srchybrid/Preferences.cpp), and eMule 0.72a randomizes both in the
// hello answer it sends: a dial-back to such a client never matched exactly, so it
// always got a LowID here while servers that skip the check gave it a HighID. The
// other 14 bytes still tell a CGNAT neighbour on the same IP apart from the client.
func sameUserHash(got, want []byte) bool {
	if len(got) != 16 || len(want) != 16 {
		return false
	}
	for i := range got {
		if i != 5 && i != 14 && got[i] != want[i] {
			return false
		}
	}
	return true
}

func (s *ServerRuntime) udpGlobGetSources(b *Buffer, remote *net.UDPAddr, conn UDPReplyConn, crypt *UDPCrypt, module string) {
	// A query that arrived over IPv6 comes from a v6-capable sender, so IPv6-only
	// sources may ride the sentinel form. An IPv4 query gets the classic layout.
	format := s.udpSourceFormat(remote)
	var seen map[[16]byte]struct{}
	hashes := make([][]byte, 0, min(b.Remaining()/16, maxUDPGetSourcesHashes))
	for n := 0; n < maxUDPGetSourcesHashes && b.Pos()+16 <= len(b.Bytes()); n++ {
		hash := append([]byte(nil), b.Get(16)...)
		if len(hash) != 16 {
			break
		}
		var hk [16]byte
		copy(hk[:], hash)
		if seen == nil {
			seen = make(map[[16]byte]struct{}, 4)
		}
		if _, dup := seen[hk]; dup {
			continue
		}
		seen[hk] = struct{}{}
		s.observeSourceAsk(NormalizeIP(remote.IP), hash)
		if s.withheldHash(hash) {
			continue
		}
		hashes = append(hashes, hash)
	}
	if len(hashes) == 0 {
		return
	}
	byHash := s.readCache.getSourcesByHashes(s.Storage, hashes)
	for _, hash := range hashes {
		var hk [16]byte
		copy(hk[:], hash)
		sources := byHash[hk]
		s.stats.udpSources.answered(len(sources))
		if len(sources) == 0 {
			continue
		}
		packet, err := buildGlobFoundSources(hash, sources, format)
		if err != nil {
			continue
		}
		_ = udpSend(conn, remote, packet.Bytes(), crypt, module)
	}
}

func (s *ServerRuntime) udpGlobGetSources2(b *Buffer, remote *net.UDPAddr, conn UDPReplyConn, crypt *UDPCrypt, module string) {
	format := s.udpSourceFormat(remote)
	keys := s.parseUDPGetSources2Keys(b, NormalizeIP(remote.IP))
	if len(keys) == 0 {
		return
	}
	byKey := s.readCache.getSourcesBatch(s.Storage, keys)
	for _, k := range keys {
		sources := byKey[k]
		s.stats.udpSources.answered(len(sources))
		if len(sources) == 0 {
			continue
		}
		packet, err := buildGlobFoundSources(k.Hash[:], sources, format)
		if err != nil {
			continue
		}
		_ = udpSend(conn, remote, packet.Bytes(), crypt, module)
	}
}

// udpGlobGetSourcesIPv6 answers OP_GLOBGETSOURCES_IPV6 (0xa5) with the tag-block
// format. Payload matches OP_GLOBGETSOURCES2 (repeated hash+size). Sending this
// opcode is the opt-in, so the extended reply is safe on any arrival family.
func (s *ServerRuntime) udpGlobGetSourcesIPv6(b *Buffer, remote *net.UDPAddr, conn UDPReplyConn, crypt *UDPCrypt, module string) {
	keys := s.parseUDPGetSources2Keys(b, NormalizeIP(remote.IP))
	if len(keys) == 0 {
		return
	}
	byKey := s.readCache.getSourcesBatch(s.Storage, keys)
	for _, k := range keys {
		sources := s.v6PublishableSources(byKey[k])
		s.stats.udpSources.answered(len(sources))
		if len(sources) == 0 {
			continue
		}
		packet, err := BuildGlobFoundSourcesIPv6Packet(k.Hash[:], sources)
		if err != nil {
			continue
		}
		_ = udpSend(conn, remote, packet.Bytes(), crypt, module)
	}
}

func (s *ServerRuntime) parseUDPGetSources2Keys(b *Buffer, from net.IP) []storage.SourceLookupKey {
	var seen map[storage.SourceLookupKey]struct{}
	keys := make([]storage.SourceLookupKey, 0, min(b.Remaining()/20, maxUDPGetSourcesHashes))
	for n := 0; n < maxUDPGetSourcesHashes && b.Pos()+20 <= len(b.Bytes()); n++ {
		hash := b.Get(16)
		if len(hash) != 16 {
			break
		}
		size, err := b.GetUInt32LE()
		if err != nil {
			break
		}
		fileSize := uint64(size)
		if fileSize == 0 {
			v, err := b.GetUInt64LE()
			if err != nil {
				break
			}
			fileSize = v
		}
		var key storage.SourceLookupKey
		copy(key.Hash[:], hash)
		key.Size = fileSize
		if seen == nil {
			seen = make(map[storage.SourceLookupKey]struct{}, 4)
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		s.observeSourceAsk(from, hash)
		if s.withheldHash(key.Hash[:]) {
			continue
		}
		keys = append(keys, key)
	}
	return keys
}

// udpSourceFormat picks the classic or sentinel layout for a UDP source reply.
// The sentinel is only used when IPv6 publication is enabled and the query
// arrived over IPv6, so a legacy IPv4 client can never receive it.
func (s *ServerRuntime) udpSourceFormat(remote *net.UDPAddr) SourceFormat {
	if s.publishV6Sources() && remoteIsIPv6(remote) {
		return FormatSentinel
	}
	return FormatClassic
}

// remoteIsIPv6 reports whether a UDP sender's address is a genuine IPv6 (not an
// IPv4-mapped form).
func remoteIsIPv6(remote *net.UDPAddr) bool {
	if remote == nil {
		return false
	}
	_, ok := IPv6Bytes(remote.IP)
	return ok
}

func (s *ServerRuntime) udpGlobServStatReq(b *Buffer, remote *net.UDPAddr, conn UDPReplyConn, crypt *UDPCrypt, module string) {
	challenge, err := b.GetUInt32LE()
	if err != nil {
		return
	}
	// The payload always advertises the derived key; only the envelope key can differ.
	packet, err := s.buildStatRes(challenge, crypt.ServerKey, remote)
	if err != nil {
		return
	}
	_ = udpSend(conn, remote, packet.Bytes(), s.peerReplyCrypt(remote, crypt), module)
}

// buildStatRes builds the OP_GLOBSERVSTATRES reply for a challenge, shared by the
// plaintext stat request and the obfuscated crypt-ping bootstrap. udpKey is the
// per-client obfuscation key (deriveUDPKey), advertised at reply offset +36 so
// the client adopts it for its own obfuscated traffic. The counts are cached:
// both callers are unauthenticated and unthrottled, so serving them straight
// from the database made a status flood cost two full table scans per datagram.
//
// remote supplies the observed address reflected in the 4 trailing bytes — the field
// Lugdunum already sends and eMule discards. Taken from the socket, never from anything
// the requester claimed, which is the same rule OP_IDCHANGE's observed-IP field follows.
func (s *ServerRuntime) buildStatRes(challenge uint32, udpKey uint32, remote *net.UDPAddr) (*Buffer, error) {
	clients, files := s.counters.Counts()
	var observed net.IP
	if remote != nil {
		observed = NormalizeIP(remote.IP)
	}
	cfg := s.udp()
	return BuildGlobServStatResPacket(challenge, UDPConfig{
		Name:           cfg.Name,
		Description:    cfg.Description,
		DynIP:          cfg.DynIP,
		UDPFlags:       cfg.UDPFlags,
		UDPPortObf:     cfg.UDPPortObf,
		TCPPortObf:     cfg.TCPPortObf,
		UDPServerKey:   udpKey,
		MaxConnections: cfg.MaxConnections,
		SoftFiles:      cfg.SoftFiles,
		HardFiles:      cfg.HardFiles,
		ObservedIP:     observed,
	}, s.advertisedUsers(clients), s.advertisedFiles(files), s.advertisedLowIDs(int(s.LowIDs.Count())))
}

// udpCryptPingReply answers a server-UDP crypt-ping (see the call site in
// UDPHandler). The client sent a raw 32-bit challenge to the obfuscated port
// before it holds our UDP key; it decrypts this reply with baseKey = challenge
// (magic MAGICVALUE_UDP_SERVERCLIENT 0xA5) and reads the real key at +36
// (srchybrid/UDPSocket.cpp:159-171,377-407). So the reply is encrypted keyed on
// the challenge — not the per-client key — and written straight to the socket
// rather than through udpSend, which would re-encrypt with the per-client key.
// udpKey is the per-client key (deriveUDPKey) the reply carries at +36 for the
// client to adopt afterward.
func (s *ServerRuntime) udpCryptPingReply(data []byte, remote *net.UDPAddr, conn UDPReplyConn, udpKey uint32, module string) {
	challenge, err := NewBufferFromBytes(data).GetUInt32LE()
	if err != nil || challenge == 0 {
		// eMule never sends a zero challenge (srchybrid/ServerList.cpp:280-281) and
		// checks challenge != 0 before decrypting the reply, so a zero-keyed reply
		// would be unusable — treat it as junk.
		return
	}
	packet, err := s.buildStatRes(challenge, udpKey, remote)
	if err != nil {
		return
	}
	s.gossip().NoteInboundPingChallenge(remote, challenge)
	reply := NewUDPCrypt(true, challenge).Encrypt(packet.Bytes())
	if logging.DebugEnabled() {
		LogUDPRaw(module, "send", remote.String(), reply)
	}
	_, _ = conn.WriteToUDP(reply, remote)
}

func (s *ServerRuntime) udpServDescResOld(remote *net.UDPAddr, conn UDPReplyConn, crypt *UDPCrypt, module string) {
	packet, err := BuildServerDescResOldPacket(s.udp().Name, s.udp().Description)
	if err != nil {
		return
	}
	_ = udpSend(conn, remote, packet.Bytes(), s.peerReplyCrypt(remote, crypt), module)
}

func (s *ServerRuntime) udpServDescRes(b *Buffer, remote *net.UDPAddr, conn UDPReplyConn, crypt *UDPCrypt, module string) {
	challenge, err := b.GetUInt32LE()
	if err != nil {
		return
	}
	packet, err := BuildServerDescResPacket(challenge, UDPConfig{
		Name:         s.udp().Name,
		Description:  s.udp().Description,
		DynIP:        s.udp().DynIP,
		ServerSearch: s.udp().ServerSearch,
		Ed3k:         s.udp().Ed3k,
		ServerIPv6:   s.tcp().ServerIPv6,
		NattIPv6:     s.holePunchIPv6Features(),
	})
	if err != nil {
		return
	}
	_ = udpSend(conn, remote, packet.Bytes(), s.peerReplyCrypt(remote, crypt), module)
}

func (s *ServerRuntime) udpGlobSearchReq(b *Buffer, remote *net.UDPAddr, conn UDPReplyConn, crypt *UDPCrypt, module string) {
	expr, err := ParseSearchExpr(b)
	if err != nil {
		return
	}
	// OP_GLOBSEARCHREQ and ...REQ2 carry no tag block, so the requester cannot have
	// asked for meta rows: it gets the pseudo-hash ones only when they go to every
	// client. Kad rows are plain eD2K files and it gets those regardless.
	// A related search is TCP only (see relatedsearch.go).
	if s.queryBlocked(expr) {
		return
	}
	expr = storage.NarrowHashSearch(expr)
	if isRelatedSearch(expr) {
		return
	}
	started := time.Now()
	metaCh, cancelMeta := s.startMetaSearch(expr, false, true)
	// Withheld before the cap, or refused rows would use up result slots.
	local := s.withholdFiles(s.readCache.findBySearch(s.Storage, expr))
	files := capUDPSearchResults(s.withholdFiles(mergeMetaResultsCapped(local, metaCh, cancelMeta, maxUDPSearchResults)))
	s.stats.udpSearch.answered(len(files))
	s.stats.searchTime.observe(time.Since(started))
	if len(files) == 0 {
		return
	}
	packets, err := BuildGlobSearchResPackets(files)
	if err != nil {
		return
	}
	for _, packet := range packets {
		_ = udpSend(conn, remote, packet.Bytes(), crypt, module)
	}
}

func (s *ServerRuntime) udpGlobSearchReq3(b *Buffer, remote *net.UDPAddr, conn UDPReplyConn, crypt *UDPCrypt, module string) {
	// GetTags aborts mid-loop on a malformed tag and Buffer has no rewind, so
	// discarding this error left the read pointer at an arbitrary offset inside
	// a half-consumed tag — and ParseSearchExpr then built a query out of tag
	// payload bytes. Bail instead; the tag block is mandatory for this opcode,
	// so a failure here means the datagram is not parseable.
	tags, err := b.GetTags()
	if err != nil {
		logging.Warnf("udp glob search tags decode failed remote=%s err=%v", remote, err)
		return
	}
	expr, err := ParseSearchExpr(b)
	if err != nil {
		return
	}
	flags := udpSearchFlags(tags)
	metaCapable := flags&SrvCapUDPMetaSearch != 0
	if s.queryBlocked(expr) {
		return
	}
	expr = storage.NarrowHashSearch(expr)
	if isRelatedSearch(expr) {
		return
	}
	// SrvCapUDPNoMeta declines every catalogue row: the client already holds them
	// from other servers in its global search, so no lookup is made at all. It wins
	// over metaCapable and over advertiseToLegacyClients.
	var (
		metaCh     <-chan []storage.File
		cancelMeta context.CancelFunc
	)
	started := time.Now()
	if flags&SrvCapUDPNoMeta == 0 {
		metaCh, cancelMeta = s.startMetaSearch(expr, metaCapable, true)
	}
	local := s.withholdFiles(s.readCache.findBySearch(s.Storage, expr))
	files := capUDPSearchResults(s.withholdFiles(mergeMetaResultsCapped(local, metaCh, cancelMeta, maxUDPSearchResults)))
	s.stats.udpSearch.answered(len(files))
	s.stats.searchTime.observe(time.Since(started))
	if len(files) == 0 {
		return
	}
	packets, err := BuildGlobSearchResPackets(files)
	if err != nil {
		return
	}
	for _, packet := range packets {
		_ = udpSend(conn, remote, packet.Bytes(), crypt, module)
	}
}

// peerReplyCrypt returns the crypt a server-protocol reply (0x97, 0xA3, 0xA1) to remote
// must be sent with. That is crypt, the per-address derived key, except when gossip
// shares the tcp+12 socket and remote is a peer server: a Lugdunum peer decrypts
// anything from that port with its last crypt-ping challenge instead, see
// GossipHandler.NoteInboundPingChallenge.
func (s *ServerRuntime) peerReplyCrypt(remote *net.UDPAddr, crypt *UDPCrypt) *UDPCrypt {
	if crypt == nil || crypt.Status != CsEncrypting {
		return crypt
	}
	if key, ok := s.gossip().ReplyKeyFor(remote); ok {
		return NewUDPCrypt(true, key)
	}
	return crypt
}

func udpSend(conn UDPReplyConn, remote *net.UDPAddr, data []byte, crypt *UDPCrypt, module string) error {
	if logging.DebugEnabled() {
		LogUDPRaw(module, "send", remote.String(), data)
	}
	if crypt != nil && crypt.Status == CsEncrypting {
		data = crypt.Encrypt(data)
	}
	_, err := conn.WriteToUDP(data, remote)
	return err
}

func fileFromRecord(record FileRecord, info storage.ClientInfo) storage.File {
	// storage.File.Completed is a per-source boolean on the way in (the engines
	// store it as sources.complete) and a per-file aggregate on the way out
	// (recomputed as SUM(complete)). Only the (id, port) sentinel says anything
	// about *this* source, so it is the only thing allowed to set it.
	//
	// The "completesources" tag is the client's count of OTHER complete sources
	// it knows of. Feeding it in here meant a client that had the whole file but
	// knew of no other complete copy — legal, and it sends completesources=0 —
	// had its own completeness discarded. Letting a client-supplied count reach
	// a boolean column also let it inflate files.completed for a file it does
	// not have, so the tag is advisory and deliberately ignored.
	file := storage.File{
		Hash:       record.Hash,
		Name:       record.Name,
		Size:       record.Size,
		Type:       record.Type,
		Sources:    record.Sources,
		Title:      record.Title,
		Artist:     record.Artist,
		Album:      record.Album,
		Runtime:    record.Length,
		Bitrate:    record.Bitrate,
		Codec:      record.Codec,
		SourceID:   info.ID,
		SourcePort: info.Port,
	}
	if record.Complete {
		file.Completed = 1
	}
	if file.Type == "" && file.Name != "" {
		file.Type = GetFileType(file.Name)
	}
	return file
}

// udpOpcodeEnabled reports whether an extended UDP opcode may be served, and
// logs the refusal. Extended UDP is the cheapest amplification surface the
// server has — one small datagram can trigger a source lookup per hash — so a
// refusal is worth seeing in the log.
func (s *ServerRuntime) udpOpcodeEnabled(enabled bool, code uint8, remote *net.UDPAddr) bool {
	if !enabled {
		logging.Debugf("udp opcode disabled by config remote=%s opcode=0x%x", remote, code)
		return false
	}
	// Every opcode gated here answers one small datagram with many: the source
	// address is spoofable, so without a per-address budget the server is an
	// amplifier aimed wherever an attacker likes.
	//
	// The bot detector sees the query first: the limiter would otherwise hide every
	// rate above its own budget from it.
	key := addressKey(remote.IP)
	s.observeUDPQuerier(key)
	if !s.udpLimiter.Allow(key) {
		s.blocks.rateLimited.Add(1)
		logging.Debugf("udp opcode rate limited remote=%s opcode=0x%x", remote, code)
		return false
	}
	return true
}

// addressKey is the per-address bucket for rate and connection limits: the IPv4
// address, or the /64 of an IPv6 one, which one subscriber usually holds whole.
func addressKey(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String()
}

func splitHost(addr string) string {
	if strings.Contains(addr, ":") {
		host, _, err := net.SplitHostPort(addr)
		if err == nil {
			return host
		}
	}
	return addr
}

func tcpModule(enableCrypt bool) string {
	if enableCrypt {
		return "tcp-obfs"
	}
	return "tcp"
}

func opNameGetSources(obfuscated bool) string {
	if obfuscated {
		return "OP_GETSOURCES_OBFU"
	}
	return "OP_GETSOURCES"
}

// cryptPingMaxLen bounds a server-UDP crypt-ping: eMule sends a 4-byte challenge
// plus up to 15 random padding bytes (srchybrid/ServerList.cpp:277).
const cryptPingMaxLen = 4 + 15

// isCryptPing reports whether an undecryptable datagram on the obfuscated UDP
// listener is short enough to be a raw crypt-ping challenge. Length is the only
// signal available — the challenge is random bytes with no framing — but a false
// positive only costs one stat-reply datagram, on par with the plaintext
// OP_GLOBSERVSTATREQ this server already answers unthrottled.
func isCryptPing(data []byte) bool {
	return len(data) >= 4 && len(data) <= cryptPingMaxLen
}

func formatNamedTags(tags []NamedTag, limit int) string {
	if len(tags) == 0 {
		return "[]"
	}
	if limit <= 0 {
		limit = 32
	}
	n := len(tags)
	if n > limit {
		n = limit
	}
	parts := make([]string, 0, n+1)
	for i := 0; i < n; i++ {
		parts = append(parts, fmt.Sprintf("%s=%v", tags[i].Name, tags[i].Value))
	}
	if len(tags) > n {
		parts = append(parts, fmt.Sprintf("...+%d", len(tags)-n))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func formatSearchExpr(expr *storage.SearchExpr) string {
	if expr == nil {
		return "<nil>"
	}
	switch expr.Kind {
	case storage.SearchText:
		return fmt.Sprintf("TEXT(%q)", expr.Text)
	case storage.SearchString:
		return fmt.Sprintf("STRING(tag=0x%x,val=%q)", expr.TagType, expr.ValueString)
	case storage.SearchUInt32:
		return fmt.Sprintf("U32(tag=0x%x,val=%d)", expr.TagType, expr.ValueUint)
	case storage.SearchUInt64:
		return fmt.Sprintf("U64(tag=0x%x,val=%d)", expr.TagType, expr.ValueUint)
	case storage.SearchHash:
		if expr.ValueUint == 0 {
			return fmt.Sprintf("HASH(%x)", expr.ValueString)
		}
		return fmt.Sprintf("HASH(%x,size=%d)", expr.ValueString, expr.ValueUint)
	case storage.SearchRelated:
		return fmt.Sprintf("RELATED(%d)", len(expr.Related))
	case storage.SearchAnd:
		return fmt.Sprintf("AND(%s,%s)", formatSearchExpr(expr.Left), formatSearchExpr(expr.Right))
	case storage.SearchOr:
		return fmt.Sprintf("OR(%s,%s)", formatSearchExpr(expr.Left), formatSearchExpr(expr.Right))
	case storage.SearchAndNot:
		return fmt.Sprintf("ANDNOT(%s,%s)", formatSearchExpr(expr.Left), formatSearchExpr(expr.Right))
	default:
		return fmt.Sprintf("UNKNOWN(kind=%d)", expr.Kind)
	}
}

// loginFlags returns the CT_SERVER_FLAGS capability bitmask (tag "flags",
// code 0x20) from an OP_LOGINREQUEST tag set, or 0 if the client sent none.
// eMule packs its zlib/unicode/large-file and crypt capabilities here
// (srchybrid/ServerConnect.cpp). Integer tags decode to uint64; truncating to
// uint32 keeps every real flag bit — saturating (as tagUint32 does for magnitude
// fields) would be wrong for a bitmask, setting bits the client never advertised.
func loginFlags(tags []NamedTag) uint32 {
	for _, t := range tags {
		if t.Name != "flags" {
			continue
		}
		if v, ok := t.Value.(uint64); ok {
			return uint32(v)
		}
		return 0
	}
	return 0
}

// dialBackSource is the source IP of a dial-back probe: the configured bind address
// (localBindForNetwork), or on a wildcard bind the address the client's own
// connection arrived on, when the families match. eMule holds back its answer to a
// probe from another IP than the one it logged in to (AwaitingTestFromIP), and on a
// host running several servers the kernel's choice can be another server's address.
// nil lets the dialer pick.
func dialBackSource(network, address string, inbound net.Addr) net.IP {
	if ip := localBindForNetwork(network, address); ip != nil {
		return ip
	}
	tcpAddr, ok := inbound.(*net.TCPAddr)
	if !ok || tcpAddr == nil || tcpAddr.IP.IsUnspecified() {
		return nil
	}
	switch network {
	case "tcp4":
		return tcpAddr.IP.To4()
	case "tcp6":
		return nativeIPv6(tcpAddr.IP)
	}
	return nil
}

// localBindForNetwork returns the configured bind address as a source IP for an
// outbound probe, but only when its family matches the dial network and it is not
// a wildcard. A mismatched or wildcard bind returns nil so the dialer picks the
// source itself.
func localBindForNetwork(network, address string) net.IP {
	if address == "" || address == "0.0.0.0" || address == "::" {
		return nil
	}
	ip := net.ParseIP(address)
	if ip == nil {
		return nil
	}
	isV4 := ip.To4() != nil
	switch network {
	case "tcp4":
		if isV4 {
			return ip
		}
	case "tcp6":
		if !isV4 {
			return ip
		}
	}
	return nil
}

// loginEd3k returns the client's ed3k node ID from the CT_ED3K (0xe3) login tag, a
// 16-byte hash (spec docs/ed2k-tags.md §2), or nil when absent or of another form.
func loginEd3k(tags []NamedTag) []byte {
	for _, t := range tags {
		if t.Name != "ed3k" {
			continue
		}
		if b, ok := t.Value.([]byte); ok && len(b) == 16 && t.Type == TypeHash {
			return append([]byte(nil), b...)
		}
		return nil
	}
	return nil
}

// loginIPv6 extracts the client's public IPv6 from the CT_MOD_IP_V6 (0xae) login
// tag, which decodes as a 16-byte hash value (tag name "ipv6"). It returns the
// validated public address bytes (nil if absent or not globally routable) and a
// separate present flag: the *presence* of the tag — even with an unusable value
// — signals the client understands the IPv6 source formats, which is what gates
// sending it sentinel sources. eMuleAI ServerConnect.cpp:220-223.
//
// Deliberately unlike aMule, which sends only a proven address here and an unproven
// one in OP_IPV6_UPDATE: eMuleQt sends its address at login always, and this server
// probes the login address just like an update (handleIPv6Update), so both work.
func loginIPv6(tags []NamedTag) (addr []byte, present bool) {
	for _, t := range tags {
		if t.Name != "ipv6" {
			continue
		}
		present = true
		// CT_MOD_IP_V6 is a HASH (ipv6-spec.md); a 16-byte BLOB or BSOB is not it.
		b, ok := t.Value.([]byte)
		if !ok || len(b) != 16 || t.Type != TypeHash {
			return nil, true
		}
		if !IsPublicIPv6(net.IP(b)) {
			return nil, true
		}
		return append([]byte(nil), b...), true
	}
	return nil, false
}

// v6ProbeRequired reports whether the login path has to dial back to decide the
// client's IPv6 reachability rather than simply trusting the address. This holds
// for a session that arrived over IPv6 too: an outbound connection proves only
// that the client can reach us. A stateful IPv6 firewall — the default on most
// home routers — still drops the unsolicited SYN a peer sends to the eD2K port,
// and the existing session opens no hole for it, since the dial-back targets the
// listen port from a fresh source port and so matches no tracked connection. Only
// turning probing off skips the dial.
func (c *tcpClient) v6ProbeRequired(v6Len int) bool {
	return c.server.publishV6Sources() && v6Len == 16 && c.server.tcp().ProbeIPv6
}

// ipv6Reflection returns the two per-session IPv6 fields of OP_SERVERIDENT: the
// address the server observed this session on (CT_MOD_YOUR_IP) and the
// IPv6Status* bitfield summarising what it knows about the session's IPv6.
//
// The reflected address is only ever one the server *observed*, so it is emitted
// solely for a session that actually arrived over IPv6 — echoing back the
// CT_MOD_IP_V6 the client sent us would teach it nothing. That leaves the
// v4-connected dual-stack client, and the status bitfield is what serves it: it
// reports the dial-back verdict for the address that client advertised.
//
// Both are omitted for a server with IPv6 turned off, so such a server keeps
// emitting the pre-reflection packet byte for byte.
func (c *tcpClient) ipv6Reflection() (peerV6 []byte, status uint8) {
	if !c.server.ipv6Enabled() {
		return nil, 0
	}
	if c.connectedV6 && IsPublicIPv6(c.peerIP) {
		if b, ok := IPv6Bytes(c.peerIP); ok {
			peerV6 = append([]byte(nil), b[:]...)
		}
	}
	// The verdict only exists once login has settled it, and only when v6 source
	// publication is on — that is the code path that computes it. The isLogged check is
	// now belt and braces: the route it was written for, an OP_GETSERVERLIST arriving
	// before OP_LOGINREQUEST, is refused by the login gate in handleED2K, so the only
	// remaining caller is handShake, which sets c.logged before it sends the ident. Kept
	// because sendServerIdent must never emit a verdict the login path has not computed.
	if !c.server.publishV6Sources() || !c.isLogged() {
		return peerV6, 0
	}
	c.infoMu.RLock()
	defer c.infoMu.RUnlock()
	return peerV6, c.ipv6StatusLocked()
}

// cryptOptionsFromLoginFlags maps the login capability bits to the per-source
// OP_FOUNDSOURCES_OBFU options byte: 0x01 supports, 0x02 requests, 0x04 requires
// obfuscation (srchybrid/ServerSocket.cpp:558-560).
func cryptOptionsFromLoginFlags(flags uint32) byte {
	var b byte
	if flags&FlagSupportCrypt != 0 {
		b |= 0x01
	}
	if flags&FlagRequestCrypt != 0 {
		b |= 0x02
	}
	if flags&FlagRequireCrypt != 0 {
		b |= 0x04
	}
	return b
}

// sessionByHash returns the logged-in connection indexed under a user hash, or nil.
func (s *ServerRuntime) sessionByHash(hash []byte) *tcpClient {
	if len(hash) != 16 {
		return nil
	}
	var key [16]byte
	copy(key[:], hash)
	s.sessionsMu.RLock()
	defer s.sessionsMu.RUnlock()
	return s.sessionsByHash[key]
}

// hashHeldLocally reports whether a session of this process holds hash: one logged
// in, or one between Storage.Connect and registerSession in handShake. A storage row
// online without either has nobody serving it.
func (s *ServerRuntime) hashHeldLocally(hash []byte) bool {
	if len(hash) != 16 {
		return false
	}
	var key [16]byte
	copy(key[:], hash)
	s.sessionsMu.RLock()
	defer s.sessionsMu.RUnlock()
	return s.sessionsByHash[key] != nil || s.handshaking[key] > 0
}

// beginHandshake marks hash as held by a handshake in progress until the returned
// func runs.
func (s *ServerRuntime) beginHandshake(hash []byte) func() {
	if len(hash) != 16 {
		return func() {}
	}
	var key [16]byte
	copy(key[:], hash)
	s.sessionsMu.Lock()
	if s.handshaking == nil {
		s.handshaking = make(map[[16]byte]int)
	}
	s.handshaking[key]++
	s.sessionsMu.Unlock()
	return func() {
		s.sessionsMu.Lock()
		if s.handshaking[key]--; s.handshaking[key] <= 0 {
			delete(s.handshaking, key)
		}
		s.sessionsMu.Unlock()
	}
}

// ReleaseOrphanedRows takes offline every client storage still has online that no
// session of this process holds. A handover successor runs it once the sessions it
// inherited are registered, before it accepts a login: its storage kept the
// predecessor's online flags (storage.Config.KeepOnline), and so every row a failed
// Disconnect or an unexported session left behind. Without it those rows outlived
// every handover, inflated the user count, and refused their users as already
// connected until a cold restart.
func (s *ServerRuntime) ReleaseOrphanedRows() {
	start := time.Now()
	released, err := s.Storage.ReleaseOrphans(s.hashHeldLocally)
	took := time.Since(start).Round(time.Millisecond)
	if err != nil {
		logging.Warnf("handoff: releasing orphaned storage rows failed after %d in %s: %v", len(released), took, err)
		return
	}
	if len(released) > 0 {
		logging.Infof("handoff: released %d orphaned storage row(s) no session holds in %s", len(released), took)
	}
}

// replaceSameIPSession closes and releases the live session for hash when it was opened
// from this connection's IP, so the caller's login can take its place. A session from any
// other address is left alone. Two connections without a known address never match.
//
// The release runs here, synchronously, rather than being left to the old read loop:
// MySQL keeps one clients.id per hash and MongoDB disconnects by hash, so an old
// Storage.Disconnect landing after the new Storage.Connect would mark the new session
// offline. releaseOnce then turns the old loop's own deferred release into a no-op.
func (c *tcpClient) replaceSameIPSession(hash []byte) {
	old := c.server.sessionByHash(hash)
	if old == nil || old == c || c.peerIP == nil || !old.peerIP.Equal(c.peerIP) {
		return
	}
	oldInfo := old.snapshotInfo()
	logging.Infof("login replaces stale session remote=%s hash=%x oldID=%d oldStoreID=%d",
		c.remoteHost(), hash, oldInfo.ID, oldInfo.StoreID)
	old.closeWithReason("replaced-by-relogin")
	old.releaseSession()
	c.server.waitPendingDisconnect(hash)
}

// staleSessionProbeWait is how long a duplicate login waits for the session it
// collides with to fail the probe. A crashed client's host answers the probe with a
// TCP reset within one round trip, so this only has to cover a slow path.
const staleSessionProbeWait = 2 * time.Second

// staleSessionProbeTick is how often the wait re-checks whether the session is gone.
const staleSessionProbeTick = 20 * time.Millisecond

// probeStaleSession pokes the live local session for hash with an OP_SERVERSTATUS
// and waits up to staleProbeWait for it to be released. The packet is one a live
// client accepts at any time and acts on silently. A session whose client process
// is gone gets a TCP reset from the client's host instead, its read loop fails, and
// its release frees the hash for this login. A session whose path is dead entirely
// sends no reset and stays until TCP keepalive or the idle timeout reaps it.
//
// The caller re-checks storage afterwards. A hash with no local session behind it is
// not probed: the caller releases that row as orphaned.
func (c *tcpClient) probeStaleSession(hash []byte) {
	old := c.server.sessionByHash(hash)
	if old == nil || old == c {
		return
	}
	wait := c.server.staleProbeWait
	if wait <= 0 {
		wait = staleSessionProbeWait
	}
	logging.Debugf("probing session held by duplicate login remote=%s hash=%x oldRemote=%s",
		c.remoteHost(), hash, old.remoteHost())
	// A failed write closes the old socket itself (see writeRaw), so its read loop
	// releases it without waiting for the reset.
	old.sendServerStatus()
	deadline := time.Now().Add(wait)
	for c.server.sessionByHash(hash) == old {
		if !time.Now().Before(deadline) {
			return
		}
		time.Sleep(staleSessionProbeTick)
	}
	// releaseSession drops the hash index entry before the storage row, both under
	// storeMu; taking it once means the row is gone too when the caller re-checks.
	old.storeMu.Lock()
	old.storeMu.Unlock() //nolint:staticcheck // empty critical section waits out the release
	logging.Infof("duplicate login found the held session dead remote=%s hash=%x oldRemote=%s",
		c.remoteHost(), hash, old.remoteHost())
}

// releaseSession frees everything a session holds — its LowID, its hash index entry and
// its storage row — closes the socket and logs the close. Runs once however many callers
// reach it; see releaseOnce.
func (c *tcpClient) releaseSession() {
	c.releaseOnce.Do(func() {
		c.keepPendingResults(nil, time.Time{})
		c.server.natCallback.dropSession(c)
		c.server.sessionTokens.drop(c)
		if c.handedOff.Load() {
			// The successor serves the session on its own copy of the socket; closing
			// this one sends the client nothing.
			_ = c.conn.Close()
			info := c.snapshotInfo()
			logging.Debugf("tcp session handed off remote=%s id=%d storeID=%d", c.remoteHost(), info.ID, info.StoreID)
			return
		}
		// Under storeMu, so a firewall recheck (promoteSession) cannot move the ID
		// between reading and freeing it.
		c.storeMu.Lock()
		c.released = true
		c.infoMu.RLock()
		hadLowID, wasLogged := c.hasLowID, c.logged
		c.infoMu.RUnlock()
		info := c.snapshotInfo()
		if hadLowID {
			c.server.LowIDs.Remove(info.ID)
		}
		if wasLogged {
			c.server.unregisterSession(info.Hash, c)
			c.server.dispatchDisconnect(info)
		}
		c.storeMu.Unlock()
		_ = c.conn.Close()
		c.server.stats.ended(c.getCloseReason(), wasLogged, time.Since(c.connectedAt))
		logging.Infof("tcp session closed remote=%s id=%d lowID=%t storeID=%d reason=%s",
			c.remoteHost(), info.ID, info.LowID, info.StoreID, c.getCloseReason())
	})
}

// v6PublishableSources strips the IPv6 addresses from sources unless the server
// publishes them (ipv6.publishSources), leaving the classic IPv4 list in the IPv6
// reply form.
func (s *ServerRuntime) v6PublishableSources(sources []storage.Source) []storage.Source {
	if s.publishV6Sources() {
		return sources
	}
	out := make([]storage.Source, len(sources))
	for i, src := range sources {
		src.IPv6, src.IPv6Reachable = nil, false
		out[i] = src
	}
	return out
}

// addFiles publishes an offer batch unless the session has been released.
func (c *tcpClient) addFiles(batch []storage.File, info storage.ClientInfo) {
	c.storeMu.Lock()
	defer c.storeMu.Unlock()
	if c.released {
		return
	}
	c.server.Storage.AddFiles(batch, info)
	c.server.readCache.invalidateHashes(batch)
}

// declaredFileCount peeks at the record count an OP_OFFERFILES payload starts with,
// without moving the read pointer.
func declaredFileCount(data *Buffer) (uint32, bool) {
	rest := data.Bytes()[data.Pos():]
	if len(rest) < 4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(rest), true
}

// withinSoftLimit returns the files of one offer the soft limit lets through, in
// order, and how many it held back. A file the session already sources always
// passes; a new one passes while the session sources fewer than softLimit files.
//
// The common case is one cheap call: while everything offered fits under the limit
// even if all of it is new, nothing has to be told apart. Only a packet that could
// cross the limit asks storage which of its files are already there.
func (c *tcpClient) withinSoftLimit(batch []storage.File, info storage.ClientInfo, softLimit int) ([]storage.File, int) {
	if softLimit <= 0 || len(batch) == 0 {
		return batch, 0
	}
	have := c.server.Storage.OfferedCount(info)
	if have+len(batch) <= softLimit {
		return batch, 0
	}
	known := c.server.Storage.HasOffered(info, batch)
	type fileKey struct {
		hash [16]byte
		size uint64
	}
	// A file listed twice in one packet is one file: its first record takes the
	// budget and the rest ride on it.
	admitted := make(map[fileKey]struct{})
	room := softLimit - have
	kept, skipped := batch[:0], 0
	for i, file := range batch {
		key := fileKey{size: file.Size}
		copy(key.hash[:], file.Hash)
		_, again := admitted[key]
		switch {
		case again || (i < len(known) && known[i]):
		case room > 0:
			room--
			admitted[key] = struct{}{}
		default:
			skipped++
			continue
		}
		kept = append(kept, file)
	}
	return kept, skipped
}

// capUDPSearchResults trims a UDP search answer to maxUDPSearchResults files.
func capUDPSearchResults(files []storage.File) []storage.File {
	if len(files) > maxUDPSearchResults {
		return files[:maxUDPSearchResults]
	}
	return files
}

// udpSecret is the secret client UDP keys are derived from: UDPSecret, or the legacy
// UDPServerKey when none was loaded.
func (s *ServerRuntime) udpSecret() []byte {
	if len(s.udp().UDPSecret) > 0 {
		return s.udp().UDPSecret
	}
	return LegacyUDPSecret(s.udp().UDPServerKey)
}

// setDefaults fills the zero values that mean "use the default".
func (t *TCPRuntimeConfig) setDefaults() {
	if t.ServerStatusInterval <= 0 {
		t.ServerStatusInterval = defaultServerStatusInterval
	}
	if t.MoreResultsMax == 0 {
		t.MoreResultsMax = defaultMoreResultsMax
	}
	if t.MoreResultsTTL <= 0 {
		t.MoreResultsTTL = defaultMoreResultsTTL
	}
	if t.RelatedMinClients <= 0 {
		t.RelatedMinClients = defaultRelatedMinClients
	}
}

// keepPendingResults keeps rows for OP_QUERY_MORE_RESULT until expires, capped at
// MoreResultsMax and stored as compressed pointer-free bytes to cut RAM and GC cost.
func (c *tcpClient) keepPendingResults(rows []storage.File, expires time.Time) {
	rows = rows[:min(len(rows), max(c.server.tcp().MoreResultsMax, 0))]
	next := newPendingSearch(rows, expires)
	prev := c.pendingResults.Swap(next)
	delta := next.bytes() - prev.bytes()
	if delta != 0 && c.server != nil {
		c.server.pendingBytes.Add(delta)
	}
}

func (c *tcpClient) clearPendingIf(ps *pendingSearch) bool {
	if ps == nil {
		return false
	}
	if !c.pendingResults.CompareAndSwap(ps, nil) {
		return false
	}
	if c.server != nil {
		c.server.pendingBytes.Add(-ps.bytes())
	}
	return true
}

// pendingRows returns the rows kept for OP_QUERY_MORE_RESULT, nil with none.
func (c *tcpClient) pendingRows() []storage.File {
	if p := c.pendingResults.Load(); p != nil {
		return p.rows()
	}
	return nil
}

// pendingCount reports how many pending rows are kept without decompressing.
func (c *tcpClient) pendingCount() int {
	if p := c.pendingResults.Load(); p != nil {
		return p.count
	}
	return 0
}

// dropExpiredResults drops the kept rows once their deadline has passed. Called by the
// status loop (statusloop.go), so an idle session frees them too, and by the More handler.
func (c *tcpClient) dropExpiredResults(now time.Time) {
	if p := c.pendingResults.Load(); p != nil && !now.Before(p.expires) {
		c.clearPendingIf(p)
	}
}

// readBufSize is the size of one read. The buffer is held only while the bytes are
// handled, so a larger one would not cost an idle session anything.
const readBufSize = 4096

// readBufPool holds the read loop's buffers. Nothing may keep a reference into one
// past handleBytes: Packet, the header remainder and the crypt state copy what they
// keep, as they had to when each session reused its own buffer.
var readBufPool = sync.Pool{New: func() any {
	b := make([]byte, readBufSize)
	return &b
}}

// errReadZero is a Read that returned neither bytes nor an error.
var errReadZero = errors.New("read-zero")

// armReadDeadline sets the read deadline for the next wait and reports whether the
// session is still before login. Clears a previously armed loginDeadline once
// logged in when DisconnectTimeout == 0.
//
//go:noinline
func (c *tcpClient) armReadDeadline(loginDeadline time.Time) bool {
	var deadline time.Time
	if c.server.tcp().DisconnectTimeout > 0 {
		deadline = time.Now().Add(c.server.tcp().DisconnectTimeout)
	}
	preLogin := !loginDeadline.IsZero() && !c.isLogged()
	if preLogin && (deadline.IsZero() || loginDeadline.Before(deadline)) {
		deadline = loginDeadline
	}
	if !deadline.IsZero() {
		_ = c.conn.SetReadDeadline(deadline)
		c.deadlineArmed = true
	} else if c.deadlineArmed {
		_ = c.conn.SetReadDeadline(time.Time{})
		c.deadlineArmed = false
	}
	return preLogin
}

// readAndHandle reads what has arrived into a pooled buffer and handles it.
//
//go:noinline
func (c *tcpClient) readAndHandle() error {
	bp := readBufPool.Get().(*[]byte)
	defer readBufPool.Put(bp)
	n, err := c.conn.Read(*bp)
	if err != nil {
		return err
	}
	if n == 0 {
		return errReadZero
	}
	c.server.stats.tcpInBytes.Add(uint64(n))
	c.handleBytes((*bp)[:n])
	return nil
}

// offStack runs f on a goroutine of its own and waits for it, so the stack f grows
// is not the caller's; see tcpClient.run. The channel orders f's work before what
// the caller does next, as if it had run inline.
//
//go:noinline
func offStack(f func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	<-done
}

// readFailed handles an error from the wait or the read: a timeout while a handover
// round runs parks the session, anything else ends it with the reason recorded. It
// reports whether the loop goes on.
//
//go:noinline
func (c *tcpClient) readFailed(err error, preLogin bool) bool {
	if round := c.server.parking.Load(); round != nil && isTimeout(err) {
		return c.park(round)
	}
	if errors.Is(err, errReadZero) {
		c.setCloseReason("read-zero")
	} else if errors.Is(err, io.EOF) {
		c.setCloseReason("peer-closed")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() && preLogin {
		c.setCloseReason(fmt.Sprintf("login-timeout(%s)", c.server.tcp().LoginTimeout))
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		c.setCloseReason(fmt.Sprintf("read-timeout(%s)", c.server.tcp().DisconnectTimeout))
	} else {
		c.setCloseReason(fmt.Sprintf("read-error: %v", err))
	}
	return false
}

// admitTCP runs the checks on a new connection and builds its session, nil when the
// connection was refused and closed. slot is the per-IP key to release at the end,
// "" when none was taken.
//
//go:noinline
func (s *ServerRuntime) admitTCP(conn net.Conn, enableCrypt bool) (*tcpClient, string) {
	// Filtered before newTCPClient, so a blocked address is closed without a byte
	// being read or a session goroutine, status-loop slot or crypt state being created.
	// Closing silently rather than sending OP_SERVERMESSAGE first is deliberate: the
	// reply would cost a round trip to an address we have already decided not to
	// serve, and it tells a scanner it found an eD2K server.
	if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		if blocked, reason := s.blockedPeer(NormalizeIP(tcpAddr.IP)); blocked {
			logging.Debugf("tcp connection refused remote=%s reason=%s", tcpAddr.IP, reason)
			_ = conn.Close()
			return nil, ""
		}
	}
	// Record every accepted address so gossip can refuse to admit a client as a peer.
	// Placed after the filter so a blocked address is not tracked at all.
	if g := s.gossip(); g != nil {
		if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			g.NoteClient(tcpAddr.IP)
		}
	}
	slot := ""
	if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		key := addressKey(NormalizeIP(tcpAddr.IP))
		if !s.acquireConnSlot(key) {
			s.blocks.connLimit.Add(1)
			logging.Debugf("tcp connection refused remote=%s reason=per-ip-limit(%d)", tcpAddr.IP, s.tcp().MaxConnsPerIP)
			_ = conn.Close()
			return nil, ""
		}
		slot = key
	}
	s.stats.connections.Add(1)
	client := newTCPClient(s, conn, enableCrypt)
	s.trackSession(client)
	return client, slot
}

// endTCP undoes admitTCP once the read loop has ended.
//
//go:noinline
func (s *ServerRuntime) endTCP(client *tcpClient, slot string) {
	s.untrackSession(client)
	if slot != "" {
		s.releaseConnSlot(slot)
	}
}

// encrypted reports whether the client obfuscates this session. The plain port takes
// obfuscated connections too, so the listener does not tell.
func (c *tcpClient) encrypted() bool {
	if c.crypt == nil {
		return false
	}
	_, encrypting := c.crypt.SendCipher()
	return encrypting
}

// module is the session's log module: "tcp-obfs" for the obfuscated listener, where
// every session has a crypt, "tcp" for the plain one.
func (c *tcpClient) module() string {
	return tcpModule(c.crypt != nil)
}

// remoteHost is the session's remote address for log lines. Its String formats
// peerIP only when a line is printed; boxing the pointer into a log argument
// allocates nothing.
func (c *tcpClient) remoteHost() *sessionHost {
	return (*sessionHost)(c)
}

// sessionHost formats a session's remote address; see remoteHost.
type sessionHost tcpClient

// String is peerIP, or for a connection that is not TCP (a test pipe) the host of
// its RemoteAddr.
func (h *sessionHost) String() string {
	c := (*tcpClient)(h)
	if c.peerIP != nil {
		return c.peerIP.String()
	}
	if c.conn != nil {
		if addr := c.conn.RemoteAddr(); addr != nil {
			return splitHost(addr.String())
		}
	}
	return ""
}

// logPacket debug-logs a received packet. The address is formatted only when debug
// logging is on.
func (c *tcpClient) logPacket(dir string, protocol, opcode uint8, payload []byte) {
	if logging.DebugEnabled() {
		LogTCPPacket(c.module(), dir, c.remoteHost().String(), protocol, opcode, payload)
	}
}

// errProbePortZero fails a dial-back to a client that advertised port 0.
var errProbePortZero = errors.New("client port is 0")

// probeStepError names the dial-back step that failed. Unlike fmt.Errorf it builds
// the message only when it is printed: a LowID login fails its probe, and with
// info logging off the message was never read.
type probeStepError struct {
	step string
	err  error
}

func (e *probeStepError) Error() string { return e.step + ": " + e.err.Error() }
func (e *probeStepError) Unwrap() error { return e.err }

// probeTarget is the host:port a dial-back connects to.
func probeTarget(host string, port uint16) string {
	return net.JoinHostPort(host, strconv.Itoa(int(port)))
}

// isHashConnected checks whether hash currently has an active session. On remote
// DB engines (single-writer mode, where Init resets online flags and Connect
// upserts on UNIQUE(hash)), the local session + handshake table is authoritative
// and avoids 2-4 synchronous DB IsConnected round-trips on every TCP login.
func (s *ServerRuntime) isHashConnected(hash []byte) bool {
	if s.hashHeldLocally(hash) {
		return true
	}
	if s.asyncDisconnect {
		return false
	}
	return s.Storage.IsConnected(storage.ClientInfo{Hash: hash})
}

func (s *ServerRuntime) startDisconnectWorkers() {
	s.disconnectOnce.Do(func() {
		s.disconnectCh = make(chan disconnectJob, disconnectQueueSize)
		for range disconnectWorkers {
			go func() {
				for job := range s.disconnectCh {
					if job.prev != nil {
						<-job.prev.done
					}
					s.Storage.Disconnect(job.info)
					s.pendingDiscMu.Lock()
					if s.pendingDisc[job.key] == job.p {
						delete(s.pendingDisc, job.key)
					}
					s.pendingDiscMu.Unlock()
					close(job.p.done)
					s.disconnectWG.Done()
				}
			}()
		}
	})
}

func (s *ServerRuntime) dispatchDisconnect(info storage.ClientInfo) {
	if !s.asyncDisconnect || len(info.Hash) != 16 {
		s.Storage.Disconnect(info)
		return
	}
	s.startDisconnectWorkers()
	var key [16]byte
	copy(key[:], info.Hash)
	p := &pendingDisconnect{done: make(chan struct{})}
	s.pendingDiscMu.Lock()
	if s.pendingDisc == nil {
		s.pendingDisc = make(map[[16]byte]*pendingDisconnect)
	}
	prev := s.pendingDisc[key]
	s.pendingDisc[key] = p
	s.pendingDiscMu.Unlock()

	s.disconnectWG.Add(1)
	job := disconnectJob{info: info, key: key, p: p, prev: prev}
	select {
	case s.disconnectCh <- job:
	default:
		// Queue saturated: run synchronously so a disconnect is never dropped.
		if prev != nil {
			<-prev.done
		}
		s.Storage.Disconnect(info)
		s.pendingDiscMu.Lock()
		if s.pendingDisc[key] == p {
			delete(s.pendingDisc, key)
		}
		s.pendingDiscMu.Unlock()
		close(p.done)
		s.disconnectWG.Done()
	}
}

func (s *ServerRuntime) waitPendingDisconnect(hash []byte) {
	if !s.asyncDisconnect || len(hash) != 16 {
		return
	}
	var key [16]byte
	copy(key[:], hash)
	for {
		s.pendingDiscMu.Lock()
		p := s.pendingDisc[key]
		s.pendingDiscMu.Unlock()
		if p == nil {
			return
		}
		<-p.done
	}
}

// allowTCPSearch enforces the per-session TCP OP_SEARCHREQUEST rate limit.
// Uses a 1-minute window packed into 4 bytes of tcpClient padding.
func (c *tcpClient) allowTCPSearch() bool {
	limit := c.server.tcp().SearchRateLimitPerMinute
	if limit < 0 {
		return true
	}
	if limit == 0 {
		limit = defaultTCPSearchRateLimitPerMinute
	}
	win := uint16(time.Since(c.connectedAt)/time.Minute) + 1
	if win == 0 {
		win = 1
	}
	if c.searchWinMin != win {
		c.searchWinMin = win
		c.searchWinCnt = 1
		return true
	}
	if int(c.searchWinCnt) >= limit {
		return false
	}
	c.searchWinCnt++
	return true
}

// v6Verdict is the login's concurrent IPv6 dial-back: dialed is false when it was
// shed over tcp.maxDialBacks.
type v6Verdict struct {
	reachable bool
	dialed    bool
}
