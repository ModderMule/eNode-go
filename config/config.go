package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"enode/contentfilter"
	"enode/logging"
	"enode/storage"
	"enode/tests"
	"gopkg.in/yaml.v3"
)

// DataDir holds everything the server *writes* — the gossip server.met, the
// downloaded GeoIP database. Config files, the MySQL DDL and operator-supplied
// filter lists stay in the repo root, so a `git status` is never noisy with runtime
// state and `data/` can be gitignored wholesale.
//
// Paths under it are resolved through tests.FixRelativeTestingPath (see
// ResolveDataPath), which walks up to the go.mod directory. That makes a relative
// path mean the same thing whether the server was started from the repo root or a
// test is running from a package subdirectory.
const DataDir = "data"

type Config struct {
	Name         string   `yaml:"name"`
	Description  string   `yaml:"description"`
	Address      string   `yaml:"address"`
	DynIP        string   `yaml:"dynIp"`
	TestURLs     []string `yaml:"testUrls"`
	MessageLowID string   `yaml:"messageLowID"`
	MessageLogin string   `yaml:"messageLogin"`
	// NoAssert is accepted for config compatibility with the Node original but is
	// an intentional no-op: Go bounds-checks every slice/array access, so there is
	// no assertion layer to disable. Kept so an existing YAML with the key loads.
	NoAssert bool   `yaml:"noAssert"`
	LogLevel string `yaml:"logLevel"`
	LogFile  string `yaml:"logFile"`
	// LogRotate bounds the size of LogFile.
	LogRotate LogRotateConfig `yaml:"logRotate"`
	// PIDFile is where the server writes its process id once it serves, and where
	// update.sh finds the process to hand over to a new binary. Resolved like the
	// other data paths. See docs/server-handoff.md.
	PIDFile string `yaml:"pidFile"`
	// Handoff tunes the handover to a new process on SIGUSR2.
	Handoff HandoffConfig `yaml:"handoff"`

	// Servers seeds OP_SERVERLIST — the other servers this node advertises to
	// clients (never itself; a server's own identity travels in OP_SERVERIDENT).
	// Empty by default: an empty list is valid and correct, unlike the Node
	// original's two hard-coded invalid placeholder IPs.
	Servers []ServerEntry `yaml:"servers"`

	SupportCrypt bool `yaml:"supportCrypt"`
	RequestCrypt bool `yaml:"requestCrypt"`
	RequireCrypt bool `yaml:"requireCrypt"`
	AuxiliarPort bool `yaml:"auxiliarPort"`
	IPInLogin    bool `yaml:"IPinLogin"`

	TCP    TCPConfig    `yaml:"tcp"`
	UDP    UDPConfig    `yaml:"udp"`
	Files  FilesConfig  `yaml:"files"`
	NAT    NATConfig    `yaml:"natTraversal"`
	IPv6   IPv6Config   `yaml:"ipv6"`
	Admin  AdminConfig  `yaml:"admin"`
	Gossip GossipConfig `yaml:"gossip"`
	Filter FilterConfig `yaml:"filter"`

	MetaSearch MetaSearchConfig `yaml:"metaSearch"`
	MetaAPI    MetaAPIConfig    `yaml:"metaApi"`

	ServerSearch ServerSearchConfig `yaml:"serverSearch"`

	Ed3k Ed3kConfig `yaml:"ed3k"`

	Storage StorageConfig `yaml:"storage"`
	Debug   DebugConfig   `yaml:"debug"`
	// Memory is the memory guard: GC soft limit and cache shedding.
	Memory MemoryConfig `yaml:"memory"`

	// StatsBoost is deliberately absent from the published enode.config.yaml and
	// only carried by local configs; see StatsBoostConfig.
	StatsBoost StatsBoostConfig `yaml:"statsBoost"`
}

// DebugConfig gates debug-only development aids. SeedFixtures injects the dummy
// peers and files described by FixturesFile into the chosen storage engine at
// startup, so the search / source-list paths can be exercised without live clients.
//
// SeedFixtures is a plain bool, not a *bool: its default is OFF, which is exactly
// what a missing key yields, so the *bool "tell absent from explicit-false" pattern
// used by the default-on toggles is unnecessary here. Never enable on a public
// server — it advertises fabricated sources.
type DebugConfig struct {
	SeedFixtures bool   `yaml:"seedFixtures"`
	FixturesFile string `yaml:"fixturesFile"`
}

// StatsBoostConfig adds fixed offsets to the counts advertised in both status
// packets — TCP OP_SERVERSTATUS and UDP OP_GLOBSERVSTATRES — so the two channels
// never disagree. It replaces the hard-coded +2000 users / +1000 LowIDs the UDP
// reply used to carry (ported from the original's "fake value, for testing").
//
// Plain ints: a missing section is 0 everywhere, which advertises the real counts.
// The offsets matter to eMule's Automatic search type, which, connected to both
// networks, searches the server rather than Kad only when it reports more than
// 40 000 and fewer than 2 000 000 users and more than 5 000 000 files (and the
// client's server list holds fewer than 40 servers). See docs/stats-boost.local.md.
//
// Local-only on purpose: TestShippedConfigDocumentsEveryKey and
// TestConfigFilesHaveMatchingKeys exempt it (localOnlyConfigKeys).
//
// KadUsers and TorrentUsers are switches, off by default: each adds the number of
// users the metaSearch daemon of that network estimates the whole network to have
// (kademlia-crawler for Kad, torrent-crawler for the BitTorrent DHT) to the user
// count. They need that network enabled under metaSearch and add nothing without it.
type StatsBoostConfig struct {
	Users      int `yaml:"users"`
	LowIDUsers int `yaml:"lowIDUsers"`
	Files      int `yaml:"files"`

	KadUsers     bool `yaml:"kadUsers"`
	TorrentUsers bool `yaml:"torrentUsers"`
}

// ServerEntry is one advertised peer server in OP_SERVERLIST. IP may be an IPv4
// dotted-quad or a public IPv6 literal; a v6 entry is advertised in the trailing
// IPv6 block (see ed2k.BuildServerListPacket) to v6-aware clients only.
type ServerEntry struct {
	IP   string `yaml:"ip"`
	Port uint16 `yaml:"port"`
}

type TCPConfig struct {
	Port              uint16 `yaml:"port"`
	PortObfuscated    uint16 `yaml:"portObfuscated"`
	MaxConnections    int    `yaml:"maxConnections"`
	ConnectionTimeout int    `yaml:"connectionTimeout"`
	DisconnectTimeout int    `yaml:"disconnectTimeout"`
	// LoginTimeout (seconds) is how long a connection may take to complete its login,
	// counted from accept, not reset by traffic. DisconnectTimeout applies after.
	LoginTimeout int `yaml:"loginTimeout"`
	// MaxConnectionsPerIP caps concurrent connections from one address (an IPv6 /64)
	// across both listeners. A pointer so an explicit 0 (off) differs from absent.
	MaxConnectionsPerIP *int `yaml:"maxConnectionsPerIP"`
	// MaxDialBacks caps the login and recheck dial-backs in flight at once; past it
	// a login gets a LowID without the test. A pointer so 0 (off) differs from absent.
	MaxDialBacks *int `yaml:"maxDialBacks"`
	// AllowLowIDs admits firewalled clients. Default true; a pointer so an explicit
	// false differs from absent. An absent MinLowID or MaxLowID is the full range
	// (ed2k.NewLowIDClients).
	AllowLowIDs *bool  `yaml:"allowLowIDs"`
	MinLowID    uint32 `yaml:"minLowID"`
	MaxLowID    uint32 `yaml:"maxLowID"`
	// MoreResults bounds the search results a session keeps for OP_QUERY_MORE_RESULT.
	MoreResults MoreResultsConfig `yaml:"moreResults"`
	// RelatedSearch answers Lugdunum's related search over TCP.
	RelatedSearch RelatedSearchConfig `yaml:"relatedSearch"`
	// FirewallRecheck lets a logged-in client ask for its port to be re-tested and be
	// promoted to HighID on the same session (OP_RECHECKFIREWALL 0x27, flag 0x800000).
	// Default true. FirewallRecheckInterval is the least seconds between two requests
	// of one session; 0 or less is the default. Pointers so false/0 differ from absent.
	FirewallRecheck         *bool `yaml:"firewallRecheck"`
	FirewallRecheckInterval *int  `yaml:"firewallRecheckInterval"`
	// SearchRateLimitPerMinute caps TCP OP_SEARCHREQUEST packets per session per
	// minute. Default 60; a pointer so an explicit 0 (off) differs from absent.
	SearchRateLimitPerMinute *int `yaml:"searchRateLimitPerMinute"`
}

// DefaultFirewallRecheckInterval is the default of tcp.firewallRecheckInterval, seconds.
const DefaultFirewallRecheckInterval = 120

// DefaultTCPSearchRateLimitPerMinute is the default of tcp.searchRateLimitPerMinute.
const DefaultTCPSearchRateLimitPerMinute = 60

// DefaultConnectionTimeoutMs is the default of tcp.connectionTimeout. Zero cannot be
// allowed: the dial-back would have no connect timeout and its hello read would fail
// at once, so a reachable client would fail the probe.
const DefaultConnectionTimeoutMs = 2000

// AllowLowIDsOrDefault resolves tcp.allowLowIDs, defaulting to true.
func (c TCPConfig) AllowLowIDsOrDefault() bool { return boolOrDefault(c.AllowLowIDs, true) }

// FirewallRecheckOrDefault resolves tcp.firewallRecheck.
func (c TCPConfig) FirewallRecheckOrDefault() bool { return boolOrDefault(c.FirewallRecheck, true) }

// FirewallRecheckIntervalOrDefault resolves tcp.firewallRecheckInterval.
func (c TCPConfig) FirewallRecheckIntervalOrDefault() time.Duration {
	secs := intOrDefault(c.FirewallRecheckInterval, DefaultFirewallRecheckInterval)
	if secs <= 0 {
		secs = DefaultFirewallRecheckInterval
	}
	return time.Duration(secs) * time.Second
}

// SearchRateLimitPerMinuteOrDefault resolves tcp.searchRateLimitPerMinute; 0 is off.
func (c TCPConfig) SearchRateLimitPerMinuteOrDefault() int {
	n := intOrDefault(c.SearchRateLimitPerMinute, DefaultTCPSearchRateLimitPerMinute)
	if n < 0 {
		return 0
	}
	return n
}

// RelatedSearchConfig controls Lugdunum's related search: for a `related::HASH`
// search the server returns the files that the users sharing HASH also share, most
// common first. eMule and eMuleQt only offer "Search related files" on a server that
// advertises SRV_TCPFLG_RELATEDSEARCH, which Enabled also controls. Pointers so an
// explicit false or 0 differs from absent.
type RelatedSearchConfig struct {
	// Enabled answers related searches and advertises the capability. Default true.
	Enabled *bool `yaml:"enabled"`
	// MinClients is how many online users must share the searched files before
	// anything is returned, so one user's share list is never shown on its own.
	// Lugdunum's author gives 5 for his server. 0 or less is the default.
	MinClients *int `yaml:"minClients"`
}

// DefaultRelatedSearchMinClients is the default of tcp.relatedSearch.minClients.
const DefaultRelatedSearchMinClients = 5

// EnabledOrDefault resolves tcp.relatedSearch.enabled.
func (c RelatedSearchConfig) EnabledOrDefault() bool { return boolOrDefault(c.Enabled, true) }

// MinClientsOrDefault resolves tcp.relatedSearch.minClients; 0 or less is the default.
func (c RelatedSearchConfig) MinClientsOrDefault() int {
	n := intOrDefault(c.MinClients, DefaultRelatedSearchMinClients)
	if n <= 0 {
		return DefaultRelatedSearchMinClients
	}
	return n
}

// MoreResultsConfig bounds the tail of a search a session keeps after its first page,
// which eMule's "More" button asks for with an empty OP_QUERY_MORE_RESULT. Every session
// that searched holds these rows, so they are the largest per-session cost on a busy
// server. Pointers so an explicit 0 differs from absent.
type MoreResultsConfig struct {
	// MaxRows is how many rows are kept after the first page; 0 turns paging off.
	// Capped at storage.MaxSearchResults - storage.MaxSearchPage.
	MaxRows *int `yaml:"maxRows"`
	// TTLSeconds is how long kept rows wait for "More". An idle session's rows are
	// dropped by its status ticker, so they can live up to one status interval longer.
	TTLSeconds *int `yaml:"ttlSeconds"`
}

// Defaults of tcp.moreResults: two more pages, for five minutes.
const (
	DefaultMoreResultsMaxRows    = 2 * storage.MaxSearchPage
	DefaultMoreResultsTTLSeconds = 300
)

// MaxRowsOrDefault resolves tcp.moreResults.maxRows, clamped to what a search can return.
func (c MoreResultsConfig) MaxRowsOrDefault() int {
	rows := intOrDefault(c.MaxRows, DefaultMoreResultsMaxRows)
	return min(max(rows, 0), storage.MaxSearchResults-storage.MaxSearchPage)
}

// TTLOrDefault resolves tcp.moreResults.ttlSeconds; a value of 0 or less is the default.
func (c MoreResultsConfig) TTLOrDefault() time.Duration {
	secs := intOrDefault(c.TTLSeconds, DefaultMoreResultsTTLSeconds)
	if secs <= 0 {
		secs = DefaultMoreResultsTTLSeconds
	}
	return time.Duration(secs) * time.Second
}

// DefaultMaxConnectionsPerIP leaves room for a household or office behind one NAT,
// and for a re-login racing the old socket's close (replaceSameIPSession), while
// keeping one host from holding thousands of sockets.
const DefaultMaxConnectionsPerIP = 32

// MaxConnectionsPerIPOrDefault resolves tcp.maxConnectionsPerIP; 0 is off.
func (c TCPConfig) MaxConnectionsPerIPOrDefault() int {
	return intOrDefault(c.MaxConnectionsPerIP, DefaultMaxConnectionsPerIP)
}

// DefaultMaxDialBacks is the default of tcp.maxDialBacks: about 2,000 HighID tests a
// second at the default 2 s connectionTimeout, more as most answer sooner, enough
// for a reconnect burst of a large server while bounding the sockets it takes.
const DefaultMaxDialBacks = 4096

// MaxDialBacksOrDefault resolves tcp.maxDialBacks; 0 or less is off.
func (c TCPConfig) MaxDialBacksOrDefault() int {
	n := intOrDefault(c.MaxDialBacks, DefaultMaxDialBacks)
	if n < 0 {
		return 0
	}
	return n
}

// FilesConfig caps how many files a single client may publish to this server.
//
// Both are per-client publish caps, not statements about server capacity, and both
// are Lugdunum's own concepts. From its documentation, vendored at
// lugdunum-eserver/docs/kiten-20071012.txt:462 — "softLimit: If a client tries to
// publish more than softLimit files, the server sends him a WARNING message and
// ignores files in excess" — and :349 — "hardLimit: If a client tries to publish
// more than hardLimit files, the server disconnects him (before receiving the whole
// list)". eserver's defaults are 1000 and 4000; ours stay at the values eNode-go has
// always advertised, so enabling enforcement does not also change what clients are
// told.
//
// SoftLimit is how many distinct files one session may source at a time. A file it
// already sources can always be offered again and costs nothing; a new file past
// the limit is ignored, and the client is sent one WARNING per session.
//
// HardLimit is how many records one OP_OFFERFILES packet may declare. A packet that
// declares that many or more is refused whole, and the client is sent an ERROR and
// disconnected. It is a limit on the packet, not on the session: a conforming client
// sends at most 200 records per packet however much it shares, so it is never
// disconnected by it, and the soft limit is what caps its share. Until this was
// changed the hard limit counted every record of the session, and a client sharing
// more than the limit was dropped each time it had republished that many.
//
// Both are enforced in handleOfferFiles and advertised at OP_GLOBSERVSTATRES offsets
// +16/+20. See docs/server-client-communication.md.
//
// Pointers, not plain ints, for the same reason the *bool toggles are pointers: zero
// is a meaningful value here (it means unlimited), so an absent key has to be
// distinguishable from an explicit 0. tcp.maxConnections gets away with a plain int
// only because it is never defaulted at all.
type FilesConfig struct {
	SoftLimit *int `yaml:"softLimit"`
	HardLimit *int `yaml:"hardLimit"`
	// OfferFilesV1 is the OFFERFILES v1 fast-publishing contract (emule-qt#185, the
	// same as ed2k-server's): a client that asks for it at login is told the batch
	// size and pace it may publish at, and held to them. Clients that do not ask are
	// never affected. See docs/offerfiles-v1.md.
	OfferFilesV1 OfferFilesV1Config `yaml:"offerFilesV1"`
}

// OfferFilesV1Config is files.offerFilesV1.
type OfferFilesV1Config struct {
	Enabled       *bool `yaml:"enabled"`
	BatchMax      *int  `yaml:"batchMax"`
	MinIntervalMs *int  `yaml:"minIntervalMs"`
}

// The OFFERFILES v1 defaults, ed2k-server's: 200 records every 500 ms, so at most 400
// files a second per client. MaxOfferFilesV1IntervalMs is the legacy pace itself:
// advertising a slower one would make v1 pointless, and a handover waits for a
// session paused on it.
const (
	DefaultOfferFilesV1BatchMax      = 200
	DefaultOfferFilesV1MinIntervalMs = 500
	MaxOfferFilesV1IntervalMs        = 60000
)

func (c OfferFilesV1Config) EnabledOrDefault() bool { return boolOrDefault(c.Enabled, true) }
func (c OfferFilesV1Config) BatchMaxOrDefault() int {
	return intOrDefault(c.BatchMax, DefaultOfferFilesV1BatchMax)
}
func (c OfferFilesV1Config) MinIntervalMsOrDefault() int {
	return intOrDefault(c.MinIntervalMs, DefaultOfferFilesV1MinIntervalMs)
}

// DefaultSoftFileLimit and DefaultHardFileLimit are the values eNode-go has published
// at OP_GLOBSERVSTATRES +16/+20 since it was written (previously hard-coded in
// BuildGlobServStatResPacket). Kept rather than adopting eserver's 1000/4000 so that
// turning enforcement on is a change of behaviour only, not of what we advertise.
const (
	DefaultSoftFileLimit = 10000
	DefaultHardFileLimit = 20000
)

// SoftLimitOrDefault and HardLimitOrDefault resolve the configured caps. Zero is
// returned as zero — unlimited — and is not replaced by the default.
func (c FilesConfig) SoftLimitOrDefault() int { return intOrDefault(c.SoftLimit, DefaultSoftFileLimit) }
func (c FilesConfig) HardLimitOrDefault() int { return intOrDefault(c.HardLimit, DefaultHardFileLimit) }

type UDPConfig struct {
	Port           uint16 `yaml:"port"`
	PortObfuscated uint16 `yaml:"portObfuscated"`
	// PortGossip is the socket obfuscated server-to-server frames are sent from, and the
	// portUDPOBF value published to peers.
	//
	// It defaults to tcp.Port + 14, Lugdunum's own portUDPOBF default, on a socket of its
	// own. It must not be the tcp+12 socket: eserver picks the key for an obfuscated reply
	// by its source port, and for tcp+12 that key is the crypt-ping challenge rather than
	// the ServerKey we encrypt with, so a name:desc reply sent from there is dropped and
	// we are not flagged a "working" server. See docs/server-gossip.md §1.
	//
	// Setting it equal to PortObfuscated shares that socket instead of binding a second
	// one, for an operator who cannot open another port. Replies to a peer server are
	// then keyed on its last crypt-ping challenge instead, which works against eserver
	// but depends on having seen that ping; see docs/server-gossip.md §1.
	PortGossip uint16 `yaml:"portGossip"`
	GetSources bool   `yaml:"getSources"`
	GetFiles   bool   `yaml:"getFiles"`
	// ServerKey is a legacy server-wide secret seed, not the key sent to clients: each
	// client's UDP obfuscation key is derived from a secret plus the client's IP
	// (ed2k.deriveUDPKey). Left unset (0), a 128-bit secret is generated on first start
	// and kept at data/udp.secret; set, these 32 bits are used instead, which keeps the
	// keys clients already hold but is brute-forceable. See docs/server-udp-crypt-ping.md.
	ServerKey uint32 `yaml:"serverKey"`
	// RateLimitPerIPPerMinute caps the UDP searches and source requests one address
	// (an IPv6 /64) may make per minute; excess datagrams are dropped unanswered.
	// Status pings are not counted. A pointer so an explicit 0 (off) differs from
	// absent (DefaultUDPRateLimitPerIPPerMinute).
	RateLimitPerIPPerMinute *int `yaml:"rateLimitPerIPPerMinute"`
	// BotDetection lists the addresses whose UDP queries look automated.
	BotDetection BotDetectionConfig `yaml:"botDetection"`
	// TrackClientPorts records the source port of each address's server-UDP
	// datagrams so the admin client list can show it (ed2k/udpports.go). Off by
	// default, and deliberately absent from every shipped config: it is an
	// operator diagnostic, not a feature to advertise. Off, it costs no memory.
	TrackClientPorts bool `yaml:"trackClientPorts"`
}

// BotDetectionConfig is udp.botDetection. The thresholds are for UDP queries; Enabled
// also turns on the rules for source requests over TCP and UDP. It only observes: a flagged address is
// listed in the admin UI and stays subject to rateLimitPerIPPerMinute like any other.
type BotDetectionConfig struct {
	// Enabled is a pointer so an absent key means on.
	Enabled *bool `yaml:"enabled"`
	// MinQueriesPerMinute is the rate below which an address is never flagged.
	MinQueriesPerMinute int `yaml:"minQueriesPerMinute"`
	// FloodQueriesPerMinute flags an address on its rate alone.
	FloodQueriesPerMinute int `yaml:"floodQueriesPerMinute"`
	// MaxIntervalStddevMs flags an address above MinQueriesPerMinute whose gaps
	// between queries vary by less than this many milliseconds.
	MaxIntervalStddevMs int `yaml:"maxIntervalStddevMs"`
}

// EnabledOrDefault reports whether bot detection runs, defaulting to true.
func (c BotDetectionConfig) EnabledOrDefault() bool { return boolOrDefault(c.Enabled, true) }

// DefaultUDPRateLimitPerIPPerMinute leaves a real client plenty: eMule sends one
// global search per server and at most one OP_GLOBGETSOURCES per server per
// minute or so (DownloadQueue.cpp).
const DefaultUDPRateLimitPerIPPerMinute = 120

// RateLimitPerIPPerMinuteOrDefault resolves udp.rateLimitPerIPPerMinute; 0 is off.
func (c UDPConfig) RateLimitPerIPPerMinuteOrDefault() int {
	return intOrDefault(c.RateLimitPerIPPerMinute, DefaultUDPRateLimitPerIPPerMinute)
}

type NATConfig struct {
	Enabled bool   `yaml:"enabled"`
	Port    uint16 `yaml:"port"`
	// IPv6 enables dual-stack hole-punching (OP_NAT_*_IPV6). *bool so an absent key
	// defaults on; effective only when NAT and top-level ipv6 are also enabled. See
	// docs/ipv6-client-implementation-spec.md §9.
	IPv6 *bool `yaml:"ipv6"`
	// ServerIndependent is retired and ignored: PR_NAT pairs only clients logged in
	// here. Still parsed so old configs load; a set key logs a warning. Cross-server
	// LowID callbacks use ForeignCallback.
	ServerIndependent      *bool `yaml:"serverIndependent"`
	RegistrationTTLSeconds int   `yaml:"registrationTTLSeconds"`
	// LugdunumCallback enables Lugdunum eserver's LowID-to-LowID NAT callback on this
	// server: TCP/UDP flag 0x1000, odd LowIDs for clients that set login bit 0x1000,
	// the 24-byte OP_IDCHANGE, and the UDP 0xA6 request answered with a UDP 0xA7 or
	// TCP 0x37 notice. Independent of Enabled (that is the PR_NAT port), but needs
	// supportCrypt, since the request is only accepted obfuscated. *bool so an absent
	// key defaults on. See docs/lugdunum-nat-callback.local.md.
	LugdunumCallback *bool `yaml:"lugdunumCallback"`
	// HolePunch enables ed2k-server's LowID hole punch: TCP flag 0x20000, and TCP 0x60
	// answered with 0x61 to both clients or 0x62. With LugdunumCallback effective also
	// the extension (TCP flag 0x100000), which wakes the target first. Independent of
	// Enabled. *bool so an absent key defaults on. See docs/lowid-hole-punch.md.
	HolePunch *bool `yaml:"holePunch"`
	// ForeignCallback lets a client not logged in here ask for a LowID callback to one
	// of our LowIDs: obfuscated UDP 0xA6 with requester ID 0, UDP flag 0x100000.
	// Effective only with the Lugdunum callback. *bool so an absent key defaults on.
	// See docs/lugdunum-nat-callback.local.md.
	ForeignCallback *bool `yaml:"foreignCallback"`
	// ForeignBurst and ForeignPerMinute limit foreign callback requests per source
	// address (IPv4, or IPv6 /64): a burst of ForeignBurst, then ForeignPerMinute per
	// minute. Pointers so an explicit 0 differs from absent (defaults 10 and 60).
	// ForeignPerMinute 0 is off; ForeignBurst 0 means a burst of ForeignPerMinute.
	ForeignBurst     *int `yaml:"foreignBurst"`
	ForeignPerMinute *int `yaml:"foreignPerMinute"`
	// TCPWake enables the PR_NAT TCP wake-up: flag 0x200000, and a SYNC2 for a
	// logged-in client that set login bit 0x200000 and has no registration wakes it
	// with TCP OP_NAT_WAKE (0x46) instead of failing. Such clients then need no
	// standing PR_NAT keepalive. Effective only with Enabled. *bool so an absent key
	// defaults on. See docs/pr-nat-rendezvous-spec.md.
	TCPWake *bool `yaml:"tcpWake"`
}

// IPv6OrDefault reports whether IPv6 hole-punching is enabled, defaulting to true
// (subject to the top-level ipv6.enabled and natTraversal.enabled gates).
func (c NATConfig) IPv6OrDefault() bool { return boolOrDefault(c.IPv6, true) }

// HolePunchOrDefault reports whether the LowID hole punch is enabled, defaulting to true.
func (c NATConfig) HolePunchOrDefault() bool { return boolOrDefault(c.HolePunch, true) }

// ForeignCallbackOrDefault reports whether the foreign callback is enabled,
// defaulting to true (effective only with the Lugdunum callback).
func (c NATConfig) ForeignCallbackOrDefault() bool { return boolOrDefault(c.ForeignCallback, true) }

// Defaults of natTraversal.foreignBurst and foreignPerMinute, as ed2k-server: a burst
// of 10, then one per second.
const (
	DefaultNATForeignBurst     = 10
	DefaultNATForeignPerMinute = 60
)

// ForeignBurstOrDefault resolves natTraversal.foreignBurst.
func (c NATConfig) ForeignBurstOrDefault() int {
	return intOrDefault(c.ForeignBurst, DefaultNATForeignBurst)
}

// ForeignPerMinuteOrDefault resolves natTraversal.foreignPerMinute; 0 is off.
func (c NATConfig) ForeignPerMinuteOrDefault() int {
	return intOrDefault(c.ForeignPerMinute, DefaultNATForeignPerMinute)
}

// LugdunumCallbackOrDefault reports whether the Lugdunum NAT callback is enabled,
// defaulting to true (effective only with supportCrypt).
func (c NATConfig) LugdunumCallbackOrDefault() bool { return boolOrDefault(c.LugdunumCallback, true) }

// TCPWakeOrDefault reports whether the PR_NAT TCP wake-up is enabled, defaulting to
// true (effective only with natTraversal.enabled).
func (c NATConfig) TCPWakeOrDefault() bool { return boolOrDefault(c.TCPWake, true) }

// IPv6Config controls dual-stack listening and IPv6 source publication. When
// disabled the server behaves exactly as before: IPv4-only listeners, no IPv6
// parsed, stored or emitted.
//
// Enabled/PublishSources/ProbeReachability are *bool so an absent key can be told
// from an explicit false — the intended default is on, and a plain bool would
// default a missing key to off (see CleanupConfig.KeepZeroSourceFiles).
type IPv6Config struct {
	Enabled *bool `yaml:"enabled"`
	// Address is an explicit IPv6 bind. Empty means the top-level `address` governs
	// the bind (an empty top-level address is the dual-stack wildcard).
	Address string `yaml:"address"`
	// DynIP6 is the server's public IPv6, or "auto" to resolve it via TestURLs6 /
	// local interface enumeration. Empty disables self-advertisement of a v6.
	DynIP6            string   `yaml:"dynIp6"`
	TestURLs6         []string `yaml:"testUrls6"`
	PublishSources    *bool    `yaml:"publishSources"`
	ProbeReachability *bool    `yaml:"probeReachability"`
	// Callback offers the IPv6 callback (OP_IPV6_CALLBACK_REQUEST 0x64 /
	// OP_IPV6_CALLBACK_OPTIN 0x65, ST_IPV6_CALLBACK 0xAA): a LowID client whose IPv6
	// passed the dial-back may have an opted-in LowID target dial it over IPv6.
	// Effective only with publishSources and probeReachability on. Defaults on.
	Callback *bool `yaml:"callback"`
}

// EnabledOrDefault reports whether IPv6 is enabled, defaulting to true.
func (c IPv6Config) EnabledOrDefault() bool { return boolOrDefault(c.Enabled, true) }

// PublishSourcesOrDefault reports whether IPv6 sources are emitted, defaulting to
// true (subject to EnabledOrDefault).
func (c IPv6Config) PublishSourcesOrDefault() bool { return boolOrDefault(c.PublishSources, true) }

// ProbeReachabilityOrDefault reports whether the server probes a client's IPv6
// before publishing it as a source, defaulting to true.
func (c IPv6Config) ProbeReachabilityOrDefault() bool {
	return boolOrDefault(c.ProbeReachability, true)
}

// CallbackOrDefault reports whether the IPv6 callback is offered, defaulting to true
// (subject to PublishSourcesOrDefault and ProbeReachabilityOrDefault).
func (c IPv6Config) CallbackOrDefault() bool { return boolOrDefault(c.Callback, true) }

// AdminConfig controls the local HTTP status dashboard (see admin.Server). Enabled
// is *bool so an absent key defaults on rather than off; BindIP defaults to
// 127.0.0.1 so the dashboard is reachable out of the box but never off-box unless
// the operator widens it deliberately.
//
// Username and Password protect the dashboard from non-loopback clients with HTTP
// Basic auth. A loopback client never needs them. Without them, a non-loopback client
// sees the status page only, never account data or account actions.
type AdminConfig struct {
	Enabled  *bool  `yaml:"enabled"`
	BindIP   string `yaml:"bindIP"`
	Port     uint16 `yaml:"port"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	// CheckUpdates lets the server look up the latest published release on GitHub once
	// a day so the dashboard can link to a newer version. Defaults on.
	CheckUpdates *bool `yaml:"checkUpdates"`
	// Pprof serves Go's profiler under /debug/pprof/ as a sensitive route: always to
	// loopback, off-box only with username/password. Defaults on.
	Pprof *bool `yaml:"pprof"`
}

// EnabledOrDefault reports whether the admin dashboard is served, defaulting to true.
func (c AdminConfig) EnabledOrDefault() bool { return boolOrDefault(c.Enabled, true) }

// CheckUpdatesOrDefault reports whether the daily release check runs, defaulting to true.
func (c AdminConfig) CheckUpdatesOrDefault() bool { return boolOrDefault(c.CheckUpdates, true) }

// PprofOrDefault reports whether /debug/pprof/ is served, defaulting to true.
func (c AdminConfig) PprofOrDefault() bool { return boolOrDefault(c.Pprof, true) }

// GossipConfig controls server-to-server peer exchange — the Lugdunum
// OP_SERVER_LIST_REQ/RES handshake. When enabled the server registers itself with
// each seed, harvests their peer lists, and answers other servers' requests, so
// OP_SERVERLIST is populated from the live network instead of from `servers:`.
//
// Enabled and Persist are *bool so an absent key can be told from an explicit false;
// both default on. See docs/server-gossip.md for the wire protocol.
type GossipConfig struct {
	Enabled *bool `yaml:"enabled"`
	// Seeds are the servers to bootstrap from. Empty falls back to the top-level
	// `servers:` list, so an existing config needs no new keys to participate.
	Seeds []ServerEntry `yaml:"seeds"`
	// IntervalSeconds is how often each peer is re-contacted. Lugdunum's own keepalive
	// is ~165 s; the default 150 s stays just inside that so our entry never expires
	// on a peer between rounds.
	IntervalSeconds int `yaml:"intervalSeconds"`
	// MaxServers caps the peer table, matching eserver's maxservers default of 4096.
	// A cap is a DoS guard, not a tuning knob: without it a hostile peer can grow the
	// table without bound by echoing fabricated entries.
	MaxServers int `yaml:"maxServers"`
	// MaxFailures parks a peer after this many consecutive failed rounds.
	MaxFailures int `yaml:"maxFailures"`
	// PublishIPv6 emits and consumes the OP_SERVER_LIST_*_IPV6 (0xa7/0xa8) extension.
	// *bool, defaults on; only effective when the top-level ipv6 is also enabled.
	PublishIPv6 *bool `yaml:"publishIPv6"`
	// AllowPrivatePeers permits LAN/loopback peer addresses, the equivalent of eMule's
	// FilterLANIPs preference being off. Default false. Needed to gossip with a server
	// on the same host or LAN — including the Lugdunum reference container — because
	// ed2k.IsGoodIP otherwise rejects those addresses outright.
	AllowPrivatePeers bool `yaml:"allowPrivatePeers"`
	// Persist writes verified peers to ServerMetFile so a restart does not have to
	// re-earn the mesh. *bool, defaults on. Mirrors eserver's autoservlist.
	Persist *bool `yaml:"persist"`
	// ServerMetFile is the eMule-format server.met written by the persistence loop.
	// Under ./data because the server writes it; see docs/server-gossip.md.
	ServerMetFile string `yaml:"serverMetFile"`
	// PersistIntervalSeconds is the write cadence, eserver's ~225 s.
	PersistIntervalSeconds int `yaml:"persistIntervalSeconds"`
}

// EnabledOrDefault reports whether gossip runs, defaulting to true.
func (c GossipConfig) EnabledOrDefault() bool { return boolOrDefault(c.Enabled, true) }

// PublishIPv6OrDefault reports whether the 0xa7/0xa8 IPv6 extension is used,
// defaulting to true (subject to the top-level ipv6.enabled gate).
func (c GossipConfig) PublishIPv6OrDefault() bool { return boolOrDefault(c.PublishIPv6, true) }

// PersistOrDefault reports whether the peer table is written to disk, defaulting to true.
func (c GossipConfig) PersistOrDefault() bool { return boolOrDefault(c.Persist, true) }

// FilterConfig controls who may talk to the server at all. Both halves are
// independently optional and both default off: they need operator-supplied data
// (a range list, MaxMind credentials) that no default can invent.
//
// A blocked address is dropped before any wire parsing on both TCP and UDP.
// See docs/access-filters.md.
type FilterConfig struct {
	IPFilter IPFilterConfig `yaml:"ipfilter"`
	GeoIP    GeoIPConfig    `yaml:"geoip"`

	// Keywords refuses a file whose name holds one of these words: bar-separated,
	// whole-word, case-insensitive, the same rules as torrent-crawler's
	// filter.keywords. Such a file is not indexed and not served, and a search for
	// one of the words returns nothing. One string rather than a list, so the same
	// value can be pasted into the crawlers' configs.
	Keywords string `yaml:"keywords"`
	// HashBanlist, HashFilter and HashWhitelist are eD2K hash lists in the format the
	// ed2k-server update service publishes. A ban-list hit counts against the
	// publisher, a filter-list hit does not, and the whitelist overrides both lists
	// and the keywords.
	HashBanlist   HashListConfig `yaml:"hashBanlist"`
	HashFilter    HashListConfig `yaml:"hashFilter"`
	HashWhitelist HashListConfig `yaml:"hashWhitelist"`
	// ReloadMinutes re-reads a changed hash list on a timer. Zero disables reloading.
	ReloadMinutes *int `yaml:"reloadMinutes"`
	// BanThreshold is how many distinct ban-list files one session may offer before
	// it is disconnected and refused at login for BanMinutes. Zero disables the
	// sanction; the files are refused either way.
	BanThreshold *int `yaml:"banThreshold"`
	// KeywordBanThreshold is how many distinct files refused for a keyword get a
	// session disconnected and banned the same way: the session that reaches it.
	// Zero disables the sanction.
	KeywordBanThreshold *int `yaml:"keywordBanThreshold"`
	BanMinutes          int  `yaml:"banMinutes"`
	// BanFile keeps the bans across restarts.
	BanFile string `yaml:"banFile"`
	// Update pulls the hash lists from an ed2k-server update service.
	Update FilterUpdateConfig `yaml:"update"`
	// LocalLists are the operator's own hash lists, beside the downloaded ones.
	LocalLists LocalListsConfig `yaml:"localLists"`
	// Spam scores offered files and publishers' shares.
	Spam SpamConfig `yaml:"spam"`
}

// SpamConfig is filter.spam. It only observes: a scored file or publisher is listed in
// the admin UI and logged, and nothing is refused. See docs/spam-detection.md.
type SpamConfig struct {
	// Enabled creates the detector and the admin Spam tab with its list buttons.
	Enabled bool `yaml:"enabled"`
	// EnableScore scores the offered files and the sessions' shares. Off, the Spam tab
	// lists nothing.
	EnableScore bool `yaml:"enableScore"`
	// EnableLog appends each listed verdict and each operator decision to LogFile.
	EnableLog bool `yaml:"enableLog"`
	// LogFile is where each listed verdict and each operator decision is appended as
	// a line of JSON, to tune the thresholds against later.
	LogFile string `yaml:"logFile"`
	// LogRotate bounds the size of LogFile.
	LogRotate LogRotateConfig `yaml:"logRotate"`
}

// LocalListsConfig is filter.localLists: the operator's own additions to the three
// hash lists. The updater never replaces these files, and the admin dashboard's Spam
// tab writes to them.
type LocalListsConfig struct {
	Enabled       bool   `yaml:"enabled"`
	BanlistFile   string `yaml:"banlistFile"`
	FilterFile    string `yaml:"filterFile"`
	WhitelistFile string `yaml:"whitelistFile"`
}

// HashListConfig is one hash list file. The updater writes these, so File defaults
// under ./data.
type HashListConfig struct {
	Enabled bool   `yaml:"enabled"`
	File    string `yaml:"file"`
}

// FilterUpdateConfig is the update service the hash lists come from. Access is granted
// per server by the service operator, who has to put this server's public IPv4 on the
// service's allow list. The credential sent along is a UDP key derived from this
// server's udp secret and ReferenceIP.
type FilterUpdateConfig struct {
	Enabled bool `yaml:"enabled"`
	// ReferenceIP is the IPv4 address the access key is derived against. Optional:
	// empty uses this server's own primary IPv4 (address, then dynIp). Set it to
	// another server's address when the service knows this one by the key it handed
	// that server in OP_GLOBSERVSTATRES.
	ReferenceIP string `yaml:"referenceIP"`
	// PublicKey is the service's Ed25519 key, 64 hex characters. A list whose
	// signature does not verify is never installed.
	PublicKey    string `yaml:"publicKey"`
	BanlistURL   string `yaml:"banlistURL"`
	FilterURL    string `yaml:"filterURL"`
	WhitelistURL string `yaml:"whitelistURL"`
	// IntervalHours is how often the lists are fetched. Zero uses 168 (weekly).
	IntervalHours int `yaml:"intervalHours"`
	// MinKeepRatio refuses a download that would shrink a list below this fraction of
	// the installed one. Zero uses 0.5.
	MinKeepRatio float64 `yaml:"minKeepRatio"`
}

// ReloadMinutesOrDefault is how often changed hash lists are re-read; 30 when unset.
func (c FilterConfig) ReloadMinutesOrDefault() int { return intOrDefault(c.ReloadMinutes, 30) }

// BanThresholdOrDefault is the ban-list sanction threshold; 3 when unset.
func (c FilterConfig) BanThresholdOrDefault() int { return intOrDefault(c.BanThreshold, 3) }

// KeywordBanThresholdOrDefault is the keyword sanction threshold; 5 when unset.
func (c FilterConfig) KeywordBanThresholdOrDefault() int {
	return intOrDefault(c.KeywordBanThreshold, 5)
}

// ContentEnabled reports whether any content filter layer is configured.
func (c FilterConfig) ContentEnabled() bool {
	return strings.TrimSpace(c.Keywords) != "" || c.HashBanlist.Enabled || c.HashFilter.Enabled || c.HashWhitelist.Enabled ||
		c.LocalLists.Enabled
}

// IPFilterConfig is the static range list: an eMule/guarding.p2p ipfilter.dat or an
// eserver ipfilter.srv. Operator-supplied, so File is not under ./data.
type IPFilterConfig struct {
	Enabled bool   `yaml:"enabled"`
	File    string `yaml:"file"`
	// MinLevel blocks a range whose level is strictly *below* this value. The
	// convention is inverted from what the name suggests — a low level means high
	// confidence the range is bad — so raising it blocks more. Zero uses eMule's
	// default of 100.
	MinLevel int `yaml:"minLevel"`
	// ReloadMinutes re-reads the file on a timer so a range list can be updated
	// without a restart. Zero disables reloading.
	ReloadMinutes int `yaml:"reloadMinutes"`
}

// GeoIPConfig is country-based blocking from a MaxMind GeoLite2 country database.
//
// A deny-list, deliberately: that is how operators use eserver's obfcountries, and an
// allow-list on a public eD2K server would refuse most of the network the moment a
// code was mistyped. An address that resolves to no country is never blocked.
type GeoIPConfig struct {
	Enabled bool `yaml:"enabled"`
	// Database is the .mmdb path. Downloaded and refreshed by the server, so under
	// ./data rather than the repo root.
	Database string `yaml:"database"`
	// BlockedCountries are ISO 3166-1 alpha-2 codes, case-insensitive.
	BlockedCountries []string `yaml:"blockedCountries"`
	// AccountID and LicenseKey are MaxMind download credentials. Leave both empty to
	// use only an existing local database and never contact MaxMind. Keep real values
	// out of the committed config — enode.local.yaml is gitignored.
	AccountID  string `yaml:"accountID"`
	LicenseKey string `yaml:"licenseKey"`
	// UpdateDays is how often to check for a newer database. GeoLite2-Country is
	// republished weekly, and the check is conditional on the current file's MD5 —
	// an unchanged database transfers nothing. Zero uses 7.
	UpdateDays int `yaml:"updateDays"`
}

// HasCredentials reports whether MaxMind download credentials were supplied. Both
// halves are required: an account ID without a licence key cannot authenticate, and
// treating that as "configured" would turn a half-filled config into a download error
// on every refresh instead of the intended local-file-only mode.
func (c GeoIPConfig) HasCredentials() bool {
	return c.AccountID != "" && c.LicenseKey != ""
}

// MetaSearchConfig merges torrent, Usenet and web releases, and files found on the
// eMule Kad network, into eD2K search results. The rows come from the torrent-crawler,
// usenet-crawler, kademlia-crawler and web-crawler daemons over their MetaIngest service
// (github.com/ModderMule/enodemeta): a live Search per query, bounded by a
// deadline, plus an optional subscription to each daemon's published feed. Every
// network is off by default, so a server that never enables one answers searches
// exactly as before. See docs/meta-search.md.
type MetaSearchConfig struct {
	// AdvertiseToLegacyClients sends torrent, Usenet and web rows to every client. When
	// false, only a client that announced SRVCAP_METASEARCH (0x10000) at login, or a UDP
	// OP_GLOBSEARCHREQ3 carrying SRVCAP_UDP_METASEARCH (0x02), receives them. *bool,
	// defaults on: a stock eMule shows the rows (the name prefix marks them) but can
	// never download one. Kad rows are real eD2K files and go to every client either way.
	AdvertiseToLegacyClients *bool `yaml:"advertiseToLegacyClients"`
	// UDPMaxConcurrent caps live Search calls made on behalf of UDP global searches.
	// A UDP search runs on a shared worker; past the cap it is answered from the cache
	// and feed only, so a burst of datagrams cannot park the whole pool on a daemon.
	UDPMaxConcurrent int `yaml:"udpMaxConcurrent"`
	// ExcludeNetworksByName reads a NOT word naming a meta network (`-torrent`,
	// `-usenet`, `-kad`, `-web`) as "leave that network out": its daemon is not asked.
	// The word still filters names as a normal NOT. *bool, defaults on.
	ExcludeNetworksByName *bool `yaml:"excludeNetworksByName"`

	Torrent MetaNetworkConfig `yaml:"torrent"`
	Usenet  MetaNetworkConfig `yaml:"usenet"`
	// Kad is the kademlia-crawler daemon. Its rows are real eD2K files: the hash is
	// the file's own MD4, so every client can download one. A file a user shares on
	// this server is always answered from the server's own database instead.
	Kad MetaNetworkConfig `yaml:"kad"`
	// Web is the web-crawler daemon: links found on web pages, to file hosters, stream
	// hosts and direct media. A row carries no link; the links are its metafile, a
	// text/uri-list the Meta API serves like a .torrent.
	Web   MetaNetworkConfig `yaml:"web"`
	Cache MetaCacheConfig   `yaml:"cache"`
}

// AdvertiseToLegacyClientsOrDefault reports whether every client receives meta rows,
// defaulting to true.
func (c MetaSearchConfig) AdvertiseToLegacyClientsOrDefault() bool {
	return boolOrDefault(c.AdvertiseToLegacyClients, true)
}

// ExcludeNetworksByNameOrDefault reports whether a NOT word naming a meta network
// excludes that network, defaulting to true.
func (c MetaSearchConfig) ExcludeNetworksByNameOrDefault() bool {
	return boolOrDefault(c.ExcludeNetworksByName, true)
}

// AnyEnabled reports whether at least one network is on.
func (c MetaSearchConfig) AnyEnabled() bool {
	return c.Torrent.Enabled || c.Usenet.Enabled || c.Kad.Enabled || c.Web.Enabled
}

// MetaNetworkConfig is one catalogue daemon.
type MetaNetworkConfig struct {
	Enabled bool `yaml:"enabled"`
	// URL is the daemon's MetaIngest listener (torrent-crawler 9701, usenet-crawler 9702,
	// kademlia-crawler 9703, web-crawler 9704).
	URL string `yaml:"url"`
	// Token is the daemon's ingest.auth_token, sent as a bearer token. A daemon on a
	// non-loopback address refuses to start without one. Keep it in enode.local.yaml.
	Token string `yaml:"token"`
	// NamePrefix is prepended to every row's filename, the only field a stock eMule
	// shows. *string so an explicit "" (no prefix) is told from an absent key.
	NamePrefix *string `yaml:"namePrefix"`
	// LiveSearch forwards each search's keywords to the daemon's Search. *bool,
	// defaults on. Off leaves only the feed (and the cache is then unused).
	LiveSearch *bool `yaml:"liveSearch"`
	// OnlyAvailable keeps only results that can be downloaded now, like the alive or
	// complete box on the daemon's own search page: for torrent, Kad and web a live
	// Search asks for alive releases (Search.alive), for Usenet for complete ones
	// (Search.min_completion 100%). Feed rows are checked the same way. eD2K searches
	// only: a MetaApi.Search caller chooses its own filters. Off by default.
	OnlyAvailable bool `yaml:"onlyAvailable"`
	// SearchTimeoutMs bounds the live call on a TCP search, which runs on that
	// client's own connection goroutine. UDPSearchTimeoutMs is the shorter UDP bound.
	SearchTimeoutMs    int `yaml:"searchTimeoutMs"`
	UDPSearchTimeoutMs int `yaml:"udpSearchTimeoutMs"`
	// MaxResults caps this network's rows in one TCP answer; MaxUDPResults in one UDP
	// answer, where every row is its own datagram and the cap is an amplification bound.
	MaxResults    int `yaml:"maxResults"`
	MaxUDPResults int `yaml:"maxUDPResults"`
	// CountInServerStatus adds this network's files to the file total in
	// OP_SERVERSTATUS and OP_GLOBSERVSTATRES: the daemon's GetInfo files with
	// LiveSearch on (searches reach the whole catalogue), the feed's rows without.
	CountInServerStatus bool `yaml:"countInServerStatus"`

	Feed MetaFeedConfig `yaml:"feed"`
}

// NamePrefixOrDefault returns the configured prefix, or def when the key is absent.
func (c MetaNetworkConfig) NamePrefixOrDefault(def string) string {
	if c.NamePrefix == nil {
		return def
	}
	return *c.NamePrefix
}

// LiveSearchOrDefault reports whether keywords are forwarded, defaulting to true.
func (c MetaNetworkConfig) LiveSearchOrDefault() bool { return boolOrDefault(c.LiveSearch, true) }

// MetaFeedConfig subscribes to a daemon's published feed and keeps it in memory, so
// its releases match without a round trip. The subscription restarts from a snapshot
// on every start, so nothing is persisted.
type MetaFeedConfig struct {
	Enabled bool `yaml:"enabled"`
	// MaxRows caps the rows held for this network. A row is ~1 KB, so the default
	// 250000 is ~250 MB.
	MaxRows             int `yaml:"maxRows"`
	ReconnectMinSeconds int `yaml:"reconnectMinSeconds"`
	ReconnectMaxSeconds int `yaml:"reconnectMaxSeconds"`
}

// MetaCacheConfig caches live Search answers per network, keyed by the forwarded
// keywords, excludes, file type and size bounds.
type MetaCacheConfig struct {
	Enabled bool `yaml:"enabled"`
	// MaxEntries is how many distinct queries are kept, least recently used evicted.
	MaxEntries int `yaml:"maxEntries"`
	// MaxRowsPerEntry caps what one cached query keeps.
	MaxRowsPerEntry int `yaml:"maxRowsPerEntry"`
	// MaxBytes bounds the estimated bytes of all cached rows, least recently used
	// evicted. Default 256 MiB.
	MaxBytes   int64 `yaml:"maxBytes"`
	TTLSeconds int   `yaml:"ttlSeconds"`
}

// boolOrDefault returns *p, or def when p is nil. The *bool pattern lets an absent
// YAML key be told from an explicit false (see the IPv6 and cleanup toggles).
func boolOrDefault(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// intOrDefault returns *p, or def when p is nil. The *int counterpart of
// boolOrDefault, for a key whose zero value means something (files.softLimit /
// files.hardLimit: 0 is "unlimited", not "unset").
func intOrDefault(p *int, def int) int {
	if p == nil {
		return def
	}
	return *p
}

type StorageConfig struct {
	Engine string `yaml:"engine"`
	// CountCacheSeconds is how long the advertised client and file totals are
	// served from one reading before the engine is asked again. Read at startup.
	CountCacheSeconds int `yaml:"countCacheSeconds"`
	// ContinuousScripts are the Unicode scripts written without spaces between words,
	// whose text a search finds anywhere in a name; any other keyword matches whole
	// words only. Read by the memory engine, Manticore and the re-check of meta and
	// peer rows. Absent is storage.DefaultContinuousScripts, [] is none. Read at
	// startup; changing it rebuilds the Manticore index.
	ContinuousScripts []string `yaml:"continuousScripts"`

	Cleanup  CleanupConfig  `yaml:"cleanup"`
	Snapshot SnapshotConfig `yaml:"snapshot"`
	MySQL    MySQLConfig    `yaml:"mysql"`
	MongoDB  MongoDBConfig  `yaml:"mongodb"`
	// Manticore puts a Manticore Search index in front of the mysql or mongodb
	// engine's searches. Off by default; see docs/manticore-search.local.md.
	Manticore ManticoreConfig `yaml:"manticore"`
	// Guard bounds how the mysql and mongodb engines and Manticore wait for their
	// servers, and refuses work while one does not answer. See docs/storage-guard.md.
	Guard StorageGuardConfig `yaml:"guard"`
}

// StorageGuardConfig is storage.guard. Zero or absent values take the defaults of
// storage.GuardConfig. Read at startup.
type StorageGuardConfig struct {
	OpTimeoutMs int `yaml:"opTimeoutMs"`
	MaxPending  int `yaml:"maxPending"`
	// SlotWaitMs is how long an operation waits for a slot once maxPending are out,
	// before it fails as busy; -1 fails at once. MaxWaiting caps the operations
	// waiting at once.
	SlotWaitMs       int `yaml:"slotWaitMs"`
	MaxWaiting       int `yaml:"maxWaiting"`
	FailureThreshold int `yaml:"failureThreshold"`
	OpenSeconds      int `yaml:"openSeconds"`
}

// GuardConfig converts storage.guard for the storage package.
func (c StorageGuardConfig) GuardConfig() storage.GuardConfig {
	return storage.GuardConfig{
		OpTimeout:        time.Duration(c.OpTimeoutMs) * time.Millisecond,
		MaxPending:       c.MaxPending,
		SlotWait:         time.Duration(c.SlotWaitMs) * time.Millisecond,
		MaxWaiting:       c.MaxWaiting,
		FailureThreshold: c.FailureThreshold,
		OpenFor:          time.Duration(c.OpenSeconds) * time.Second,
	}
}

// DefaultCountCacheSeconds is storage.countCacheSeconds when unset.
const DefaultCountCacheSeconds = 60

func (c StorageConfig) CountCacheSecondsOrDefault() int {
	if c.CountCacheSeconds <= 0 {
		return DefaultCountCacheSeconds
	}
	return c.CountCacheSeconds
}

// SnapshotConfig persists the memory engine's index to disk so a restart does not
// start empty. It applies to the memory engine only — mysql and mongodb already
// persist, and enabling it under those is a logged no-op rather than an error.
//
// Enabled is a plain bool, not a *bool: the default is off, which is exactly what
// an absent key already yields, so there is nothing for the pointer to disambiguate
// (unlike CleanupConfig.KeepZeroSourceFiles, whose default is on).
type SnapshotConfig struct {
	Enabled         bool   `yaml:"enabled"`
	File            string `yaml:"file"`
	IntervalMinutes int    `yaml:"intervalMinutes"`
	// Compress gzip-wraps the gob stream, roughly halving a file that is dominated
	// by filenames. The reader sniffs the gzip magic rather than trusting this, so
	// flipping it does not orphan the snapshot already on disk.
	Compress bool `yaml:"compress"`
}

// The values of handoff.memory: how the memory engine's index reaches the process a
// handover starts.
const (
	// HandoffMemoryStream sends the index over the handover socket. The fastest, but
	// both processes hold the whole index while it is copied.
	HandoffMemoryStream = "stream"
	// HandoffMemoryFile writes the index to a file beside storage.snapshot.file and
	// frees it before the new process reads it back, so the two never hold it at
	// once. Slower, and needs the disk space.
	HandoffMemoryFile = "file"
	// HandoffMemoryOff refuses the handover while the memory engine is in use.
	HandoffMemoryOff = "off"
)

// LogRotateConfig is logRotate: the size limit of a log file and what happens at it.
// At MaxSizeMB (default 500) the file is rotated to "<name>-<time><ext>", keeping
// MaxBackups (default 1) old files, gzipped with Compress. With Enabled false the file
// is emptied in place instead, so only one file exists. MaxSizeMB -1 removes the limit.
type LogRotateConfig struct {
	MaxSizeMB  int   `yaml:"maxSizeMB"`
	Enabled    *bool `yaml:"enabled"`
	MaxBackups int   `yaml:"maxBackups"`
	Compress   bool  `yaml:"compress"`
}

// EnabledOrDefault reports whether the file is rotated at the limit, defaulting to true.
func (c LogRotateConfig) EnabledOrDefault() bool { return boolOrDefault(c.Enabled, true) }

// Options is c as the logging package takes it, with the defaults filled in.
func (c LogRotateConfig) Options() logging.RotateOptions {
	size := c.MaxSizeMB
	if size == 0 {
		size = logging.DefaultMaxSizeMB
	}
	backups := c.MaxBackups
	if backups < 1 {
		backups = 1
	}
	return logging.RotateOptions{
		MaxSizeMB:  size,
		Rotate:     c.EnabledOrDefault(),
		MaxBackups: backups,
		Compress:   c.Compress,
	}
}

// HandoffConfig tunes the handover to a new process. See docs/server-handoff.md.
type HandoffConfig struct {
	// Memory is one of the HandoffMemory values; the database engines ignore it.
	Memory string `yaml:"memory"`
}

type CleanupConfig struct {
	Enabled         bool `yaml:"enabled"`
	StaleAfterHours int  `yaml:"staleAfterHours"`
	IntervalMinutes int  `yaml:"intervalMinutes"`
	// KeepZeroSourceFiles is a *bool, not a bool, so setDefaults can tell an
	// absent key from an explicit false. A plain bool would default to false when
	// the key is missing — the opposite of the intended default — and would
	// silently start deleting files for anyone whose config predates this option.
	KeepZeroSourceFiles *bool `yaml:"keepZeroSourceFiles"`
	// ZeroSourceFileHours is how long such a file is kept, from when its last source
	// left; 0 is forever. A *int, so that an absent key is the default and not 0.
	ZeroSourceFileHours *int `yaml:"zeroSourceFileHours"`
	BatchSize           int  `yaml:"batchSize"`
}

// Defaults of storage.cleanup.staleAfterHours and zeroSourceFileHours.
const (
	DefaultStaleAfterHours     = 48
	DefaultZeroSourceFileHours = 48
)

// ZeroSourceFileHoursOrDefault is how long a file without sources is kept; 0 is forever.
func (c CleanupConfig) ZeroSourceFileHoursOrDefault() int {
	return intOrDefault(c.ZeroSourceFileHours, DefaultZeroSourceFileHours)
}

// KeepZeroSourceFilesOrDefault reports whether files with no remaining sources
// are retained, defaulting to true.
//
// Kept by default because the server's source list is not the only way a client
// finds peers: Kad and source exchange can locate sources for a file the server
// knows about but currently has none online for. The search result is how a user
// discovers the hash at all, so deleting it removes discovery for no gain.
func (c CleanupConfig) KeepZeroSourceFilesOrDefault() bool {
	return boolOrDefault(c.KeepZeroSourceFiles, true)
}

type MySQLConfig struct {
	Database               string `yaml:"database"`
	Host                   string `yaml:"host"`
	Port                   int    `yaml:"port"`
	User                   string `yaml:"user"`
	Pass                   string `yaml:"pass"`
	Connections            int    `yaml:"connections"`
	MaxIdleConns           int    `yaml:"maxIdleConns"`
	ConnMaxLifetimeMinutes int    `yaml:"connMaxLifetimeMinutes"`
	ConnMaxIdleTimeSeconds int    `yaml:"connMaxIdleTimeSeconds"`
	TLS                    string `yaml:"tls"`
	SkipFullTextIndex      bool   `yaml:"skipFullTextIndex"`
	DeadlockDelay          int    `yaml:"deadlockDelay"`
	// SchemaFile is the DDL applied on first connect when the tables are missing.
	// Relative to the working directory; defaults to misc/enode.sql.
	SchemaFile string `yaml:"schemaFile"`
	// Dialect selects the full-text search strategy, since MariaDB and MySQL do
	// not share one. "mariadb" (the default) uses a plain word-based FULLTEXT
	// index, portable to both servers. "mysql" uses the ngram parser (MySQL 8.0.4+
	// only). Both match whole words. See
	// storage.DialectMariaDB / storage.DialectMySQL and docs/database-engines.local.md.
	Dialect string `yaml:"dialect"`
}

type MongoDBConfig struct {
	Host                   string `yaml:"host"`
	Port                   int    `yaml:"port"`
	Database               string `yaml:"database"`
	URI                    string `yaml:"uri"`
	MinPoolSize            uint64 `yaml:"minPoolSize"`
	MaxConnIdleTimeSeconds int    `yaml:"maxConnIdleTimeSeconds"`
	SkipFullTextIndex      bool   `yaml:"skipFullTextIndex"`
}

// ManticoreConfig is storage.manticore. Read at startup.
type ManticoreConfig struct {
	Enabled bool `yaml:"enabled"`
	// DSN is a go-sql-driver DSN for Manticore's MySQL-protocol port, e.g.
	// "tcp(127.0.0.1:9306)/".
	DSN   string `yaml:"dsn"`
	Table string `yaml:"table"`
	// TableOptions follow the column list of the CREATE TABLE. Changing them needs
	// a start with -reindex-manticore.
	TableOptions   string `yaml:"tableOptions"`
	TimeoutMs      int    `yaml:"timeoutMs"`
	BatchSize      int    `yaml:"batchSize"`
	QueueSize      int    `yaml:"queueSize"`
	Connections    int    `yaml:"connections"`
	Columnar       bool   `yaml:"columnar"`
	ExpansionLimit int    `yaml:"expansionLimit"`
	// ReconcileIntervalMinutes is a *int so that an explicit 0, which turns the
	// periodic pass off, is told apart from an absent key, which is the default.
	ReconcileIntervalMinutes *int `yaml:"reconcileIntervalMinutes"`
	// FallbackToEngine runs the searches Manticore cannot answer on the database;
	// off by default.
	FallbackToEngine bool `yaml:"fallbackToEngine"`
}

// DefaultManticoreReconcileMinutes is storage.manticore.reconcileIntervalMinutes
// when unset.
const DefaultManticoreReconcileMinutes = 1440

// ReconcileIntervalMinutesOrDefault is the periodic reconcile interval; 0 is off.
func (c ManticoreConfig) ReconcileIntervalMinutesOrDefault() int {
	if c.ReconcileIntervalMinutes == nil {
		return DefaultManticoreReconcileMinutes
	}
	return max(*c.ReconcileIntervalMinutes, 0)
}

func Load(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return Config{}, err
	}
	if err := setDefaults(&cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func setDefaults(cfg *Config) error {
	// Client-facing message text is stored LF-separated whatever the YAML style. The
	// wire layer converts to CRLF on the way out — see ed2k.BuildServerMessagePacket.
	cfg.MessageLogin = normalizeMessageText(cfg.MessageLogin)
	cfg.MessageLowID = normalizeMessageText(cfg.MessageLowID)

	// With IPv6 disabled, an empty bind pins to the IPv4 wildcard exactly as
	// before. With IPv6 enabled, an empty bind is left empty so the listener binds
	// the dual-stack wildcard ([::]) and accepts both families; an operator who
	// wants IPv4-only sets address: "0.0.0.0" explicitly.
	if cfg.Address == "" && !cfg.IPv6.EnabledOrDefault() {
		cfg.Address = "0.0.0.0"
	}
	if len(cfg.IPv6.TestURLs6) == 0 {
		// Ordered literal-IP first (the address pins the family, immune to DNS /
		// Happy Eyeballs), then v6-only hostnames, then dual-stack hosts. Verified
		// live 2026-07-20. 6.ipw.cn is included last but returned empty on probe.
		cfg.IPv6.TestURLs6 = []string{
			"https://[2606:4700:4700::1111]/cdn-cgi/trace",
			"https://v6.ident.me",
			"https://ipv6.icanhazip.com",
			"https://api64.ipify.org",
			"https://www.cloudflare.com/cdn-cgi/trace",
			"https://6.ipw.cn",
		}
	}
	if cfg.LogLevel == "" {
		cfg.LogLevel = "info"
	}
	if cfg.LogFile == "" {
		cfg.LogFile = "logs/enode.log"
	}
	if cfg.PIDFile == "" {
		cfg.PIDFile = filepath.Join(DataDir, "enode.pid")
	}
	if cfg.Handoff.Memory == "" {
		cfg.Handoff.Memory = HandoffMemoryStream
	}
	switch cfg.Handoff.Memory {
	case HandoffMemoryStream, HandoffMemoryFile, HandoffMemoryOff:
	default:
		return fmt.Errorf("handoff.memory %q is invalid: use %q, %q or %q",
			cfg.Handoff.Memory, HandoffMemoryStream, HandoffMemoryFile, HandoffMemoryOff)
	}
	if len(cfg.TestURLs) == 0 {
		cfg.TestURLs = []string{
			"https://4.ipw.cn",
			"https://ip.3322.net",
			"https://api.ipify.org",
			"https://checkip.amazonaws.com",
		}
	}
	// Ports match the Node original (enode.config.js) and both shipped YAMLs:
	// TCP 5555/5565 and plaintext UDP 5559 (tcp+4, the port eMule pings for the
	// unencrypted stat — srchybrid/UDPSocket.cpp:771-772).
	// The port previously fell back to the classic eDonkey 4661/4662/4665/4666,
	// which no config in the repo uses — so a YAML omitting the port keys bound
	// different ports than every sample config.
	if cfg.TCP.Port == 0 {
		cfg.TCP.Port = 5555
	}
	if cfg.TCP.PortObfuscated == 0 {
		cfg.TCP.PortObfuscated = 5565
	}
	if cfg.TCP.ConnectionTimeout <= 0 {
		cfg.TCP.ConnectionTimeout = DefaultConnectionTimeoutMs
	}
	if cfg.TCP.LoginTimeout <= 0 {
		cfg.TCP.LoginTimeout = 60
	}
	if cfg.TCP.DisconnectTimeout <= 0 {
		cfg.TCP.DisconnectTimeout = 3600
	}
	if cfg.UDP.Port == 0 {
		cfg.UDP.Port = 5559
	}
	// eMule hardwires the server-UDP crypt-ping to tcp+12 and, on first contact,
	// only accepts the reply from that same port (srchybrid/ServerList.cpp:294,
	// GetServerByIPUDP :563-576). So the obfuscated UDP listener must sit at
	// tcp.port+12 (5567) — not tcp.portObfuscated+4 — or the crypt-ping bootstrap
	// is unreachable and clients fall back to the plaintext stat. See
	// docs/server-udp-crypt-ping.md.
	if cfg.UDP.PortObfuscated == 0 {
		// uint16: tcp.port 65524 would wrap the derived port to 0, 65530 to 6.
		if cfg.TCP.Port > 65535-12 {
			return fmt.Errorf("tcp.port %d leaves no room for the obfuscated UDP port at tcp.port+12; set udp.portObfuscated", cfg.TCP.Port)
		}
		cfg.UDP.PortObfuscated = cfg.TCP.Port + 12
	}
	// The obfuscated server-to-server channel gets a socket of its own at tcp+14, which
	// is eserver's own portUDPOBF default.
	//
	// Two of eserver's rules decide this. It skips a peer whose obfuscated frames do not
	// arrive from the portUDPOBF that peer advertised ("continue because portUDPobf(%d)
	// != sin_port(%d)"), so the port we send from must be the port we publish. And it
	// chooses the key for a reply by that reply's source port (servgetrandkey): from the
	// peer's tcp+12 it decrypts with the crypt-ping challenge, from the advertised
	// portUDPOBF with the ServerKey. Our name:desc reply is encrypted with the ServerKey,
	// so sent from tcp+12 it is dropped and we are flagged "working" only when the plain
	// ping reply happens to win a startup race. Measured against eserver 17.14 and 17.15,
	// see docs/server-gossip.md §1.
	if cfg.UDP.PortGossip == 0 {
		// uint16: the same wrap-around guard as the tcp+12 port above.
		if cfg.TCP.Port > 65535-14 {
			return fmt.Errorf("tcp.port %d leaves no room for the gossip UDP port at tcp.port+14; set udp.portGossip", cfg.TCP.Port)
		}
		cfg.UDP.PortGossip = cfg.TCP.Port + 14
	}
	if cfg.NAT.Port == 0 {
		cfg.NAT.Port = 2004
	}
	if cfg.NAT.RegistrationTTLSeconds <= 0 {
		cfg.NAT.RegistrationTTLSeconds = 90
	}
	// Localhost-only by default: the dashboard is on out of the box but reachable
	// only from the same machine until an operator sets a wider bindIP.
	if cfg.Admin.BindIP == "" {
		cfg.Admin.BindIP = "127.0.0.1"
	}
	if cfg.Admin.Port == 0 {
		cfg.Admin.Port = 4560
	}
	// The thresholds a real client never reaches: eMule sends a server one global
	// search and about one source request a minute.
	bots := &cfg.UDP.BotDetection
	if bots.MinQueriesPerMinute == 0 {
		bots.MinQueriesPerMinute = 200
	}
	if bots.FloodQueriesPerMinute == 0 {
		bots.FloodQueriesPerMinute = 600
	}
	if bots.MaxIntervalStddevMs == 0 {
		bots.MaxIntervalStddevMs = 50
	}
	if bots.MinQueriesPerMinute < 0 || bots.MaxIntervalStddevMs < 0 || bots.FloodQueriesPerMinute < bots.MinQueriesPerMinute {
		return fmt.Errorf("udp.botDetection: minQueriesPerMinute and maxIntervalStddevMs must not be negative, and floodQueriesPerMinute must not be below minQueriesPerMinute")
	}
	if (cfg.Admin.Username == "") != (cfg.Admin.Password == "") {
		return fmt.Errorf("admin.username and admin.password must be set together, or both left empty")
	}
	// Gossip cadence. 150 s sits just inside Lugdunum's own ~165 s keepalive, so our
	// entry never lapses on a peer between rounds; 4096 is eserver's maxservers.
	if cfg.Gossip.IntervalSeconds <= 0 {
		cfg.Gossip.IntervalSeconds = 150
	}
	if cfg.Gossip.MaxServers <= 0 {
		cfg.Gossip.MaxServers = 4096
	}
	if cfg.Gossip.MaxFailures <= 0 {
		cfg.Gossip.MaxFailures = 5
	}
	if cfg.Gossip.PersistIntervalSeconds <= 0 {
		cfg.Gossip.PersistIntervalSeconds = 225
	}
	// Under DataDir because the server writes it, unlike the operator-supplied
	// ipfilter and schema files which stay where the operator put them.
	if cfg.Gossip.ServerMetFile == "" {
		cfg.Gossip.ServerMetFile = filepath.Join(DataDir, "server.met")
	}
	if cfg.Filter.IPFilter.MinLevel <= 0 {
		cfg.Filter.IPFilter.MinLevel = 100
	}
	if cfg.Filter.IPFilter.File == "" {
		cfg.Filter.IPFilter.File = "ipfilter.dat"
	}
	if cfg.Filter.GeoIP.Database == "" {
		cfg.Filter.GeoIP.Database = filepath.Join(DataDir, "GeoLite2-Country.mmdb")
	}
	if cfg.Filter.GeoIP.UpdateDays <= 0 {
		cfg.Filter.GeoIP.UpdateDays = 7
	}
	if err := setContentFilterDefaults(&cfg.Filter); err != nil {
		return err
	}
	if cfg.Storage.Engine == "" {
		cfg.Storage.Engine = "memory"
	}
	if err := storage.CheckContinuousScripts(cfg.Storage.ContinuousScripts); err != nil {
		return fmt.Errorf("storage.continuousScripts: %w", err)
	}
	if cfg.Storage.CountCacheSeconds <= 0 {
		cfg.Storage.CountCacheSeconds = DefaultCountCacheSeconds
	}
	if cfg.Storage.Cleanup.StaleAfterHours <= 0 {
		cfg.Storage.Cleanup.StaleAfterHours = DefaultStaleAfterHours
	}
	if h := cfg.Storage.Cleanup.ZeroSourceFileHoursOrDefault(); h < 0 {
		return fmt.Errorf("storage.cleanup.zeroSourceFileHours: %d is negative; 0 keeps files forever", h)
	}
	if cfg.Storage.Cleanup.IntervalMinutes <= 0 {
		cfg.Storage.Cleanup.IntervalMinutes = 60
	}
	// Fifteen minutes bounds how much of the index a crash can cost while keeping
	// the write off the hot path; an orderly shutdown flushes regardless, so this
	// only matters for a kill.
	if cfg.Storage.Snapshot.IntervalMinutes <= 0 {
		cfg.Storage.Snapshot.IntervalMinutes = 15
	}
	// Under DataDir for the same reason as server.met: the server writes it, unlike
	// the operator-supplied ipfilter and schema files.
	if cfg.Storage.Snapshot.File == "" {
		cfg.Storage.Snapshot.File = filepath.Join(DataDir, "storage.gob")
	}
	if cfg.Storage.MySQL.Port == 0 {
		cfg.Storage.MySQL.Port = 3306
	}
	if cfg.Storage.MySQL.SchemaFile == "" {
		cfg.Storage.MySQL.SchemaFile = "misc/enode.sql"
	}
	// Default to the portable word-based dialect; an operator on real MySQL opts
	// into the ngram path explicitly. Fail fast on a typo rather than
	// silently picking a strategy the operator did not intend.
	if cfg.Storage.MySQL.Dialect == "" {
		cfg.Storage.MySQL.Dialect = storage.DialectMariaDB
	}
	if cfg.Storage.MySQL.Dialect != storage.DialectMariaDB && cfg.Storage.MySQL.Dialect != storage.DialectMySQL {
		return fmt.Errorf("storage.mysql.dialect %q is invalid: use %q or %q",
			cfg.Storage.MySQL.Dialect, storage.DialectMariaDB, storage.DialectMySQL)
	}
	// A negative publish cap is rejected rather than clamped, on the same reasoning as
	// the dialect above: it is a typo with a silent, wrong-behaviour outcome, and this
	// package has no logger to warn through.
	//
	// hardLimit below softLimit used to be rejected too, while both counted the
	// records of a session: the session was closed before the soft warning could be
	// sent. The hard limit is now on one packet and the soft limit on the session's
	// files, so the two no longer order each other.
	softFiles, hardFiles := cfg.Files.SoftLimitOrDefault(), cfg.Files.HardLimitOrDefault()
	if softFiles < 0 || hardFiles < 0 {
		return fmt.Errorf("files.softLimit (%d) and files.hardLimit (%d) must not be negative; 0 means unlimited",
			softFiles, hardFiles)
	}
	// OFFERFILES v1 needs a batch below the hard limit (the contract's hard > batch_max).
	// A soft or hard limit of 0 (unlimited) is not an error: v1 then simply advertises
	// nothing, and the server warns about it when it applies the configuration.
	if v1 := cfg.Files.OfferFilesV1; v1.EnabledOrDefault() {
		batch, interval := v1.BatchMaxOrDefault(), v1.MinIntervalMsOrDefault()
		if batch <= 0 {
			return fmt.Errorf("files.offerFilesV1.batchMax (%d) must be above 0", batch)
		}
		if interval <= 0 || interval > MaxOfferFilesV1IntervalMs {
			return fmt.Errorf("files.offerFilesV1.minIntervalMs (%d) must be between 1 and %d",
				interval, MaxOfferFilesV1IntervalMs)
		}
		if hardFiles > 0 && hardFiles <= batch {
			return fmt.Errorf("files.offerFilesV1.batchMax (%d) must be below files.hardLimit (%d)",
				batch, hardFiles)
		}
	}
	if b := cfg.StatsBoost; b.Users < 0 || b.LowIDUsers < 0 || b.Files < 0 {
		return fmt.Errorf("statsBoost.users (%d), statsBoost.lowIDUsers (%d) and statsBoost.files (%d) must not be negative",
			b.Users, b.LowIDUsers, b.Files)
	}
	if err := setMemoryDefaults(&cfg.Memory); err != nil {
		return err
	}
	if err := setMetaSearchDefaults(&cfg.MetaSearch); err != nil {
		return err
	}
	if err := setMetaAPIDefaults(&cfg.MetaAPI); err != nil {
		return err
	}
	if err := setServerSearchDefaults(&cfg.ServerSearch, cfg.Gossip.EnabledOrDefault()); err != nil {
		return err
	}
	if err := setEd3kDefaults(&cfg.Ed3k); err != nil {
		return err
	}
	if cfg.Storage.MongoDB.Port == 0 {
		cfg.Storage.MongoDB.Port = 27017
	}
	if cfg.Storage.MongoDB.Database == "" {
		cfg.Storage.MongoDB.Database = "enode"
	}
	setManticoreDefaults(&cfg.Storage.Manticore)
	// Default the fixtures path even when seeding is off, so the shipped config can
	// document the key without an operator having to invent a path. Working-directory
	// relative, like storage.mysql.schemaFile above.
	if cfg.Debug.FixturesFile == "" {
		cfg.Debug.FixturesFile = "tests/data/debug_fixtures.yaml"
	}
	return nil
}

// ResolveDataPath makes a config path usable from any working directory by resolving
// it against the module root (the directory holding go.mod).
//
// This matters for two different callers. A server started from somewhere other than
// the repo root would otherwise create a second `data/` beside wherever it was
// launched. And a test in ed2k/ or netfilter/ runs with its own package directory as
// the working directory, so a bare "data/server.met" would resolve differently in
// every package. An absolute path is returned unchanged, and a deployed binary with no
// go.mod above it gets the path back as-is — the correct fallback in both cases.
func ResolveDataPath(path string) string {
	if path == "" {
		return ""
	}
	return tests.FixRelativeTestingPath(path)
}

// ServerMetPath is the resolved location of the gossip peer file.
func (c Config) ServerMetPath() string { return ResolveDataPath(c.Gossip.ServerMetFile) }

// PIDFilePath is the resolved location of the process id file.
func (c Config) PIDFilePath() string { return ResolveDataPath(c.PIDFile) }

// HandoffFilePath is where handoff.memory "file" writes the memory engine's index:
// beside the snapshot file, whose disk the operator has already sized for it.
func (c Config) HandoffFilePath() string { return c.StorageSnapshotPath() + ".handoff" }

// StorageSnapshotPath is the resolved location of the memory-engine snapshot.
func (c Config) StorageSnapshotPath() string { return ResolveDataPath(c.Storage.Snapshot.File) }

// UDPSecretPath is where the generated server-UDP secret is kept (see udp.serverKey).
func (c Config) UDPSecretPath() string { return ResolveDataPath(filepath.Join(DataDir, "udp.secret")) }

// GeoIPDatabasePath is the resolved location of the MaxMind country database.
func (c Config) GeoIPDatabasePath() string { return ResolveDataPath(c.Filter.GeoIP.Database) }

// HashBanlistPath, HashFilterPath and HashWhitelistPath are the resolved locations of
// the content filter's hash lists.
func (c Config) HashBanlistPath() string   { return ResolveDataPath(c.Filter.HashBanlist.File) }
func (c Config) HashFilterPath() string    { return ResolveDataPath(c.Filter.HashFilter.File) }
func (c Config) HashWhitelistPath() string { return ResolveDataPath(c.Filter.HashWhitelist.File) }

// SpamLogPath is the resolved location of the spam verdict log.
func (c Config) SpamLogPath() string { return ResolveDataPath(c.Filter.Spam.LogFile) }

// BanFilePath is the resolved location of the persisted bans.
func (c Config) BanFilePath() string { return ResolveDataPath(c.Filter.BanFile) }

// IPFilterPath is the resolved location of the operator-supplied range list. It is
// resolved the same way even though it is not under DataDir, so that naming
// "ipfilter.dat" works from a subdirectory too.
func (c Config) IPFilterPath() string { return ResolveDataPath(c.Filter.IPFilter.File) }

// GossipSeeds returns the servers to bootstrap from: gossip.seeds when set, otherwise
// the top-level `servers:` list. Falling back means an existing config participates in
// gossip without gaining a single new key, and an operator who wants the two lists to
// differ — advertise these, bootstrap from those — can still say so explicitly.
func (c Config) GossipSeeds() []ServerEntry {
	if len(c.Gossip.Seeds) > 0 {
		return c.Gossip.Seeds
	}
	return c.Servers
}

func (c Config) StorageEngineConfig() storage.Config {
	guard := c.Storage.Guard.GuardConfig()
	mongoTimeout := guard.OpTimeout
	if mongoTimeout <= 0 {
		mongoTimeout = storage.DefaultGuardOpTimeout
	}
	mysqlCfg := storage.MySQLConfig{
		Host:              c.Storage.MySQL.Host,
		Port:              c.Storage.MySQL.Port,
		User:              c.Storage.MySQL.User,
		Pass:              c.Storage.MySQL.Pass,
		Database:          c.Storage.MySQL.Database,
		MaxOpenConns:      c.Storage.MySQL.Connections,
		MaxIdleConns:      c.Storage.MySQL.MaxIdleConns,
		ConnMaxLifetime:   time.Duration(c.Storage.MySQL.ConnMaxLifetimeMinutes) * time.Minute,
		ConnMaxIdleTime:   time.Duration(c.Storage.MySQL.ConnMaxIdleTimeSeconds) * time.Second,
		TLS:               c.Storage.MySQL.TLS,
		SkipFullTextIndex: c.Storage.MySQL.SkipFullTextIndex,
		// deadlockDelay was parsed from YAML and then dropped here, so the option
		// had no effect anywhere in the program.
		DeadlockDelay: time.Duration(c.Storage.MySQL.DeadlockDelay) * time.Millisecond,
		SchemaFile:    c.Storage.MySQL.SchemaFile,
		Dialect:       c.Storage.MySQL.Dialect,
		Guard:         guard,
	}
	mongoURI := c.Storage.MongoDB.URI
	if mongoURI == "" {
		mongoURI = fmt.Sprintf("mongodb://%s:%d", c.Storage.MongoDB.Host, c.Storage.MongoDB.Port)
	}
	mongoCfg := storage.MongoConfig{
		URI:               mongoURI,
		Database:          c.Storage.MongoDB.Database,
		Timeout:           mongoTimeout,
		MinPoolSize:       c.Storage.MongoDB.MinPoolSize,
		MaxConnIdleTime:   time.Duration(c.Storage.MongoDB.MaxConnIdleTimeSeconds) * time.Second,
		SkipFullTextIndex: c.Storage.MongoDB.SkipFullTextIndex,
		Guard:             guard,
	}
	mc := c.Storage.Manticore
	manticoreCfg := storage.ManticoreConfig{
		Enabled:           mc.Enabled,
		DSN:               mc.DSN,
		Table:             mc.Table,
		TableOptions:      mc.TableOptions,
		Timeout:           time.Duration(mc.TimeoutMs) * time.Millisecond,
		BatchSize:         mc.BatchSize,
		QueueSize:         mc.QueueSize,
		Connections:       mc.Connections,
		Columnar:          mc.Columnar,
		ExpansionLimit:    mc.ExpansionLimit,
		ReconcileInterval: time.Duration(mc.ReconcileIntervalMinutesOrDefault()) * time.Minute,
		FallbackToEngine:  mc.FallbackToEngine,
		Guard:             guard,
	}
	return storage.Config{
		Engine:            c.Storage.Engine,
		MySQL:             mysqlCfg,
		MongoDB:           mongoCfg,
		Manticore:         manticoreCfg,
		ContinuousScripts: c.Storage.ContinuousScripts,
	}
}

// normalizeMessageText canonicalises a client-facing message to LF line endings, so
// everything downstream — the wire builder, the logs, the admin page — sees one
// representation regardless of how the operator wrote it.
//
// Three input styles are accepted and all mean the same thing:
//
//	messageLogin: |-          # block scalar: real newlines
//	  first
//	  second
//	messageLogin: "first\nsecond"   # double-quoted: YAML decodes \n itself
//	messageLogin: 'first\nsecond'   # single-quoted/plain: YAML does NOT, so we do
//
// The last case is the reason the backslash forms are decoded here. YAML only honours
// escapes inside double quotes, so without this an operator who reached for single
// quotes would ship the literal two characters `\` `n` to every client and see no
// error. The cost is that a message wanting a literal backslash-n cannot have one,
// which no welcome banner has ever needed.
//
// Trailing newlines are trimmed. They add nothing a client displays — both eMule
// trees skip empty tokens when splitting the message — but a naive third-party
// splitter would render one as a blank line.
func normalizeMessageText(s string) string {
	if s == "" {
		return ""
	}
	// Backslash escapes first: decoding them can only introduce more line endings,
	// and doing it before the CR/LF pass means \r\n written either way converges.
	s = strings.ReplaceAll(s, `\r\n`, "\n")
	s = strings.ReplaceAll(s, `\n`, "\n")
	// Real line endings second. CRLF before lone CR, so a CRLF does not become two.
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.Trim(s, "\n")
}

// Meta-search defaults, shared by setMetaSearchDefaults and documented in
// enode.config.yaml.
const (
	DefaultTorrentURL        = "http://127.0.0.1:9701"
	DefaultUsenetURL         = "http://127.0.0.1:9702"
	DefaultKadURL            = "http://127.0.0.1:9703"
	DefaultWebURL            = "http://127.0.0.1:9704"
	DefaultTorrentNamePrefix = "[torrent] "
	DefaultUsenetNamePrefix  = "[usenet] "
	DefaultKadNamePrefix     = "[kad] "
	DefaultWebNamePrefix     = "[web] "
	// DefaultMetaCacheMaxBytes is the byte bound of metaSearch.cache and
	// metaApi.search.cache.
	DefaultMetaCacheMaxBytes = 256 << 20
	// maxMetaUDPResults bounds maxUDPResults: each row is one datagram answering one
	// unauthenticated request.
	maxMetaUDPResults = 50
	// maxMetaResults bounds maxResults at the server's own per-search ceiling.
	maxMetaResults = storage.MaxSearchResults
)

// ApplyMetaSearchDefaults returns c with the defaults Load would fill in, or the
// error Load would report. For callers that build the section without a file.
func ApplyMetaSearchDefaults(c MetaSearchConfig) (MetaSearchConfig, error) {
	err := setMetaSearchDefaults(&c)
	return c, err
}

func setMetaSearchDefaults(c *MetaSearchConfig) error {
	if c.UDPMaxConcurrent <= 0 {
		c.UDPMaxConcurrent = 16
	}
	if err := setMetaNetworkDefaults("metaSearch.torrent", &c.Torrent, DefaultTorrentURL); err != nil {
		return err
	}
	if err := setMetaNetworkDefaults("metaSearch.usenet", &c.Usenet, DefaultUsenetURL); err != nil {
		return err
	}
	if err := setMetaNetworkDefaults("metaSearch.kad", &c.Kad, DefaultKadURL); err != nil {
		return err
	}
	if err := setMetaNetworkDefaults("metaSearch.web", &c.Web, DefaultWebURL); err != nil {
		return err
	}
	if c.Cache.MaxEntries <= 0 {
		c.Cache.MaxEntries = 1000
	}
	if c.Cache.MaxRowsPerEntry <= 0 {
		c.Cache.MaxRowsPerEntry = 100
	}
	if c.Cache.MaxBytes <= 0 {
		c.Cache.MaxBytes = DefaultMetaCacheMaxBytes
	}
	if c.Cache.TTLSeconds <= 0 {
		c.Cache.TTLSeconds = 600
	}
	return nil
}

func setMetaNetworkDefaults(key string, c *MetaNetworkConfig, defaultURL string) error {
	if c.URL == "" {
		c.URL = defaultURL
	}
	if c.SearchTimeoutMs <= 0 {
		c.SearchTimeoutMs = 1500
	}
	if c.UDPSearchTimeoutMs <= 0 {
		c.UDPSearchTimeoutMs = 800
	}
	if c.MaxResults <= 0 {
		c.MaxResults = 50
	}
	if c.MaxUDPResults <= 0 {
		c.MaxUDPResults = 10
	}
	if c.Feed.MaxRows <= 0 {
		c.Feed.MaxRows = 250000
	}
	if c.Feed.ReconnectMinSeconds <= 0 {
		c.Feed.ReconnectMinSeconds = 5
	}
	if c.Feed.ReconnectMaxSeconds <= 0 {
		c.Feed.ReconnectMaxSeconds = 300
	}
	if c.Feed.ReconnectMaxSeconds < c.Feed.ReconnectMinSeconds {
		return fmt.Errorf("%s.feed.reconnectMaxSeconds (%d) is below reconnectMinSeconds (%d)",
			key, c.Feed.ReconnectMaxSeconds, c.Feed.ReconnectMinSeconds)
	}
	if c.MaxUDPResults > maxMetaUDPResults {
		return fmt.Errorf("%s.maxUDPResults (%d) exceeds %d: every row is a datagram answering one unauthenticated request",
			key, c.MaxUDPResults, maxMetaUDPResults)
	}
	if c.MaxResults > maxMetaResults {
		return fmt.Errorf("%s.maxResults (%d) exceeds the per-search ceiling %d", key, c.MaxResults, maxMetaResults)
	}
	if !c.Enabled {
		return nil
	}
	u, err := url.Parse(c.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s.url %q is invalid: use http://host:port or https://host:port", key, c.URL)
	}
	return nil
}

// DefaultFilterUpdatePublicKey is the Ed25519 key the ed2k.emule-security.org update
// service signs its lists with. Public by definition: it verifies a signature and
// cannot create one.
const DefaultFilterUpdatePublicKey = "102f8ec039fb6fcfe75dfd00cfc5cfed76d1f006aa03f0825e69f30e8c2d836d"

const defaultFilterUpdateBase = "https://ed2k.emule-security.org/files/"

// setContentFilterDefaults fills in and validates the content filter keys of the
// filter section.
func setContentFilterDefaults(f *FilterConfig) error {
	if _, err := contentfilter.NewMatcher(f.Keywords); err != nil {
		return fmt.Errorf("filter.keywords: %w", err)
	}
	if f.HashBanlist.File == "" {
		f.HashBanlist.File = filepath.Join(DataDir, "hash_banlist.txt")
	}
	if f.HashFilter.File == "" {
		f.HashFilter.File = filepath.Join(DataDir, "hash_filter.txt")
	}
	if f.HashWhitelist.File == "" {
		f.HashWhitelist.File = filepath.Join(DataDir, "whitelist_hashes.txt")
	}
	if f.ReloadMinutesOrDefault() < 0 {
		return fmt.Errorf("filter.reloadMinutes must not be negative, got %d", *f.ReloadMinutes)
	}
	if f.BanThresholdOrDefault() < 0 {
		return fmt.Errorf("filter.banThreshold must not be negative, got %d", *f.BanThreshold)
	}
	if f.KeywordBanThresholdOrDefault() < 0 {
		return fmt.Errorf("filter.keywordBanThreshold must not be negative, got %d", *f.KeywordBanThreshold)
	}
	if f.BanMinutes <= 0 {
		f.BanMinutes = 1440
	}
	if f.BanFile == "" {
		f.BanFile = filepath.Join(DataDir, "bans.txt")
	}
	if f.LocalLists.BanlistFile == "" {
		f.LocalLists.BanlistFile = filepath.Join(DataDir, "local_banlist.txt")
	}
	if f.LocalLists.FilterFile == "" {
		f.LocalLists.FilterFile = filepath.Join(DataDir, "local_filter.txt")
	}
	if f.LocalLists.WhitelistFile == "" {
		f.LocalLists.WhitelistFile = filepath.Join(DataDir, "local_whitelist.txt")
	}
	if f.Spam.LogFile == "" {
		f.Spam.LogFile = filepath.Join(DataDir, "spam_verdicts.jsonl")
	}

	u := &f.Update
	if u.PublicKey == "" {
		u.PublicKey = DefaultFilterUpdatePublicKey
	}
	if u.BanlistURL == "" {
		u.BanlistURL = defaultFilterUpdateBase + "hash_banlist.txt"
	}
	if u.FilterURL == "" {
		u.FilterURL = defaultFilterUpdateBase + "hash_filter.txt"
	}
	if u.WhitelistURL == "" {
		u.WhitelistURL = defaultFilterUpdateBase + "whitelist_hashes.txt"
	}
	if u.IntervalHours <= 0 {
		u.IntervalHours = 168
	}
	if u.MinKeepRatio == 0 {
		u.MinKeepRatio = 0.5
	}
	if u.MinKeepRatio < 0 || u.MinKeepRatio > 1 {
		return fmt.Errorf("filter.update.minKeepRatio must be between 0 and 1, got %v", u.MinKeepRatio)
	}
	if !u.Enabled {
		return nil
	}
	if _, err := contentfilter.ParsePublicKey(u.PublicKey); err != nil {
		return fmt.Errorf("filter.update.publicKey: %w", err)
	}
	// Empty means this server's own primary IPv4, which is only known once dynIp is
	// resolved. The key is derived from the raw four address bytes, so a hostname or
	// a v6 literal cannot work.
	if u.ReferenceIP != "" {
		if ip := net.ParseIP(u.ReferenceIP); ip == nil || ip.To4() == nil {
			return fmt.Errorf("filter.update.referenceIP must be an IPv4 address or empty, got %q", u.ReferenceIP)
		}
	}
	if !f.HashBanlist.Enabled && !f.HashFilter.Enabled && !f.HashWhitelist.Enabled {
		return errors.New("filter.update.enabled needs at least one of filter.hashBanlist, filter.hashFilter or filter.hashWhitelist enabled")
	}
	return nil
}

// setManticoreDefaults fills storage.manticore. Done whether or not it is enabled,
// so the values a dashboard shows are the ones a later enable would use.
func setManticoreDefaults(m *ManticoreConfig) {
	if m.DSN == "" {
		m.DSN = storage.DefaultManticoreDSN
	}
	if m.Table == "" {
		m.Table = storage.DefaultManticoreTable
	}
	if m.TableOptions == "" {
		m.TableOptions = storage.DefaultManticoreTableOptions
	}
	if m.TimeoutMs <= 0 {
		m.TimeoutMs = int(storage.DefaultManticoreTimeout.Milliseconds())
	}
	if m.BatchSize <= 0 {
		m.BatchSize = storage.DefaultManticoreBatchSize
	}
	if m.QueueSize <= 0 {
		m.QueueSize = storage.DefaultManticoreQueueSize
	}
}
