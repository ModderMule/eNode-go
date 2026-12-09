// Package admin serves a small, self-contained HTTP status dashboard for a
// running eNode server. It depends only on the Go standard library: the page is
// rendered with html/template and the live figures are polled from a JSON
// endpoint by inline vanilla JavaScript.
//
// The package is deliberately decoupled from the ed2k and config packages — the
// caller supplies the unchanging server facts (StaticInfo) and a snapshot
// function for the live counters — so it stays a pure HTTP/render layer with no
// import cycle. The template renders only static data; every dynamic value is
// fetched from /stats.json by the page script, so those follow one update path.
package admin

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/pprof"
	"strconv"
	"sync"
	"time"

	"enode/internal/handoff"
	"enode/internal/ratelimit"
	"enode/logging"
)

// Config is the listener configuration for the dashboard.
type Config struct {
	BindIP string
	Port   uint16
	// Username and Password are the Basic-auth credentials a non-loopback client
	// needs. Empty means such a client sees the status page only (see auth.go).
	Username string
	Password string
	// Pprof serves Go's profiler under /debug/pprof/, as sensitive as the admin views.
	Pprof bool
}

// StaticInfo holds the server facts that do not change while the process runs.
// It is captured once and rendered into the page by the template; the dynamic
// counters travel separately in LiveStats.
type StaticInfo struct {
	Name        string
	Description string
	Version     string
	Engine      string

	// AdvertisedIP and AdvertisedIPv6 are the addresses clients are told
	// (OP_SERVERIDENT, CT_MOD_SVR_IP_V6); empty when unresolved.
	AdvertisedIP   string
	AdvertisedIPv6 string

	TCPPort    uint16
	TCPPortObf uint16
	UDPPort    uint16
	UDPPortObf uint16
	NATPort    uint16

	Crypt bool
	IPv6  bool
	NAT   bool

	// Accounts is set by SetAccounts: the Meta API has accounts to manage.
	Accounts bool
	// Reload is set by SetReloader: the page offers the "Reload config" button.
	Reload bool
}

// StorageAlert is one storage backend that is enabled but down.
type StorageAlert struct {
	// Name is the backend: MySQL, MongoDB or Manticore.
	Name string `json:"name"`
	// Message says what is wrong and what it costs, e.g. that logins are refused.
	Message string `json:"message"`
	// Since is when it went down (RFC 3339), "" when unknown.
	Since string `json:"since,omitempty"`
	// Error is the last failure, "" when none was recorded.
	Error string `json:"error,omitempty"`
}

// LiveStats holds the figures that change over the life of the server. It is
// produced fresh per request by the snapshot function and served as JSON to the
// page's polling script — it is never baked into the rendered HTML.
//
// Servers is what a client would actually be sent in OP_SERVERLIST, which is not the
// same as the number of configured peers once gossip is running. The Gossip* and
// Filter* fields are zero when the corresponding subsystem is off, and the caller's
// snapshot function is expected to read them from nil-safe accessors, so "disabled" and
// "enabled but idle" both render as 0 rather than needing a tri-state.
type LiveStats struct {
	Clients       int    `json:"clients"`
	Files         int    `json:"files"`
	LowIDs        int    `json:"lowIDs"`
	Servers       int    `json:"servers"`
	UptimeSeconds int64  `json:"uptimeSeconds"`
	Time          string `json:"time"`
	// CountsError is set while the database cannot be read: Clients and Files are
	// then the last known values, held since CountsStaleSince (RFC 3339).
	CountsError      string `json:"countsError,omitempty"`
	CountsStaleSince string `json:"countsStaleSince,omitempty"`
	// StorageAlerts lists the storage backends that are enabled but not answering:
	// the mysql or mongodb database and the Manticore index. Empty while all answer.
	StorageAlerts []StorageAlert `json:"storageAlerts,omitempty"`

	// Server-to-server gossip. Known counts every peer in the table whatever its state;
	// Verified counts the subset advertisable to clients, which excludes parked peers;
	// Parked counts those retired after maxFailures consecutive failed rounds; Admitted
	// is a monotonic total of entries ever accepted from a peer list.
	GossipKnown    int    `json:"gossipKnown"`
	GossipVerified int    `json:"gossipVerified"`
	GossipParked   int    `json:"gossipParked"`
	GossipAdmitted uint64 `json:"gossipAdmitted"`
	// Monotonic totals of what gossip refused, by reason: an unusable address, our own
	// address, a current or recent client, a full table, a list from a sender we never
	// handshook with, and a gossip frame that arrived unobfuscated.
	GossipRejectedBad         uint64 `json:"gossipRejectedBad"`
	GossipRejectedSelf        uint64 `json:"gossipRejectedSelf"`
	GossipRejectedClient      uint64 `json:"gossipRejectedClient"`
	GossipRejectedFull        uint64 `json:"gossipRejectedFull"`
	GossipRejectedUnsolicited uint64 `json:"gossipRejectedUnsolicited"`
	GossipRejectedPlaintext   uint64 `json:"gossipRejectedPlaintext"`

	// Access filters, counted per layer: addresses refused by the ipfilter range list
	// and by the GeoIP country deny-list respectively.
	FilterBlockedIP  int64 `json:"filterBlockedIP"`
	FilterBlockedGeo int64 `json:"filterBlockedGeo"`

	// ContentFilter is the hash-list and keyword filter; nil when it is off.
	ContentFilter *ContentFilterStats `json:"contentFilter"`

	// Torrent/Usenet/Kad/web meta search. Files above is the eD2K count alone; AdvertisedFiles
	// is the total clients are sent in the server status, which adds the networks set
	// to countInServerStatus. Meta is empty when meta search is off.
	AdvertisedFiles  int                `json:"advertisedFiles"`
	MetaCacheEntries int                `json:"metaCacheEntries"`
	Meta             []MetaNetworkStats `json:"meta"`

	// MetaAPI is the client-facing Meta API; nil when it is off.
	MetaAPI *MetaAPIStats `json:"metaApi"`

	// ServerSearch is the server-to-server search service; nil when it is off.
	ServerSearch *ServerSearchStats `json:"serverSearch"`

	// Ed3k is the ed3k index node (docs/ed3k-index-node.md); nil when it is off.
	Ed3k *Ed3kStats `json:"ed3k"`

	// Update is the last successful GitHub release check (updatecheck.go); nil when
	// the check is off or has not succeeded yet.
	Update *UpdateInfo `json:"update"`
}

// ContentFilterStats are the content filter's figures: how much each list holds, how
// many offered files each layer refused, and how the last list update went.
type ContentFilterStats struct {
	BanlistEntries   int `json:"banlistEntries"`
	FilterEntries    int `json:"filterEntries"`
	WhitelistEntries int `json:"whitelistEntries"`
	Keywords         int `json:"keywords"`
	// Refused* count offered files per layer; Withheld counts rows and source
	// requests withheld when serving, BlockedQueries searches answered with nothing.
	RefusedBanlist int64 `json:"refusedBanlist"`
	RefusedFilter  int64 `json:"refusedFilter"`
	RefusedKeyword int64 `json:"refusedKeyword"`
	Withheld       int64 `json:"withheld"`
	BlockedQueries int64 `json:"blockedQueries"`
	// Bans is how many user hashes and addresses are refused at login right now.
	Bans int `json:"bans"`
	// UpdateEnabled reports whether the lists are pulled from an update service.
	// LastUpdate is empty until an update has run.
	UpdateEnabled     bool   `json:"updateEnabled"`
	LastUpdate        string `json:"lastUpdate"`
	LastUpdateOK      bool   `json:"lastUpdateOK"`
	LastUpdateMessage string `json:"lastUpdateMessage"`
}

// MetaAPIStats are the Meta API's figures (docs/meta-api.md). Accounts counts are
// zero in public mode.
type MetaAPIStats struct {
	// AuthMode is "public" or "account".
	AuthMode string `json:"authMode"`
	GRPCURL  string `json:"grpcUrl"`
	HTTPURL  string `json:"httpUrl"`

	Served         int64 `json:"served"`
	CacheHits      int64 `json:"cacheHits"`
	CacheBytes     int64 `json:"cacheBytes"`
	NotFound       int64 `json:"notFound"`
	VerifyFailed   int64 `json:"verifyFailed"`
	UpstreamErrors int64 `json:"upstreamErrors"`
	RateLimited    int64 `json:"rateLimited"`
	AuthFailures   int64 `json:"authFailures"`
	Logins         int64 `json:"logins"`

	// Search is "off", "public" or "account" (needs an active account).
	Search             string `json:"search"`
	Searches           int64  `json:"searches"`
	SearchCacheEntries int    `json:"searchCacheEntries"`

	AccountsPending  int `json:"accountsPending"`
	AccountsActive   int `json:"accountsActive"`
	AccountsExpired  int `json:"accountsExpired"`
	AccountsDisabled int `json:"accountsDisabled"`
}

// Ed3kStats are the ed3k index node's figures (docs/ed3k-index-node.md).
type Ed3kStats struct {
	NodeID string `json:"nodeId"`
	Link   string `json:"link"`
	// Network is set when the node runs in a named (test or closed) network.
	Network bool `json:"network"`

	Connections int    `json:"connections"`
	Accepted    uint64 `json:"accepted"`
	Refused     uint64 `json:"refused"`
	Exchanges   uint64 `json:"exchanges"`

	Searches  int64 `json:"searches"`
	Stores    int64 `json:"stores"`
	Busy      int64 `json:"busy"`
	Malformed int64 `json:"malformed"`

	Sources  int `json:"sources"`
	Keywords int `json:"keywords"`
	Notes    int `json:"notes"`
	Kept     int `json:"kept"`

	RelayLeaves int    `json:"relayLeaves"`
	Punches     uint64 `json:"punches"`
	PunchFailed uint64 `json:"punchFailed"`

	ObfsDropped uint64 `json:"obfsDropped"`
	Probes      uint64 `json:"probes"`

	Bridge       bool   `json:"bridge"`
	BridgeListed uint64 `json:"bridgeListed"`
}

// ServerSearchStats are the server-to-server search figures (docs/server-search.md):
// what this server answered for others, and what it knows of its peers.
type ServerSearchStats struct {
	// Mode is "allowlist" or "gossip".
	Mode        string `json:"mode"`
	URL         string `json:"url"`
	Fingerprint string `json:"fingerprint"`
	ServeSearch bool   `json:"serveSearch"`
	ServeBrowse bool   `json:"serveBrowse"`

	InfoCalls    int64 `json:"infoCalls"`
	Searches     int64 `json:"searches"`
	Browses      int64 `json:"browses"`
	FilesServed  int64 `json:"filesServed"`
	Resets       int64 `json:"resets"`
	RateLimited  int64 `json:"rateLimited"`
	AuthFailures int64 `json:"authFailures"`

	// LiveSearch and Mirror say what this server asks of its peers.
	LiveSearch     bool `json:"liveSearch"`
	Mirror         bool `json:"mirror"`
	MirrorFiles    int  `json:"mirrorFiles"`
	MirrorMaxFiles int  `json:"mirrorMaxFiles"`

	Peers []ServerSearchPeerStats `json:"peers"`
}

// ServerSearchPeerStats is one server this one searches. Name is the peer's own
// string and LastError may quote it, so the page inserts both as text.
type ServerSearchPeerStats struct {
	URL string `json:"url"`
	// Static is a configured peer; false is one gossip advertised.
	Static    bool   `json:"static"`
	Name      string `json:"name"`
	Files     uint64 `json:"files"`
	Down      bool   `json:"down"`
	LastError string `json:"lastError"`

	Mirrored      bool   `json:"mirrored"`
	MirrorFiles   int    `json:"mirrorFiles"`
	MirrorAt      string `json:"mirrorAt"`
	MirrorTrimmed bool   `json:"mirrorTrimmed"`
	Walks         int64  `json:"walks"`
	WalkErrors    int64  `json:"walkErrors"`
	Resets        int64  `json:"resets"`

	LiveCalls    int64 `json:"liveCalls"`
	LiveErrors   int64 `json:"liveErrors"`
	LiveTimeouts int64 `json:"liveTimeouts"`
	RowsServed   int64 `json:"rowsServed"`
}

// MetaNetworkStats is one torrent, Usenet, Kad or web network's figures: the meta.NetworkStats
// fields the page shows. The caller maps one to the other so this package keeps no
// dependency on the meta package.
//
// URL and LastError carry the catalogue daemon's address. /stats.json serves them to
// any visitor when the dashboard is public (a widened bindIP or a reverse proxy, with
// no admin.username), which leaks the daemons' addresses and is not desired.
type MetaNetworkStats struct {
	Network             string `json:"network"`
	URL                 string `json:"url"`
	LiveSearch          bool   `json:"liveSearch"`
	FeedEnabled         bool   `json:"feedEnabled"`
	CountInServerStatus bool   `json:"countInServerStatus"`

	// Reachable is whether the last GetInfo poll succeeded. The daemon figures are
	// from the last successful poll, InfoAt (RFC 3339, "" before the first one).
	Reachable bool   `json:"reachable"`
	LastError string `json:"lastError"`
	InfoAt    string `json:"infoAt"`
	// Down is whether live searches are paused after an unavailable, unimplemented
	// or unauthenticated answer.
	Down bool `json:"down"`
	// StatsStale is whether the last GetInfo poll failed although the daemon answered
	// a search within the last two polls: it is up, only its figures are old. LiveOKAt
	// is when it last answered one (RFC 3339, "" for never).
	StatsStale bool   `json:"statsStale"`
	LiveOKAt   string `json:"liveOkAt"`

	Daemon          string `json:"daemon"`
	Version         string `json:"version"`
	SearchAvailable bool   `json:"searchAvailable"`
	Catalogued      uint64 `json:"catalogued"`
	Published       uint64 `json:"published"`
	Files           uint64 `json:"files"`
	LastSeq         uint64 `json:"lastSeq"`

	// NetworkUsers and NetworkUsersExperimental are the daemon's two estimates of the
	// users of its whole network, and NetworkFiles of that network's files; 0 is no
	// estimate. statsBoost.kadUsers and torrentUsers add the first to the users.
	NetworkUsers             uint64 `json:"networkUsers"`
	NetworkUsersExperimental uint64 `json:"networkUsersExperimental"`
	NetworkFiles             uint64 `json:"networkFiles"`

	// NetworkUsersSeen is the users the daemon has seen in its network over
	// NetworkUsersSeenWindow seconds, and NetworkUsersSeenDay over the last 24 hours:
	// node ids, so more than the users behind them. A window of 0 says the daemon does
	// not count them, and the page then shows the estimates alone.
	// NetworkUsersSeenSince is when it began counting, RFC 3339, "" when unknown.
	NetworkUsersSeen       uint64 `json:"networkUsersSeen"`
	NetworkUsersSeenDay    uint64 `json:"networkUsersSeenDay"`
	NetworkUsersSeenWindow uint64 `json:"networkUsersSeenWindow"`
	NetworkUsersSeenSince  string `json:"networkUsersSeenSince"`

	FeedReleases int    `json:"feedReleases"`
	FeedRows     int    `json:"feedRows"`
	FeedCursor   uint64 `json:"feedCursor"`
	FeedCaughtUp bool   `json:"feedCaughtUp"`

	SearchesTCP    uint64 `json:"searchesTCP"`
	SearchesUDP    uint64 `json:"searchesUDP"`
	RowsServed     uint64 `json:"rowsServed"`
	RowsDownloaded uint64 `json:"rowsDownloaded"`
	LiveCalls      uint64 `json:"liveCalls"`
	LiveErrors     uint64 `json:"liveErrors"`
	LiveTimeouts   uint64 `json:"liveTimeouts"`
	CacheHits      uint64 `json:"cacheHits"`
	CacheMisses    uint64 `json:"cacheMisses"`
	UDPSkipped     uint64 `json:"udpSkipped"`
	// SkippedExcluded counts searches that excluded this network by name.
	SkippedExcluded uint64 `json:"skippedExcluded"`
	// CatalogCalls, CatalogErrors and CatalogCacheHits are MetaApi.Search's daemon
	// calls, failed chunk loads and cached chunks served.
	CatalogCalls     uint64 `json:"catalogCalls"`
	CatalogErrors    uint64 `json:"catalogErrors"`
	CatalogCacheHits uint64 `json:"catalogCacheHits"`

	// RowsFromCache and the Dropped counters explain the gap between RowsDownloaded
	// and RowsServed; see meta.NetworkStats.
	RowsFromCache      uint64 `json:"rowsFromCache"`
	DroppedInvalid     uint64 `json:"droppedInvalid"`
	DroppedNoMatch     uint64 `json:"droppedNoMatch"`
	DroppedCap         uint64 `json:"droppedCap"`
	DroppedUnavailable uint64 `json:"droppedUnavailable"`
	DroppedDuplicate   uint64 `json:"droppedDuplicate"`
	DroppedNativeOnly  uint64 `json:"droppedNativeOnly"`
	DroppedExcluded    uint64 `json:"droppedExcluded"`

	// ClientFetches are this network's metafiles served to clients, ClientFetchers
	// the distinct clients, a lower bound when ClientFetchersCapped.
	ClientFetches        uint64 `json:"clientFetches"`
	ClientFetchers       uint64 `json:"clientFetchers"`
	ClientFetchersCapped bool   `json:"clientFetchersCapped"`

	// Counted is what this network adds to AdvertisedFiles.
	Counted int `json:"counted"`
}

// Server is the admin dashboard HTTP server.
type Server struct {
	// mu guards cfg's credentials, static and reload, which a config reload replaces
	// while requests are being served.
	mu        sync.RWMutex
	cfg       Config
	static    StaticInfo
	reload    func() (ReloadResult, error)
	snapshot  func() LiveStats
	accounts  AccountAdmin
	views     Views
	authLimit *ratelimit.Limiter
	http      *http.Server
	ln        net.Listener
}

// New builds a dashboard server. static holds the unchanging server facts;
// snapshot returns the current live figures each time it is called (once per
// /stats.json request).
//
// A loopback client always gets in. A non-loopback one needs cfg.Username and
// cfg.Password when they are set, and without them sees the status page only; see
// auth.go.
func New(cfg Config, static StaticInfo, snapshot func() LiveStats) *Server {
	// Non-loopback requests only: bounds password guessing, and leaves room for the
	// page polling /stats.json every 5 s.
	s := &Server{cfg: cfg, static: static, snapshot: snapshot, authLimit: ratelimit.New(120)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /stats.json", s.guard(false, s.handleStats))
	mux.HandleFunc("GET /accounts", s.guard(true, s.handleAccountsPage))
	mux.HandleFunc("GET /api/accounts", s.guard(true, s.handleAccountList))
	mux.HandleFunc("GET /api/accounts/{id}", s.guard(true, s.handleAccountDetail))
	mux.HandleFunc("POST /api/accounts/{id}/{action}", s.guard(true, s.handleAccountAction))
	mux.HandleFunc("POST /api/reload-config", s.guard(true, s.handleReloadConfig))
	s.registerViews(mux)
	if cfg.Pprof {
		s.registerPprof(mux)
	}
	mux.HandleFunc("/", s.guard(false, s.handleIndex))
	s.http = &http.Server{
		Handler: mux,
		// A dashboard reachable off-box (if the operator widens BindIP) should not
		// be trivially held open by a slow-header client.
		ReadHeaderTimeout: 5 * time.Second,
	}
	return s
}

// Start binds the listener synchronously — so a bind failure is returned to the
// caller before it logs a URL — then serves in the background.
func (s *Server) Start() error {
	addr := net.JoinHostPort(s.cfg.BindIP, strconv.Itoa(int(s.cfg.Port)))
	ln, err := handoff.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.ln = ln
	go func() {
		if err := s.http.Serve(ln); err != nil && err != http.ErrServerClosed {
			logging.Warnf("admin dashboard serve error: %v", err)
		}
	}()
	return nil
}

// Close stops the server and releases the listener.
func (s *Server) Close() error {
	if s.http == nil {
		return nil
	}
	return s.http.Close()
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	// The catch-all mux pattern "/" matches every unmatched path; only the exact
	// root is the dashboard, everything else is a 404.
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pageTemplate.ExecuteTemplate(w, "dashboard.html", s.pageData()); err != nil {
		logging.Warnf("admin dashboard render error: %v", err)
	}
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	stats := s.snapshot()
	if !s.isPrivileged(r) {
		stats = scrubPublicStats(stats)
	}
	if err := json.NewEncoder(w).Encode(stats); err != nil {
		logging.Warnf("admin dashboard stats encode error: %v", err)
	}
}

// scrubPublicStats strips internal daemon/peer URLs and raw DB/Manticore error
// messages from unauthenticated public /stats.json responses.
func scrubPublicStats(st LiveStats) LiveStats {
	if st.CountsError != "" {
		st.CountsError = "unavailable"
	}
	if len(st.StorageAlerts) > 0 {
		alerts := make([]StorageAlert, len(st.StorageAlerts))
		copy(alerts, st.StorageAlerts)
		for i := range alerts {
			alerts[i].Error = ""
		}
		st.StorageAlerts = alerts
	}
	if len(st.Meta) > 0 {
		meta := make([]MetaNetworkStats, len(st.Meta))
		copy(meta, st.Meta)
		for i := range meta {
			meta[i].URL = ""
			if meta[i].LastError != "" {
				meta[i].LastError = "unavailable"
			}
		}
		st.Meta = meta
	}
	if st.ServerSearch != nil {
		ss := *st.ServerSearch
		if len(ss.Peers) > 0 {
			peers := make([]ServerSearchPeerStats, len(ss.Peers))
			copy(peers, ss.Peers)
			for i := range peers {
				peers[i].URL = ""
				if peers[i].LastError != "" {
					peers[i].LastError = "unavailable"
				}
			}
			ss.Peers = peers
		}
		st.ServerSearch = &ss
	}
	if st.ContentFilter != nil {
		cf := *st.ContentFilter
		if !cf.LastUpdateOK && cf.LastUpdateMessage != "" {
			cf.LastUpdateMessage = "update failed"
		}
		st.ContentFilter = &cf
	}
	return st
}

// pageData gathers what the page template renders.
func (s *Server) pageData() pageData {
	s.mu.RLock()
	data := pageData{StaticInfo: s.static, Tabs: s.views != nil}
	views := s.views
	s.mu.RUnlock()
	if views != nil {
		data.Features = views.Features()
	}
	return data
}

// registerPprof adds Go's profiler: heap, goroutine and the other named profiles under
// /debug/pprof/, plus CPU profile and trace. Sensitive routes, like the admin views: a
// heap dump holds whatever is in memory. GET only, so the guard's write check never
// applies. The admin server sets no write timeout, so a 30 s CPU profile completes.
// A browser opening a binary profile gets a page with a download link instead.
func (s *Server) registerPprof(mux *http.ServeMux) {
	mux.HandleFunc("GET /debug/pprof/", s.guard(true, pprofDownloadPage(pprof.Index)))
	mux.HandleFunc("GET /debug/pprof/cmdline", s.guard(true, pprof.Cmdline))
	mux.HandleFunc("GET /debug/pprof/profile", s.guard(true, pprofDownloadPage(pprof.Profile)))
	mux.HandleFunc("GET /debug/pprof/symbol", s.guard(true, pprof.Symbol))
	mux.HandleFunc("GET /debug/pprof/trace", s.guard(true, pprofDownloadPage(pprof.Trace)))
}
