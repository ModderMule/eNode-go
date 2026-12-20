package storage

import (
	"errors"
	"fmt"
	"time"

	"enode/logging"
)

type Config struct {
	Engine  string
	MySQL   MySQLConfig
	MongoDB MongoConfig
	// Manticore, when enabled, puts a Manticore full-text index in front of the
	// mysql or mongodb engine's searches. The memory engine has its own index and
	// ignores it.
	Manticore ManticoreConfig
	// ContinuousScripts are the scripts matched anywhere in a name instead of by whole
	// word; see SetContinuousScripts. nil is the default list.
	ContinuousScripts []string
	// KeepOnline leaves the online flags of the previous run alone in Init. Set for
	// a process taking over from a predecessor by handover (internal/handoff): the
	// predecessor's sessions are still connected, and move to this process with
	// their rows as they are. Not a config key.
	KeepOnline bool
	// DeferMigrations leaves the schema migrations Init would run (MySQL and
	// MongoDB index changes, a Manticore table recreate) pending until
	// RunDeferredMigrations. Set for a process taking over by handover, which must
	// not reshape what its predecessor still serves from. Not a config key.
	DeferMigrations bool
}

// startupResetTimeout bounds what a DB engine's Init does after it has connected:
// marking offline whatever the previous run left online. After an unclean stop
// that is every session that was open, so it gets minutes, not the seconds a
// connect does.
const startupResetTimeout = 10 * time.Minute

type Engine interface {
	Init() error
	Close() error
	ClientsCount() int
	IsConnected(ClientInfo) bool
	Connect(ClientInfo) (uint64, error)
	// Disconnect marks a session offline. StoreID names it; zero falls back to the
	// row of info.Hash.
	Disconnect(ClientInfo)
	// UpdateClient moves a live session (info.StoreID, else info.Hash) to info.ID and
	// info.Port: a firewall recheck promoted it to HighID or its port changed. Its
	// sources follow, and a search result naming it as oldID:oldPort names the new
	// address.
	UpdateClient(oldID uint32, oldPort uint16, info ClientInfo) error
	// UpdateClientIPv6 rewrites a live session's (info.StoreID, else info.Hash) IPv6
	// and IPv6Reachable: OP_IPV6_UPDATE brought a new address, a withdraw, or the
	// dial-back verdict on one. Its sources follow.
	UpdateClientIPv6(info ClientInfo) error
	// ReleaseOrphans disconnects every client still online whose hash held does not
	// claim, and returns those hashes. For a successor of a handover, whose storage
	// kept the predecessor's online flags (Config.KeepOnline): a row whose session
	// was not handed over has nobody serving it, and would refuse its user's every
	// login as already connected.
	ReleaseOrphans(held func(hash []byte) bool) ([][]byte, error)
	FilesCount() int
	// FilesCountEstimate is the file total for display: the status packets, the
	// dashboard, a peer's ServerInfo. It must be cheap at any table size, so a DB
	// engine answers from its own statistics and may be off by tens of percent.
	// Nothing may branch on it; FilesCount is the exact figure.
	FilesCountEstimate() int
	// ClientsCountChecked and FilesCountEstimateChecked are ClientsCount and
	// FilesCountEstimate with the error a DB engine hit. The unchecked forms answer 0
	// when the database is down, which reads as an empty server; the counter cache
	// uses these to keep its last good reading through an outage instead.
	ClientsCountChecked() (int, error)
	FilesCountEstimateChecked() (int, error)
	AddFile(File, ClientInfo)
	// AddFiles stores every file one client offered in one packet. The result must
	// equal calling AddFile for each file in order — a later duplicate of the same
	// (hash, size) wins — but a DB engine writes the batch in a fixed number of
	// round-trips instead of several per file, which is the difference between an
	// OP_OFFERFILES costing milliseconds and costing a minute over a WAN.
	AddFiles([]File, ClientInfo)
	// OfferedCount is how many distinct files the session sources now: what it has
	// offered since Connect, each file once however often it was re-offered. It is
	// what files.softLimit is held against, and is asked on every OP_OFFERFILES, so
	// it must not cost a round-trip: a DB engine answers from a count it keeps as
	// AddFiles writes.
	OfferedCount(ClientInfo) int
	// HasOffered reports, for each file, whether the session sources it now. Only
	// an offer that could cross the soft limit asks, to tell a re-offer, which is
	// always accepted, from a new file, which is not.
	HasOffered(ClientInfo, []File) []bool
	GetSources([]byte, uint64) []Source
	GetSourcesByHash([]byte) []Source
	// SharedFiles returns the files with one of the hashes that an online client
	// offers now, each with its name, size and source counts. A hash held at
	// two sizes comes back twice, and one nobody online offers not at all. It is
	// one lookup for the whole list, for a caller with a page of hashes to ask
	// about.
	SharedFiles(hashes [][]byte) []File
	// RelatedFiles answers Lugdunum's related search: the files that the online
	// clients sharing one of seeds also share, by how many of them do. Nothing when
	// fewer than minClients clients share the seeds; at most maxClients are walked.
	// See storage/related.go.
	RelatedFiles(seeds []FileKey, minClients, maxClients int) []File
	// BrowseFiles walks the files an online client offers now, a page at a time,
	// for a caller that wants all of them rather than the ones matching a search.
	// cursor is nil for the first page and then the next of the page before; a nil
	// next ends the walk. The order is the engine's own. A file that appears or
	// goes while the walk runs may be missed or returned twice. ErrBrowseCursor
	// says the cursor can no longer be continued from and the walk must restart.
	//
	// The files name no source: SourceID and SourcePort are zero.
	BrowseFiles(cursor []byte, limit int) (files []File, next []byte, err error)
	FindByNameContains(string) []File
	FindBySearch(*SearchExpr) []File
	ServersCount() int
	AddServer(Server)
	// RemoveServer drops one server list entry and reports whether it was there.
	RemoveServer(Server) bool
	ServersAll() []Server
	// CleanupStale removes offline clients and sources untouched for longer than
	// maxAge, and returns how many of each it deleted. Implementations must
	// recompute the denormalized files.sources / files.completed counters for
	// every file they touch, or those counters overstate reality forever.
	CleanupStale(maxAge time.Duration, opts CleanupOptions) (CleanupResult, error)
}

// ErrBrowseCursor is BrowseFiles' answer to a cursor it cannot continue from: one
// it did not issue, or one the engine has since reorganised its files under.
var ErrBrowseCursor = errors.New("storage: browse cursor is no longer valid")

// MaxBrowsePage is the most files one BrowseFiles page holds.
const MaxBrowsePage = 2000

// CleanupOptions configures one sweep.
type CleanupOptions struct {
	// KeepZeroSourceFiles retains a file whose last source has expired. On by
	// default: the server's source list is not the only way a client finds peers
	// — Kad and source exchange can locate sources for a file the server knows
	// about but currently has none online for — so the entry is still what lets
	// a user discover the hash in the first place.
	KeepZeroSourceFiles bool
	// ZeroSourceFileAge limits KeepZeroSourceFiles: a file leaves once its last
	// source has been gone this long. Zero keeps it forever. The database engines
	// hold a departed source for maxAge, and its file with it, so a shorter age
	// has no effect there.
	ZeroSourceFileAge time.Duration
	// retained, when set, receives the source rows a database engine kept for
	// files without sources, as they are stored now. The Manticore mirror uses it.
	retained func([]IndexedSource)
	// BatchSize bounds how many rows one DELETE removes, so a sweep cannot hold
	// locks across the whole table while AddFile is aggregating it. Zero uses
	// DefaultCleanupBatchSize.
	BatchSize int
}

// keptClientHash owns the source rows the database engines keep for files without
// sources. A file's name and media tags live only in its source rows, and searches
// run over those, so deleting a file's last one hides the file from every search.
// The sweep hands that row to this client instead: never online, so never served as
// a source, and left out of the source counts.
var keptClientHash = []byte("eNode:kept-files")

// retains reports whether the sweep has to keep the last source row of a file: only
// when the file is to outlive its sources, which themselves stay for maxAge.
func (o CleanupOptions) retains(maxAge time.Duration) bool {
	return o.KeepZeroSourceFiles && (o.ZeroSourceFileAge <= 0 || o.ZeroSourceFileAge > maxAge)
}

// keptCutoff is the time before which a kept source row expires; ok is false when
// none does. With KeepZeroSourceFiles off all of them go, whatever their age.
func (o CleanupOptions) keptCutoff(now time.Time) (cutoff time.Time, ok bool) {
	if !o.KeepZeroSourceFiles {
		return now.Add(24 * time.Hour), true
	}
	if o.ZeroSourceFileAge <= 0 {
		return time.Time{}, false
	}
	return now.Add(-o.ZeroSourceFileAge), true
}

type CleanupResult struct {
	Clients int
	Files   int
	Sources int
}

// DefaultCleanupBatchSize bounds a single DELETE. Large enough to make progress,
// small enough that the locks it takes do not collide with AddFile's per-file
// counter refresh for long.
const DefaultCleanupBatchSize = 1000

// SourceLookupKey identifies one (hash, size) pair for batched GetSources lookups.
type SourceLookupKey struct {
	Hash [16]byte
	Size uint64
}

// BatchSourcesEngine is an optional interface implemented by storage engines that
// answer multiple GetSources / GetSourcesByHash lookups in a single round-trip.
type BatchSourcesEngine interface {
	GetSourcesBatch(keys []SourceLookupKey) map[SourceLookupKey][]Source
	GetSourcesByHashes(hashes [][]byte) map[[16]byte][]Source
}

// GetSourcesBatch returns online sources for each key, using a single batched
// round-trip when the engine implements BatchSourcesEngine.
func GetSourcesBatch(engine Engine, keys []SourceLookupKey) map[SourceLookupKey][]Source {
	if len(keys) == 0 {
		return nil
	}
	if b, ok := engine.(BatchSourcesEngine); ok {
		return b.GetSourcesBatch(keys)
	}
	out := make(map[SourceLookupKey][]Source, len(keys))
	for _, k := range keys {
		if srcs := engine.GetSources(k.Hash[:], k.Size); len(srcs) > 0 {
			out[k] = srcs
		}
	}
	return out
}

// GetSourcesByHashes returns online sources for each 16-byte hash, using a single
// batched round-trip when the engine implements BatchSourcesEngine.
func GetSourcesByHashes(engine Engine, hashes [][]byte) map[[16]byte][]Source {
	if len(hashes) == 0 {
		return nil
	}
	if b, ok := engine.(BatchSourcesEngine); ok {
		return b.GetSourcesByHashes(hashes)
	}
	out := make(map[[16]byte][]Source, len(hashes))
	for _, h := range hashes {
		if len(h) != 16 {
			continue
		}
		var hk [16]byte
		copy(hk[:], h)
		if srcs := engine.GetSourcesByHash(h); len(srcs) > 0 {
			out[hk] = srcs
		}
	}
	return out
}

type preparedOfferEngine interface {
	addPreparedFiles(files []File, clientInfo ClientInfo)
}

func NewEngine(cfg Config) (Engine, error) {
	if err := SetContinuousScripts(cfg.ContinuousScripts); err != nil {
		return nil, fmt.Errorf("storage.continuousScripts: %w", err)
	}
	var engine Engine
	var err error
	switch cfg.Engine {
	case "", "memory":
		if cfg.Manticore.Enabled {
			logging.Warnf("storage.manticore is enabled but the memory engine searches its own index; ignoring it")
		}
		return NewMemoryEngine(), nil
	case "mysql":
		cfg.MySQL.KeepOnline = cfg.KeepOnline
		cfg.MySQL.DeferMigrations = cfg.DeferMigrations
		engine, err = NewMySQLEngine(cfg.MySQL)
	case "mongodb":
		cfg.MongoDB.KeepOnline = cfg.KeepOnline
		cfg.MongoDB.DeferMigrations = cfg.DeferMigrations
		engine, err = NewMongoDBEngine(cfg.MongoDB)
	default:
		return nil, fmt.Errorf("unknown storage engine: %s", cfg.Engine)
	}
	if err != nil {
		return nil, err
	}
	if !cfg.Manticore.Enabled {
		return engine, nil
	}
	cfg.Manticore.KeepOnline = cfg.KeepOnline
	cfg.Manticore.DeferMigrations = cfg.DeferMigrations
	return NewManticoreEngine(engine, cfg.Manticore)
}
