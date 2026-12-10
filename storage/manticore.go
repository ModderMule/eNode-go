package storage

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	"lukechampine.com/blake3"

	"enode/logging"
)

// ManticoreConfig turns on Manticore Search as the full-text index of a mysql or
// mongodb engine. The database stays the store of record; Manticore mirrors its
// source rows and answers FindBySearch in its place. See docs/manticore-search.local.md.
type ManticoreConfig struct {
	Enabled bool
	// DSN is a go-sql-driver DSN for Manticore's MySQL-protocol port (9306), e.g.
	// "tcp(127.0.0.1:9306)/". A database name in it is ignored: Manticore has none.
	DSN string
	// Table is the real-time table the source rows are mirrored into.
	Table string
	// TableOptions follow the column list of CREATE TABLE. A change to them only
	// takes effect after a start with Recreate.
	TableOptions string
	// Timeout bounds one search: Manticore's max_query_time, and a client deadline
	// a second longer.
	Timeout time.Duration
	// BatchSize is how many documents one REPLACE statement writes.
	BatchSize int
	// QueueSize is how many offers and disconnects may wait for the writer. One
	// that does not fit is dropped and the next reconcile pass repairs it.
	QueueSize int
	// Connections sizes Manticore's SQL connection pool (MaxOpenConns and MaxIdleConns).
	// Zero defaults to DefaultManticoreConnections (8).
	Connections int
	// ExpansionLimit caps wildcard infix expansions per query (OPTION expansion_limit).
	// Zero leaves Manticore's server default.
	ExpansionLimit int
	// Columnar stores the attributes the server never updates in place (hashes,
	// size, type, ext, codec, length, bitrate, complete, pass) in Manticore's
	// columnar storage, compressed on disk instead of held in RAM. online,
	// time_offer, src_id, src_port and client_key stay row-wise: Manticore cannot
	// UPDATE a columnar attribute, and every disconnect filters on them. Needs the
	// Manticore Columnar Library. Turning it on or off migrates the table.
	Columnar bool
	// ReconcileInterval is how often the whole index is rewritten from the
	// database and its orphans removed, counted from the last pass that finished,
	// across restarts. Zero turns the periodic pass off; the first fill of a table
	// and the pass after a dropped write still run.
	ReconcileInterval time.Duration
	// FallbackToEngine runs a search on the database when Manticore fails it,
	// cannot express it, or before the index is filled. Off, such a search returns
	// no results and no search reaches the database.
	FallbackToEngine bool
	// Guard caps the searches waiting on Manticore and skips it while it does not
	// answer; see GuardConfig. Its OpTimeout is unused: Timeout bounds a search.
	Guard GuardConfig
	// Recreate drops and recreates the table at startup and rebuilds it from the
	// database: what a changed TableOptions or a drifted table needs.
	Recreate bool
	// KeepOnline skips setup's reset of online=1 rows during a graceful handover.
	KeepOnline bool
	// DeferMigrations keeps setup from recreating or altering a table an older
	// build made until RunDeferredMigrations; see Config.DeferMigrations.
	// Meanwhile the index stays down and searches run on the database.
	DeferMigrations bool
}

// Defaults for the ManticoreConfig fields left zero.
const (
	DefaultManticoreDSN               = "tcp(127.0.0.1:9306)/"
	DefaultManticoreTable             = "enode_sources"
	DefaultManticoreTableOptions      = "min_infix_len='2' infix_fields='name' charset_table='non_cont' ngram_len='1' ngram_chars='cont'"
	DefaultManticoreTimeout           = 2 * time.Second
	DefaultManticoreBatchSize         = 500
	DefaultManticoreQueueSize         = 20000
	DefaultManticoreConnections       = 8
	DefaultManticoreReconcileInterval = 24 * time.Hour
)

const (
	// manticoreFlushInterval is the longest a queued document waits for a batch to
	// fill before it is written anyway.
	manticoreFlushInterval = 250 * time.Millisecond
	// manticoreRetryInterval is how often a Manticore that was unreachable at
	// startup is tried again.
	manticoreRetryInterval = 30 * time.Second
	// manticoreDirtyCheck is the base delay before a dirty reconcile pass runs.
	manticoreDirtyCheck = time.Minute
	// manticoreDirtyMaxBackoff caps exponential backoff on repeated dirty failures.
	manticoreDirtyMaxBackoff = 15 * time.Minute
	// manticoreSetupTimeout bounds connecting and checking the table.
	manticoreSetupTimeout = 30 * time.Second
	// manticoreWriteTimeout bounds one write statement.
	manticoreWriteTimeout = 30 * time.Second
	// manticoreCloseDrainTimeout caps how long Close drains queued writes.
	manticoreCloseDrainTimeout = 5 * time.Second
	// manticoreConnMaxIdleTime closes idle pool connections well before Manticore's
	// default 5-minute client_timeout drops them server-side.
	manticoreConnMaxIdleTime = 2 * time.Minute
	// manticoreStateID is the id of the reconcile pass state row.
	manticoreStateID = 1
	// manticoreSecretID is the id of the persistent keyed-BLAKE3 secret row.
	manticoreSecretID = 2
	// manticoreLogEvery spaces out the warnings a failing Manticore would
	// otherwise log on every search and every offer.
	manticoreLogEvery = time.Minute
	// manticoreStatusTimeout bounds the row count the admin Runtime tab reads.
	manticoreStatusTimeout = time.Second
	// manticoreFieldWeights ranks a hit in the file name above one in the tags.
	manticoreFieldWeights = "field_weights=(name=10, title=2, artist=2, album=2)"
	// manticoreMaxORBranches caps top-level OR splitting in searchTree.
	manticoreMaxORBranches = 16
	// manticoreORConcurrency caps parallel OR branch queries so one search cannot
	// starve an 8-connection Manticore pool.
	manticoreORConcurrency = 3
	// manticoreWriteWorkers caps concurrent REPLACE batches in writeLoop and
	// reconcile so writes leave headroom for live searches within 8 connections.
	manticoreWriteWorkers = 2
	// manticoreOfflineBatch caps client_key entries in one coalesced UPDATE IN (...).
	manticoreOfflineBatch = 500
	// manticoreReconcileBatchSize writes larger batches during reconcile passes.
	manticoreReconcileBatchSize = 1000
)

// ManticoreEngine is a storage engine whose searches Manticore answers. It embeds
// the database engine and passes everything else through to it; offers,
// disconnects and the cleanup sweep are mirrored into the index as they happen.
//
// The index is one document per source row, keyed by (file, client), so a
// search groups the matching sources back into files and counts them as it goes:
// the sources and completed a result carries are what the database's counter
// refresh computes, without being written anywhere.
//
// Writes go through a queue and never hold up an offer. Whatever the queue drops
// or Manticore refuses sets the index dirty, and a reconcile pass then rewrites
// every source from the database and deletes what the database no longer has.
type ManticoreEngine struct {
	Engine

	cfg       ManticoreConfig
	queryOpts manticoreQueryOpts
	db        *sql.DB
	guard     *dbGuard
	// bumpOnDisconnect mirrors the mongodb engine, which stamps time_offer on the
	// sources of a client that leaves; mysql keeps the time of the last offer.
	bumpOnDisconnect bool

	// keySecret keys BLAKE3 for id/file_key/client_key/ed3k doc IDs so an attacker
	// cannot invert or collide keys across clients or files. Persisted in <table>_state.
	keyMu     sync.RWMutex
	keySecret [32]byte

	// up is set once the table is checked; nothing is written before.
	up atomic.Bool
	// migrationsDeferred is set from ManticoreConfig.DeferMigrations until
	// RunDeferredMigrations; while set, setup refuses to reshape a table with
	// errManticoreMigrationDeferred. migrateNow wakes retrySetup when it clears.
	migrationsDeferred atomic.Bool
	migrateNow         chan struct{}
	// ready is set once a reconcile pass has finished on the table, in this run or
	// an earlier one (the state table remembers); until then every search runs on
	// the database.
	ready atomic.Bool
	// dirty is set when a write was lost, and cleared when a pass starts.
	dirty atomic.Bool
	// pass is the number of the latest reconcile pass, stamped on every document
	// written since it started.
	pass atomic.Uint64

	queue      chan manticoreOp
	stop       chan struct{}
	stopCtx    context.Context
	stopCancel context.CancelFunc
	wg         sync.WaitGroup
	closeOnce  sync.Once

	// reconcileMu/reconciling/reconcileOps record Disconnect/UpdateClient ops that
	// occur while reconcile() streams snapshots from the DB, so they are replayed
	// at the end of reconcile() and never reverted by stale BrowseSources pages.
	reconcileMu  sync.Mutex
	reconciling  bool
	reconcileOps map[uint64]manticoreOp

	indexed     atomic.Uint64
	dropped     atomic.Uint64
	failures    atomic.Uint64
	unsupported atomic.Uint64
	lastWarning atomic.Int64

	// passWritten counts the documents of the pass that is running, from
	// passStarted (unix nanoseconds; 0 when no pass runs).
	passWritten atomic.Uint64
	passStarted atomic.Int64
	// ed3k is the mirror of the ed3k keyword records (ed3k_manticore.go).
	ed3k ed3kManticore

	// statusMu guards lastPass and lastError, which only Status reads.
	statusMu    sync.Mutex
	lastPass    ManticorePass
	lastError   string
	lastErrorAt time.Time
}

// ManticoreStatus is what the admin Runtime tab shows of the index.
type ManticoreStatus struct {
	Table string
	// Up is set once Manticore answered and the table was checked.
	Up bool
	// Ready is set once searches run on Manticore instead of the database.
	Ready bool
	// Documents is the table's row count, or -1 when it could not be read.
	Documents int64
	// Filling is set while a reconcile pass runs; PassWritten documents of pass
	// Pass were written since PassStarted.
	Filling     bool
	Pass        uint64
	PassWritten uint64
	PassStarted time.Time
	// LastPass is the latest pass that finished; its Number is 0 before the first.
	LastPass ManticorePass
	// Dirty is set when a write was lost and the next pass will repair it.
	Dirty       bool
	Indexed     uint64
	Dropped     uint64
	Failures    uint64
	Unsupported uint64
	// LastError is the latest failure, with the DSN taken out, and when it
	// happened; empty if none.
	LastError   string
	LastErrorAt time.Time
	// Guard is the circuit in front of the searches.
	Guard GuardStatus
}

// ManticoreHealth is the part of ManticoreStatus that needs no query, cheap
// enough for every poll of the admin dashboard.
type ManticoreHealth struct {
	// Up is set once Manticore answered and the table was checked.
	Up bool
	// Ready is set once searches run on Manticore instead of the database.
	Ready bool
	// Guard is the circuit in front of the searches.
	Guard GuardStatus
	// LastError is the latest failure, with the DSN taken out, and when it
	// happened; empty if none.
	LastError   string
	LastErrorAt time.Time
}

// ManticorePass is one finished reconcile pass.
type ManticorePass struct {
	Number   uint64
	Written  uint64
	Orphans  int64
	Took     time.Duration
	Finished time.Time
}

// manticoreOp is one entry of the write queue: documents to write, or a client
// whose sources went offline.
type manticoreOp struct {
	docs      []manticoreDoc
	offline   bool
	clientKey uint64
	at        int64
	// readdress moves the client's documents to srcID:srcPort (UpdateClient).
	readdress bool
	srcID     uint32
	srcPort   uint16
}

// manticoreDoc is one source row as the table stores it.
type manticoreDoc struct {
	id, fileKey, clientKey uint64
	hashHi, hashLo         int64
	size                   uint64
	name, title, artist    string
	album, ext, codec      string
	typeCode               uint32
	length, bitrate        uint32
	complete, online       bool
	timeOffer              int64
	srcID                  uint32
	srcPort                uint16
}

// NewManticoreEngine wraps inner. Nothing is connected until Init.
func NewManticoreEngine(inner Engine, cfg ManticoreConfig) (*ManticoreEngine, error) {
	cfg = cfg.withDefaults()
	dsn, err := manticoreDSN(cfg.DSN)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, fmt.Errorf("manticore: opening %s: %w", cfg.DSN, err)
	}
	db.SetMaxOpenConns(cfg.Connections)
	db.SetMaxIdleConns(cfg.Connections)
	db.SetConnMaxLifetime(time.Hour)
	db.SetConnMaxIdleTime(manticoreConnMaxIdleTime)
	_, mongo := inner.(*MongoDBEngine)
	stopCtx, stopCancel := context.WithCancel(context.Background())
	m := &ManticoreEngine{
		Engine:           inner,
		cfg:              cfg,
		queryOpts:        parseManticoreQueryOpts(cfg.TableOptions),
		db:               db,
		guard:            newDBGuard("manticore", cfg.Guard, mysqlOutage),
		bumpOnDisconnect: mongo,
		queue:            make(chan manticoreOp, cfg.QueueSize),
		stop:             make(chan struct{}),
		stopCtx:          stopCtx,
		stopCancel:       stopCancel,
		migrateNow:       make(chan struct{}, 1),
	}
	m.migrationsDeferred.Store(cfg.DeferMigrations)
	_, _ = rand.Read(m.keySecret[:])
	return m, nil
}

// UnwrapEngine returns the engine underneath any wrapper that has one, for a
// caller that needs a capability of the database engine itself.
func UnwrapEngine(engine Engine) Engine {
	for {
		w, ok := engine.(interface{ Unwrap() Engine })
		if !ok {
			return engine
		}
		engine = w.Unwrap()
	}
}

// Unwrap returns the database engine.
func (m *ManticoreEngine) Unwrap() Engine {
	return m.Engine
}

// Init starts the database engine, then the index. An unreachable Manticore does
// not stop the server: searches run on the database while it is retried. A table
// that does not match this build does, because only the operator can decide to
// rebuild it.
func (m *ManticoreEngine) Init() error {
	if err := m.Engine.Init(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), manticoreSetupTimeout)
	err := m.setup(ctx)
	cancel()
	if errors.Is(err, ErrManticoreSchemaDrift) {
		return err
	}
	switch {
	case errors.Is(err, errManticoreMigrationDeferred):
		m.setError(err)
		logging.Infof("manticore: %v; searches run on the database until then", err)
	case err != nil:
		m.setError(err)
		logging.Warnf("manticore: %v; searches run on the database until it is reachable", err)
	}
	m.wg.Add(2)
	go m.writeLoop()
	go m.reconcileLoop(err != nil)
	return nil
}

// Close stops the writer (draining up to manticoreCloseDrainTimeout), cancels any
// in-flight reconcile or ed3k rebuild, then closes the database engine.
func (m *ManticoreEngine) Close() error {
	m.closeOnce.Do(func() {
		m.stopCancel()
		close(m.stop)
		m.wg.Wait()
		_ = m.db.Close()
	})
	return m.Engine.Close()
}

// RunDeferredMigrations lets setup reshape the table (ManticoreConfig.
// DeferMigrations) and wakes the retry loop that waits on it, which recreates the
// table and starts its refill from the database; then it runs the database
// engine's deferred migrations. The index goes first: its refill is background
// work, while a database index build can take hours.
func (m *ManticoreEngine) RunDeferredMigrations(ctx context.Context) {
	if m.migrationsDeferred.Swap(false) {
		select {
		case m.migrateNow <- struct{}{}:
		default:
		}
		if m.up.Load() {
			// The search table needed nothing, but the ed3k mirror may have.
			m.ed3kOnSetup()
		}
	}
	RunDeferredMigrations(ctx, m.Engine)
}

func (m *ManticoreEngine) AddFile(file File, info ClientInfo) {
	batch := prepareOfferBatch([]File{file})
	if len(batch) == 0 {
		return
	}
	if p, ok := m.Engine.(preparedOfferEngine); ok {
		p.addPreparedFiles(batch, info)
	} else {
		m.Engine.AddFile(batch[0], info)
	}
	m.clearReconcileOp(m.key(info.Hash))
	m.enqueue(manticoreOp{docs: m.offerDocsPrepared(batch, info, time.Now())})
}

func (m *ManticoreEngine) AddFiles(files []File, info ClientInfo) {
	batch := prepareOfferBatch(files)
	if len(batch) == 0 {
		return
	}
	if p, ok := m.Engine.(preparedOfferEngine); ok {
		p.addPreparedFiles(batch, info)
	} else {
		m.Engine.AddFiles(batch, info)
	}
	m.clearReconcileOp(m.key(info.Hash))
	m.enqueue(manticoreOp{docs: m.offerDocsPrepared(batch, info, time.Now())})
}

func (m *ManticoreEngine) GetSourcesBatch(keys []SourceLookupKey) map[SourceLookupKey][]Source {
	return GetSourcesBatch(m.Engine, keys)
}

func (m *ManticoreEngine) GetSourcesByHashes(hashes [][]byte) map[[16]byte][]Source {
	return GetSourcesByHashes(m.Engine, hashes)
}

func (m *ManticoreEngine) Disconnect(info ClientInfo) {
	m.Engine.Disconnect(info)
	if len(info.Hash) == 0 {
		return
	}
	op := manticoreOp{offline: true, clientKey: m.key(info.Hash), at: time.Now().Unix()}
	m.recordReconcileOp(op)
	m.enqueue(op)
}

// UpdateClient runs the database's update, then moves the client's documents to the
// new address.
func (m *ManticoreEngine) UpdateClient(oldID uint32, oldPort uint16, info ClientInfo) error {
	err := m.Engine.UpdateClient(oldID, oldPort, info)
	if len(info.Hash) > 0 {
		op := manticoreOp{readdress: true, clientKey: m.key(info.Hash), srcID: info.ID, srcPort: info.Port}
		m.recordReconcileOp(op)
		m.enqueue(op)
	}
	return err
}

// ReleaseOrphans runs the database's release, then takes the released clients'
// sources offline in the index, as Disconnect does.
func (m *ManticoreEngine) ReleaseOrphans(held func(hash []byte) bool) ([][]byte, error) {
	released, err := m.Engine.ReleaseOrphans(held)
	now := time.Now().Unix()
	for _, h := range released {
		op := manticoreOp{offline: true, clientKey: m.key(h), at: now}
		m.recordReconcileOp(op)
		m.enqueue(op)
	}
	return released, err
}

// CleanupStale runs the database's sweep, then deletes the same offline sources
// from the index: online = 0 AND time_offer < cutoff is the predicate both
// engines' source pass uses. A client the database expired by its login time has
// no source the predicate misses — none can be newer than the client's last
// session — so the two agree up to the writes still in the queue.
func (m *ManticoreEngine) CleanupStale(maxAge time.Duration, opts CleanupOptions) (CleanupResult, error) {
	cutoff := time.Now().Add(-maxAge)
	result, err := m.Engine.CleanupStale(maxAge, opts)
	if err != nil || !m.up.Load() {
		return result, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), manticoreWriteTimeout)
	defer cancel()
	if _, derr := m.db.ExecContext(ctx,
		"DELETE FROM "+m.cfg.Table+" WHERE online = 0 AND time_offer < ?", cutoff.Unix()); derr != nil {
		m.lost(0, fmt.Errorf("deleting stale sources: %w", derr))
	}
	return result, nil
}

// FindBySearch answers from Manticore once the index is complete. Before that,
// for a tree Manticore cannot express, and when Manticore fails, the search runs
// on the database only when FallbackToEngine is on; off, it returns no results,
// so no search ever reaches the database's full-text index.
func (m *ManticoreEngine) FindBySearch(expr *SearchExpr) []File {
	if !m.ready.Load() {
		if m.cfg.FallbackToEngine {
			return m.Engine.FindBySearch(expr)
		}
		return nil
	}
	// The guard the database engines apply, except that artist/album/title are
	// full-text fields here and anchor a search on their own.
	if SearchNeedsScanFullText(expr, m.queryOpts.minInfix) {
		return nil
	}
	files, supported, err := m.searchTree(expr)
	if !supported {
		m.unsupported.Add(1)
		if m.cfg.FallbackToEngine {
			logging.Debugf("manticore: search tree not expressible, running it on the database")
			return m.Engine.FindBySearch(expr)
		}
		logging.Debugf("manticore: search tree not expressible, no results")
		return nil
	}
	if err == nil {
		return files
	}
	m.failures.Add(1)
	m.setError(fmt.Errorf("search: %w", err))
	if m.cfg.FallbackToEngine {
		m.warn("manticore: search failed, running it on the database: %v", err)
		return m.Engine.FindBySearch(expr)
	}
	m.warn("manticore: search failed: %v", err)
	return nil
}

// Status reports the state of the index. The row count is read from Manticore
// with a short timeout, so a slow index shows as -1 rather than stalling the page.
func (m *ManticoreEngine) Status() ManticoreStatus {
	st := ManticoreStatus{
		Table:       m.cfg.Table,
		Up:          m.up.Load(),
		Ready:       m.ready.Load(),
		Documents:   -1,
		Pass:        m.pass.Load(),
		Dirty:       m.dirty.Load(),
		Indexed:     m.indexed.Load(),
		Dropped:     m.dropped.Load(),
		Failures:    m.failures.Load(),
		Unsupported: m.unsupported.Load(),
		Guard:       m.guard.Status(),
	}
	if started := m.passStarted.Load(); started != 0 {
		st.Filling = true
		st.PassWritten = m.passWritten.Load()
		st.PassStarted = time.Unix(0, started)
	}
	m.statusMu.Lock()
	st.LastPass = m.lastPass
	st.LastError, st.LastErrorAt = m.lastError, m.lastErrorAt
	m.statusMu.Unlock()
	if st.Up {
		ctx, cancel := context.WithTimeout(context.Background(), manticoreStatusTimeout)
		defer cancel()
		if count, err := m.tableDocCount(ctx, true); err == nil {
			st.Documents = count
		}
	}
	return st
}

// Health reports whether Manticore is up without asking it anything.
func (m *ManticoreEngine) Health() ManticoreHealth {
	h := ManticoreHealth{Up: m.up.Load(), Ready: m.ready.Load(), Guard: m.guard.Status()}
	m.statusMu.Lock()
	h.LastError, h.LastErrorAt = m.lastError, m.lastErrorAt
	m.statusMu.Unlock()
	return h
}

// withDefaults fills the fields left zero. ReconcileInterval stays zero if it
// is: that turns the periodic pass off.
func (c ManticoreConfig) withDefaults() ManticoreConfig {
	if c.DSN == "" {
		c.DSN = DefaultManticoreDSN
	}
	if c.Table == "" {
		c.Table = DefaultManticoreTable
	}
	if c.TableOptions == "" {
		c.TableOptions = DefaultManticoreTableOptions
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultManticoreTimeout
	}
	if c.BatchSize <= 0 {
		c.BatchSize = DefaultManticoreBatchSize
	}
	if c.QueueSize <= 0 {
		c.QueueSize = DefaultManticoreQueueSize
	}
	if c.Connections <= 0 {
		c.Connections = DefaultManticoreConnections
	}
	return c
}

// parseManticoreQueryOpts derives min_infix_len and infix_fields from TableOptions.
func parseManticoreQueryOpts(tableOptions string) manticoreQueryOpts {
	opts := manticoreQueryOpts{minInfix: manticoreMinInfix}
	lower := strings.ToLower(tableOptions)
	if idx := strings.Index(lower, "min_infix_len"); idx >= 0 {
		rest := lower[idx+len("min_infix_len"):]
		if _, after, ok := strings.Cut(rest, "="); ok {
			after = strings.TrimLeft(after, " \t'\"")
			end := 0
			for end < len(after) && after[end] >= '0' && after[end] <= '9' {
				end++
			}
			if n, err := strconv.Atoi(after[:end]); err == nil && n > 0 {
				opts.minInfix = n
			}
		}
	}
	if idx := strings.Index(lower, "infix_fields"); idx >= 0 {
		rest := lower[idx+len("infix_fields"):]
		if _, after, ok := strings.Cut(rest, "="); ok {
			after = strings.TrimLeft(after, " \t")
			if len(after) > 0 && (after[0] == '\'' || after[0] == '"') {
				q := after[0]
				if end := strings.IndexByte(after[1:], q); end >= 0 {
					fields := strings.TrimSpace(after[1 : 1+end])
					opts.infixNameOnly = fields == "name"
				}
			}
		}
	}
	return opts
}

// manticoreDSN fixes up a DSN for Manticore. It has no prepared statements, so
// every query with a placeholder must be interpolated client-side, and no
// schemas, so a database name would make every connection fail its USE.
func manticoreDSN(dsn string) (string, error) {
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		return "", fmt.Errorf("manticore: dsn %q: %w", dsn, err)
	}
	cfg.InterpolateParams = true
	cfg.DBName = ""
	return cfg.FormatDSN(), nil
}

// setup connects, makes sure the table is the one this build writes, and reads
// back where the previous run left it.
func (m *ManticoreEngine) setup(ctx context.Context) error {
	if err := m.db.PingContext(ctx); err != nil {
		return fmt.Errorf("connecting to %s: %w", m.cfg.DSN, err)
	}
	if m.cfg.Recreate {
		if m.migrationsDeferred.Load() {
			return fmt.Errorf("%w (-reindex-manticore)", errManticoreMigrationDeferred)
		}
		if err := m.recreateTable(ctx); err != nil {
			return err
		}
		logging.Infof("manticore: recreated table %s; it is rebuilt from the database in the background", m.cfg.Table)
	} else {
		if _, err := m.db.ExecContext(ctx, manticoreCreateStatement(m.cfg.Table, m.cfg.TableOptions, m.cfg.Columnar)); err != nil {
			return fmt.Errorf("manticore: creating table %s: %w", m.cfg.Table, err)
		}
		if err := m.checkTable(ctx); err != nil {
			return err
		}
	}
	if _, err := m.db.ExecContext(ctx, manticoreStateStatement(m.cfg.Table)); err != nil {
		return fmt.Errorf("manticore: creating table %s: %w", manticoreStateTable(m.cfg.Table), err)
	}
	if err := m.ensureKeySecret(ctx); err != nil {
		return err
	}
	// The database engines start with every source offline, and so does the index
	// (unless KeepOnline is set during a graceful handover).
	if !m.cfg.KeepOnline {
		if _, err := m.db.ExecContext(ctx, "UPDATE "+m.cfg.Table+" SET online = 0 WHERE online = 1"); err != nil {
			return fmt.Errorf("manticore: resetting the online flags of %s: %w", m.cfg.Table, err)
		}
	}
	// Manticore answers MAX over an empty table with no row at all, not a NULL.
	var pass sql.NullInt64
	err := m.db.QueryRowContext(ctx, "SELECT MAX(pass) FROM "+m.cfg.Table).Scan(&pass)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("manticore: reading the last pass of %s: %w", m.cfg.Table, err)
	}
	finished, err := m.readFinishedPass(ctx)
	if err != nil {
		return err
	}
	m.pass.Store(max(uint64(max(pass.Int64, 0)), finished.Number))
	count, err := m.tableDocCount(ctx, false)
	if err != nil {
		return fmt.Errorf("manticore: counting %s: %w", m.cfg.Table, err)
	}
	// A table a pass has filled serves searches at once; the startup pass only
	// brings it up to date. One no pass has finished on — empty, or cut off by a
	// restart halfway through the first fill — would miss files the database has,
	// so it waits for the pass.
	m.ready.Store(finished.Number > 0 && count > 0)
	m.statusMu.Lock()
	m.lastPass = finished
	m.statusMu.Unlock()
	m.up.Store(true)
	if m.ready.Load() {
		logging.Infof("manticore: table %s holds %d source(s), filled by pass %d at %s",
			m.cfg.Table, count, finished.Number, finished.Finished.Format(time.RFC3339))
	} else {
		logging.Infof("manticore: table %s holds %d source(s) and no pass has finished on it; "+
			"searches run on the database until the startup pass does", m.cfg.Table, count)
	}
	return nil
}

// writeLoop drains the queue: documents are batched across up to
// manticoreWriteWorkers concurrent REPLACE workers, and disconnects are
// coalesced into a single `WHERE client_key IN (...)` UPDATE while preserving
// per-client ordering across offers and disconnects.
func (m *ManticoreEngine) writeLoop() {
	defer m.wg.Done()
	ticker := time.NewTicker(manticoreFlushInterval)
	defer ticker.Stop()

	var pendingDocs []manticoreDoc
	pendingDocClients := map[uint64]struct{}{}
	pendingOffline := map[uint64]int64{}
	writeSem := make(chan struct{}, manticoreWriteWorkers)
	var writeWG sync.WaitGroup

	flushDocs := func(ctx context.Context, syncWait bool) {
		if len(pendingDocs) > 0 {
			batch := pendingDocs
			pendingDocs = nil
			clear(pendingDocClients)
			writeSem <- struct{}{}
			writeWG.Add(1)
			go func() {
				defer func() {
					<-writeSem
					writeWG.Done()
				}()
				m.writeCtx(ctx, batch)
			}()
		}
		if syncWait {
			writeWG.Wait()
		}
	}
	flushOffline := func(ctx context.Context) {
		if len(pendingOffline) == 0 {
			return
		}
		// Ensure any in-flight REPLACE completes before marking clients offline so
		// an older offer cannot overwrite online = 0.
		writeWG.Wait()
		keys := make([]uint64, 0, len(pendingOffline))
		var maxAt int64
		for k, at := range pendingOffline {
			keys = append(keys, k)
			if at > maxAt {
				maxAt = at
			}
		}
		clear(pendingOffline)
		m.markOfflineBatchCtx(ctx, keys, maxAt)
	}
	handle := func(ctx context.Context, op manticoreOp) {
		if op.offline {
			if _, hasDocs := pendingDocClients[op.clientKey]; hasDocs {
				flushDocs(ctx, true)
			}
			if prev, ok := pendingOffline[op.clientKey]; !ok || op.at > prev {
				pendingOffline[op.clientKey] = op.at
			}
			if len(pendingOffline) >= manticoreOfflineBatch {
				flushOffline(ctx)
			}
			return
		}
		if op.readdress {
			flushDocs(ctx, true)
			flushOffline(ctx)
			m.readdressCtx(ctx, op)
			return
		}
		if len(pendingOffline) > 0 {
			for _, d := range op.docs {
				if _, ok := pendingOffline[d.clientKey]; ok {
					flushOffline(ctx)
					break
				}
			}
		}
		pendingDocs = append(pendingDocs, op.docs...)
		for _, d := range op.docs {
			pendingDocClients[d.clientKey] = struct{}{}
		}
		if len(pendingDocs) >= m.cfg.BatchSize {
			flushDocs(ctx, false)
		}
	}
	for {
		select {
		case op := <-m.queue:
			handle(m.stopCtx, op)
		case <-ticker.C:
			flushDocs(m.stopCtx, false)
			flushOffline(m.stopCtx)
		case <-m.stop:
			drainCtx, cancel := context.WithTimeout(context.Background(), manticoreCloseDrainTimeout)
			defer cancel()
			for drainCtx.Err() == nil {
				select {
				case op := <-m.queue:
					handle(drainCtx, op)
				default:
					flushDocs(drainCtx, true)
					flushOffline(drainCtx)
					writeWG.Wait()
					return
				}
			}
			writeWG.Wait()
			return
		}
	}
}

// reconcileLoop runs a pass when one is due, one per interval after it, and one
// whenever a write was lost (with exponential backoff if dirty reconciles fail).
// With retrySetup it first waits for Manticore to come up.
func (m *ManticoreEngine) reconcileLoop(retrySetup bool) {
	defer m.wg.Done()
	if retrySetup {
		if !m.retrySetup() {
			return
		}
		m.ed3kOnSetup()
	}
	first, scheduled := m.firstPassDelay(time.Now())
	if scheduled && first > 0 {
		logging.Infof("manticore: the last pass finished less than %s ago; the next one runs in %s",
			m.cfg.ReconcileInterval, first.Round(time.Second))
	}
	if !scheduled {
		logging.Infof("manticore: the periodic pass is off; a pass runs only after a lost write")
	}
	var due <-chan time.Time
	timer := time.NewTimer(first)
	defer timer.Stop()
	if scheduled {
		due = timer.C
	} else {
		timer.Stop()
	}
	dirtyDelay := manticoreDirtyCheck
	dirty := time.NewTimer(dirtyDelay)
	defer dirty.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-due:
			if m.reconcile() {
				dirtyDelay = manticoreDirtyCheck
			}
			due = m.scheduleNextPass(timer)
		case <-dirty.C:
			if m.dirty.Load() {
				if m.reconcile() {
					dirtyDelay = manticoreDirtyCheck
				} else {
					dirtyDelay = min(dirtyDelay*2, manticoreDirtyMaxBackoff)
				}
				due = m.scheduleNextPass(timer)
			} else {
				dirtyDelay = manticoreDirtyCheck
			}
			dirty.Reset(dirtyDelay)
		}
	}
}

// retrySetup tries setup until it succeeds, and reports false when the engine
// closed first or the table turned out not to be this build's.
func (m *ManticoreEngine) retrySetup() bool {
	ticker := time.NewTicker(manticoreRetryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stop:
			return false
		case <-ticker.C:
		case <-m.migrateNow:
		}
		ctx, cancel := context.WithTimeout(m.stopCtx, manticoreSetupTimeout)
		err := m.setup(ctx)
		cancel()
		switch {
		case err == nil:
			m.setError(nil)
			logging.Infof("manticore: reachable again at %s", m.cfg.DSN)
			return true
		case errors.Is(err, ErrManticoreSchemaDrift):
			m.setError(err)
			logging.Errorf("%v; searches keep running on the database", err)
			return false
		case errors.Is(err, errManticoreMigrationDeferred):
			m.setError(err)
			continue
		}
		if m.stopCtx.Err() != nil {
			return false
		}
		m.setError(err)
		logging.Debugf("manticore: still unreachable: %v", err)
	}
}

func (m *ManticoreEngine) recordReconcileOp(op manticoreOp) {
	m.reconcileMu.Lock()
	if m.reconciling {
		if m.reconcileOps == nil {
			m.reconcileOps = map[uint64]manticoreOp{}
		}
		m.reconcileOps[op.clientKey] = op
	}
	m.reconcileMu.Unlock()
}

func (m *ManticoreEngine) clearReconcileOp(clientKey uint64) {
	m.reconcileMu.Lock()
	if m.reconciling && m.reconcileOps != nil {
		delete(m.reconcileOps, clientKey)
	}
	m.reconcileMu.Unlock()
}

// reconcile rewrites every source of the database into the index under a new
// pass number, then deletes the documents no pass reached: those the database
// no longer has. Any Disconnect/UpdateClient that raced with BrowseSources is
// replayed at the end so stale snapshots never resurrect offline clients.
func (m *ManticoreEngine) reconcile() bool {
	browser, ok := m.Engine.(SourceBrowser)
	if !ok {
		logging.Warnf("manticore: the storage engine cannot list its sources, so the index is never reconciled")
		return false
	}
	pass := m.pass.Add(1)
	start := time.Now()
	m.dirty.Store(false)
	m.passWritten.Store(0)
	m.passStarted.Store(start.UnixNano())
	defer m.passStarted.Store(0)

	m.reconcileMu.Lock()
	m.reconciling = true
	m.reconcileOps = map[uint64]manticoreOp{}
	m.reconcileMu.Unlock()
	defer func() {
		m.reconcileMu.Lock()
		m.reconciling = false
		m.reconcileOps = nil
		m.reconcileMu.Unlock()
	}()

	passCtx, passCancel := context.WithCancel(m.stopCtx)
	defer passCancel()

	reconcileBatch := max(m.cfg.BatchSize, manticoreReconcileBatchSize)
	chunks := make(chan []manticoreDoc, manticoreWriteWorkers)
	var (
		errMu    sync.Mutex
		firstErr error
		written  atomic.Int64
		workerWG sync.WaitGroup
	)
	setErr := func(err error) {
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
			passCancel()
		}
		errMu.Unlock()
	}

	// Pipeline BrowseSources against manticoreWriteWorkers concurrent REPLACE
	// workers so DB page fetches overlap remote Manticore writes while staying
	// within an 8-connection Manticore pool.
	for range manticoreWriteWorkers {
		workerWG.Add(1)
		go func() {
			defer workerWG.Done()
			for docs := range chunks {
				if passCtx.Err() != nil {
					continue
				}
				if err := m.replaceBatchCtx(passCtx, docs, pass, reconcileBatch); err != nil {
					if m.stopCtx.Err() == nil {
						setErr(fmt.Errorf("reconcile pass %d: %w", pass, err))
					} else {
						passCancel()
					}
					continue
				}
				written.Add(int64(len(docs)))
				m.passWritten.Add(uint64(len(docs)))
			}
		}()
	}

	var cursor []byte
	for passCtx.Err() == nil {
		sources, next, err := browser.BrowseSources(cursor, MaxBrowsePage)
		if err != nil {
			setErr(fmt.Errorf("reconcile pass %d: reading sources: %w", pass, err))
			break
		}
		if len(sources) > 0 {
			docs := make([]manticoreDoc, len(sources))
			for i, s := range sources {
				docs[i] = m.sourceDoc(s)
			}
			for off := 0; off < len(docs); off += reconcileBatch {
				chunk := docs[off:min(off+reconcileBatch, len(docs))]
				select {
				case chunks <- chunk:
				case <-passCtx.Done():
					off = len(docs)
				}
			}
		}
		if next == nil {
			break
		}
		cursor = next
	}
	close(chunks)
	workerWG.Wait()
	if firstErr != nil {
		m.lost(0, firstErr)
		return false
	}
	if m.stopCtx.Err() != nil {
		return false
	}

	// Replay any Disconnect/UpdateClient that happened while BrowseSources ran.
	m.reconcileMu.Lock()
	var offlineKeys []uint64
	var offlineMaxAt int64
	var readdresses []manticoreOp
	for _, op := range m.reconcileOps {
		if op.offline {
			offlineKeys = append(offlineKeys, op.clientKey)
			if op.at > offlineMaxAt {
				offlineMaxAt = op.at
			}
		} else if op.readdress {
			readdresses = append(readdresses, op)
		}
	}
	m.reconcileMu.Unlock()
	if len(offlineKeys) > 0 {
		if m.stopCtx.Err() != nil {
			return false
		}
		m.markOfflineBatchCtx(m.stopCtx, offlineKeys, offlineMaxAt)
	}
	for _, op := range readdresses {
		if m.stopCtx.Err() != nil {
			return false
		}
		m.readdressCtx(m.stopCtx, op)
	}

	ctx, cancel := context.WithTimeout(m.stopCtx, manticoreWriteTimeout)
	defer cancel()
	res, err := m.db.ExecContext(ctx, "DELETE FROM "+m.cfg.Table+" WHERE pass < ? AND time_offer < ?",
		uint32(pass), start.Unix())
	if err != nil {
		if m.stopCtx.Err() == nil {
			m.lost(0, fmt.Errorf("reconcile pass %d: deleting orphans: %w", pass, err))
		}
		return false
	}
	orphans, _ := res.RowsAffected()
	totalWritten := written.Load()
	finished := ManticorePass{Number: pass, Written: uint64(totalWritten), Orphans: orphans,
		Took: time.Since(start), Finished: time.Now()}
	// The index is complete either way; a lost record only costs the next start a
	// pass on the database.
	if err := m.storeFinishedPass(finished); err != nil {
		m.setError(err)
		logging.Warnf("manticore: %v; the next start searches the database until its startup pass finishes", err)
	}
	m.ready.Store(true)
	m.statusMu.Lock()
	m.lastPass = finished
	m.statusMu.Unlock()
	logging.Infof("manticore: reconcile pass %d wrote %d source(s) and removed %d orphan(s) in %s",
		pass, totalWritten, orphans, time.Since(start).Round(time.Millisecond))
	return true
}

// enqueue hands an op to the writer, or drops it when the queue is full: an offer
// must never wait on the index.
func (m *ManticoreEngine) enqueue(op manticoreOp) {
	if !op.offline && !op.readdress && len(op.docs) == 0 {
		return
	}
	select {
	case m.queue <- op:
	default:
		m.lost(max(len(op.docs), 1), errors.New("the write queue is full"))
	}
}

// write stores a batch under the current pass.
func (m *ManticoreEngine) write(docs []manticoreDoc) {
	m.writeCtx(m.stopCtx, docs)
}

func (m *ManticoreEngine) writeCtx(parent context.Context, docs []manticoreDoc) {
	if !m.up.Load() {
		m.dropped.Add(uint64(len(docs)))
		m.dirty.Store(true)
		return
	}
	if err := m.replaceCtx(parent, docs, m.pass.Load()); err != nil {
		if parent.Err() == nil {
			m.lost(len(docs), err)
		}
	}
}

// markOffline mirrors a disconnect.
func (m *ManticoreEngine) markOfflineCtx(parent context.Context, op manticoreOp) {
	m.markOfflineBatchCtx(parent, []uint64{op.clientKey}, op.at)
}

// markOfflineBatchCtx takes up to manticoreOfflineBatch clients offline per UPDATE
// statement using `WHERE client_key IN (...)`, collapsing bursts of disconnects
// from hundreds of RTTs to one.
func (m *ManticoreEngine) markOfflineBatchCtx(parent context.Context, keys []uint64, at int64) {
	if len(keys) == 0 {
		return
	}
	if !m.up.Load() {
		m.dirty.Store(true)
		return
	}
	for start := 0; start < len(keys); start += manticoreOfflineBatch {
		chunk := keys[start:min(start+manticoreOfflineBatch, len(keys))]
		ph := sqlPlaceholders(len(chunk))
		var (
			statement string
			args      []any
		)
		if m.bumpOnDisconnect {
			statement = "UPDATE " + m.cfg.Table + " SET online = 0, time_offer = ? WHERE client_key IN (" + ph + ") AND online = 1"
			args = make([]any, 0, len(chunk)+1)
			args = append(args, at)
		} else {
			statement = "UPDATE " + m.cfg.Table + " SET online = 0 WHERE client_key IN (" + ph + ")"
			args = make([]any, 0, len(chunk))
		}
		for _, k := range chunk {
			args = append(args, k)
		}
		ctx, cancel := context.WithTimeout(parent, manticoreWriteTimeout)
		_, err := m.db.ExecContext(ctx, statement, args...)
		cancel()
		if err != nil && parent.Err() == nil {
			m.lost(len(chunk), fmt.Errorf("marking %d client(s) offline: %w", len(chunk), err))
		}
	}
}

// readdress mirrors UpdateClient.
func (m *ManticoreEngine) readdressCtx(parent context.Context, op manticoreOp) {
	if !m.up.Load() {
		m.dirty.Store(true)
		return
	}
	ctx, cancel := context.WithTimeout(parent, manticoreWriteTimeout)
	defer cancel()
	if _, err := m.db.ExecContext(ctx, "UPDATE "+m.cfg.Table+" SET src_id = ?, src_port = ? WHERE client_key = ?",
		op.srcID, op.srcPort, op.clientKey); err != nil && parent.Err() == nil {
		m.lost(1, fmt.Errorf("moving a client to a new address: %w", err))
	}
}

// replace writes documents, BatchSize to a statement. REPLACE, because a re-offer
// rewrites the same (file, client) document and Manticore has no upsert.
func (m *ManticoreEngine) replace(docs []manticoreDoc, pass uint64) error {
	return m.replaceCtx(context.Background(), docs, pass)
}

func (m *ManticoreEngine) replaceCtx(parent context.Context, docs []manticoreDoc, pass uint64) error {
	return m.replaceBatchCtx(parent, docs, pass, m.cfg.BatchSize)
}

func (m *ManticoreEngine) replaceBatchCtx(parent context.Context, docs []manticoreDoc, pass uint64, batchSize int) error {
	if batchSize <= 0 {
		batchSize = m.cfg.BatchSize
	}
	const columns = "id, name, title, artist, album, file_key, hash_hi, hash_lo, size, client_key, type, ext, codec, " +
		"length, bitrate, complete, online, time_offer, src_id, src_port, pass"
	const row = "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
	p32 := uint32(pass)
	for start := 0; start < len(docs); start += batchSize {
		batch := docs[start:min(start+batchSize, len(docs))]
		args := make([]any, 0, 21*len(batch))
		for _, d := range batch {
			args = append(args, d.id, d.name, d.title, d.artist, d.album, d.fileKey, d.hashHi, d.hashLo,
				clampInt64(d.size), d.clientKey, d.typeCode, d.ext, d.codec, d.length, d.bitrate,
				boolToTinyInt(d.complete), boolToTinyInt(d.online), d.timeOffer, d.srcID, d.srcPort, p32)
		}
		statement := "REPLACE INTO " + m.cfg.Table + " (" + columns + ") VALUES " + sqlRows(row, len(batch))
		ctx, cancel := context.WithTimeout(parent, manticoreWriteTimeout)
		_, err := m.db.ExecContext(ctx, statement, args...)
		cancel()
		if err != nil {
			return fmt.Errorf("writing %d source(s): %w", len(batch), err)
		}
		m.indexed.Add(uint64(len(batch)))
	}
	return nil
}

// search runs a rendered tree. One row per file: its sources are grouped, the
// online one offered last stands for the group, and the counters are counted
// over all of them, as the database's counter refresh counts them.
func (m *ManticoreEngine) search(query manticoreQuery, limit int) (files []File, err error) {
	var where []string
	var whereArgs []any
	if query.match != "" {
		where = append(where, "MATCH(?)")
		whereArgs = append(whereArgs, query.match)
	}
	if query.filter != "" {
		where = append(where, query.filter)
		whereArgs = append(whereArgs, query.args...)
	}
	having, havingArgs := query.having()

	var sb strings.Builder
	sb.WriteString("SELECT name, hash_hi, hash_lo, size, type, title, artist, album, length, bitrate, codec, " +
		"src_id, src_port, online, COUNT(*) AS sources, SUM(complete) AS completed, WEIGHT() AS w FROM ")
	sb.WriteString(m.cfg.Table)
	if len(where) > 0 {
		sb.WriteString(" WHERE ")
		sb.WriteString(strings.Join(where, " AND "))
	}
	sb.WriteString(" GROUP BY file_key WITHIN GROUP ORDER BY online DESC, time_offer DESC")
	if having != "" {
		sb.WriteString(" HAVING ")
		sb.WriteString(having)
	}
	// Ranked by relevance, then by how widely the file is shared: the database
	// engines return an arbitrary 1000 of a large match, this the best 1000.
	fmt.Fprintf(&sb, " ORDER BY w DESC, sources DESC LIMIT %d OPTION max_matches=%d, max_query_time=%d, %s",
		limit, limit, m.cfg.Timeout.Milliseconds(), manticoreFieldWeights)
	if m.cfg.ExpansionLimit > 0 {
		fmt.Fprintf(&sb, ", expansion_limit=%d", m.cfg.ExpansionLimit)
	}

	args := make([]any, 0, len(whereArgs)+len(havingArgs))
	args = append(args, whereArgs...)
	args = append(args, havingArgs...)

	ctx, done, err := m.guard.acquire(m.cfg.Timeout + time.Second)
	if err != nil {
		return nil, err
	}
	defer func() { done(err) }()
	rows, err := m.db.QueryContext(ctx, sb.String(), args...)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	postFilter := query.needsAggPostFilter()
	var out []File
	for rows.Next() {
		var (
			f                  File
			hashHi, hashLo     int64
			typeCode           uint32
			online             int
			sources, completed uint64
			weight             sql.RawBytes
		)
		if err := rows.Scan(&f.Name, &hashHi, &hashLo, &f.Size, &typeCode, &f.Title, &f.Artist, &f.Album, &f.Runtime,
			&f.Bitrate, &f.Codec, &f.SourceID, &f.SourcePort, &online, &sources, &completed, &weight); err != nil {
			return nil, err
		}
		if postFilter && !query.agg.matches(sources, completed) {
			continue
		}
		f.Hash = joinHash128(hashHi, hashLo)
		f.Type = manticoreFileTypeName(typeCode)
		f.Sources = uint32(min(sources, math.MaxUint32))
		f.Completed = uint32(min(completed, math.MaxUint32))
		// Only an online source is one a client can be sent to; the database engines
		// clear a departed client's address off the file the same way.
		if online == 0 {
			f.SourceID, f.SourcePort = 0, 0
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// lost records n documents that did not reach the index and sets it dirty, so the
// next reconcile pass rewrites them.
func (m *ManticoreEngine) lost(n int, err error) {
	m.dropped.Add(uint64(n))
	m.failures.Add(1)
	m.dirty.Store(true)
	m.setError(err)
	m.warn("manticore: %v; the next reconcile pass repairs the index", err)
}

// readFinishedPass reads the last pass that finished on the table; its Number is
// 0 when none has.
func (m *ManticoreEngine) readFinishedPass(ctx context.Context) (ManticorePass, error) {
	var number, written, orphans, tookMs, finished int64
	err := m.db.QueryRowContext(ctx, "SELECT pass, written, orphans, took_ms, finished FROM "+
		manticoreStateTable(m.cfg.Table)+" WHERE id = ?", manticoreStateID).
		Scan(&number, &written, &orphans, &tookMs, &finished)
	if errors.Is(err, sql.ErrNoRows) {
		return ManticorePass{}, nil
	}
	if err != nil {
		return ManticorePass{}, fmt.Errorf("manticore: reading %s: %w", manticoreStateTable(m.cfg.Table), err)
	}
	return ManticorePass{Number: uint64(max(number, 0)), Written: uint64(max(written, 0)), Orphans: orphans,
		Took: time.Duration(tookMs) * time.Millisecond, Finished: time.Unix(finished, 0)}, nil
}

// ensureKeySecret loads the persistent keyed-BLAKE3 secret from <table>_state
// (row manticoreSecretID), creating the column and saving the generated secret if
// absent so document/file/client keys survive restarts without exposing unkeyed hashes.
func (m *ManticoreEngine) ensureKeySecret(ctx context.Context) error {
	stateTable := manticoreStateTable(m.cfg.Table)
	var secretHex string
	err := m.db.QueryRowContext(ctx, "SELECT key_secret FROM "+stateTable+" WHERE id = ?", manticoreSecretID).Scan(&secretHex)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		// Older state tables may lack key_secret; add it in place and retry.
		if _, aerr := m.db.ExecContext(ctx, "ALTER TABLE "+stateTable+" ADD COLUMN key_secret string"); aerr != nil {
			return fmt.Errorf("manticore: reading key_secret from %s: %w", stateTable, err)
		}
		err = sql.ErrNoRows
	}
	if err == nil {
		if raw, derr := hex.DecodeString(secretHex); derr == nil && len(raw) == 32 {
			m.keyMu.Lock()
			copy(m.keySecret[:], raw)
			m.keyMu.Unlock()
			return nil
		}
	}
	m.keyMu.RLock()
	encoded := hex.EncodeToString(m.keySecret[:])
	m.keyMu.RUnlock()
	_, err = m.db.ExecContext(ctx, "REPLACE INTO "+stateTable+
		" (id, pass, written, orphans, took_ms, finished, key_secret) VALUES (?, 0, 0, 0, 0, 0, ?)",
		manticoreSecretID, encoded)
	if err != nil {
		return fmt.Errorf("manticore: saving key_secret to %s: %w", stateTable, err)
	}
	return nil
}

// storeFinishedPass records a pass that finished, so the next start knows the
// table is complete.
func (m *ManticoreEngine) storeFinishedPass(p ManticorePass) error {
	ctx, cancel := context.WithTimeout(m.stopCtx, manticoreWriteTimeout)
	defer cancel()
	_, err := m.db.ExecContext(ctx, "REPLACE INTO "+manticoreStateTable(m.cfg.Table)+
		" (id, pass, written, orphans, took_ms, finished, key_secret) VALUES (?, ?, ?, ?, ?, ?, '')",
		manticoreStateID, p.Number, p.Written, p.Orphans, p.Took.Milliseconds(), p.Finished.Unix())
	if err != nil {
		return fmt.Errorf("manticore: recording pass %d as finished: %w", p.Number, err)
	}
	return nil
}

// firstPassDelay is how long after now the first pass of this run is due, and
// false when none is scheduled. A table no pass has finished on is filled at
// once. A filled one is next due an interval after its last pass finished, so a
// restart does not rewrite an index that is still current; with the periodic
// pass off, it is only rewritten after a lost write.
func (m *ManticoreEngine) firstPassDelay(now time.Time) (time.Duration, bool) {
	if !m.ready.Load() {
		return 0, true
	}
	if m.cfg.ReconcileInterval <= 0 {
		return 0, false
	}
	m.statusMu.Lock()
	finished := m.lastPass.Finished
	m.statusMu.Unlock()
	return max(finished.Add(m.cfg.ReconcileInterval).Sub(now), 0), true
}

// scheduleNextPass sets timer one interval ahead and returns its channel, or nil
// when the periodic pass is off.
func (m *ManticoreEngine) scheduleNextPass(timer *time.Timer) <-chan time.Time {
	if m.cfg.ReconcileInterval <= 0 {
		return nil
	}
	timer.Reset(m.cfg.ReconcileInterval)
	return timer.C
}

// setError records err for Status, or clears it with nil. The DSN may carry a
// password, so it never reaches the admin page.
func (m *ManticoreEngine) setError(err error) {
	text, at := "", time.Time{}
	if err != nil {
		text, at = strings.ReplaceAll(err.Error(), m.cfg.DSN, "manticore"), time.Now()
	}
	m.statusMu.Lock()
	m.lastError, m.lastErrorAt = text, at
	m.statusMu.Unlock()
}

// warn logs at most once per manticoreLogEvery: a Manticore that is down would
// otherwise log on every search and every offer.
func (m *ManticoreEngine) warn(format string, args ...any) {
	now := time.Now().UnixNano()
	last := m.lastWarning.Load()
	if now-last < int64(manticoreLogEvery) || !m.lastWarning.CompareAndSwap(last, now) {
		return
	}
	logging.Warnf(format, args...)
}

// offerDocs turns one client's offer into documents, normalized exactly as the
// database engines store it.
func (m *ManticoreEngine) offerDocs(files []File, info ClientInfo, now time.Time) []manticoreDoc {
	return m.offerDocsPrepared(prepareOfferBatch(files), info, now)
}

func (m *ManticoreEngine) offerDocsPrepared(batch []File, info ClientInfo, now time.Time) []manticoreDoc {
	docs := make([]manticoreDoc, len(batch))
	for i, f := range batch {
		docs[i] = m.sourceDoc(IndexedSource{
			File:       f,
			ClientHash: info.Hash,
			ClientID:   info.ID,
			ClientPort: info.Port,
			Online:     true,
			TimeOffer:  now,
		})
	}
	return docs
}

// tableDocCount reads Manticore's O(1) indexed_documents metadata from
// SHOW TABLE <table> STATUS instead of scanning the table with SELECT COUNT(*).
func (m *ManticoreEngine) tableDocCount(ctx context.Context, useGuard bool) (int64, error) {
	run := func(qctx context.Context) (int64, error) {
		rows, err := m.db.QueryContext(qctx, "SHOW TABLE "+m.cfg.Table+" STATUS")
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var name, val string
				if serr := rows.Scan(&name, &val); serr != nil {
					break
				}
				if name == "indexed_documents" {
					if n, perr := strconv.ParseInt(val, 10, 64); perr == nil {
						return n, nil
					}
				}
			}
		}
		var count int64
		if err := m.db.QueryRowContext(qctx, "SELECT COUNT(*) FROM "+m.cfg.Table).Scan(&count); err != nil {
			return -1, err
		}
		return count, nil
	}
	if !useGuard {
		return run(ctx)
	}
	gctx, done, err := m.guard.acquireFrom(ctx, manticoreStatusTimeout)
	if err != nil {
		return -1, err
	}
	n, err := run(gctx)
	done(err)
	return n, err
}

// sourceDoc is the document of one source row.
func (m *ManticoreEngine) sourceDoc(s IndexedSource) manticoreDoc {
	f := s.File
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], f.Size)
	hi, lo, _ := splitHash128(f.Hash)
	typeCode, _ := manticoreFileType(f.Type)
	return manticoreDoc{
		id:        m.key(f.Hash, size[:], s.ClientHash),
		fileKey:   m.key(f.Hash, size[:]),
		clientKey: m.key(s.ClientHash),
		hashHi:    hi,
		hashLo:    lo,
		size:      f.Size,
		name:      f.Name,
		title:     f.Title,
		artist:    f.Artist,
		album:     f.Album,
		typeCode:  typeCode,
		ext:       NormalizeExt(f.Name),
		codec:     strings.ToLower(f.Codec),
		length:    f.Runtime,
		bitrate:   f.Bitrate,
		complete:  f.Completed > 0,
		online:    s.Online,
		timeOffer: s.TimeOffer.Unix(),
		srcID:     s.ClientID,
		srcPort:   s.ClientPort,
	}
}

// key derives a document id or grouping key using keyed BLAKE3 with length-prefixed
// parts, kept positive and non-zero for Manticore's signed bigint ids.
func (m *ManticoreEngine) key(parts ...[]byte) uint64 {
	m.keyMu.RLock()
	secret := m.keySecret
	m.keyMu.RUnlock()
	h := blake3.New(8, secret[:])
	var lenBuf [4]byte
	for _, p := range parts {
		binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(p)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write(p)
	}
	var out [8]byte
	h.Sum(out[:0])
	key := binary.LittleEndian.Uint64(out[:]) & math.MaxInt64
	if key == 0 {
		return 1
	}
	return key
}

// searchTree runs a tree on Manticore. A tree one statement cannot state because
// an OR joins a keyword and an attribute (`ed2k::<hash> OR word`) is flattened
// across top-level ORs, validated up front, and run concurrently (bounded by
// manticoreORConcurrency so an 8-connection pool is not starved).
func (m *ManticoreEngine) searchTree(expr *SearchExpr) (files []File, supported bool, err error) {
	var branches []manticoreQuery
	if !m.collectSearchBranches(expr, &branches) {
		return nil, false, nil
	}
	if len(branches) == 0 {
		return nil, true, nil
	}
	if len(branches) == 1 {
		files, err = m.search(branches[0], MaxSearchResults)
		return files, true, err
	}
	results := make([][]File, len(branches))
	errs := make([]error, len(branches))
	sem := make(chan struct{}, min(len(branches), manticoreORConcurrency))
	var wg sync.WaitGroup
	for i, q := range branches {
		wg.Add(1)
		go func(idx int, mq manticoreQuery) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx], errs[idx] = m.search(mq, MaxSearchResults)
		}(i, q)
	}
	wg.Wait()
	for _, berr := range errs {
		if berr != nil {
			return nil, true, berr
		}
	}
	return mergeFileLists(results, MaxSearchResults), true, nil
}

func (m *ManticoreEngine) collectSearchBranches(expr *SearchExpr, out *[]manticoreQuery) bool {
	query, outcome := buildManticoreQueryOpts(expr, m.queryOpts)
	switch outcome {
	case manticoreEmpty:
		return true
	case manticoreRun:
		if len(*out) >= manticoreMaxORBranches {
			return false
		}
		*out = append(*out, query)
		return true
	}
	if expr == nil || expr.Kind != SearchOr {
		return false
	}
	return m.collectSearchBranches(expr.Left, out) && m.collectSearchBranches(expr.Right, out)
}

// mergeFiles is a followed by the files of b it does not hold, one per hash and
// size as a single statement groups them, at most limit.
func mergeFiles(a, b []File, limit int) []File {
	return mergeFileLists([][]File{a, b}, limit)
}

func mergeFileLists(lists [][]File, limit int) []File {
	total := 0
	for _, list := range lists {
		total += len(list)
	}
	seen := make(map[SourceLookupKey]struct{}, min(total, limit))
	out := make([]File, 0, min(total, limit))
	for _, list := range lists {
		for _, f := range list {
			if len(out) >= limit {
				return out
			}
			var key SourceLookupKey
			copy(key.Hash[:], f.Hash)
			key.Size = f.Size
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, f)
		}
	}
	return out
}
