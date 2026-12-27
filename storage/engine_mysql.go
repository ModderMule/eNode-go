package storage

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"enode/logging"
)

var (
	ErrMySQLConfigInvalid  = errors.New("mysql config is invalid")
	ErrMySQLNotInitialized = errors.New("mysql engine is not initialized")
)

type MySQLConfig struct {
	Host            string
	Port            int
	User            string
	Pass            string
	Database        string
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
	ConnMaxIdleTime time.Duration
	// TLS is the go-sql-driver/mysql tls parameter ("true", "false", "skip-verify", "preferred").
	TLS string
	// SkipFullTextIndex drops sources.name_ft on fresh schema creation when Manticore
	// serves all searches (fallbackToEngine: false), avoiding InnoDB FTS RAM and write overhead.
	SkipFullTextIndex bool
	// DeadlockDelay is the base pause between retries of a deadlocked statement,
	// doubled on each further attempt and randomized; see lockRetryDelay.
	// AddFile touches files and sources in an order two concurrent offers of the
	// same popular file can invert, which InnoDB resolves by killing one of them.
	DeadlockDelay time.Duration
	// DeadlockRetries bounds those retries. Zero means the default below.
	DeadlockRetries int
	// SchemaFile is the path to the DDL applied on first connect when the tables
	// are absent. Relative paths resolve against the process working directory,
	// so the server (run from the project root) finds the default below; tests
	// running from a subpackage should resolve it with tests.FixRelativeTestingPath.
	// Empty means the default below.
	SchemaFile string
	// KeepOnline skips Init's reset of the previous run's online flags; see
	// Config.KeepOnline.
	KeepOnline bool
	// DeferMigrations leaves the index changes Init finds pending until
	// RunDeferredMigrations; see Config.DeferMigrations.
	DeferMigrations bool
	// Dialect selects the full-text search strategy. DialectMariaDB (the default
	// when empty) uses a plain word-based FULLTEXT index, which MariaDB 10.0.5+ and
	// MySQL 8.0.4+ support. DialectMySQL uses the ngram parser (MySQL 8.0.4+ only),
	// which finds a word in more places. Both match whole words; see BuildSearchWhere
	// and specializeFulltextIndex.
	Dialect string
	// Guard bounds every statement and refuses work while the database is
	// unreachable; see GuardConfig.
	Guard GuardConfig
}

const (
	// DialectMariaDB is the portable, word-based full-text strategy (the default).
	// It is the only strategy MariaDB can index — MariaDB has no ngram parser.
	DialectMariaDB = "mariadb"
	// DialectMySQL uses MySQL's ngram full-text parser.
	DialectMySQL = "mysql"
)

type MySQLEngine struct {
	cfg       MySQLConfig
	db        *sql.DB
	guard     *dbGuard
	serversMu sync.RWMutex
	servers   []Server

	// offered counts, per clients.id of a connected session, the files it sources
	// now: what OfferedCount answers without a round-trip. Connect starts it,
	// addFilesChunk adds the files that were not online for the client before the
	// chunk, Disconnect drops it.
	offeredMu sync.Mutex
	offered   map[uint64]int
	// sessions keeps a Connect from running into the middle of a Disconnect of the
	// same user; see hashGate.
	sessions hashGate
	// ed3kState is the paging secret of the ed3k index store (ed3k_mysql.go).
	ed3kState mysqlEd3k
	// noReturning is set if the server rejects MariaDB's INSERT ... RETURNING syntax.
	noReturning atomic.Bool
	// deferredMu guards deferredIndexes: the ALTERs Init found pending and left for
	// RunDeferredMigrations (MySQLConfig.DeferMigrations).
	deferredMu      sync.Mutex
	deferredIndexes []string
}

func NewMySQLEngine(cfg MySQLConfig) (*MySQLEngine, error) {
	if cfg.Host == "" || cfg.User == "" || cfg.Database == "" || cfg.Port <= 0 {
		return nil, ErrMySQLConfigInvalid
	}
	if cfg.MaxOpenConns <= 0 {
		cfg.MaxOpenConns = 10
	}
	if cfg.MaxIdleConns <= 0 {
		cfg.MaxIdleConns = cfg.MaxOpenConns
	}
	if cfg.ConnMaxLifetime <= 0 {
		cfg.ConnMaxLifetime = 30 * time.Minute
	}
	if cfg.ConnMaxIdleTime <= 0 {
		cfg.ConnMaxIdleTime = 2 * time.Minute
	}
	if cfg.DeadlockDelay <= 0 {
		cfg.DeadlockDelay = defaultDeadlockDelay
	}
	if cfg.DeadlockRetries <= 0 {
		cfg.DeadlockRetries = defaultDeadlockRetries
	}
	if cfg.SchemaFile == "" {
		cfg.SchemaFile = defaultSchemaFile
	}
	// Default to the portable word-based dialect so a directly-constructed config
	// (tests, embedders bypassing config.Load) never lands on an empty strategy.
	if cfg.Dialect == "" {
		cfg.Dialect = DialectMariaDB
	}
	return &MySQLEngine{cfg: cfg, offered: map[uint64]int{},
		guard: newDBGuard("mysql", cfg.Guard, mysqlOutage)}, nil
}

// defaultSchemaFile is the DDL applied on first connect. Relative so a server
// started from the project root (as documented) finds misc/enode.sql; it can be
// overridden via config (storage.mysql.schemaFile) for other layouts.
const defaultSchemaFile = "misc/enode.sql"

// mysqlConnectTimeout bounds the first ping of Init.
const mysqlConnectTimeout = 10 * time.Second

// mysqlDialTimeout bounds opening one connection (the DSN's timeout). A statement
// is bounded by the guard's deadline; this keeps a pool refill against a host that
// drops SYNs from waiting out the kernel's connect timeout.
const mysqlDialTimeout = 5 * time.Second

const (
	defaultDeadlockDelay = 100 * time.Millisecond
	// Six, not three: measured under tests/dblatency's load test, concurrent offers
	// of popular files deadlock about once per offer, and three retries left some
	// 200-file chunks to fail over to file-by-file writes. See lockRetryDelay.
	defaultDeadlockRetries = 6
	// maxDeadlockDelay caps the doubling in lockRetryDelay.
	maxDeadlockDelay = 2 * time.Second

	// MySQL error numbers. These are NOT interchangeable:
	//
	//	1213 ER_LOCK_DEADLOCK — InnoDB has already rolled the whole transaction
	//	     back. Safe to retry from the start.
	//	1205 ER_LOCK_WAIT_TIMEOUT — with the default innodb_rollback_on_timeout=OFF
	//	     only the *statement* is rolled back and the transaction stays open and
	//	     partially applied. Retrying it blindly inside a multi-statement
	//	     transaction double-applies the earlier statements.
	//
	// Every statement here runs in autocommit and uses absolute SET values rather
	// than read-modify-write, so re-running one is idempotent and both codes can
	// be retried safely — but only because of that, and the distinction is kept
	// explicit so it survives any future move into a transaction.
	mysqlErrDeadlock        = 1213
	mysqlErrLockWaitTimeout = 1205
)

// dsn builds the driver connection string.
//
// interpolateParams makes the driver substitute placeholders client-side and send
// one COM_QUERY. Without it every parameterised statement is COM_STMT_PREPARE,
// wait for the reply, COM_STMT_EXECUTE, wait again, then COM_STMT_CLOSE — the
// statement is thrown away, so nothing amortises the extra round-trip. Invisible
// on loopback; it doubled every hot-path latency against a remote database
// (docs/remote-database.local.md).
//
// It is safe with this charset: the driver refuses interpolation under the
// multibyte collations where escaping is unsound (big5, sjis, gbk, cp932) at
// ParseDSN, and utf8mb4_unicode_ci is not one of them. A query that would exceed
// max_allowed_packet once interpolated falls back to a prepared statement inside
// the driver.
func (m *MySQLEngine) dsn() string {
	return m.dsnConfig(false).FormatDSN()
}

func (m *MySQLEngine) dsnConfig(multiStatements bool) *mysqldriver.Config {
	cfg := mysqldriver.NewConfig()
	cfg.User = m.cfg.User
	cfg.Passwd = m.cfg.Pass
	cfg.Net = "tcp"
	cfg.Addr = fmt.Sprintf("%s:%d", m.cfg.Host, m.cfg.Port)
	cfg.DBName = m.cfg.Database
	cfg.ParseTime = true
	cfg.Collation = "utf8mb4_unicode_ci"
	cfg.InterpolateParams = true
	cfg.Timeout = mysqlDialTimeout
	cfg.MultiStatements = multiStatements
	if m.cfg.TLS != "" {
		cfg.TLSConfig = m.cfg.TLS
	}
	cfg.Params = map[string]string{
		"time_zone": "'+00:00'",
	}
	return cfg
}

func (m *MySQLEngine) ensureDB() error {
	if m.db == nil {
		return ErrMySQLNotInitialized
	}
	return nil
}

func (m *MySQLEngine) Init() error {
	db, err := sql.Open("mysql", m.dsn())
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(m.cfg.MaxOpenConns)
	db.SetMaxIdleConns(m.cfg.MaxIdleConns)
	db.SetConnMaxLifetime(m.cfg.ConnMaxLifetime)
	db.SetConnMaxIdleTime(m.cfg.ConnMaxIdleTime)
	// The connect gets a short deadline of its own: an unreachable database should
	// fail the start quickly. What follows is bounded by startupResetTimeout
	// instead, because it scales with the tables, not with the network.
	pingCtx, pingCancel := context.WithTimeout(context.Background(), mysqlConnectTimeout)
	err = db.PingContext(pingCtx)
	pingCancel()
	if err != nil {
		_ = db.Close()
		return fmt.Errorf("mysql connect to %s:%d failed: %w", m.cfg.Host, m.cfg.Port, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), startupResetTimeout)
	defer cancel()
	// Create the schema on first connect (the clients table absent); an existing
	// schema only gets the index changes later builds made (planIndexMigration), so a
	// partially-created schema is otherwise left untouched.
	if err := m.ensureSchema(ctx, db); err != nil {
		_ = db.Close()
		return err
	}
	// Only the rows a previous run left online, found through the online indexes.
	// Without the WHERE this reads every client and source ever stored, and after
	// an unclean stop the rows to rewrite are every session that was open. The time
	// is set as Disconnect sets it: those sources were online until now.
	if m.cfg.KeepOnline {
		m.db = db
		return nil
	}
	start := time.Now()
	if _, err := db.ExecContext(ctx, `UPDATE clients SET online = 0 WHERE online = 1`); err != nil {
		_ = db.Close()
		return fmt.Errorf("mysql reset clients online flag failed: %w", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE sources SET online = 0, time_offer = NOW() WHERE online = 1`); err != nil {
		_ = db.Close()
		return fmt.Errorf("mysql reset sources online flag failed: %w", err)
	}
	if d := time.Since(start); d > time.Second {
		logging.Infof("mysql: reset online flags of the previous run in %s", d.Round(time.Millisecond))
	}
	m.db = db
	return nil
}

// RunDeferredMigrations applies the index changes Init left pending
// (MySQLConfig.DeferMigrations). It plans them again first: the predecessor
// shared the database, and the schema is whatever it is now.
func (m *MySQLEngine) RunDeferredMigrations(ctx context.Context) {
	m.deferredMu.Lock()
	pending := len(m.deferredIndexes) > 0
	m.deferredIndexes = nil
	m.deferredMu.Unlock()
	if !pending || m.db == nil {
		return
	}
	mctx, cancel := context.WithTimeout(ctx, mysqlIndexMigrationTimeout)
	defer cancel()
	stmts, err := planIndexMigration(mctx, m.db)
	if err == nil {
		err = applyIndexMigration(mctx, m.db, stmts)
	}
	if err != nil {
		logging.Errorf("mysql: deferred schema migration failed: %v; the next start retries it", err)
	}
}

func (m *MySQLEngine) Close() error {
	if m.db == nil {
		return nil
	}
	return m.db.Close()
}

func (m *MySQLEngine) ClientsCount() int {
	c, err := m.ClientsCountChecked()
	if err != nil {
		logging.Errorf("mysql clients count failed: %v", err)
		return 0
	}
	return c
}

func (m *MySQLEngine) ClientsCountChecked() (int, error) {
	if err := m.ensureDB(); err != nil {
		return 0, err
	}
	var c int
	if err := m.queryRow(`SELECT COUNT(*) FROM clients WHERE online = 1`).Scan(&c); err != nil {
		return 0, err
	}
	return c, nil
}

func (m *MySQLEngine) IsConnected(info ClientInfo) bool {
	if err := m.ensureDB(); err != nil {
		return false
	}
	var id uint64
	err := m.queryRow(`SELECT id FROM clients WHERE hash = ? AND online = 1 LIMIT 1`, info.Hash).Scan(&id)
	return err == nil
}

func (m *MySQLEngine) Connect(info ClientInfo) (uint64, error) {
	if err := m.ensureDB(); err != nil {
		return 0, err
	}
	defer m.sessions.lock(info.Hash)()
	res, err := m.exec(
		`INSERT INTO clients(hash, id_ed2k, ipv4, port, crypt_options, ipv6, ipv6_reachable, online) VALUES(?,?,?,?,?,?,?,1)
		 ON DUPLICATE KEY UPDATE id=LAST_INSERT_ID(id), id_ed2k=VALUES(id_ed2k), ipv4=VALUES(ipv4), port=VALUES(port), crypt_options=VALUES(crypt_options), ipv6=VALUES(ipv6), ipv6_reachable=VALUES(ipv6_reachable), online=1`,
		info.Hash, info.ID, info.IPv4, info.Port, info.CryptOptions, nullableIPv6(info.IPv6), boolToTinyInt(info.IPv6Reachable),
	)
	if err != nil {
		return 0, err
	}
	var id uint64
	if lastID, lidErr := res.LastInsertId(); lidErr == nil && lastID > 0 {
		id = uint64(lastID)
	} else if err := m.queryRow(`SELECT id FROM clients WHERE hash = ? LIMIT 1`, info.Hash).Scan(&id); err != nil {
		return 0, err
	}
	// A client row is reused across sessions and keeps its sources, offline. None
	// is online at this point, so the new session starts from no files.
	m.offeredMu.Lock()
	if m.offered == nil {
		m.offered = map[uint64]int{}
	}
	if _, exists := m.offered[id]; !exists {
		m.offered[id] = 0
	}
	m.offeredMu.Unlock()
	return id, nil
}

func (m *MySQLEngine) Disconnect(info ClientInfo) {
	if err := m.ensureDB(); err != nil {
		return
	}
	defer m.sessions.lock(info.Hash)()
	if info.StoreID == 0 {
		// By hash: a row with no session behind it, so its StoreID is unknown.
		if len(info.Hash) == 0 {
			return
		}
		err := m.queryRow(`SELECT id, id_ed2k, port FROM clients WHERE hash = ? LIMIT 1`, info.Hash).
			Scan(&info.StoreID, &info.ID, &info.Port)
		if err != nil {
			if !errors.Is(err, sql.ErrNoRows) {
				logging.Errorf("mysql disconnect lookup hash=%x failed: %v", info.Hash, err)
			}
			return
		}
	}
	m.offeredMu.Lock()
	offered, offeredKnown := m.offered[info.StoreID]
	delete(m.offered, info.StoreID)
	m.offeredMu.Unlock()
	// All through execRetry: marking a client's sources offline locks the same
	// sources rows a concurrent counter refresh reads, and under load InnoDB picks
	// this statement as the deadlock victim. Without a retry the sources stayed
	// online — advertised by GetSources for a client that had already gone.
	if err := m.execRetry("disconnect client", func() error {
		_, err := m.exec(`UPDATE clients SET online = 0 WHERE id = ?`, info.StoreID)
		return err
	}); err != nil {
		logging.Errorf("mysql disconnect client storeID=%d failed: %v", info.StoreID, err)
	}
	if offeredKnown && offered == 0 {
		return
	}
	// disconnectChunk rows per statement. One statement for a client sourcing a
	// hundred thousand files held that many row locks until it committed, and every
	// offer of one of those files waited behind it. The client row is offline
	// already, so no lookup returns a source that is still waiting its turn.
	large := false
	updatedSources := int64(0)
	for {
		var affected int64
		err := m.execRetry("disconnect sources", func() error {
			// time_offer too, so the sweep counts a source's age from when it left.
			// Left at the last offer, every source of a session that had been open
			// longer than staleAfterHours went with the next sweep.
			res, err := m.exec(`UPDATE sources SET online = 0, time_offer = NOW() WHERE id_client = ? AND online = 1 LIMIT ?`,
				info.StoreID, disconnectChunk)
			if err != nil {
				return err
			}
			affected, err = res.RowsAffected()
			return err
		})
		if err != nil {
			logging.Errorf("mysql disconnect sources storeID=%d failed: %v", info.StoreID, err)
			break
		}
		updatedSources += affected
		if affected < disconnectChunk {
			break
		}
		large = true
	}
	// A search result names files.source_id/source_port as one source. Left on a
	// client that is gone, it points at whoever holds that LowID next; clear it on
	// the files this client offered. Skip when we know this session never offered
	// any files and had no online sources.
	if info.ID == 0 || (offeredKnown && offered == 0 && updatedSources == 0) {
		return
	}
	if large {
		m.clearResultSourceInChunks(info)
		return
	}
	if err := m.execRetry("disconnect result source", func() error {
		_, err := m.exec(`UPDATE files f JOIN sources s ON s.id_file = f.id
			SET f.source_id = 0, f.source_port = 0
			WHERE s.id_client = ? AND f.source_id = ? AND f.source_port = ?`, info.StoreID, info.ID, info.Port)
		return err
	}); err != nil {
		logging.Errorf("mysql disconnect result source storeID=%d failed: %v", info.StoreID, err)
	}
}

// UpdateClient rewrites the client row's id_ed2k and port; sources join on it. A
// file naming oldID:oldPort as its result source gets the new address, in chunks
// for a large sharer as Disconnect clears it.
func (m *MySQLEngine) UpdateClient(oldID uint32, oldPort uint16, info ClientInfo) error {
	if err := m.ensureDB(); err != nil {
		return err
	}
	defer m.sessions.lock(info.Hash)()
	if info.StoreID == 0 {
		if len(info.Hash) == 0 {
			return nil
		}
		if err := m.queryRow(`SELECT id FROM clients WHERE hash = ? LIMIT 1`, info.Hash).Scan(&info.StoreID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
	}
	if err := m.execRetry("update client", func() error {
		_, err := m.exec(`UPDATE clients SET id_ed2k = ?, port = ? WHERE id = ?`, info.ID, info.Port, info.StoreID)
		return err
	}); err != nil {
		return err
	}
	if oldID == 0 {
		return nil
	}
	old := ClientInfo{StoreID: info.StoreID, ID: oldID, Port: oldPort}
	m.offeredMu.Lock()
	offered, offeredKnown := m.offered[info.StoreID]
	m.offeredMu.Unlock()
	if offeredKnown && offered == 0 {
		return nil
	}
	if offered >= disconnectChunk {
		m.setResultSourceInChunks(old, info.ID, info.Port)
		return nil
	}
	return m.execRetry("update result source", func() error {
		_, err := m.exec(`UPDATE files f JOIN sources s ON s.id_file = f.id
			SET f.source_id = ?, f.source_port = ?
			WHERE s.id_client = ? AND f.source_id = ? AND f.source_port = ?`,
			info.ID, info.Port, info.StoreID, oldID, oldPort)
		return err
	})
}

// UpdateClientIPv6 rewrites the client row's ipv6 and ipv6_reachable; sources join
// on it.
func (m *MySQLEngine) UpdateClientIPv6(info ClientInfo) error {
	if err := m.ensureDB(); err != nil {
		return err
	}
	if info.StoreID == 0 && len(info.Hash) == 0 {
		return nil
	}
	defer m.sessions.lock(info.Hash)()
	return m.execRetry("update client ipv6", func() error {
		var err error
		if info.StoreID != 0 {
			_, err = m.exec(`UPDATE clients SET ipv6 = ?, ipv6_reachable = ? WHERE id = ?`,
				nullableIPv6(info.IPv6), boolToTinyInt(info.IPv6Reachable), info.StoreID)
		} else {
			_, err = m.exec(`UPDATE clients SET ipv6 = ?, ipv6_reachable = ? WHERE hash = ?`,
				nullableIPv6(info.IPv6), boolToTinyInt(info.IPv6Reachable), info.Hash)
		}
		return err
	})
}

// ReleaseOrphans reads the online rows through the online index, then disconnects
// each one held does not claim, as its own session's close would.
func (m *MySQLEngine) ReleaseOrphans(held func(hash []byte) bool) ([][]byte, error) {
	if err := m.ensureDB(); err != nil {
		return nil, err
	}
	rows, err := m.query(`SELECT id, hash, id_ed2k, port FROM clients WHERE online = 1`)
	if err != nil {
		return nil, err
	}
	var online []ClientInfo
	for rows.Next() {
		var c ClientInfo
		if err := rows.Scan(&c.StoreID, &c.Hash, &c.ID, &c.Port); err != nil {
			_ = rows.Close()
			return nil, err
		}
		online = append(online, c)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var released [][]byte
	for _, c := range online {
		if held(c.Hash) {
			continue
		}
		m.Disconnect(c)
		released = append(released, c.Hash)
	}
	return released, nil
}

// OfferedCount answers from the count Connect, addFilesChunk and Disconnect keep.
func (m *MySQLEngine) OfferedCount(info ClientInfo) int {
	m.offeredMu.Lock()
	defer m.offeredMu.Unlock()
	return m.offered[info.StoreID]
}

// HasOffered is one indexed query per offerBatchSize files. A query that fails
// reports its files as not offered, so they are held to the soft limit like new
// ones rather than let past it.
func (m *MySQLEngine) HasOffered(info ClientInfo, files []File) []bool {
	out := make([]bool, len(files))
	if err := m.ensureDB(); err != nil {
		return out
	}
	for start := 0; start < len(files); start += offerBatchSize {
		chunk := files[start:min(start+offerBatchSize, len(files))]
		args := make([]any, 0, len(chunk)+1)
		args = append(args, info.StoreID)
		for _, f := range chunk {
			args = append(args, f.Hash)
		}
		online := make(map[offerKey]struct{}, len(chunk))
		err := m.execRetry("offered lookup", func() error {
			rows, err := m.query(
				`SELECT f.hash, f.size
				 FROM sources s
				 INNER JOIN files f ON f.id = s.id_file
				 WHERE s.id_client = ? AND s.online = 1 AND f.hash IN (`+sqlPlaceholders(len(chunk))+`)`,
				args...)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var (
					hash []byte
					size uint64
				)
				if err := rows.Scan(&hash, &size); err != nil {
					return err
				}
				online[offerKey{hash: string(hash), size: size}] = struct{}{}
			}
			return rows.Err()
		})
		if err != nil {
			logging.Errorf("mysql offered lookup storeID=%d of %d file(s) failed: %v", info.StoreID, len(chunk), err)
			continue
		}
		for i, f := range chunk {
			_, out[start+i] = online[offerKey{hash: string(f.Hash), size: f.Size}]
		}
	}
	return out
}

func (m *MySQLEngine) FilesCount() int {
	if err := m.ensureDB(); err != nil {
		return 0
	}
	var c int
	if err := m.queryRow(`SELECT COUNT(*) FROM files`).Scan(&c); err != nil {
		logging.Errorf("mysql files count failed: %v", err)
	}
	return c
}

// FilesCountEstimate reads InnoDB's row estimate instead of counting. COUNT(*)
// on InnoDB scans a whole index — seconds on a table of millions, and it was
// issued every cache refresh and once per browse page of a mirroring peer. The
// estimate is a metadata lookup; it moves in steps as InnoDB recalculates its
// statistics and can differ from the exact count by tens of percent.
func (m *MySQLEngine) FilesCountEstimate() int {
	n, err := m.FilesCountEstimateChecked()
	if err != nil {
		logging.Errorf("mysql files count estimate failed: %v", err)
		return 0
	}
	return n
}

// FilesCountEstimateChecked fails when the database does. Only a missing estimate
// (the statistics row holds NULL) falls back to the exact count; a query error is
// returned rather than retried as a full scan against a database already failing.
func (m *MySQLEngine) FilesCountEstimateChecked() (int, error) {
	if err := m.ensureDB(); err != nil {
		return 0, err
	}
	var rows sql.NullInt64
	err := m.queryRow(
		`SELECT TABLE_ROWS FROM information_schema.TABLES
		 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'files'`).Scan(&rows)
	if err != nil {
		return 0, err
	}
	if !rows.Valid {
		var c int
		if err := m.queryRow(`SELECT COUNT(*) FROM files`).Scan(&c); err != nil {
			return 0, err
		}
		return c, nil
	}
	return int(rows.Int64), nil
}

func (m *MySQLEngine) AddFile(file File, clientInfo ClientInfo) {
	m.AddFiles([]File{file}, clientInfo)
}

// AddFiles writes one client's offer as four statements per offerBatchSize chunk,
// however many files the chunk holds. It used to be four statements per file,
// issued once per record of every OP_OFFERFILES — 1,600 round-trips for one
// 200-file packet before interpolateParams, which is 48 s against a database 30 ms
// away.
//
// A chunk that fails is retried file by file. Batching must not change failure
// isolation: when every file was its own statements, one record the server
// rejected could not take the other 199 down with it. NormalizeFile is what is
// meant to keep a rejection from happening at all; this is what bounds it if one
// still does. Every statement is idempotent, so re-running rows the failed chunk
// already wrote is harmless.
func (m *MySQLEngine) AddFiles(files []File, clientInfo ClientInfo) {
	if err := m.ensureDB(); err != nil {
		return
	}
	m.addPreparedFiles(prepareOfferBatch(files), clientInfo)
}

func (m *MySQLEngine) addPreparedFiles(batch []File, clientInfo ClientInfo) {
	if err := m.ensureDB(); err != nil {
		return
	}
	for start := 0; start < len(batch); start += offerBatchSize {
		chunk := batch[start:min(start+offerBatchSize, len(batch))]
		err := m.addFilesChunk(chunk, clientInfo)
		if err == nil {
			continue
		}
		if len(chunk) > 1 && isDataFallbackError(err, mysqlOutage) {
			logging.Warnf("mysql add files batch of %d clientID=%d failed, retrying one by one: %v",
				len(chunk), clientInfo.StoreID, err)
			for _, file := range chunk {
				if err := m.addFilesChunk([]File{file}, clientInfo); err != nil {
					logMySQLAddFileError(file, clientInfo, err)
					if !isDataFallbackError(err, mysqlOutage) {
						return
					}
				}
			}
			continue
		}
		logMySQLAddFileError(chunk[0], clientInfo, err)
		if !isDataFallbackError(err, mysqlOutage) {
			return
		}
	}
}

func (m *MySQLEngine) GetSources(fileHash []byte, fileSize uint64) []Source {
	if err := m.ensureDB(); err != nil {
		return nil
	}
	rows, err := m.query(
		sqlSourceLookup("f.hash = ? AND f.size = ?"),
		fileHash, fileSize,
	)
	if err != nil {
		logging.Errorf("mysql get sources hash=%x size=%d failed: %v", fileHash, fileSize, err)
		return nil
	}
	defer rows.Close()
	return scanSources(rows)
}

func (m *MySQLEngine) GetSourcesByHash(fileHash []byte) []Source {
	if err := m.ensureDB(); err != nil {
		return nil
	}
	rows, err := m.query(
		sqlSourceLookup("f.hash = ?"),
		fileHash,
	)
	if err != nil {
		logging.Errorf("mysql get sources by hash=%x failed: %v", fileHash, err)
		return nil
	}
	defer rows.Close()
	return scanSources(rows)
}

func (m *MySQLEngine) GetSourcesBatch(keys []SourceLookupKey) map[SourceLookupKey][]Source {
	if len(keys) == 0 {
		return nil
	}
	if len(keys) == 1 {
		if srcs := m.GetSources(keys[0].Hash[:], keys[0].Size); len(srcs) > 0 {
			return map[SourceLookupKey][]Source{keys[0]: srcs}
		}
		return nil
	}
	if err := m.ensureDB(); err != nil {
		return nil
	}
	want := make(map[SourceLookupKey]struct{}, len(keys))
	hashSeen := make(map[[16]byte]struct{}, len(keys))
	hashArgs := make([]any, 0, len(keys))
	for _, k := range keys {
		want[k] = struct{}{}
		if _, dup := hashSeen[k.Hash]; !dup {
			hashSeen[k.Hash] = struct{}{}
			h := make([]byte, 16)
			copy(h, k.Hash[:])
			hashArgs = append(hashArgs, h)
		}
	}
	rows, err := m.query(
		`SELECT hash, size, id_ed2k, port, user_hash, crypt_options, ipv6, ipv6_reachable
		 FROM (
		  SELECT newest.*, ROW_NUMBER() OVER (PARTITION BY hash, size ORDER BY `+sqlSourceDirect+` DESC, rn) AS pick
		  FROM (
		   SELECT f.hash, f.size, c.id_ed2k, c.port, c.hash AS user_hash, c.crypt_options, c.ipv6, c.ipv6_reachable,
		          ROW_NUMBER() OVER (PARTITION BY f.id ORDER BY s.time_offer DESC) AS rn
		   FROM files f
		   INNER JOIN sources s ON s.id_file = f.id AND s.online = 1
		   INNER JOIN clients c ON c.id = s.id_client AND c.online = 1
		   WHERE f.hash IN (`+sqlPlaceholders(len(hashArgs))+`)
		  ) newest
		  WHERE rn <= `+strconv.Itoa(sourceCandidates)+`
		 ) ranked
		 WHERE pick <= `+strconv.Itoa(MaxWireSources)+`
		 ORDER BY pick`,
		hashArgs...,
	)
	if err != nil {
		logging.Errorf("mysql get sources batch n=%d failed: %v", len(keys), err)
		return nil
	}
	defer rows.Close()
	out := make(map[SourceLookupKey][]Source, len(keys))
	for rows.Next() {
		var (
			hash      []byte
			size      uint64
			s         Source
			reachable int
		)
		if err := rows.Scan(&hash, &size, &s.ID, &s.Port, &s.UserHash, &s.CryptOptions, &s.IPv6, &reachable); err != nil {
			continue
		}
		if len(hash) != 16 {
			continue
		}
		var k SourceLookupKey
		copy(k.Hash[:], hash)
		k.Size = size
		if _, ok := want[k]; !ok {
			continue
		}
		s.IPv6Reachable = reachable != 0
		if len(out[k]) < MaxWireSources {
			out[k] = append(out[k], s)
		}
	}
	return out
}

func (m *MySQLEngine) GetSourcesByHashes(hashes [][]byte) map[[16]byte][]Source {
	if len(hashes) == 0 {
		return nil
	}
	if len(hashes) == 1 {
		if len(hashes[0]) != 16 {
			return nil
		}
		var hk [16]byte
		copy(hk[:], hashes[0])
		if srcs := m.GetSourcesByHash(hashes[0]); len(srcs) > 0 {
			return map[[16]byte][]Source{hk: srcs}
		}
		return nil
	}
	if err := m.ensureDB(); err != nil {
		return nil
	}
	seen := make(map[[16]byte]struct{}, len(hashes))
	hashArgs := make([]any, 0, len(hashes))
	for _, h := range hashes {
		if len(h) != 16 {
			continue
		}
		var hk [16]byte
		copy(hk[:], h)
		if _, dup := seen[hk]; !dup {
			seen[hk] = struct{}{}
			hashArgs = append(hashArgs, h)
		}
	}
	if len(hashArgs) == 0 {
		return nil
	}
	rows, err := m.query(
		`SELECT hash, id_ed2k, port, user_hash, crypt_options, ipv6, ipv6_reachable
		 FROM (
		  SELECT newest.*, ROW_NUMBER() OVER (PARTITION BY hash ORDER BY `+sqlSourceDirect+` DESC, rn) AS pick
		  FROM (
		   SELECT f.hash, c.id_ed2k, c.port, c.hash AS user_hash, c.crypt_options, c.ipv6, c.ipv6_reachable,
		          ROW_NUMBER() OVER (PARTITION BY f.hash ORDER BY s.time_offer DESC) AS rn
		   FROM files f
		   INNER JOIN sources s ON s.id_file = f.id AND s.online = 1
		   INNER JOIN clients c ON c.id = s.id_client AND c.online = 1
		   WHERE f.hash IN (`+sqlPlaceholders(len(hashArgs))+`)
		  ) newest
		  WHERE rn <= `+strconv.Itoa(sourceCandidates)+`
		 ) ranked
		 WHERE pick <= `+strconv.Itoa(MaxWireSources)+`
		 ORDER BY pick`,
		hashArgs...,
	)
	if err != nil {
		logging.Errorf("mysql get sources by hashes n=%d failed: %v", len(hashArgs), err)
		return nil
	}
	defer rows.Close()
	out := make(map[[16]byte][]Source, len(hashArgs))
	for rows.Next() {
		var (
			hash      []byte
			s         Source
			reachable int
		)
		if err := rows.Scan(&hash, &s.ID, &s.Port, &s.UserHash, &s.CryptOptions, &s.IPv6, &reachable); err != nil {
			continue
		}
		if len(hash) != 16 {
			continue
		}
		var hk [16]byte
		copy(hk[:], hash)
		s.IPv6Reachable = reachable != 0
		if len(out[hk]) < MaxWireSources {
			out[hk] = append(out[hk], s)
		}
	}
	return out
}

// scanSources reads the shared source projection (id_ed2k, port, hash,
// crypt_options, ipv6, ipv6_reachable) into Source values. ipv6 is NULL for a
// client with no IPv6, which scans to a nil slice.
func scanSources(rows *guardedRows) []Source {
	var out []Source
	for rows.Next() {
		var s Source
		var reachable int
		if err := rows.Scan(&s.ID, &s.Port, &s.UserHash, &s.CryptOptions, &s.IPv6, &reachable); err == nil {
			s.IPv6Reachable = reachable != 0
			out = append(out, s)
		}
	}
	return out
}

// nullableIPv6 maps a 16-byte IPv6 to itself and anything else (nil, wrong
// length) to a NULL column value, so a client with no IPv6 stores NULL rather
// than a zero blob.
func nullableIPv6(b []byte) any {
	if len(b) != 16 {
		return nil
	}
	return b
}

func (m *MySQLEngine) SharedFiles(hashes [][]byte) []File {
	if len(hashes) == 0 {
		return nil
	}
	if err := m.ensureDB(); err != nil {
		return nil
	}
	args := make([]any, len(hashes))
	for i, hash := range hashes {
		args[i] = hash
	}
	// On hash alone, which the leading column of hash_size serves (see the lookup
	// in addFilesChunk). The join is what makes it "shared now": files.sources
	// counts the sources of clients that have gone too, until the cleanup sweep
	// takes them. Every f.*
	// column is in the GROUP BY so that neither dialect has to be told they depend
	// on f.id, and MIN picks one name where the dialects have no common "any".
	rows, err := m.query(
		`SELECT MIN(s.name), f.completed, f.sources, f.hash, f.size, f.source_id, f.source_port
		 FROM files f
		 INNER JOIN sources s ON s.id_file = f.id
		 INNER JOIN clients c ON c.id = s.id_client
		 WHERE f.hash IN (`+sqlPlaceholders(len(args))+`) AND s.online = 1 AND c.online = 1
		 GROUP BY f.id, f.completed, f.sources, f.hash, f.size, f.source_id, f.source_port`,
		args...,
	)
	if err != nil {
		logging.Errorf("mysql shared files lookup of %d hash(es) failed: %v", len(hashes), err)
		return nil
	}
	defer rows.Close()
	var out []File
	for rows.Next() {
		var f File
		if err := rows.Scan(&f.Name, &f.Completed, &f.Sources, &f.Hash, &f.Size, &f.SourceID, &f.SourcePort); err == nil {
			out = append(out, f)
		}
	}
	return out
}

// RelatedFiles answers a related search (see storage/related.go) in two queries:
// the online clients sharing a seed, then the files those clients share, weighted
// by how many of them do. Both dialects run the same SQL; the representative
// columns are spelled per dialect as in FindBySearch.
func (m *MySQLEngine) RelatedFiles(seeds []FileKey, minClients, maxClients int) []File {
	if len(seeds) == 0 {
		return nil
	}
	if err := m.ensureDB(); err != nil {
		return nil
	}
	maxClients = max(maxClients, minClients, 1)
	conds := make([]string, 0, len(seeds))
	args := make([]any, 0, 2*len(seeds)+1)
	seedHashes := make([]any, 0, len(seeds))
	for _, seed := range seeds {
		seedHashes = append(seedHashes, seed.Hash)
		if seed.Size == 0 {
			conds = append(conds, "f.hash = ?")
			args = append(args, seed.Hash)
			continue
		}
		conds = append(conds, "(f.hash = ? AND f.size = ?)")
		args = append(args, seed.Hash, seed.Size)
	}
	args = append(args, maxClients)
	// The seeds' clients, through the hash_size index and sources' UNIQUE(id_file, id_client).
	rows, err := m.query(
		`SELECT DISTINCT s.id_client
		 FROM files f
		 INNER JOIN sources s ON s.id_file = f.id
		 INNER JOIN clients c ON c.id = s.id_client
		 WHERE (`+strings.Join(conds, " OR ")+`) AND s.online = 1 AND c.online = 1
		 LIMIT ?`,
		args...,
	)
	if err != nil {
		logging.Errorf("mysql related search: clients of %d seed(s) failed: %v", len(seeds), err)
		return nil
	}
	var users []any
	for rows.Next() {
		var id uint64
		if err := rows.Scan(&id); err == nil {
			users = append(users, id)
		}
	}
	rows.Close()
	if len(users) < minClients {
		return nil
	}
	// One row per file. UNIQUE(id_file, id_client) makes COUNT(*) the number of
	// those clients sharing it.
	rep := groupRepFunc(m.cfg.Dialect)
	args = append(append(users[:len(users):len(users)], seedHashes...), MaxSearchResults)
	rows, err = m.query(
		`SELECT `+rep("s.name")+`, f.completed, f.sources, f.hash, f.size, f.source_id, f.source_port,
		        `+rep("s.type")+`, `+rep("s.title")+`, `+rep("s.artist")+`, `+rep("s.album")+`,
		        `+rep("s.length")+`, `+rep("s.bitrate")+`, `+rep("s.codec")+`, COUNT(*) AS rel
		 FROM sources s
		 INNER JOIN files f ON s.id_file = f.id
		 INNER JOIN clients c ON c.id = s.id_client
		 WHERE s.id_client IN (`+sqlPlaceholders(len(users))+`) AND s.online = 1 AND c.online = 1
		   AND f.hash NOT IN (`+sqlPlaceholders(len(seedHashes))+`) AND f.sources > 0
		 GROUP BY s.id_file
		 ORDER BY rel DESC, f.sources DESC
		 LIMIT ?`,
		args...,
	)
	if err != nil {
		logging.Errorf("mysql related search: files of %d client(s) failed: %v", len(users), err)
		return nil
	}
	defer rows.Close()
	var out []relatedFile
	for rows.Next() {
		var r relatedFile
		f := &r.file
		if err := rows.Scan(&f.Name, &f.Completed, &f.Sources, &f.Hash, &f.Size, &f.SourceID, &f.SourcePort,
			&f.Type, &f.Title, &f.Artist, &f.Album, &f.Runtime, &f.Bitrate, &f.Codec, &r.clients); err == nil {
			out = append(out, r)
		}
	}
	return rankRelated(out)
}

// BrowseFiles pages over files by primary key, which is a keyset: a page costs the
// rows it returns however far the walk has come. The cursor is the last id read.
// It survives anything short of the table being emptied, so it is never stale.
func (m *MySQLEngine) BrowseFiles(cursor []byte, limit int) ([]File, []byte, error) {
	after := uint64(0)
	if len(cursor) != 0 {
		if len(cursor) != 8 {
			return nil, nil, ErrBrowseCursor
		}
		after = binary.BigEndian.Uint64(cursor)
	}
	if err := m.ensureDB(); err != nil {
		return nil, nil, err
	}
	limit = browseLimit(limit)
	// The joins are what make a file "offered now", as in SharedFiles. MIN picks
	// one name where the dialects have no common "any"; MAX picks the type and the
	// media tags so that a source that sent none does not blank them.
	rows, err := m.query(
		`SELECT f.id, MIN(s.name), f.completed, f.sources, f.hash, f.size,
		        MAX(s.type), MAX(s.title), MAX(s.artist), MAX(s.album),
		        MAX(s.length), MAX(s.bitrate), MAX(s.codec)
		 FROM files f
		 INNER JOIN sources s ON s.id_file = f.id
		 INNER JOIN clients c ON c.id = s.id_client
		 WHERE f.id > ? AND s.online = 1 AND c.online = 1
		 GROUP BY f.id, f.completed, f.sources, f.hash, f.size
		 ORDER BY f.id
		 LIMIT `+strconv.Itoa(limit),
		after,
	)
	if err != nil {
		logging.Errorf("mysql browse files after id %d failed: %v", after, err)
		return nil, nil, err
	}
	defer rows.Close()
	out := make([]File, 0, min(limit, 256))
	last, read := after, 0
	for rows.Next() {
		var f File
		var id uint64
		var typ string
		if err := rows.Scan(&id, &f.Name, &f.Completed, &f.Sources, &f.Hash, &f.Size,
			&typ, &f.Title, &f.Artist, &f.Album, &f.Runtime, &f.Bitrate, &f.Codec); err != nil {
			logging.Errorf("mysql browse files scan failed: %v", err)
			return nil, nil, err
		}
		// Past the scan, so a row that fails to decode cannot be skipped silently
		// by a cursor that moved over it.
		last, read = id, read+1
		f.Type = typ
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if read < limit {
		return out, nil, nil
	}
	return out, binary.BigEndian.AppendUint64(nil, last), nil
}

// BrowseSources pages over sources by primary key, a keyset like BrowseFiles'.
// The cursor is the last sources.id read.
func (m *MySQLEngine) BrowseSources(cursor []byte, limit int) ([]IndexedSource, []byte, error) {
	after := uint64(0)
	if len(cursor) != 0 {
		if len(cursor) != 8 {
			return nil, nil, ErrBrowseCursor
		}
		after = binary.BigEndian.Uint64(cursor)
	}
	if err := m.ensureDB(); err != nil {
		return nil, nil, err
	}
	limit = browseLimit(limit)
	out, last, err := m.indexedSources(`s.id > ? ORDER BY s.id LIMIT `+strconv.Itoa(limit), after)
	if err != nil {
		logging.Errorf("mysql browse sources after id %d failed: %v", after, err)
		return nil, nil, err
	}
	if len(out) < limit {
		return out, nil, nil
	}
	return out, binary.BigEndian.AppendUint64(nil, last), nil
}

func (m *MySQLEngine) FindByNameContains(term string) []File {
	if err := m.ensureDB(); err != nil {
		return nil
	}
	// Reuse the dialect-aware builder so this path matches FindBySearch's
	// full-text semantics exactly instead of falling back to a leading-`%` scan.
	where, args := buildSearchWhere(&SearchExpr{Kind: SearchText, Text: term}, m.cfg.Dialect)
	if where == "" {
		return nil
	}
	rows, err := m.query(
		`SELECT s.name, f.completed, f.sources, f.hash, f.size, f.source_id, f.source_port,
		        s.type, s.title, s.artist, s.album, s.length, s.bitrate, s.codec
		 FROM sources s
		 INNER JOIN files f ON s.id_file = f.id
		 WHERE `+where+`
		 ORDER BY s.time_offer DESC
		 LIMIT 255`,
		args...,
	)
	if err != nil {
		logging.Errorf("mysql find by name %q failed: %v", term, err)
		return nil
	}
	defer rows.Close()
	var out []File
	for rows.Next() {
		var f File
		var typ string
		if err := rows.Scan(&f.Name, &f.Completed, &f.Sources, &f.Hash, &f.Size, &f.SourceID, &f.SourcePort,
			&typ, &f.Title, &f.Artist, &f.Album, &f.Runtime, &f.Bitrate, &f.Codec); err == nil {
			f.Type = typ
			out = append(out, f)
		}
	}
	return out
}

func (m *MySQLEngine) FindBySearch(expr *SearchExpr) []File {
	if err := m.ensureDB(); err != nil {
		return nil
	}
	// A search whose only name runs are too short for the full-text index would
	// be a leading-wildcard scan of the whole sources table; drop it instead.
	if SearchNeedsScan(expr, m.cfg.Dialect) {
		logging.Debugf("mysql search: no indexable keyword (dialect=%s), dropping query", m.cfg.Dialect)
		return nil
	}
	where, args := BuildSearchWhere(expr, m.cfg.Dialect)
	if where == "" {
		return nil
	}
	// One row per file, carrying metadata from an arbitrary representative
	// source — the semantics the MySQL 5.5 original relied on implicitly.
	//
	// Grouping is by s.id_file, and sources' only uniqueness covering it is
	// UNIQUE(id_file, id_client), so id_file alone does not determine a source
	// row — the s.* columns are non-aggregated. How that is spelled depends on the
	// server, and the two are mutually exclusive:
	//   - MySQL 8 defaults to ONLY_FULL_GROUP_BY and rejects a bare s.* with
	//     ER_1055, so each is wrapped in ANY_VALUE().
	//   - MariaDB has no ANY_VALUE() function at all, but its default sql_mode
	//     omits ONLY_FULL_GROUP_BY, so the bare column is both legal and the only
	//     option.
	// The f.* columns need no wrapping either way — they are functionally
	// dependent through s.id_file = f.id, where f.id is the primary key. The
	// dialect must match the actual server (the same requirement the ngram index
	// has); a mismatch here surfaces as an ER_1055 or unknown-function error
	// rather than silently.
	//
	// Deliberately not fixed by relaxing sql_mode in the DSN: that would also
	// decide STRICT_TRANS_TABLES, silently masking oversized/invalid client tags
	// instead of letting the normalization in NormalizeFile handle them.
	rep := groupRepFunc(m.cfg.Dialect)
	rows, err := m.query(
		`SELECT `+rep("s.name")+`, f.completed, f.sources, f.hash, f.size, f.source_id, f.source_port,
		        `+rep("s.type")+`, `+rep("s.title")+`, `+rep("s.artist")+`, `+rep("s.album")+`,
		        `+rep("s.length")+`, `+rep("s.bitrate")+`, `+rep("s.codec")+`
		 FROM sources s
		 INNER JOIN files f ON s.id_file = f.id
		 WHERE `+where+`
		 GROUP BY s.id_file
		 LIMIT `+strconv.Itoa(MaxSearchResults)+``,
		args...,
	)
	if err != nil {
		logging.Errorf("mysql search failed (where=%q): %v", where, err)
		return nil
	}
	defer rows.Close()
	var out []File
	for rows.Next() {
		var f File
		var typ string
		if err := rows.Scan(&f.Name, &f.Completed, &f.Sources, &f.Hash, &f.Size, &f.SourceID, &f.SourcePort,
			&typ, &f.Title, &f.Artist, &f.Album, &f.Runtime, &f.Bitrate, &f.Codec); err == nil {
			f.Type = typ
			out = append(out, f)
		}
	}
	return out
}

func (m *MySQLEngine) ServersCount() int {
	m.serversMu.RLock()
	defer m.serversMu.RUnlock()
	return len(m.servers)
}

func (m *MySQLEngine) AddServer(server Server) {
	m.serversMu.Lock()
	defer m.serversMu.Unlock()
	m.servers, _ = appendUniqueServer(m.servers, server)
}

func (m *MySQLEngine) RemoveServer(server Server) bool {
	m.serversMu.Lock()
	defer m.serversMu.Unlock()
	var removed bool
	m.servers, removed = removeServer(m.servers, server)
	return removed
}

func (m *MySQLEngine) ServersAll() []Server {
	m.serversMu.RLock()
	defer m.serversMu.RUnlock()
	return append([]Server(nil), m.servers...)
}

// CleanupStale removes offline clients and sources older than maxAge.
//
// Without it the index on clients.online only postpones the problem: nothing
// ever deleted a client row, so the table grew monotonically and every count or
// sweep scanned every client the server had ever seen.
// GuardStatus reports the guard in front of the database.
func (m *MySQLEngine) GuardStatus() GuardStatus {
	return m.guard.Status()
}

func (m *MySQLEngine) CleanupStale(maxAge time.Duration, opts CleanupOptions) (CleanupResult, error) {
	var result CleanupResult
	if err := m.ensureDB(); err != nil {
		return result, err
	}
	if maxAge <= 0 {
		return result, fmt.Errorf("cleanup: maxAge must be positive, got %s", maxAge)
	}
	batch := opts.BatchSize
	if batch <= 0 {
		batch = DefaultCleanupBatchSize
	}
	now := time.Now()
	cutoff := now.Add(-maxAge)
	retain := opts.retains(maxAge)
	// 0, the id of no client, until a row has to be kept.
	keeper, err := m.keptClientID(false)
	if err != nil {
		return result, err
	}

	// Collect the affected files before deleting, so the counters can be
	// recomputed afterwards. Skipping this leaves files.sources permanently
	// overstating reality, and that column feeds both the search filters and the
	// source count advertised in OP_SEARCHRESULT.
	affected, err := m.staleAffectedFileIDs(cutoff, keeper)
	if err != nil {
		return result, err
	}

	// Before the deletes: afterwards the last name of a file is gone.
	if retain {
		for start := 0; start < len(affected); start += batch {
			chunk := affected[start:min(start+batch, len(affected))]
			if keeper, err = m.retainLastSources(chunk, cutoff, keeper, opts.retained); err != nil {
				return result, err
			}
		}
	}

	// Clients first, deleting each stale batch's sources in bounded chunks before
	// deleting the client rows so a large sharer does not hold massive FK cascade
	// locks across sources.
	//
	// online = 1 rows are never touched regardless of age. A long-lived session
	// is not stale, and on MySQL time_login is ON UPDATE CURRENT_TIMESTAMP rather
	// than a liveness signal.
	deletedClients, deletedClientSources, err := m.deleteStaleClientsInChunks(cutoff, batch, keeper)
	if err != nil {
		return result, err
	}
	result.Clients = deletedClients
	result.Sources = deletedClientSources

	// A second pass for sources whose client is still connected.
	kept := strconv.FormatUint(keeper, 10)
	deleted, err := m.deleteInBatches(
		`DELETE FROM sources WHERE online = 0 AND time_offer < ? AND id_client <> `+kept+` LIMIT ?`, cutoff, batch)
	if err != nil {
		return result, err
	}
	result.Sources += deleted
	if expired, ok := opts.keptCutoff(now); ok && keeper != 0 {
		if _, err := m.deleteInBatches(
			`DELETE FROM sources WHERE online = 0 AND time_offer < ? AND id_client = `+kept+` LIMIT ?`, expired, batch); err != nil {
			return result, err
		}
	}

	// One statement per batch rather than per file: a day's sweep on a busy server
	// touches six figures of files, which was that many UPDATEs, each a round-trip
	// holding a pool connection. Bounded by the same batch size as the DELETEs, so
	// no single statement locks more files rows than a DELETE is allowed to.
	for start := 0; start < len(affected); start += batch {
		chunk := affected[start:min(start+batch, len(affected))]
		if err := m.refreshFileCounters(chunk, nil); err != nil {
			logging.Errorf("mysql cleanup refresh counters files=%d failed: %v", len(chunk), err)
		}
	}

	// The files without any source row left, kept or not: no search can find one of
	// those. time_offer < cutoff, not just sources = 0: a file an offer is writing right
	// now also has sources = 0, between the offer's files upsert and its counter
	// refresh. Deleting it then either failed the offer's sources INSERT on the
	// foreign key or, a moment later, cascaded away the source it had just
	// stored. The offer stamps time_offer before it inserts any source, so a
	// file past the cutoff has no offer in flight.
	result.Files, err = m.deleteSourcelessFiles(cutoff, batch)
	return result, err
}

// keptClientID returns the id of the clients row that owns the kept source rows
// (keptClientHash): with create, making it if it is missing, else 0 when it is.
func (m *MySQLEngine) keptClientID(create bool) (uint64, error) {
	if create {
		res, err := m.exec(`INSERT INTO clients(hash, online) VALUES(?, 0)
			 ON DUPLICATE KEY UPDATE id = LAST_INSERT_ID(id)`, keptClientHash)
		if err != nil {
			return 0, err
		}
		id, err := res.LastInsertId()
		return uint64(id), err
	}
	var id uint64
	err := m.queryRow(`SELECT id FROM clients WHERE hash = ?`, keptClientHash).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

// retainLastSources finds the files among ids that this sweep would leave without a
// source row and hands the last one to the client keeper, dated when the file's last
// source left. A file that has a kept row from an earlier time gets that one re-dated.
// The name does not change, so the full-text index is not touched.
//
// It returns the keeper's id, having created that client if keeper was 0 and a row had
// to be kept.
func (m *MySQLEngine) retainLastSources(ids []uint64, cutoff time.Time, keeper uint64, retained func([]IndexedSource)) (uint64, error) {
	args := []any{keeper, cutoff, cutoff, keeper, keeper, keeper}
	for _, id := range ids {
		args = append(args, id)
	}
	// alive counts the rows neither pass of the sweep will delete.
	rows, err := m.query(
		`SELECT SUM(s.id_client <> ? AND (s.online = 1 OR s.time_offer >= ?) AND (c.online = 1 OR c.time_login >= ?)) AS alive,
		        MAX(IF(s.id_client = ?, s.id, 0)) AS kept,
		        MAX(IF(s.id_client <> ?, s.id, 0)) AS newest,
		        MAX(IF(s.id_client <> ?, UNIX_TIMESTAMP(s.time_offer), 0)) AS gone
		 FROM sources s
		 INNER JOIN clients c ON c.id = s.id_client
		 WHERE s.id_file IN (`+sqlPlaceholders(len(ids))+`)
		 GROUP BY s.id_file
		 HAVING alive = 0 AND newest > 0`, args...)
	if err != nil {
		return keeper, err
	}
	defer rows.Close()
	gone := map[uint64]int64{}
	for rows.Next() {
		var alive, at int64
		var kept, newest uint64
		if err := rows.Scan(&alive, &kept, &newest, &at); err != nil {
			return keeper, err
		}
		if kept == 0 {
			kept = newest
		}
		gone[kept] = at
	}
	if err := rows.Err(); err != nil {
		return keeper, err
	}
	_ = rows.Close()
	if len(gone) == 0 {
		return keeper, nil
	}
	if keeper == 0 {
		if keeper, err = m.keptClientID(true); err != nil {
			return 0, err
		}
	}
	sorted := slices.Sorted(maps.Keys(gone))
	idArgs := make([]any, len(sorted))
	args = []any{keeper, sourceKept}
	for i, id := range sorted {
		idArgs[i] = id
		args = append(args, id, gone[id])
	}
	args = append(args, idArgs...)
	in := `(` + sqlPlaceholders(len(sorted)) + `)`
	if err := m.execRetry("cleanup retain sources", func() error {
		_, err := m.exec(`UPDATE sources SET id_client = ?, complete = ?, time_offer = FROM_UNIXTIME(CASE id`+
			strings.Repeat(" WHEN ? THEN ?", len(sorted))+` END) WHERE id IN `+in+` AND online = 0`, args...)
		return err
	}); err != nil {
		return keeper, err
	}
	if retained == nil {
		return keeper, nil
	}
	stored, _, err := m.indexedSources(`s.id IN `+in+` AND s.id_client = `+strconv.FormatUint(keeper, 10), idArgs...)
	if err != nil {
		return keeper, err
	}
	retained(stored)
	return keeper, nil
}

// indexedSources reads the source rows where (a condition on s, then any ORDER BY and
// LIMIT) selects, and the last sources.id among them.
//
// STRAIGHT_JOIN pins sources as the driving table, so a page is a range scan
// of its primary key that stops after limit rows. Left to itself the optimizer
// may start from the smaller clients table and then sort every source of every
// client to find the first page: on a production database that took longer
// than the statement deadline and kept the Manticore pass from ever finishing.
func (m *MySQLEngine) indexedSources(where string, args ...any) ([]IndexedSource, uint64, error) {
	rows, err := m.query(
		`SELECT s.id, f.hash, f.size, s.name, s.type, s.title, s.artist, s.album, s.length, s.bitrate,
		        s.codec, s.complete, s.online, s.time_offer, c.hash, c.id_ed2k, c.port
		 FROM sources s
		 STRAIGHT_JOIN files f ON f.id = s.id_file
		 STRAIGHT_JOIN clients c ON c.id = s.id_client
		 WHERE `+where, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]IndexedSource, 0, 256)
	last := uint64(0)
	for rows.Next() {
		var (
			s        IndexedSource
			complete int
			online   int
		)
		if err := rows.Scan(&last, &s.File.Hash, &s.File.Size, &s.File.Name, &s.File.Type, &s.File.Title,
			&s.File.Artist, &s.File.Album, &s.File.Runtime, &s.File.Bitrate, &s.File.Codec,
			&complete, &online, &s.TimeOffer, &s.ClientHash, &s.ClientID, &s.ClientPort); err != nil {
			return nil, 0, err
		}
		if complete == sourceComplete {
			s.File.Completed = 1
		}
		s.Online = online != 0
		out = append(out, s)
	}
	return out, last, rows.Err()
}

// staleAffectedFileIDs lists the files that will lose at least one source.
// Split into a UNION of two indexed branches rather than a cross-table OR over
// a LEFT JOIN, so both online_time_offer and online_time_login + id_client_online
// indexes apply instead of scanning the full sources table.
func (m *MySQLEngine) staleAffectedFileIDs(cutoff time.Time, keeper uint64) ([]uint64, error) {
	rows, err := m.query(
		`SELECT DISTINCT id_file FROM sources
		 WHERE online = 0 AND time_offer < ? AND id_client <> ?
		 UNION
		 SELECT DISTINCT s.id_file FROM clients c
		 INNER JOIN sources s ON s.id_client = c.id
		 WHERE c.online = 0 AND c.time_login < ? AND c.id <> ?`,
		cutoff, keeper, cutoff, keeper,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []uint64
	for rows.Next() {
		var id uint64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// deleteInBatches runs a LIMIT-ed DELETE until it stops matching rows.
//
// One unbounded DELETE would hold locks across the whole sources table, which
// AddFile's counter refresh aggregates — straight into the deadlock path that
// execRetry exists to handle. Passing nil for cutoff runs a statement whose only
// placeholder is the limit.
func (m *MySQLEngine) deleteInBatches(query string, cutoff time.Time, batch int) (int, error) {
	total := 0
	for {
		var affected int64
		err := m.execRetry("cleanup delete", func() error {
			res, err := m.exec(query, cutoff, batch)
			if err != nil {
				return err
			}
			affected, err = res.RowsAffected()
			return err
		})
		if err != nil {
			return total, err
		}
		total += int(affected)
		if int(affected) < batch {
			return total, nil
		}
	}
}

// deleteSourcelessFiles removes files that have no source row left and no offer since
// cutoff, batch rows at a time, and returns how many it removed.
//
// Candidates are read with a plain SELECT, then deleted by primary key with the
// condition repeated. A single `DELETE ... WHERE sources = 0 LIMIT ?` scanned the
// whole table, and under REPEATABLE READ a DELETE locks every row it reads, matching
// or not: every offer then waited for the sweep, and under load deadlocked with it.
// The SELECT is a consistent read and takes no locks; the DELETE locks only the rows
// it removes, in primary-key order like the counter refresh. It need not repeat the
// look for a kept source row: only the sweep writes those.
func (m *MySQLEngine) deleteSourcelessFiles(cutoff time.Time, batch int) (int, error) {
	total := 0
	after := uint64(0)
	for {
		ids, last, read, err := m.sourcelessFileIDs(cutoff, after, batch)
		if err != nil {
			return total, err
		}
		after = last
		if len(ids) > 0 {
			args := append(ids, cutoff)
			var affected int64
			err = m.execRetry("cleanup delete", func() error {
				res, err := m.exec(`DELETE FROM files WHERE id IN (`+sqlPlaceholders(len(ids))+`)
				 AND sources = 0 AND time_offer < ?`, args...)
				if err != nil {
					return err
				}
				affected, err = res.RowsAffected()
				return err
			})
			if err != nil {
				return total, err
			}
			total += int(affected)
		}
		if read < batch {
			return total, nil
		}
	}
}

// sourcelessFileIDs reads the next batch files that count no source, and returns
// those that have no source row either. The page is cut on the files read, not on the
// ones returned, so one statement never checks more than batch files.
func (m *MySQLEngine) sourcelessFileIDs(cutoff time.Time, after uint64, batch int) (ids []any, last uint64, read int, err error) {
	rows, err := m.query(
		`SELECT f.id, EXISTS(SELECT 1 FROM sources s WHERE s.id_file = f.id)
		 FROM files f WHERE f.sources = 0 AND f.time_offer < ? AND f.id > ? ORDER BY f.id LIMIT ?`,
		cutoff, after, batch,
	)
	if err != nil {
		return nil, after, 0, err
	}
	defer rows.Close()
	last = after
	for rows.Next() {
		var held bool
		if err := rows.Scan(&last, &held); err != nil {
			return nil, last, read, err
		}
		read++
		if !held {
			ids = append(ids, last)
		}
	}
	return ids, last, read, rows.Err()
}

// deleteStaleClientsInChunks fetches stale offline clients in bounded batches,
// removes their sources in bounded chunks first (avoiding multi-thousand-row FK
// cascade locks), and then deletes the client rows.
func (m *MySQLEngine) deleteStaleClientsInChunks(cutoff time.Time, batch int, keeper uint64) (clients, sources int, err error) {
	sourceChunk := max(batch+1, 2000)
	after := uint64(0)
	for {
		var clientIDs []any
		last := after
		err = m.execRetry("cleanup stale client ids", func() error {
			clientIDs = clientIDs[:0]
			last = after
			rows, qerr := m.query(
				`SELECT id FROM clients WHERE online = 0 AND time_login < ? AND id > ? AND id <> ? ORDER BY id LIMIT ?`,
				cutoff, after, keeper, batch,
			)
			if qerr != nil {
				return qerr
			}
			defer rows.Close()
			for rows.Next() {
				var id uint64
				if serr := rows.Scan(&id); serr != nil {
					return serr
				}
				last = id
				clientIDs = append(clientIDs, id)
			}
			return rows.Err()
		})
		if err != nil || len(clientIDs) == 0 {
			return clients, sources, err
		}
		after = last
		ph := sqlPlaceholders(len(clientIDs))
		for {
			var affected int64
			args := append(slices.Clone(clientIDs), sourceChunk)
			err = m.execRetry("cleanup stale client sources", func() error {
				res, eerr := m.exec(`DELETE FROM sources WHERE id_client IN (`+ph+`) LIMIT ?`, args...)
				if eerr != nil {
					return eerr
				}
				affected, eerr = res.RowsAffected()
				return eerr
			})
			if err != nil {
				return clients, sources, err
			}
			sources += int(affected)
			if int(affected) < sourceChunk {
				break
			}
		}
		var deletedClients int64
		delArgs := append(slices.Clone(clientIDs), cutoff)
		err = m.execRetry("cleanup stale clients", func() error {
			res, eerr := m.exec(`DELETE FROM clients WHERE id IN (`+ph+`) AND online = 0 AND time_login < ?`, delArgs...)
			if eerr != nil {
				return eerr
			}
			deletedClients, eerr = res.RowsAffected()
			return eerr
		})
		if err != nil {
			return clients, sources, err
		}
		clients += int(deletedClients)
		if len(clientIDs) < batch {
			return clients, sources, nil
		}
	}
}

// The values of sources.complete besides 0. sourceKept marks a row kept for a file
// without sources (keptClientHash), which is no source: in this column, not only in
// id_client, so that the counter refresh every offer runs tells it apart from inside
// the id_file_complete index.
const (
	sourceComplete = 1
	sourceKept     = 2
)

// refreshFileCounters recomputes the denormalized sources/completed counters for a
// set of files in two statements: a plain aggregate over their sources, then one
// UPDATE of the files rows by primary key.
//
// The read is deliberately not part of the UPDATE. As `UPDATE files f LEFT JOIN
// (SELECT … FROM sources …)` it was a locking read under REPEATABLE READ: the
// refresh X-locked a files row and then S-locked that file's sources, while a
// concurrent offer's sources INSERT held its new row and waited on the foreign-key
// S-lock of the same files row — about one deadlock per offer under load
// (docs/remote-database.local.md §6.1). A plain SELECT is a consistent read and
// takes no locks, so the refresh now only ever locks files rows, in sorted id
// order, the same order the offer's sorted INSERT takes its foreign-key locks in.
//
// The price is an ordering race, the same one the MongoDB engine accepts: a count
// read just before another offer's INSERT commits can be written after that
// offer's own refresh, and the file then shows a few sources off until its next
// offer or sweep refresh. tests/dblatency measures and bounds that drift.
//
// src stamps the offering client's address onto every file, which is what an offer
// wants. A cleanup sweep passes nil and source_id/source_port are left alone: the
// sweep has no offering client, and writing zeros would wipe the last known source
// address off every file it touched. A file with no source left is written as
// zero, not skipped — exactly the case where a stale count would otherwise persist.
//
// Callers bound len(ids) — offerBatchSize for an offer, the sweep's batch size for
// cleanup — so the files rows one statement locks stay bounded.
func (m *MySQLEngine) refreshFileCounters(ids []uint64, src *counterSource) error {
	if len(ids) == 0 {
		return nil
	}
	sorted := slices.Clone(ids)
	slices.Sort(sorted)
	sorted = slices.Compact(sorted)
	idArgs := make([]any, len(sorted))
	for i, id := range sorted {
		idArgs[i] = id
	}
	countQuery := `SELECT id_file, COALESCE(SUM(complete <> ` + strconv.Itoa(sourceKept) + `),0), COALESCE(SUM(complete = ` + strconv.Itoa(sourceComplete) + `),0) FROM sources
		 WHERE id_file IN (` + sqlPlaceholders(len(idArgs)) + `) GROUP BY id_file`
	cases := strings.Repeat(" WHEN ? THEN ?", len(sorted))
	set := `sources = CASE id` + cases + ` ELSE 0 END, completed = CASE id` + cases + ` ELSE 0 END`
	if src != nil {
		set += `, source_id = ?, source_port = ?, time_offer = NOW()`
	}
	updateQuery := `UPDATE files SET ` + set + ` WHERE id IN (` + sqlPlaceholders(len(idArgs)) + `)`

	return m.execRetry("refresh counters", func() error {
		type counters struct{ sources, completed int64 }
		byID := make(map[uint64]counters, len(sorted))
		rows, err := m.query(countQuery, idArgs...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id uint64
			var c counters
			if err := rows.Scan(&id, &c.sources, &c.completed); err != nil {
				rows.Close()
				return err
			}
			byID[id] = c
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		args := make([]any, 0, 5*len(sorted)+2)
		for _, id := range sorted {
			args = append(args, id, byID[id].sources)
		}
		for _, id := range sorted {
			args = append(args, id, byID[id].completed)
		}
		if src != nil {
			args = append(args, src.ID, src.Port)
		}
		args = append(args, idArgs...)
		_, err = m.exec(updateQuery, args...)
		return err
	})
}

// execRetry re-runs a statement that InnoDB rejected for lock contention.
//
// Deliberately per statement rather than around all of AddFile: wrapping the
// four statements in one transaction to make retry atomic would hold their locks
// for the whole sequence and make deadlocks *more* likely, not less. Retrying
// individually is safe here only because every statement is idempotent —
// ON DUPLICATE KEY UPDATE with absolute SET values, and a counter refresh that
// recomputes from an aggregate rather than incrementing.
func (m *MySQLEngine) execRetry(what string, fn func() error) error {
	var err error
	for attempt := 0; attempt <= m.cfg.DeadlockRetries; attempt++ {
		if err = fn(); err == nil {
			return nil
		}
		if !isRetryableLockError(err) {
			return err
		}
		if attempt < m.cfg.DeadlockRetries {
			logging.Warnf("mysql %s hit lock contention, retrying (attempt %d/%d): %v",
				what, attempt+1, m.cfg.DeadlockRetries, err)
			time.Sleep(m.lockRetryDelay(attempt))
		}
	}
	return fmt.Errorf("%s failed after %d retries: %w", what, m.cfg.DeadlockRetries, err)
}

// lockRetryDelay is the pause before retry attempt+1: DeadlockDelay doubled per
// earlier attempt, capped at maxDeadlockDelay, then drawn uniformly from its upper
// half.
//
// A fixed pause is what made the retries fail. The two statements of a deadlock
// retry together after exactly the same delay, meet on the same rows again, and
// deadlock again — under load that used up all retries of an offer's sources
// INSERT, and the whole 200-file chunk fell back to file-by-file writes. The
// randomness separates the pair; the doubling backs off when many writers contend
// for one popular file.
func (m *MySQLEngine) lockRetryDelay(attempt int) time.Duration {
	d := m.cfg.DeadlockDelay
	for i := 0; i < attempt && d < maxDeadlockDelay; i++ {
		d *= 2
	}
	d = min(d, maxDeadlockDelay)
	return d/2 + rand.N(d/2+1)
}

// isRetryableLockError reports whether MySQL rejected the statement for lock
// contention rather than for anything about its content.
func isRetryableLockError(err error) bool {
	if err == nil {
		return false
	}
	var mysqlErr *mysqldriver.MySQLError
	if !errors.As(err, &mysqlErr) {
		return false
	}
	return mysqlErr.Number == mysqlErrDeadlock || mysqlErr.Number == mysqlErrLockWaitTimeout
}

func boolToTinyInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

// ensureSchema applies the DDL file when the database has no clients table yet.
// The presence check keys on that single anchor table rather than all three: a
// fresh database has none, and anything past that is an operator-managed schema
// we must not rewrite (there is no migration support by design).
func (m *MySQLEngine) ensureSchema(ctx context.Context, db *sql.DB) error {
	var n int
	err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM information_schema.tables
		 WHERE table_schema = DATABASE() AND table_name = 'clients'`).Scan(&n)
	if err != nil {
		return fmt.Errorf("mysql schema check failed: %w", err)
	}
	if n > 0 {
		stmts, err := planIndexMigration(ctx, db)
		if err != nil || len(stmts) == 0 {
			return err
		}
		if m.cfg.DeferMigrations {
			// A handover successor: the predecessor still serves from these tables,
			// and an index build would hold up the takeover past its deadline.
			m.deferredMu.Lock()
			m.deferredIndexes = stmts
			m.deferredMu.Unlock()
			logging.Infof("mysql: %d schema index change(s) pending; they run once the handover completes", len(stmts))
			return nil
		}
		// An index build on a large table can outlast startupResetTimeout.
		mctx, mcancel := context.WithTimeout(context.WithoutCancel(ctx), mysqlIndexMigrationTimeout)
		defer mcancel()
		return applyIndexMigration(mctx, db, stmts)
	}
	if err := m.applySchema(ctx); err != nil {
		return err
	}
	if m.cfg.SkipFullTextIndex {
		if _, err := db.ExecContext(ctx, "ALTER TABLE sources DROP INDEX name_ft"); err != nil {
			return fmt.Errorf("mysql drop sources.name_ft (skipFullTextIndex): %w", err)
		}
		logging.Infof("mysql: dropped sources.name_ft full-text index (skipFullTextIndex enabled)")
		return nil
	}
	return m.specializeFulltextIndex(ctx, db)
}

// specializeFulltextIndex upgrades the portable word-based name_ft index created
// by the schema file to MySQL's ngram parser, which the mysql
// dialect's lookups require. It runs
// only on a fresh install (right after applySchema, empty table → instant) and
// only for DialectMySQL — MariaDB has no ngram parser and keeps the baseline
// index untouched. An existing deployment is out of scope (matching the
// no-migration policy above); docs/database-engines.local.md gives the manual
// ALTER for that case.
func (m *MySQLEngine) specializeFulltextIndex(ctx context.Context, db *sql.DB) error {
	if m.cfg.Dialect != DialectMySQL {
		return nil
	}
	// A FULLTEXT index's parser is fixed at creation, so switch to ngram by
	// dropping and re-adding. These MUST be two separate statements: a combined
	// `DROP INDEX ..., ADD FULLTEXT ... WITH PARSER ngram` silently discards the
	// parser clause (verified on MySQL 8.0 — SHOW CREATE TABLE comes back without
	// WITH PARSER), leaving a word-based index that only matches whole tokens and
	// so misses names the mysql dialect promises to find.
	//
	// The index is built without InnoDB's stopword list. The ngram parser drops
	// every token that contains a stopword, and the default list holds `a`, `i`
	// and `on`, so with it most bigrams are never indexed: a name run made only of
	// such bigrams (`vacation`) has no token left and its MATCH finds nothing,
	// which silently broke OR and AND NOT on that term. The setting is read when
	// the index is created and stays with the index, so it is set on the one
	// connection that runs the DDL and nowhere else.
	//
	// The mariadb dialect is deliberately left on the default list. Its word
	// index is created by the schema file and is not rebuilt here, so a search
	// holding a listed word of three letters or more (about, are, com, for, from,
	// how, that, the, this, was, what, when, where, who, will, with, und, www)
	// returns nothing there, also beside other words: `doctor who` and
	// `about time` come back empty (TestMariaDBFullTextStopwords). An operator who
	// wants those found sets innodb_ft_enable_stopword=OFF and rebuilds name_ft.
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("mysql connection for ngram rebuild (dialect=mysql): %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "SET SESSION innodb_ft_enable_stopword = OFF"); err != nil {
		return fmt.Errorf("mysql disable stopwords for ngram name_ft (dialect=mysql): %w", err)
	}
	// The connection goes back to the pool, so put the session default back.
	defer conn.ExecContext(context.WithoutCancel(ctx), "SET SESSION innodb_ft_enable_stopword = DEFAULT")
	if _, err := conn.ExecContext(ctx, "ALTER TABLE sources DROP INDEX name_ft"); err != nil {
		return fmt.Errorf("mysql drop name_ft before ngram rebuild (dialect=mysql): %w", err)
	}
	if _, err := conn.ExecContext(ctx, "ALTER TABLE sources ADD FULLTEXT INDEX name_ft (name) WITH PARSER ngram"); err != nil {
		return fmt.Errorf("mysql add ngram name_ft (dialect=mysql): %w", err)
	}
	logging.Infof("mysql: specialized sources.name_ft full-text index to ngram parser without stopwords (dialect=mysql)")
	return nil
}

// applySchema reads the SchemaFile and executes it in one shot. It uses a
// throwaway connection with multiStatements enabled — the file is a
// multi-statement dump (CREATE TABLEs plus an ALTER for the foreign keys, with a
// phpMyAdmin SET preamble) — so the option never touches the engine's normal
// pool, whose queries are all single, parameterized statements.
func (m *MySQLEngine) applySchema(ctx context.Context) error {
	ddl, err := os.ReadFile(m.cfg.SchemaFile)
	if err != nil {
		return fmt.Errorf("mysql schema file %q unreadable (needed to create tables on first connect): %w", m.cfg.SchemaFile, err)
	}
	db, err := sql.Open("mysql", m.dsnConfig(true).FormatDSN())
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, string(ddl)); err != nil {
		return fmt.Errorf("mysql apply schema from %q failed: %w", m.cfg.SchemaFile, err)
	}
	logging.Infof("mysql: created schema from %s", m.cfg.SchemaFile)
	return nil
}

// groupRepFunc returns how to render a non-aggregated source column under the
// GROUP BY in FindBySearch, which differs by server: ANY_VALUE() on MySQL (to
// satisfy ONLY_FULL_GROUP_BY) versus the bare column on MariaDB (which has no
// ANY_VALUE() but also no ONLY_FULL_GROUP_BY by default). See FindBySearch.
func groupRepFunc(dialect string) func(col string) string {
	if dialect == DialectMySQL {
		return func(col string) string { return "ANY_VALUE(" + col + ")" }
	}
	return func(col string) string { return col }
}

// addFilesChunk writes at most offerBatchSize files prepared by prepareOfferBatch:
// look up existing files first (skipping INSERT INTO files completely when every
// offered file already exists, saving 1 RTT and hot X-locks), insert only missing
// files, upsert sources, and refresh counters (+ files.time_offer).
func (m *MySQLEngine) addFilesChunk(files []File, clientInfo ClientInfo) error {
	hashArgs := make([]any, 0, len(files))
	for _, f := range files {
		hashArgs = append(hashArgs, f.Hash)
	}

	// On hash alone rather than a row-constructor `(hash,size) IN ((?,?),…)`: a plain
	// IN is served by the leading column of UNIQUE hash_size on every MySQL and
	// MariaDB version this engine supports, which the row-constructor form is not.
	//
	// The join says which of the files this client already sources online. It rides
	// on the read the offer makes anyway, through UNIQUE(id_file, id_client), and is
	// what keeps OfferedCount exact without a query of its own.
	ids := make(map[offerKey]uint64, len(files))
	sourced := make(map[offerKey]struct{})
	if err := m.execRetry("lookup file ids", func() error {
		clear(sourced)
		rows, err := m.query(
			`SELECT f.id, f.hash, f.size, s.id_file IS NOT NULL
			 FROM files f
			 LEFT JOIN sources s ON s.id_file = f.id AND s.id_client = ? AND s.online = 1
			 WHERE f.hash IN (`+sqlPlaceholders(len(hashArgs))+`)`,
			append([]any{clientInfo.StoreID}, hashArgs...)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				id     uint64
				hash   []byte
				size   uint64
				online int
			)
			if err := rows.Scan(&id, &hash, &size, &online); err != nil {
				return err
			}
			key := offerKey{hash: string(hash), size: size}
			ids[key] = id
			if online != 0 {
				sourced[key] = struct{}{}
			}
		}
		return rows.Err()
	}); err != nil {
		return err
	}

	// Only insert files not already in `files`. In steady state most offered files
	// already exist, saving 1 RTT and avoiding X-locks on hot file rows.
	var missing []File
	for _, f := range files {
		if _, ok := ids[offerKey{hash: string(f.Hash), size: f.Size}]; !ok {
			missing = append(missing, f)
		}
	}
	if len(missing) > 0 {
		if err := m.insertMissingFiles(missing, ids); err != nil {
			return err
		}
	}

	type fileRow struct {
		id   uint64
		file File
	}
	resolved := make([]fileRow, 0, len(files))
	for _, f := range files {
		id, ok := ids[offerKey{hash: string(f.Hash), size: f.Size}]
		if !ok {
			return fmt.Errorf("lookup file ids: hash=%x size=%d: %w", f.Hash, f.Size, errFileRowMissing)
		}
		resolved = append(resolved, fileRow{id: id, file: f})
	}
	fresh := 0
	for _, f := range files {
		if _, ok := sourced[offerKey{hash: string(f.Hash), size: f.Size}]; !ok {
			fresh++
		}
	}
	// Ordered by id, so concurrent batches insert into sources' UNIQUE(id_file, id_client)
	// in the same order as each other.
	slices.SortFunc(resolved, func(a, b fileRow) int {
		switch {
		case a.id < b.id:
			return -1
		case a.id > b.id:
			return 1
		}
		return 0
	})

	// Every value below originates in a client tag. prepareOfferBatch has already
	// clamped them to the column widths and mapped type into the ENUM; without
	// that, an over-length name/codec or a type such as "EmuleCollection" aborts
	// this INSERT under STRICT_TRANS_TABLES and the file is published but never
	// becomes searchable.
	sourceArgs := make([]any, 0, 13*len(resolved))
	fileIDs := make([]uint64, 0, len(resolved))
	for _, r := range resolved {
		f := r.file
		sourceArgs = append(sourceArgs,
			r.id, clientInfo.StoreID, f.Name, NormalizeExt(f.Name), f.Type, f.Title, f.Artist, f.Album,
			f.Runtime, f.Bitrate, f.Codec, 1, boolToTinyInt(f.Completed > 0),
		)
		fileIDs = append(fileIDs, r.id)
	}
	if err := m.execRetry("add sources", func() error {
		_, err := m.exec(
			`INSERT INTO sources(id_file,id_client,name,ext,type,title,artist,album,length,bitrate,codec,online,complete,time_offer)
			 VALUES `+sqlRows("(?,?,?,?,?,?,?,?,?,?,?,?,?,NOW())", len(resolved))+`
			 ON DUPLICATE KEY UPDATE
			 name=VALUES(name), ext=VALUES(ext), type=VALUES(type), title=VALUES(title),
			 artist=VALUES(artist), album=VALUES(album), length=VALUES(length), bitrate=VALUES(bitrate),
			 codec=VALUES(codec), online=1, complete=VALUES(complete), time_offer=NOW()`,
			sourceArgs...,
		)
		return err
	}); err != nil {
		return err
	}
	// Counted once the sources are in. If the refresh below fails and the chunk is
	// retried file by file, the lookup then finds them online and adds nothing.
	m.offeredMu.Lock()
	if _, connected := m.offered[clientInfo.StoreID]; connected {
		m.offered[clientInfo.StoreID] += fresh
	}
	m.offeredMu.Unlock()

	return m.refreshFileCounters(fileIDs, &counterSource{ID: clientInfo.ID, Port: clientInfo.Port})
}

// clearResultSourceInChunks is Disconnect's last step for a client with many
// sources: the files it was named on as the result source, disconnectChunk source
// rows at a time. The single joined UPDATE it stands in for locks every one of the
// client's file rows until it commits.
func (m *MySQLEngine) clearResultSourceInChunks(info ClientInfo) {
	m.setResultSourceInChunks(info, 0, 0)
}

// setResultSourceInChunks names newID:newPort as the result source of the files of
// session info.StoreID that name info.ID:info.Port, disconnectChunk file rows at a time.
func (m *MySQLEngine) setResultSourceInChunks(info ClientInfo, newID uint32, newPort uint16) {
	after := uint64(0)
	for {
		fileIDs := make([]any, 0, disconnectChunk)
		err := m.execRetry("disconnect result source page", func() error {
			fileIDs = fileIDs[:0]
			// Served by files.source_addr (source_id, source_port) with InnoDB's
			// trailing primary key id, touching only files that still name this address.
			rows, err := m.query(
				`SELECT id FROM files WHERE source_id = ? AND source_port = ? AND id > ? ORDER BY id LIMIT ?`,
				info.ID, info.Port, after, disconnectChunk)
			if err != nil {
				return err
			}
			defer rows.Close()
			last := after
			for rows.Next() {
				var fileID uint64
				if err := rows.Scan(&fileID); err != nil {
					return err
				}
				last = fileID
				fileIDs = append(fileIDs, fileID)
			}
			if err := rows.Err(); err != nil {
				return err
			}
			after = last
			return nil
		})
		if err != nil {
			logging.Errorf("mysql disconnect result source storeID=%d failed: %v", info.StoreID, err)
			return
		}
		if len(fileIDs) == 0 {
			return
		}
		args := append([]any{newID, newPort}, fileIDs...)
		args = append(args, info.ID, info.Port, info.StoreID)
		if err := m.execRetry("disconnect result source", func() error {
			_, err := m.exec(
				`UPDATE files SET source_id = ?, source_port = ?
				 WHERE id IN (`+sqlPlaceholders(len(fileIDs))+`) AND source_id = ? AND source_port = ?
				 AND EXISTS (SELECT 1 FROM sources s WHERE s.id_file = files.id AND s.id_client = ?)`,
				args...)
			return err
		}); err != nil {
			logging.Errorf("mysql disconnect result source storeID=%d failed: %v", info.StoreID, err)
		}
		if len(fileIDs) < disconnectChunk {
			return
		}
	}
}

// logMySQLAddFileError reports one file that could not be stored even on its own.
func logMySQLAddFileError(file File, clientInfo ClientInfo, err error) {
	logging.Errorf("mysql add file hash=%x size=%d clientID=%d name=%q type=%q failed: %v",
		file.Hash, file.Size, clientInfo.StoreID, file.Name, file.Type, err)
}

// sqlPlaceholders returns n comma-separated placeholders for an IN list.
func sqlPlaceholders(n int) string {
	return sqlRows("?", n)
}

// sqlRows repeats one VALUES tuple n times, comma-separated.
func sqlRows(row string, n int) string {
	return strings.TrimSuffix(strings.Repeat(row+",", n), ",")
}

// exec runs a statement under the guard: bounded by its deadline, refused while the
// circuit is open or MaxPending operations are out.
func (m *MySQLEngine) exec(query string, args ...any) (sql.Result, error) {
	return m.execContext(context.Background(), query, args...)
}

// execContext is exec for a caller with a context: the statement ends at the
// earlier of the caller's deadline and the guard's.
func (m *MySQLEngine) execContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	gctx, done, err := m.guard.acquireFrom(ctx, 0)
	if err != nil {
		return nil, err
	}
	res, err := m.db.ExecContext(gctx, query, args...)
	done(err)
	return res, err
}

// query runs a query under the guard. The rows hold its slot and deadline until
// they are closed.
func (m *MySQLEngine) query(query string, args ...any) (*guardedRows, error) {
	return m.queryContext(context.Background(), query, args...)
}

// queryContext is query for a caller with a context.
func (m *MySQLEngine) queryContext(ctx context.Context, query string, args ...any) (*guardedRows, error) {
	gctx, done, err := m.guard.acquireFrom(ctx, 0)
	if err != nil {
		return nil, err
	}
	rows, err := m.db.QueryContext(gctx, query, args...)
	if err != nil {
		done(err)
		return nil, err
	}
	return &guardedRows{Rows: rows, done: done}, nil
}

// queryRow is QueryRow under the guard; the query runs when Scan is called.
func (m *MySQLEngine) queryRow(query string, args ...any) guardedRow {
	return m.queryRowContext(context.Background(), query, args...)
}

// queryRowContext is queryRow for a caller with a context.
func (m *MySQLEngine) queryRowContext(ctx context.Context, query string, args ...any) guardedRow {
	return guardedRow{m: m, ctx: ctx, query: query, args: args}
}

// txContext runs fn in one transaction under the guard: the transaction holds a
// single slot, and fn gets the guarded context to pass to its statements, so the
// whole transaction ends at the guard's deadline. It rolls back when fn fails.
func (m *MySQLEngine) txContext(ctx context.Context, fn func(context.Context, *sql.Tx) error) error {
	gctx, done, err := m.guard.acquireFrom(ctx, 0)
	if err != nil {
		return err
	}
	err = func() error {
		tx, err := m.db.BeginTx(gctx, nil)
		if err != nil {
			return err
		}
		if err := fn(gctx, tx); err != nil {
			tx.Rollback()
			return err
		}
		return tx.Commit()
	}()
	done(err)
	return err
}

// guardedRows are the rows of MySQLEngine.query. Close reports the outcome to the
// guard and frees its slot.
type guardedRows struct {
	*sql.Rows
	done func(error)
}

func (r *guardedRows) Close() error {
	err := r.Rows.Close()
	reportErr := r.Rows.Err()
	if reportErr == nil {
		reportErr = err
	}
	r.done(reportErr)
	return err
}

// errFileRowMissing is an offered file with no row although it was just inserted. The
// server answered, so it is no outage: the batch is retried file by file.
var errFileRowMissing = errors.New("missing right after its upsert")

// isDataFallbackError reports whether a batch failure looks like a single-record
// data/constraint error (where per-file fallback helps isolate the bad record)
// rather than an outage, timeout, cancellation, or guard refusal (where per-file
// retries would amplify the outage by 200-500x).
func isDataFallbackError(err error, isOutage func(error) bool) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrStorageUnavailable) || errors.Is(err, ErrStorageBusy) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, errFileRowMissing) {
		return true
	}
	if isOutage != nil && isOutage(err) {
		return false
	}
	return true
}

// guardedRow is the row of MySQLEngine.queryRow.
type guardedRow struct {
	m     *MySQLEngine
	ctx   context.Context
	query string
	args  []any
}

func (r guardedRow) Scan(dest ...any) error {
	ctx, done, err := r.m.guard.acquireFrom(r.ctx, 0)
	if err != nil {
		return err
	}
	err = r.m.db.QueryRowContext(ctx, r.query, r.args...).Scan(dest...)
	done(err)
	return err
}

// insertMissingFiles inserts only the files absent from the initial lookup and
// populates their generated ids. Uses INSERT ... ON DUPLICATE KEY UPDATE (not
// INSERT IGNORE) so strict-mode data errors like BIGINT overflow still fail the
// batch cleanly for per-file isolation rather than silently clamping values.
// Rows are sorted by (hash, size) to avoid gap-lock deadlocks under concurrent
// inserts. On MariaDB 10.5+ RETURNING recovers all ids in the same round-trip;
// on MySQL or older MariaDB it falls back to LastInsertId (1 row) or SELECT.
//
// The no-op of a multi-row insert must not assign the auto-increment column: after
// `id = id` MariaDB numbers the rows behind a duplicate from that duplicate's id on.
// Those ids belong to a concurrent offer's files, so the new files count as
// duplicates of them and are never stored.
func (m *MySQLEngine) insertMissingFiles(missing []File, ids map[offerKey]uint64) error {
	if len(missing) > 1 {
		slices.SortFunc(missing, func(a, b File) int {
			if c := bytes.Compare(a.Hash, b.Hash); c != 0 {
				return c
			}
			switch {
			case a.Size < b.Size:
				return -1
			case a.Size > b.Size:
				return 1
			default:
				return 0
			}
		})
	}
	fileArgs := make([]any, 0, 2*len(missing))
	for _, f := range missing {
		fileArgs = append(fileArgs, f.Hash, f.Size)
	}
	usedReturning := false
	if m.cfg.Dialect != DialectMySQL && !m.noReturning.Load() {
		err := m.execRetry("add missing files returning", func() error {
			rows, qerr := m.query(
				`INSERT INTO files(hash,size,time_offer) VALUES `+sqlRows("(?,?,NOW())", len(missing))+`
				 ON DUPLICATE KEY UPDATE hash = hash
				 RETURNING id, hash, size`,
				fileArgs...,
			)
			if qerr != nil {
				return qerr
			}
			defer rows.Close()
			for rows.Next() {
				var (
					id   uint64
					hash []byte
					size uint64
				)
				if serr := rows.Scan(&id, &hash, &size); serr != nil {
					return serr
				}
				ids[offerKey{hash: string(hash), size: size}] = id
			}
			return rows.Err()
		})
		if err == nil {
			usedReturning = true
		} else {
			var myErr *mysqldriver.MySQLError
			if errors.As(err, &myErr) && myErr.Number == 1064 {
				m.noReturning.Store(true)
			} else {
				return err
			}
		}
	}
	if !usedReturning {
		// A single row has none behind it to misnumber, and needs its id reported.
		onDuplicate := "hash = hash"
		if len(missing) == 1 {
			onDuplicate = "id = LAST_INSERT_ID(id)"
		}
		if err := m.execRetry("add missing files", func() error {
			res, eerr := m.exec(
				`INSERT INTO files(hash,size,time_offer) VALUES `+sqlRows("(?,?,NOW())", len(missing))+`
				 ON DUPLICATE KEY UPDATE `+onDuplicate,
				fileArgs...,
			)
			if eerr != nil {
				return eerr
			}
			if len(missing) == 1 {
				if lastID, lerr := res.LastInsertId(); lerr == nil && lastID > 0 {
					ids[offerKey{hash: string(missing[0].Hash), size: missing[0].Size}] = uint64(lastID)
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}

	var unresolved []any
	for _, f := range missing {
		if _, ok := ids[offerKey{hash: string(f.Hash), size: f.Size}]; !ok {
			unresolved = append(unresolved, f.Hash)
		}
	}
	if len(unresolved) == 0 {
		return nil
	}
	return m.execRetry("lookup inserted file ids", func() error {
		rows, qerr := m.query(
			`SELECT id, hash, size FROM files WHERE hash IN (`+sqlPlaceholders(len(unresolved))+`)`,
			unresolved...,
		)
		if qerr != nil {
			return qerr
		}
		defer rows.Close()
		for rows.Next() {
			var (
				id   uint64
				hash []byte
				size uint64
			)
			if serr := rows.Scan(&id, &hash, &size); serr != nil {
				return serr
			}
			ids[offerKey{hash: string(hash), size: size}] = id
		}
		return rows.Err()
	})
}

// mysqlIndexChange is one index misc/enode.sql gained or lost after a release,
// applied to a database an older build created.
type mysqlIndexChange struct {
	table, name string
	// columns is the key's column list for an index to add; empty to drop it.
	columns string
}

// mysqlIndexMigrationTimeout bounds the one-off index migration of an existing
// schema, which scales with the table rather than the network.
const mysqlIndexMigrationTimeout = 2 * time.Hour

// mysqlIndexChanges brings an older schema's indexes in line with misc/enode.sql.
// Adds come first: sources_ibfk_2 needs an index led by id_client, which
// id_client_online provides before the bare id_client is dropped.
var mysqlIndexChanges = []mysqlIndexChange{
	{table: "files", name: "source_addr", columns: "`source_id`,`source_port`"},
	{table: "files", name: "sources_time_offer", columns: "`sources`,`time_offer`"},
	{table: "sources", name: "id_client_online", columns: "`id_client`,`online`"},
	{table: "sources", name: "id_file_online_time", columns: "`id_file`,`online`,`time_offer`"},
	{table: "sources", name: "id_file_complete", columns: "`id_file`,`complete`"},
	{table: "files", name: "time_creation"},
	{table: "sources", name: "id_client"},
	{table: "sources", name: "time_offer"},
	{table: "sources", name: "complete"},
}

// planIndexMigration returns the ALTERs that add the indexes an existing schema
// lacks and drop the ones this build replaced, in mysqlIndexChanges order. One
// information_schema read decides it, so a current schema costs a single query
// at startup and is never altered.
func planIndexMigration(ctx context.Context, db *sql.DB) ([]string, error) {
	rows, err := db.QueryContext(ctx,
		`SELECT DISTINCT table_name, index_name FROM information_schema.statistics
		 WHERE table_schema = DATABASE() AND table_name IN ('files', 'sources')`)
	if err != nil {
		return nil, fmt.Errorf("mysql index check failed: %w", err)
	}
	have := map[string]bool{}
	for rows.Next() {
		var table, name string
		if err := rows.Scan(&table, &name); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("mysql index check failed: %w", err)
		}
		have[strings.ToLower(table)+"."+strings.ToLower(name)] = true
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("mysql index check failed: %w", err)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("mysql index check failed: %w", err)
	}
	var stmts []string
	for _, c := range mysqlIndexChanges {
		exists := have[c.table+"."+strings.ToLower(c.name)]
		switch {
		case c.columns != "" && !exists:
			stmts = append(stmts, fmt.Sprintf("ALTER TABLE `%s` ADD KEY `%s` (%s), ALGORITHM=INPLACE, LOCK=NONE", c.table, c.name, c.columns))
		case c.columns == "" && exists:
			stmts = append(stmts, fmt.Sprintf("ALTER TABLE `%s` DROP INDEX `%s`, ALGORITHM=INPLACE, LOCK=NONE", c.table, c.name))
		}
	}
	return stmts, nil
}

// applyIndexMigration runs planIndexMigration's ALTERs in order. They run online
// (INPLACE, no lock) but take a while on a large table; they run once.
func applyIndexMigration(ctx context.Context, db *sql.DB, stmts []string) error {
	if len(stmts) == 0 {
		return nil
	}
	logging.Infof("mysql: starting migration: %d schema index change(s)", len(stmts))
	begin := time.Now()
	for _, stmt := range stmts {
		logging.Infof("mysql: migrating schema: %s (may take a while on a large table)", stmt)
		start := time.Now()
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("mysql schema migration %q: %w", stmt, err)
		}
		logging.Infof("mysql: migrated in %s: %s", time.Since(start).Round(time.Millisecond), stmt)
	}
	logging.Infof("mysql: migration done in %s", time.Since(begin).Round(time.Millisecond))
	return nil
}

// sqlSourceDirect is 1 for a source that can be connected to directly; see
// sourceCandidates.
var sqlSourceDirect = "(id_ed2k > " + strconv.Itoa(maxLowID) + " OR ipv6_reachable = 1)"

// sqlSourceLookup selects the sources of the files where matches, in the projection
// scanSources reads: the newest sourceCandidates, which the id_file_online_time index
// returns in order, then the best MaxWireSources of those.
func sqlSourceLookup(where string) string {
	return `SELECT id_ed2k, port, hash, crypt_options, ipv6, ipv6_reachable
		 FROM (
		   SELECT c.id_ed2k, c.port, c.hash, c.crypt_options, c.ipv6, c.ipv6_reachable, s.time_offer
		   FROM sources s
		   INNER JOIN clients c ON c.id = s.id_client
		   INNER JOIN files f ON f.id = s.id_file
		   WHERE ` + where + ` AND s.online = 1 AND c.online = 1
		   ORDER BY s.time_offer DESC
		   LIMIT ` + strconv.Itoa(sourceCandidates) + `
		 ) newest
		 ORDER BY ` + sqlSourceDirect + ` DESC, time_offer DESC
		 LIMIT ` + strconv.Itoa(MaxWireSources)
}
