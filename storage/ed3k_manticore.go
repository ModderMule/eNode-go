package storage

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lukechampine.com/blake3"

	"enode/logging"
)

// The ed3k keyword mirror of a ManticoreEngine. The database engine stays the
// store of record and decides every store; Manticore holds a copy of the live
// KEYWORD records and answers the searches that name words (Query.all), which
// on the database are a scan of the target. Each word is written as a hash
// token, so Manticore matches whole words byte for byte whatever its charset
// (ed3k has no substring match, §10.3). Searches without words, and every
// search while the mirror is not ready, run on the database.
//
// Display-only blobs (root, pubkey, base64 signed) are stored in Manticore's
// disk-backed docstore (`text stored`) rather than RAM string attributes, while
// target_hi/target_lo/file_key are compact bigints, saving ~80-90% of RAM.

// ed3kManticoreSyncLimit is the size up to which InitEd3k fills the table before
// it returns; a larger store is filled in the background.
const ed3kManticoreSyncLimit = 50000

// ed3kManticoreMaxMatches caps OPTION max_matches so a peer-supplied huge offset
// cannot trigger a massive Manticore allocation; deeper pages fall back to DB.
const ed3kManticoreMaxMatches = 10000

// ed3kManticore is the mirror's state inside a ManticoreEngine.
type ed3kManticore struct {
	enabled      atomic.Bool
	tableReady   atomic.Bool
	ready        atomic.Bool
	rebuilding   atomic.Bool
	rebuildDirty atomic.Bool

	mu       sync.Mutex
	src      ed3kMirrorSource
	secret   []byte // the paging secret the documents were written with
	fileGate hashGate

	writeOnce sync.Once
	writeCh   chan Ed3kKeyword

	matched  atomic.Uint64
	fallback atomic.Uint64
}

const (
	ed3kWriteQueueSize     = 8192
	ed3kWriteFlushInterval = 100 * time.Millisecond
)

// Ed3kTable is the name of the ed3k keyword table beside the eD2K one.
func (m *ManticoreEngine) Ed3kTable() string { return m.cfg.Table + "_ed3k" }

// Ed3kMirrorReady reports whether keyword searches run on Manticore.
func (m *ManticoreEngine) Ed3kMirrorReady() bool { return m.ed3k.ready.Load() }

// Ed3kMirrorMatched counts the keyword searches Manticore answered.
func (m *ManticoreEngine) Ed3kMirrorMatched() uint64 { return m.ed3k.matched.Load() }

// InitEd3k prepares the database engine, creates the mirror table and fills it.
func (m *ManticoreEngine) InitEd3k(ctx context.Context) error {
	inner, src, err := m.ed3kInner()
	if err != nil {
		return err
	}
	if err := inner.InitEd3k(ctx); err != nil {
		return err
	}
	m.ed3k.mu.Lock()
	m.ed3k.src = src
	m.ed3k.mu.Unlock()
	m.ed3k.enabled.Store(true)

	if err := m.ed3kCreateTable(ctx); err != nil {
		m.setError(err)
		logging.Warnf("manticore: %v; ed3k keyword searches run on the database until Manticore recovers", err)
		return nil
	}
	m.ed3k.tableReady.Store(true)
	st, err := inner.Ed3kStats(ctx, time.Now())
	if err == nil && st.Keywords <= ed3kManticoreSyncLimit {
		if err := m.ed3kRebuild(ctx, src); err != nil {
			logging.Warnf("manticore: filling %s: %v", m.Ed3kTable(), err)
		}
		return nil
	}
	m.spawnEd3kRebuild(src)
	return nil
}

// ed3kOnSetup retries ed3k mirror initialization once Manticore recovers after a
// startup outage.
func (m *ManticoreEngine) ed3kOnSetup() {
	if !m.ed3k.enabled.Load() || m.ed3k.tableReady.Load() {
		return
	}
	m.ed3k.mu.Lock()
	src := m.ed3k.src
	m.ed3k.mu.Unlock()
	if src == nil {
		return
	}
	ctx, cancel := context.WithTimeout(m.stopCtx, manticoreSetupTimeout)
	err := m.ed3kCreateTable(ctx)
	cancel()
	if err != nil {
		m.setError(err)
		logging.Warnf("manticore: %v; ed3k mirror retry deferred", err)
		return
	}
	m.ed3k.tableReady.Store(true)
	m.spawnEd3kRebuild(src)
}

// StoreEd3kSource is the database engine's.
func (m *ManticoreEngine) StoreEd3kSource(ctx context.Context, r Ed3kSource, lim Ed3kLimits, now time.Time) (Ed3kResult, error) {
	inner, _, err := m.ed3kInner()
	if err != nil {
		return 0, err
	}
	return inner.StoreEd3kSource(ctx, r, lim, now)
}

// StoreEd3kKeyword stores on the database engine and mirrors to Manticore.
// For remote database engines, Manticore writes are batched asynchronously to
// avoid stalling stores on WAN round-trips; for MemoryEngine tests they sync
// immediately so subsequent reads observe the update deterministically.
func (m *ManticoreEngine) StoreEd3kKeyword(ctx context.Context, r Ed3kKeyword, lim Ed3kLimits, now time.Time, verify func() error) (Ed3kResult, error) {
	inner, src, err := m.ed3kInner()
	if err != nil {
		return 0, err
	}
	res, err := inner.StoreEd3kKeyword(ctx, r, lim, now, verify)
	if err != nil || res != Ed3kStored {
		return res, err
	}
	if !m.up.Load() || !m.ed3k.tableReady.Load() {
		return res, nil
	}
	if !m.ed3kAsyncWrites() {
		if err := m.ed3kSyncFile(ctx, src, r.Target, r.Root); err != nil {
			m.ed3k.ready.Store(false)
			m.setError(fmt.Errorf("ed3k mirror write: %w", err))
			m.spawnEd3kRebuild(src)
		}
		return res, nil
	}
	m.enqueueEd3kKeyword(r, src)
	return res, nil
}

// StoreEd3kKeywordsBatch stores multiple KEYWORD records in bulk on the inner
// engine and mirrors stored records to Manticore.
func (m *ManticoreEngine) StoreEd3kKeywordsBatch(ctx context.Context, items []Ed3kKeywordBatchItem, lim Ed3kLimits, now time.Time) ([]Ed3kResult, error) {
	inner, src, err := m.ed3kInner()
	if err != nil {
		return nil, err
	}
	results, err := StoreEd3kKeywordsBatch(ctx, inner, items, lim, now)
	if err != nil || !m.up.Load() || !m.ed3k.tableReady.Load() {
		return results, err
	}
	if !m.ed3kAsyncWrites() {
		seen := make(map[[48]byte]struct{}, len(items))
		for i, res := range results {
			if res != Ed3kStored {
				continue
			}
			var k [48]byte
			copy(k[:16], items[i].Record.Target[:])
			copy(k[16:], items[i].Record.Root[:])
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			if serr := m.ed3kSyncFile(ctx, src, items[i].Record.Target, items[i].Record.Root); serr != nil {
				m.ed3k.ready.Store(false)
				m.setError(fmt.Errorf("ed3k mirror write: %w", serr))
				m.spawnEd3kRebuild(src)
				break
			}
		}
		return results, nil
	}
	for i, res := range results {
		if res == Ed3kStored {
			m.enqueueEd3kKeyword(items[i].Record, src)
		}
	}
	return results, nil
}

// StoreEd3kSourcesBatch delegates batched source stores to the inner engine.
func (m *ManticoreEngine) StoreEd3kSourcesBatch(ctx context.Context, recs []Ed3kSource, lim Ed3kLimits, now time.Time) ([]Ed3kResult, error) {
	inner, _, err := m.ed3kInner()
	if err != nil {
		return nil, err
	}
	return StoreEd3kSourcesBatch(ctx, inner, recs, lim, now)
}

// KeepEd3kSourcesBatch delegates batched keep renewals to the inner engine.
func (m *ManticoreEngine) KeepEd3kSourcesBatch(ctx context.Context, keptBys []string, until time.Time) error {
	inner, _, err := m.ed3kInner()
	if err != nil {
		return err
	}
	return KeepEd3kSourcesBatch(ctx, inner, keptBys, until)
}

// StoreEd3kNote is the database engine's.
func (m *ManticoreEngine) StoreEd3kNote(ctx context.Context, r Ed3kNote, lim Ed3kLimits, now time.Time, verify func() error) (Ed3kResult, error) {
	inner, _, err := m.ed3kInner()
	if err != nil {
		return 0, err
	}
	return inner.StoreEd3kNote(ctx, r, lim, now, verify)
}

// SearchEd3kSources is the database engine's.
func (m *ManticoreEngine) SearchEd3kSources(ctx context.Context, target [16]byte, offset, limit int, now time.Time) ([]Ed3kSource, bool, error) {
	inner, _, err := m.ed3kInner()
	if err != nil {
		return nil, false, err
	}
	return inner.SearchEd3kSources(ctx, target, offset, limit, now)
}

// SearchEd3kKeywords runs a search that names words on Manticore, any other on
// the database engine.
func (m *ManticoreEngine) SearchEd3kKeywords(ctx context.Context, target [16]byte, q Ed3kQuery, offset, limit int, now time.Time) (Ed3kKeywordPage, error) {
	inner, src, err := m.ed3kInner()
	if err != nil {
		return Ed3kKeywordPage{}, err
	}
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		return Ed3kKeywordPage{}, nil
	}
	if len(q.All) == 0 || !m.ed3k.ready.Load() || offset+limit+1 > ed3kManticoreMaxMatches {
		return inner.SearchEd3kKeywords(ctx, target, q, offset, limit, now)
	}
	p, err := m.ed3kSearch(ctx, src, target, q, offset, limit, now)
	if err == nil {
		m.ed3k.matched.Add(1)
		return p, nil
	}
	m.failures.Add(1)
	m.ed3k.fallback.Add(1)
	m.setError(fmt.Errorf("ed3k search: %w", err))
	m.warn("manticore: ed3k keyword search failed, running it on the database: %v", err)
	return inner.SearchEd3kKeywords(ctx, target, q, offset, limit, now)
}

// SearchEd3kNotes is the database engine's.
func (m *ManticoreEngine) SearchEd3kNotes(ctx context.Context, target [16]byte, offset, limit int, now time.Time) ([]Ed3kNote, bool, error) {
	inner, _, err := m.ed3kInner()
	if err != nil {
		return nil, false, err
	}
	return inner.SearchEd3kNotes(ctx, target, offset, limit, now)
}

// KeepEd3kSources is the database engine's.
func (m *ManticoreEngine) KeepEd3kSources(ctx context.Context, keptBy string, until time.Time) error {
	inner, _, err := m.ed3kInner()
	if err != nil {
		return err
	}
	return inner.KeepEd3kSources(ctx, keptBy, until)
}

// ReleaseEd3kSourcesByPrefix is the database engine's.
func (m *ManticoreEngine) ReleaseEd3kSourcesByPrefix(ctx context.Context, prefix string) error {
	inner, _, err := m.ed3kInner()
	if err != nil {
		return err
	}
	return inner.ReleaseEd3kSourcesByPrefix(ctx, prefix)
}

// Ed3kTarget is the database engine's.
func (m *ManticoreEngine) Ed3kTarget(ctx context.Context, kind uint8, target [16]byte, now time.Time) (int, bool, error) {
	inner, _, err := m.ed3kInner()
	if err != nil {
		return 0, false, err
	}
	return inner.Ed3kTarget(ctx, kind, target, now)
}

// ReleaseEd3kSources is the database engine's.
func (m *ManticoreEngine) ReleaseEd3kSources(ctx context.Context, keptBy string) error {
	inner, _, err := m.ed3kInner()
	if err != nil {
		return err
	}
	return inner.ReleaseEd3kSources(ctx, keptBy)
}

// ExpireEd3k sweeps the database engine, drops expired documents, and rebuilds
// the table when the paging secret changed or after a startup outage.
func (m *ManticoreEngine) ExpireEd3k(ctx context.Context, now time.Time) (int, error) {
	inner, src, err := m.ed3kInner()
	if err != nil {
		return 0, err
	}
	n, err := inner.ExpireEd3k(ctx, now)
	if err != nil || !m.up.Load() {
		return n, err
	}
	if !m.ed3k.tableReady.Load() {
		m.ed3kOnSetup()
		return n, nil
	}
	if _, err := m.db.ExecContext(ctx, "DELETE FROM "+m.Ed3kTable()+" WHERE expires<=?", now.UnixMilli()); err != nil {
		m.setError(fmt.Errorf("ed3k mirror expiry: %w", err))
	}
	secret, err := src.ed3kPageSecret(ctx, now)
	if err != nil {
		return n, nil
	}
	m.ed3k.mu.Lock()
	changed := !bytes.Equal(secret, m.ed3k.secret)
	m.ed3k.mu.Unlock()
	if changed {
		m.spawnEd3kRebuild(src)
	}
	return n, nil
}

// Ed3kBridge is the database engine's.
func (m *ManticoreEngine) Ed3kBridge(ctx context.Context, ed2k [16]byte, limit int, now time.Time) ([]Ed3kBridgeSource, error) {
	inner, _, err := m.ed3kInner()
	if err != nil {
		return nil, err
	}
	return inner.Ed3kBridge(ctx, ed2k, limit, now)
}

// Ed3kStats is the database engine's.
func (m *ManticoreEngine) Ed3kStats(ctx context.Context, now time.Time) (Ed3kStats, error) {
	inner, _, err := m.ed3kInner()
	if err != nil {
		return Ed3kStats{}, err
	}
	return inner.Ed3kStats(ctx, now)
}

func (m *ManticoreEngine) ed3kInner() (Ed3kStore, ed3kMirrorSource, error) {
	inner, ok := m.Engine.(Ed3kStore)
	src, ok2 := m.Engine.(ed3kMirrorSource)
	if !ok || !ok2 {
		return nil, nil, errors.New("manticore: the wrapped engine has no ed3k store")
	}
	return inner, src, nil
}

func (m *ManticoreEngine) ed3kCreateTable(ctx context.Context) error {
	if err := m.db.PingContext(ctx); err != nil {
		return fmt.Errorf("connecting to %s: %w", m.cfg.DSN, err)
	}
	if old := !m.cfg.Recreate && m.ed3kOldTable(ctx); m.cfg.Recreate || old {
		if m.migrationsDeferred.Load() {
			return fmt.Errorf("%w (%s)", errManticoreMigrationDeferred, m.Ed3kTable())
		}
		if old {
			logging.Warnf("manticore: starting migration of table %s: recreating it in the current layout; it refills at start", m.Ed3kTable())
		}
		if _, err := m.db.ExecContext(ctx, "DROP TABLE IF EXISTS "+m.Ed3kTable()); err != nil {
			return fmt.Errorf("manticore: dropping %s: %w", m.Ed3kTable(), err)
		}
	}
	// Display-only blobs (root, pubkey, base64 signed) live in Manticore's compressed
	// docstore (`text stored`), keeping RAM attributes strictly to filter/sort keys.
	_, err := m.db.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS "+m.Ed3kTable()+` (
		terms text indexed,
		root text stored,
		pubkey text stored,
		signed text stored,
		target_hi bigint,
		target_lo bigint,
		file_key bigint,
		page_key string attribute,
		ext string attribute,
		codec string attribute,
		size bigint,
		sources bigint,
		expires bigint,
		duration bigint,
		bitrate bigint
	) charset_table='0..9, a..z' min_word_len='1'`)
	if err != nil {
		return fmt.Errorf("manticore: creating %s: %w", m.Ed3kTable(), err)
	}
	return nil
}

// spawnEd3kRebuild schedules a tracked background rebuild, ensuring dirty rebuild
// requests arriving mid-rebuild are never dropped and Close() waits cleanly.
func (m *ManticoreEngine) spawnEd3kRebuild(src ed3kMirrorSource) {
	m.ed3k.rebuildDirty.Store(true)
	if m.stopCtx.Err() != nil {
		return
	}
	if !m.ed3k.rebuilding.CompareAndSwap(false, true) {
		return
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		defer m.ed3k.rebuilding.Store(false)
		for m.ed3k.rebuildDirty.Swap(false) {
			if m.stopCtx.Err() != nil {
				return
			}
			ctx, cancel := context.WithTimeout(m.stopCtx, time.Hour)
			err := m.ed3kRebuildLocked(ctx, src)
			cancel()
			if err != nil {
				if m.stopCtx.Err() != nil {
					return
				}
				m.setError(fmt.Errorf("ed3k mirror rebuild: %w", err))
				m.warn("manticore: rebuilding %s: %v", m.Ed3kTable(), err)
				return
			}
		}
	}()
}

// ed3kRebuild empties the table and writes every live record again synchronously.
func (m *ManticoreEngine) ed3kRebuild(ctx context.Context, src ed3kMirrorSource) error {
	m.ed3k.rebuildDirty.Store(true)
	if !m.ed3k.rebuilding.CompareAndSwap(false, true) {
		return nil
	}
	defer m.ed3k.rebuilding.Store(false)
	for m.ed3k.rebuildDirty.Swap(false) {
		if err := m.ed3kRebuildLocked(ctx, src); err != nil {
			return err
		}
	}
	return nil
}

func (m *ManticoreEngine) ed3kRebuildLocked(ctx context.Context, src ed3kMirrorSource) error {
	m.ed3k.ready.Store(false)
	now := time.Now()
	secret, err := src.ed3kPageSecret(ctx, now)
	if err != nil {
		return err
	}
	// Stores that land while the table fills write with the new secret too.
	m.ed3k.mu.Lock()
	m.ed3k.secret = secret
	m.ed3k.mu.Unlock()
	if _, err := m.db.ExecContext(ctx, "TRUNCATE TABLE "+m.Ed3kTable()); err != nil {
		return err
	}
	var batch []Ed3kKeyword
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		err := m.ed3kReplace(ctx, secret, batch)
		batch = batch[:0]
		return err
	}
	err = src.ed3kEachKeyword(ctx, now, func(r Ed3kKeyword) error {
		batch = append(batch, r)
		if len(batch) >= m.cfg.BatchSize {
			return flush()
		}
		return nil
	})
	if err == nil {
		err = flush()
	}
	if err != nil {
		return err
	}
	m.ed3k.ready.Store(true)
	return nil
}

// ed3kSyncFile writes the kept records of one file over its documents, serialized
// per (target, root) so concurrent stores cannot race their DELETE NOT IN.
func (m *ManticoreEngine) ed3kSyncFile(ctx context.Context, src ed3kMirrorSource, target [16]byte, root [32]byte) error {
	var gateKey [48]byte
	copy(gateKey[:16], target[:])
	copy(gateKey[16:], root[:])
	defer m.ed3k.fileGate.lock(gateKey[:])()

	recs, err := src.ed3kFileKeywords(ctx, target, root)
	if err != nil {
		return err
	}
	m.ed3k.mu.Lock()
	secret := m.ed3k.secret
	m.ed3k.mu.Unlock()
	if secret == nil {
		return nil // not filled yet; the rebuild writes it
	}
	if len(recs) > 0 {
		if err := m.ed3kReplace(ctx, secret, recs); err != nil {
			return err
		}
	}
	keep := make([]string, 0, len(recs))
	for _, r := range recs {
		keep = append(keep, fmt.Sprint(m.ed3kDocID(r)))
	}
	tHi, tLo, _ := splitHash128(target[:])
	fKey := m.ed3kFileKey(target, root)
	q := "DELETE FROM " + m.Ed3kTable() + " WHERE target_hi=? AND target_lo=? AND file_key=?"
	if len(keep) > 0 {
		q += " AND id NOT IN (" + strings.Join(keep, ",") + ")"
	}
	_, err = m.db.ExecContext(ctx, q, tHi, tLo, fKey)
	return err
}

func (m *ManticoreEngine) ed3kReplace(ctx context.Context, secret []byte, recs []Ed3kKeyword) error {
	var b strings.Builder
	args := make([]any, 0, len(recs)*16)
	b.WriteString("REPLACE INTO " + m.Ed3kTable() + ` (id, terms, root, pubkey, signed, target_hi, target_lo, file_key,
		page_key, ext, codec, size, sources, expires, duration, bitrate) VALUES `)
	for i, r := range recs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString("(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
		page := Ed3kPageKey(secret, r.Root[:], r.PubKey[:])
		tHi, tLo, _ := splitHash128(r.Target[:])
		args = append(args,
			m.ed3kDocID(r),
			ed3kTerms(r.Words, r.Langs, r.SubLangs),
			hex.EncodeToString(r.Root[:]),
			hex.EncodeToString(r.PubKey[:]),
			base64.RawStdEncoding.EncodeToString(r.Signed),
			tHi,
			tLo,
			m.ed3kFileKey(r.Target, r.Root),
			hex.EncodeToString(page[:]),
			r.Ext,
			r.Codec,
			int64(clampInt64(r.Size)),
			int64(r.Sources),
			r.Expires.UnixMilli(),
			int64(r.Duration),
			int64(r.Bitrate),
		)
	}
	wctx, cancel := context.WithTimeout(ctx, manticoreWriteTimeout)
	defer cancel()
	_, err := m.db.ExecContext(wctx, b.String(), args...)
	return err
}

func (m *ManticoreEngine) ed3kSearch(ctx context.Context, src ed3kMirrorSource, target [16]byte, q Ed3kQuery, offset, limit int, now time.Time) (p Ed3kKeywordPage, err error) {
	// Run Ed3kTarget (remote DB) concurrently with the Manticore keyword query so
	// search latency is max(DB RTT, Manticore RTT) instead of their sum.
	type targetRes struct {
		files int
		spill bool
		err   error
	}
	tCh := make(chan targetRes, 1)
	go func() {
		files, spill, terr := src.Ed3kTarget(ctx, Ed3kKindKeyword, target, now)
		tCh <- targetRes{files: files, spill: spill, err: terr}
	}()

	match := make([]string, 0, len(q.All)+len(q.None))
	for _, w := range q.All {
		match = append(match, ed3kTerm(w))
	}
	for _, w := range q.None {
		match = append(match, "-"+ed3kTerm(w))
	}
	if len(q.Langs) > 0 {
		match = append(match, "("+strings.Join(ed3kLangTerms("l", q.Langs), " | ")+")")
	}
	if len(q.SubLangs) > 0 {
		match = append(match, "("+strings.Join(ed3kLangTerms("s", q.SubLangs), " | ")+")")
	}
	tHi, tLo, _ := splitHash128(target[:])
	where := []string{"MATCH(?)", "target_hi=?", "target_lo=?", "expires>?"}
	args := []any{strings.Join(match, " "), tHi, tLo, now.UnixMilli()}
	if q.MinSize > 0 {
		where, args = append(where, "size>=?"), append(args, int64(clampInt64(q.MinSize)))
	}
	if q.MaxSize > 0 {
		where, args = append(where, "size<=?"), append(args, int64(clampInt64(q.MaxSize)))
	}
	if q.MinSources > 0 {
		where, args = append(where, "sources>=?"), append(args, int64(q.MinSources))
	}
	if exts := q.ExtList(); len(exts) > 0 {
		where = append(where, "ext IN (?"+strings.Repeat(",?", len(exts)-1)+")")
		for _, e := range exts {
			args = append(args, e)
		}
	}
	if q.MinDuration > 0 {
		where, args = append(where, "duration>=?"), append(args, int64(q.MinDuration))
	}
	if q.MinBitrate > 0 {
		where, args = append(where, "bitrate>=?"), append(args, int64(q.MinBitrate))
	}
	if q.Codec != "" {
		where, args = append(where, "codec=?"), append(args, q.Codec)
	}
	args = append(args, offset, limit+1, offset+limit+1, m.cfg.Timeout.Milliseconds())
	// The search circuit of the file index: a silent Manticore refuses ed3k
	// searches as well, and they fall back to the database at once.
	sctx, done, err := m.guard.acquireFrom(ctx, m.cfg.Timeout+time.Second)
	if err != nil {
		<-tCh
		return p, err
	}
	defer func() { done(err) }()
	rows, err := m.db.QueryContext(sctx, `SELECT root, pubkey, signed, ext, codec,
		size, sources, expires, duration, bitrate FROM `+m.Ed3kTable()+` WHERE `+strings.Join(where, " AND ")+
		` ORDER BY page_key ASC LIMIT ?,? OPTION max_matches=?, max_query_time=?`, args...)
	if err != nil {
		<-tCh
		return p, err
	}
	defer rows.Close()
	for rows.Next() {
		var root, pub, signedB64 string
		var size, sources, exp, duration, bitrate int64
		r := Ed3kKeyword{Target: target}
		if err := rows.Scan(&root, &pub, &signedB64, &r.Ext, &r.Codec,
			&size, &sources, &exp, &duration, &bitrate); err != nil {
			<-tCh
			return p, err
		}
		if err := ed3kUnhex(r.Root[:], root); err != nil {
			<-tCh
			return p, err
		}
		if err := ed3kUnhex(r.PubKey[:], pub); err != nil {
			<-tCh
			return p, err
		}
		if r.Signed, err = base64.RawStdEncoding.DecodeString(signedB64); err != nil {
			<-tCh
			return p, err
		}
		r.Size, r.Sources = uint64(size), uint32(sources)
		r.Duration, r.Bitrate = uint32(duration), uint32(bitrate)
		r.Expires = time.UnixMilli(exp)
		p.Records = append(p.Records, r)
	}
	if err := rows.Err(); err != nil {
		<-tCh
		return p, err
	}
	if len(p.Records) > limit {
		p.Records, p.More = p.Records[:limit], true
	}
	tr := <-tCh
	if tr.err != nil {
		return p, tr.err
	}
	p.Files, p.Spill = tr.files, tr.spill
	return p, nil
}

// ed3kDocID is a record's keyed document id: one per (target, file, publisher).
func (m *ManticoreEngine) ed3kDocID(r Ed3kKeyword) uint64 {
	return m.key([]byte("ed3k_doc"), r.Target[:], r.Root[:], r.PubKey[:])
}

// ed3kFileKey is a keyed grouping key for (target, root) used by ed3kSyncFile.
func (m *ManticoreEngine) ed3kFileKey(target [16]byte, root [32]byte) uint64 {
	return m.key([]byte("ed3k_file"), target[:], root[:])
}

// ed3kTerms is the indexed field: one token per distinct word and per audio
// and subtitle language.
func ed3kTerms(words, langs, subLangs []string) string {
	seen := map[string]bool{}
	out := make([]string, 0, len(words))
	for _, w := range words {
		if t := ed3kTerm(w); !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	out = append(out, ed3kLangTerms("l", langs)...)
	out = append(out, ed3kLangTerms("s", subLangs)...)
	return strings.Join(out, " ")
}

// ed3kLangTerms are the tokens of languages: prefix "l" (audio) or "s" (subtitles)
// where a word has "w", so that the word "de" and the language de stay apart.
func ed3kLangTerms(prefix string, langs []string) []string {
	out := make([]string, len(langs))
	for i, l := range langs {
		out[i] = prefix + ed3kTerm(l)[1:]
	}
	return out
}

// ed3kTerm is the token of one word: "w" and 16 hex digits of its BLAKE3 hash,
// which Manticore's charset keeps as one word.
func ed3kTerm(w string) string {
	h := blake3.Sum256([]byte(w))
	return "w" + hex.EncodeToString(h[:8])
}

func ed3kUnhex(dst []byte, s string) error {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(dst) {
		return fmt.Errorf("manticore: bad hex attribute %q", s)
	}
	copy(dst, b)
	return nil
}

// ed3kOldTable reports a mirror table of an older build (before compact docstore
// columns target_hi/file_key). The mirror is refilled at start, so it is recreated.
func (m *ManticoreEngine) ed3kOldTable(ctx context.Context) bool {
	rows, err := m.db.QueryContext(ctx, "DESCRIBE "+m.Ed3kTable())
	if err != nil {
		return false // no table yet
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	vals := make([]sql.RawBytes, len(cols))
	dest := make([]any, len(cols))
	for i := range vals {
		dest[i] = &vals[i]
	}
	seen := false
	hasTargetHi := false
	hasFileKey := false
	for rows.Next() {
		if rows.Scan(dest...) != nil {
			return false
		}
		seen = true
		switch string(vals[0]) {
		case "target_hi":
			hasTargetHi = true
		case "file_key":
			hasFileKey = true
		}
	}
	return seen && !(hasTargetHi && hasFileKey)
}

func (m *ManticoreEngine) ed3kAsyncWrites() bool {
	switch UnwrapEngine(m.Engine).(type) {
	case *MySQLEngine, *MongoDBEngine:
		return true
	}
	return false
}

func (m *ManticoreEngine) enqueueEd3kKeyword(r Ed3kKeyword, src ed3kMirrorSource) {
	m.ed3k.writeOnce.Do(func() {
		m.ed3k.writeCh = make(chan Ed3kKeyword, ed3kWriteQueueSize)
		m.wg.Add(1)
		go m.ed3kWriteLoop(src)
	})
	select {
	case m.ed3k.writeCh <- r:
	default:
		// Queue full: trigger a background rebuild so the mirror stays consistent.
		m.ed3k.ready.Store(false)
		m.spawnEd3kRebuild(src)
	}
}

func (m *ManticoreEngine) ed3kWriteLoop(src ed3kMirrorSource) {
	defer m.wg.Done()
	ticker := time.NewTicker(ed3kWriteFlushInterval)
	defer ticker.Stop()
	var pending []Ed3kKeyword
	flush := func(ctx context.Context) {
		if len(pending) == 0 {
			return
		}
		batch := pending
		pending = nil
		if !m.up.Load() || !m.ed3k.tableReady.Load() {
			return
		}
		m.ed3k.mu.Lock()
		secret := m.ed3k.secret
		m.ed3k.mu.Unlock()
		if secret == nil {
			return
		}
		// Mirror the files the batch touched from the database's kept records, not
		// the queued ones: a store that took another publisher's place evicted a
		// record whose document must go too. One read per chunk of files.
		files := ed3kBatchFiles(batch)
		for start := 0; start < len(files); start += m.cfg.BatchSize {
			chunk := files[start:min(start+m.cfg.BatchSize, len(files))]
			if err := m.ed3kSyncFiles(ctx, src, secret, chunk); err != nil {
				if m.stopCtx.Err() == nil {
					m.ed3k.ready.Store(false)
					m.setError(fmt.Errorf("ed3k mirror write: %w", err))
					m.spawnEd3kRebuild(src)
				}
				return
			}
		}
	}
	for {
		select {
		case r := <-m.ed3k.writeCh:
			pending = append(pending, r)
			if len(pending) >= m.cfg.BatchSize {
				flush(m.stopCtx)
			}
		case <-ticker.C:
			flush(m.stopCtx)
		case <-m.stop:
			drainCtx, cancel := context.WithTimeout(context.Background(), manticoreCloseDrainTimeout)
			defer cancel()
			for drainCtx.Err() == nil {
				select {
				case r := <-m.ed3k.writeCh:
					pending = append(pending, r)
					if len(pending) >= m.cfg.BatchSize {
						flush(drainCtx)
					}
				default:
					flush(drainCtx)
					return
				}
			}
			return
		}
	}
}

// ed3kBatchFiles lists the distinct files of queued records, in queue order.
func ed3kBatchFiles(batch []Ed3kKeyword) []ed3kFileRef {
	seen := make(map[ed3kFileRef]struct{}, len(batch))
	files := make([]ed3kFileRef, 0, len(batch))
	for _, r := range batch {
		f := ed3kFileRef{Target: r.Target, Root: r.Root}
		if _, dup := seen[f]; dup {
			continue
		}
		seen[f] = struct{}{}
		files = append(files, f)
	}
	return files
}

// ed3kSyncFiles is ed3kSyncFile for many files at a fixed cost: one database
// read of their kept records, one Manticore read of their documents, one REPLACE
// per BatchSize records and one DELETE of the documents no longer kept (records
// another publisher evicted, or that expired or were replaced).
func (m *ManticoreEngine) ed3kSyncFiles(ctx context.Context, src ed3kMirrorSource, secret []byte, files []ed3kFileRef) error {
	recs, err := src.ed3kFilesKeywords(ctx, files)
	if err != nil {
		return err
	}
	for start := 0; start < len(recs); start += m.cfg.BatchSize {
		if err := m.ed3kReplace(ctx, secret, recs[start:min(start+m.cfg.BatchSize, len(recs))]); err != nil {
			return err
		}
	}
	keep := make(map[uint64]struct{}, len(recs))
	for _, r := range recs {
		keep[m.ed3kDocID(r)] = struct{}{}
	}
	marks := make([]string, 0, len(files))
	args := make([]any, 0, len(files))
	for _, f := range files {
		marks = append(marks, "?")
		args = append(args, m.ed3kFileKey(f.Target, f.Root))
	}
	// Room for every document of these files with plenty to spare: a file keeps
	// KeywordPlaces (3) records, so more than this means a broken mirror, which
	// the next rebuild repairs.
	limit := max(len(files)*16, 64)
	q := fmt.Sprintf("SELECT id FROM %s WHERE file_key IN (%s) LIMIT %d OPTION max_matches=%d",
		m.Ed3kTable(), strings.Join(marks, ","), limit, limit)
	rctx, cancel := context.WithTimeout(ctx, manticoreWriteTimeout)
	defer cancel()
	rows, err := m.db.QueryContext(rctx, q, args...)
	if err != nil {
		return err
	}
	var stale []string
	for rows.Next() {
		var id uint64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return err
		}
		if _, ok := keep[id]; !ok {
			stale = append(stale, strconv.FormatUint(id, 10))
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(stale) == 0 {
		return nil
	}
	_, err = m.db.ExecContext(rctx, "DELETE FROM "+m.Ed3kTable()+" WHERE id IN ("+strings.Join(stale, ",")+")")
	return err
}
