package storage

import (
	"bytes"
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"enode/ed3k/ident"
	"enode/logging"
)

//go:embed ed3k_mysql.sql
var ed3kMySQLDDL string

// mysqlEd3k is the MySQLEngine's ed3k state: the paging secret as last read.
type mysqlEd3k struct {
	mu       sync.Mutex
	secret   []byte
	loadedAt time.Time
	total    int
	totalAt  time.Time
}

// ed3kSecretReload is how often an instance re-reads the paging secret that
// another instance on the same database may have replaced.
const ed3kSecretReload = time.Minute

// ed3kExpireBatch is how many rows one expiry statement deletes.
const ed3kExpireBatch = 5000

// InitEd3k creates the ed3k tables when missing and loads the paging secret.
func (m *MySQLEngine) InitEd3k(ctx context.Context) error {
	if err := m.ensureDB(); err != nil {
		return err
	}
	for _, stmt := range splitSQLStatements(ed3kMySQLDDL) {
		if _, err := m.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("mysql create ed3k tables: %w", err)
		}
	}
	if err := m.ed3kAddColumns(ctx); err != nil {
		return err
	}
	_, err := m.ed3kSecret(ctx, time.Now(), true)
	return err
}

// StoreEd3kSource stores or renews a SOURCE record.
func (m *MySQLEngine) StoreEd3kSource(ctx context.Context, r Ed3kSource, lim Ed3kLimits, now time.Time) (Ed3kResult, error) {
	if err := m.ensureDB(); err != nil {
		return 0, err
	}
	lim = lim.WithDefaults()
	secret, err := m.ed3kSecret(ctx, now, false)
	if err != nil {
		return 0, err
	}
	nowMs := now.UnixMilli()
	total := m.ed3kTotal(ctx, now)
	if err := m.ed3kEnsureTarget(ctx, Ed3kKindSource, r.Target, now); err != nil {
		return 0, err
	}
	var result Ed3kResult
	err = m.ed3kTx(ctx, "ed3k store source", func(ctx context.Context, tx *sql.Tx) error {
		tid, _, err := ed3kLockTarget(ctx, tx, Ed3kKindSource, r.Target, now)
		if err != nil {
			return err
		}
		v := ed3kSourceView{Total: total}
		var held Ed3kSource
		switch err := tx.QueryRowContext(ctx, `SELECT host, site FROM ed3k_sources WHERE target=? AND node_id=?`,
			r.Target[:], r.NodeID[:]).Scan(&held.Host, &held.Site); {
		case err == nil:
			v.Held = &held
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		// Renewal from the same host and site always succeeds without counting.
		if v.Held == nil || v.Held.Host != r.Host || v.Held.Site != r.Site {
			if err := tx.QueryRowContext(ctx, `SELECT
				(SELECT COUNT(*) FROM ed3k_sources WHERE target=?),
				(SELECT COUNT(*) FROM ed3k_sources WHERE target=? AND host=? AND node_id<>?),
				(SELECT COUNT(*) FROM ed3k_sources WHERE target=? AND site=? AND node_id<>?),
				(SELECT COUNT(*) FROM ed3k_sources WHERE host=?) + (SELECT COUNT(*) FROM ed3k_keywords WHERE host=?) + (SELECT COUNT(*) FROM ed3k_notes WHERE host=?),
				(SELECT COUNT(*) FROM ed3k_sources WHERE site=?) + (SELECT COUNT(*) FROM ed3k_keywords WHERE site=?) + (SELECT COUNT(*) FROM ed3k_notes WHERE site=?)`,
				r.Target[:], r.Target[:], r.Host, r.NodeID[:], r.Target[:], r.Site, r.NodeID[:],
				r.Host, r.Host, r.Host, r.Site, r.Site, r.Site).Scan(
				&v.Count, &v.HostCount, &v.SiteCount, &v.HostTotal, &v.SiteTotal); err != nil {
				return err
			}
			// Only probe evictable kept records when the target is actually full.
			if v.Held == nil && v.Count >= lim.SourcesPerTarget {
				var evictable int
				if err := tx.QueryRowContext(ctx,
					`SELECT EXISTS(SELECT 1 FROM ed3k_sources WHERE target=? AND lifetime_end<? AND node_id<>?)`,
					r.Target[:], nowMs, r.NodeID[:]).Scan(&evictable); err != nil {
					return err
				}
				v.Evictable = evictable > 0
			}
		}
		d := decideSource(v, r, lim)
		result = d.Result
		if d.Full {
			if _, err := tx.ExecContext(ctx, `UPDATE ed3k_targets SET full_at=?, updated_at=? WHERE id=?`, nowMs, now.UTC(), tid); err != nil {
				return err
			}
		}
		if d.Result != Ed3kStored {
			return nil
		}
		if d.Evict {
			if _, err := tx.ExecContext(ctx, `DELETE FROM ed3k_sources WHERE target=? AND lifetime_end<? AND node_id<>? ORDER BY lifetime_end LIMIT 1`,
				r.Target[:], nowMs, r.NodeID[:]); err != nil {
				return err
			}
		}
		page := Ed3kPageKey(secret, r.NodeID[:])
		_, err = tx.ExecContext(ctx, `INSERT INTO ed3k_sources
			(target,node_id,peer,host,site,ep4,ed2k_cap,lifetime_end,expires,kept_by,page_key,created_at,updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON DUPLICATE KEY UPDATE peer=VALUES(peer), host=VALUES(host), site=VALUES(site), ep4=VALUES(ep4),
			ed2k_cap=VALUES(ed2k_cap), lifetime_end=VALUES(lifetime_end), expires=VALUES(expires),
			kept_by=VALUES(kept_by), page_key=VALUES(page_key), updated_at=VALUES(updated_at)`,
			r.Target[:], r.NodeID[:], r.Peer, r.Host, r.Site, ed3kEP4(r), r.ED2K, r.LifetimeEnd.UnixMilli(),
			r.LifetimeEnd.UnixMilli(), nullString(r.KeptBy), page[:], now.UTC(), now.UTC())
		return err
	})
	return result, err
}

// StoreEd3kKeyword stores a KEYWORD record.
func (m *MySQLEngine) StoreEd3kKeyword(ctx context.Context, r Ed3kKeyword, lim Ed3kLimits, now time.Time, verify func() error) (Ed3kResult, error) {
	res, err := m.StoreEd3kKeywordsBatch(ctx, []Ed3kKeywordBatchItem{{Record: r, Verify: verify}}, lim, now)
	if err != nil {
		return 0, err
	}
	return res[0], nil
}

// StoreEd3kKeywordsBatch stores multiple KEYWORD records in one transaction per
// target: pre-checks byte-identical records and runs Ed25519 verify() outside
// DB locks, then locks the target once, loads held rows + limits in 2 queries,
// decides all items in memory, and writes all replacements/inserts in bulk.
func (m *MySQLEngine) StoreEd3kKeywordsBatch(ctx context.Context, items []Ed3kKeywordBatchItem, lim Ed3kLimits, now time.Time) ([]Ed3kResult, error) {
	if len(items) == 0 {
		return nil, nil
	}
	if err := m.ensureDB(); err != nil {
		return nil, err
	}
	lim = lim.WithDefaults()
	secret, err := m.ed3kSecret(ctx, now, false)
	if err != nil {
		return nil, err
	}
	out := make([]Ed3kResult, len(items))
	// Fast path: all items share one target, pubkey, host, and site (every KadRequest).
	target := items[0].Record.Target
	pubKey := items[0].Record.PubKey
	host := items[0].Record.Host
	site := items[0].Record.Site
	uniform := true
	for _, it := range items[1:] {
		if it.Record.Target != target || it.Record.PubKey != pubKey || it.Record.Host != host || it.Record.Site != site {
			uniform = false
			break
		}
	}
	if !uniform {
		for i, it := range items {
			res, err := m.storeEd3kKeywordsSingleTarget(ctx, []Ed3kKeywordBatchItem{it}, lim, now, secret)
			if err != nil {
				return out, err
			}
			out[i] = res[0]
		}
		return out, nil
	}
	return m.storeEd3kKeywordsSingleTarget(ctx, items, lim, now, secret)
}

// StoreEd3kSourcesBatch stores multiple SOURCE records (primary target + Also)
// in one transaction by ensuring targets in bulk, locking them in sorted order,
// aggregating existing counts in one query, and writing all upserts in bulk.
func (m *MySQLEngine) StoreEd3kSourcesBatch(ctx context.Context, recs []Ed3kSource, lim Ed3kLimits, now time.Time) ([]Ed3kResult, error) {
	if len(recs) == 0 {
		return nil, nil
	}
	if len(recs) == 1 {
		r, err := m.StoreEd3kSource(ctx, recs[0], lim, now)
		if err != nil {
			return nil, err
		}
		return []Ed3kResult{r}, nil
	}
	if err := m.ensureDB(); err != nil {
		return nil, err
	}
	lim = lim.WithDefaults()
	secret, err := m.ed3kSecret(ctx, now, false)
	if err != nil {
		return nil, err
	}
	// Check uniformity (same NodeID, Host, Site — always true for KadRequest + Also).
	nodeID := recs[0].NodeID
	host := recs[0].Host
	site := recs[0].Site
	for _, r := range recs[1:] {
		if r.NodeID != nodeID || r.Host != host || r.Site != site {
			out := make([]Ed3kResult, len(recs))
			for i, rec := range recs {
				res, serr := m.StoreEd3kSource(ctx, rec, lim, now)
				if serr != nil {
					return out, serr
				}
				out[i] = res
			}
			return out, nil
		}
	}

	nowMs := now.UnixMilli()
	nowUTC := now.UTC()
	total := m.ed3kTotal(ctx, now)

	// Deduplicate and sort target keys so FOR UPDATE locks acquire in a single
	// deterministic order across concurrent batches.
	uniqueTargets := make([][16]byte, 0, len(recs))
	seenTgt := make(map[[16]byte]struct{}, len(recs))
	for _, r := range recs {
		if _, dup := seenTgt[r.Target]; !dup {
			seenTgt[r.Target] = struct{}{}
			uniqueTargets = append(uniqueTargets, r.Target)
		}
	}
	slices.SortFunc(uniqueTargets, func(a, b [16]byte) int { return bytes.Compare(a[:], b[:]) })

	// Bulk-ensure target rows exist outside the transaction.
	ensureArgs := make([]any, 0, len(uniqueTargets)*4)
	for _, t := range uniqueTargets {
		tb := make([]byte, 16)
		copy(tb, t[:])
		ensureArgs = append(ensureArgs, Ed3kKindSource, tb, nowUTC, nowUTC)
	}
	if err := m.execRetry("ed3k ensure source targets batch", func() error {
		_, eerr := m.execContext(ctx,
			`INSERT IGNORE INTO ed3k_targets (kind,target,files,full_at,created_at,updated_at) VALUES `+
				sqlRows("(?,?,0,0,?,?)", len(uniqueTargets)),
			ensureArgs...)
		return eerr
	}); err != nil {
		return nil, err
	}

	tgtArgs := make([]any, len(uniqueTargets))
	for i, t := range uniqueTargets {
		tb := make([]byte, 16)
		copy(tb, t[:])
		tgtArgs[i] = tb
	}
	ph := sqlPlaceholders(len(uniqueTargets))
	out := make([]Ed3kResult, len(recs))

	err = m.ed3kTx(ctx, "ed3k store sources batch", func(ctx context.Context, tx *sql.Tx) error {
		// Lock all targets in sorted target order.
		lockArgs := append([]any{Ed3kKindSource}, tgtArgs...)
		rows, err := tx.QueryContext(ctx,
			`SELECT id, target FROM ed3k_targets WHERE kind=? AND target IN (`+ph+`) ORDER BY id FOR UPDATE`,
			lockArgs...)
		if err != nil {
			return err
		}
		targetIDs := make(map[[16]byte]uint64, len(uniqueTargets))
		for rows.Next() {
			var id uint64
			var tb []byte
			if err := rows.Scan(&id, &tb); err != nil {
				rows.Close()
				return err
			}
			var k [16]byte
			copy(k[:], tb)
			targetIDs[k] = id
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		// Ensure any target deleted by a concurrent sweeper between ensure and lock.
		for _, t := range uniqueTargets {
			if _, ok := targetIDs[t]; !ok {
				tid, _, lerr := ed3kLockTarget(ctx, tx, Ed3kKindSource, t, now)
				if lerr != nil {
					return lerr
				}
				targetIDs[t] = tid
			}
		}

		// Read existing held rows for this nodeID across all targets in 1 RTT.
		heldByTgt := make(map[[16]byte]*Ed3kSource, len(uniqueTargets))
		heldArgs := append([]any{nodeID[:]}, tgtArgs...)
		hRows, err := tx.QueryContext(ctx,
			`SELECT target, host, site FROM ed3k_sources WHERE node_id=? AND target IN (`+ph+`)`,
			heldArgs...)
		if err != nil {
			return err
		}
		for hRows.Next() {
			var tb []byte
			var h Ed3kSource
			if err := hRows.Scan(&tb, &h.Host, &h.Site); err != nil {
				hRows.Close()
				return err
			}
			var k [16]byte
			copy(k[:], tb)
			heldByTgt[k] = &h
		}
		hRows.Close()
		if err := hRows.Err(); err != nil {
			return err
		}

		// Check if any record actually needs per-target/address counts (non-renewal or changed host/site).
		needCounts := false
		for _, r := range recs {
			if h := heldByTgt[r.Target]; h == nil || h.Host != r.Host || h.Site != r.Site {
				needCounts = true
				break
			}
		}
		type tgtStat struct {
			count, hostCount, siteCount int
			evictable                   bool
		}
		stats := make(map[[16]byte]*tgtStat, len(uniqueTargets))
		var hostTotal, siteTotal int
		if needCounts {
			if hostTotal, siteTotal, err = ed3kAddressTotals(ctx, tx, host, site); err != nil {
				return err
			}
			cArgs := append([]any{nodeID[:], host, nodeID[:], site, nodeID[:], nowMs}, tgtArgs...)
			cRows, err := tx.QueryContext(ctx,
				`SELECT target, COUNT(*),
				  SUM(CASE WHEN node_id<>? AND host=? THEN 1 ELSE 0 END),
				  SUM(CASE WHEN node_id<>? AND site=? THEN 1 ELSE 0 END),
				  MAX(CASE WHEN node_id<>? AND lifetime_end<? THEN 1 ELSE 0 END)
				 FROM ed3k_sources WHERE target IN (`+ph+`) GROUP BY target`,
				cArgs...)
			if err != nil {
				return err
			}
			for cRows.Next() {
				var tb []byte
				var st tgtStat
				var ev int
				if err := cRows.Scan(&tb, &st.count, &st.hostCount, &st.siteCount, &ev); err != nil {
					cRows.Close()
					return err
				}
				st.evictable = ev > 0
				var k [16]byte
				copy(k[:], tb)
				stats[k] = &st
			}
			cRows.Close()
			if err := cRows.Err(); err != nil {
				return err
			}
		}

		// Decide all records in order, tracking in-memory mutations across the batch.
		var fullIDs []any
		var evictTargets [][16]byte
		upserts := make(map[[16]byte]Ed3kSource, len(recs))
		upsertOrder := make([][16]byte, 0, len(recs))
		for i, r := range recs {
			st := stats[r.Target]
			if st == nil {
				st = &tgtStat{}
				stats[r.Target] = st
			}
			v := ed3kSourceView{
				Held:      heldByTgt[r.Target],
				Count:     st.count,
				HostCount: st.hostCount,
				SiteCount: st.siteCount,
				HostTotal: hostTotal,
				SiteTotal: siteTotal,
				Total:     total,
				Evictable: st.evictable,
			}
			d := decideSource(v, r, lim)
			out[i] = d.Result
			if d.Full {
				fullIDs = append(fullIDs, targetIDs[r.Target])
			}
			if d.Result != Ed3kStored {
				continue
			}
			if d.Evict {
				evictTargets = append(evictTargets, r.Target)
				st.evictable = false
			} else if v.Held == nil {
				st.count++
				total++
				hostTotal++
				siteTotal++
			} else {
				if v.Held.Host != r.Host {
					hostTotal++
				}
				if v.Held.Site != r.Site {
					siteTotal++
				}
			}
			cp := r
			heldByTgt[r.Target] = &cp
			if _, exists := upserts[r.Target]; !exists {
				upsertOrder = append(upsertOrder, r.Target)
			}
			upserts[r.Target] = r
		}

		if len(fullIDs) > 0 {
			fArgs := append([]any{nowMs, nowUTC}, fullIDs...)
			if _, err := tx.ExecContext(ctx,
				`UPDATE ed3k_targets SET full_at=?, updated_at=? WHERE id IN (`+sqlPlaceholders(len(fullIDs))+`)`,
				fArgs...); err != nil {
				return err
			}
		}
		for _, et := range evictTargets {
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM ed3k_sources WHERE target=? AND lifetime_end<? AND node_id<>? ORDER BY lifetime_end LIMIT 1`,
				et[:], nowMs, nodeID[:]); err != nil {
				return err
			}
		}
		if len(upsertOrder) > 0 {
			page := Ed3kPageKey(secret, nodeID[:])
			uArgs := make([]any, 0, len(upsertOrder)*13)
			for _, t := range upsertOrder {
				r := upserts[t]
				uArgs = append(uArgs,
					r.Target[:], r.NodeID[:], r.Peer, r.Host, r.Site, ed3kEP4(r), r.ED2K,
					r.LifetimeEnd.UnixMilli(), r.LifetimeEnd.UnixMilli(), nullString(r.KeptBy),
					page[:], nowUTC, nowUTC)
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO ed3k_sources
				(target,node_id,peer,host,site,ep4,ed2k_cap,lifetime_end,expires,kept_by,page_key,created_at,updated_at)
				VALUES `+sqlRows("(?,?,?,?,?,?,?,?,?,?,?,?,?)", len(upsertOrder))+`
				ON DUPLICATE KEY UPDATE peer=VALUES(peer), host=VALUES(host), site=VALUES(site), ep4=VALUES(ep4),
				ed2k_cap=VALUES(ed2k_cap), lifetime_end=VALUES(lifetime_end), expires=VALUES(expires),
				kept_by=VALUES(kept_by), page_key=VALUES(page_key), updated_at=VALUES(updated_at)`,
				uArgs...)
			return err
		}
		return nil
	})
	return out, err
}

// StoreEd3kNote stores a NOTE record.
func (m *MySQLEngine) StoreEd3kNote(ctx context.Context, r Ed3kNote, lim Ed3kLimits, now time.Time, verify func() error) (Ed3kResult, error) {
	if err := m.ensureDB(); err != nil {
		return 0, err
	}
	lim = lim.WithDefaults()
	secret, err := m.ed3kSecret(ctx, now, false)
	if err != nil {
		return 0, err
	}
	hash := Ed3kSignedHash(r.Signed)
	nowMs := now.UnixMilli()
	// Pre-check byte-identical note and run Ed25519 verify() outside DB locks.
	if verify != nil {
		var existingSH []byte
		qerr := m.queryRowContext(ctx, `SELECT signed_hash FROM ed3k_notes WHERE target=? AND pubkey=?`,
			r.Target[:], r.PubKey[:]).Scan(&existingSH)
		if qerr == nil && bytes.Equal(existingSH, hash[:]) {
			return Ed3kOlder, nil
		}
		if qerr != nil && !errors.Is(qerr, sql.ErrNoRows) {
			return 0, qerr
		}
		if err := verify(); err != nil {
			return Ed3kRejected, nil
		}
	}
	total := m.ed3kTotal(ctx, now)
	if err := m.ed3kEnsureTarget(ctx, Ed3kKindNote, r.Target, now); err != nil {
		return 0, err
	}
	var result Ed3kResult
	err = m.ed3kTx(ctx, "ed3k store note", func(ctx context.Context, tx *sql.Tx) error {
		tid, _, err := ed3kLockTarget(ctx, tx, Ed3kKindNote, r.Target, now)
		if err != nil {
			return err
		}
		v := ed3kNoteView{Total: total}
		var held Ed3kNote
		var sh []byte
		var exp int64
		switch err := tx.QueryRowContext(ctx, `SELECT host, site, expires, signed_hash FROM ed3k_notes WHERE target=? AND pubkey=?`,
			r.Target[:], r.PubKey[:]).Scan(&held.Host, &held.Site, &exp, &sh); {
		case err == nil:
			held.Expires = time.UnixMilli(exp)
			v.Held = &held
			if bytes.Equal(sh, hash[:]) {
				result = Ed3kOlder
				return nil
			}
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		// Renewal from the same host/site (or older expires) needs no counts.
		if v.Held == nil || (r.Expires.After(v.Held.Expires) && (v.Held.Host != r.Host || v.Held.Site != r.Site)) {
			if err := tx.QueryRowContext(ctx, `SELECT
				(SELECT COUNT(*) FROM ed3k_notes WHERE target=?),
				(SELECT COUNT(*) FROM ed3k_notes WHERE target=? AND host=? AND pubkey<>?),
				(SELECT COUNT(*) FROM ed3k_notes WHERE target=? AND site=? AND pubkey<>?),
				(SELECT COUNT(*) FROM ed3k_sources WHERE host=?) + (SELECT COUNT(*) FROM ed3k_keywords WHERE host=?) + (SELECT COUNT(*) FROM ed3k_notes WHERE host=?),
				(SELECT COUNT(*) FROM ed3k_sources WHERE site=?) + (SELECT COUNT(*) FROM ed3k_keywords WHERE site=?) + (SELECT COUNT(*) FROM ed3k_notes WHERE site=?)`,
				r.Target[:], r.Target[:], r.Host, r.PubKey[:], r.Target[:], r.Site, r.PubKey[:],
				r.Host, r.Host, r.Host, r.Site, r.Site, r.Site).Scan(
				&v.Count, &v.HostCount, &v.SiteCount, &v.HostTotal, &v.SiteTotal); err != nil {
				return err
			}
		}
		d := decideNote(v, r, lim)
		result = d.Result
		if d.Full {
			if _, err := tx.ExecContext(ctx, `UPDATE ed3k_targets SET full_at=?, updated_at=? WHERE id=?`, nowMs, now.UTC(), tid); err != nil {
				return err
			}
		}
		if d.Result != Ed3kStored {
			return nil
		}
		page := Ed3kPageKey(secret, r.PubKey[:])
		_, err = tx.ExecContext(ctx, `INSERT INTO ed3k_notes
			(target,pubkey,signed,signed_hash,host,site,expires,page_key,created_at,updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?)
			ON DUPLICATE KEY UPDATE signed=VALUES(signed), signed_hash=VALUES(signed_hash), host=VALUES(host),
			site=VALUES(site), expires=VALUES(expires), page_key=VALUES(page_key), updated_at=VALUES(updated_at)`,
			r.Target[:], r.PubKey[:], r.Signed, hash[:], r.Host, r.Site, r.Expires.UnixMilli(), page[:], now.UTC(), now.UTC())
		return err
	})
	return result, err
}

// SearchEd3kSources pages the live sources of a target.
func (m *MySQLEngine) SearchEd3kSources(ctx context.Context, target [16]byte, offset, limit int, now time.Time) ([]Ed3kSource, bool, error) {
	if err := m.ensureDB(); err != nil {
		return nil, false, err
	}
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		return nil, false, nil
	}
	rows, err := m.queryContext(ctx, `SELECT node_id, peer, host, site, ep4, ed2k_cap, lifetime_end, kept_by
		FROM ed3k_sources WHERE target=? AND expires>? ORDER BY page_key LIMIT ? OFFSET ?`,
		target[:], now.UnixMilli(), limit+1, offset)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []Ed3kSource
	for rows.Next() {
		var s Ed3kSource
		var id, ep4 []byte
		var life int64
		var kept sql.NullString
		if err := rows.Scan(&id, &s.Peer, &s.Host, &s.Site, &ep4, &s.ED2K, &life, &kept); err != nil {
			return nil, false, err
		}
		s.Target = target
		copy(s.NodeID[:], id)
		s.EP4, _, _ = ident.DecodeEndpoint(ep4)
		s.LifetimeEnd = time.UnixMilli(life)
		s.KeptBy = kept.String
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, nil
}

// SearchEd3kKeywords pages the records of a keyword target matching q.
func (m *MySQLEngine) SearchEd3kKeywords(ctx context.Context, target [16]byte, q Ed3kQuery, offset, limit int, now time.Time) (Ed3kKeywordPage, error) {
	var p Ed3kKeywordPage
	if err := m.ensureDB(); err != nil {
		return p, err
	}
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		return p, nil
	}
	var fullAt int64
	switch err := m.queryRowContext(ctx, `SELECT files, full_at FROM ed3k_targets WHERE kind=? AND target=?`,
		Ed3kKindKeyword, target[:]).Scan(&p.Files, &fullAt); {
	case errors.Is(err, sql.ErrNoRows):
		return p, nil
	case err != nil:
		return p, err
	}
	p.Spill = fullAt > 0 && now.Sub(time.UnixMilli(fullAt)) < ed3kFullMemory(Ed3kKindKeyword)
	where, args := ed3kKeywordWhere(target, q, now)
	args = append(args, limit+1, offset)
	rows, err := m.queryContext(ctx, `SELECT root, pubkey, publisher_id, signed, words, ext, size, sources, duration, bitrate, codec, langs, sub_langs, ed2k,
		host, site, stored_at, expires FROM ed3k_keywords WHERE `+where+` ORDER BY page_key LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	for rows.Next() {
		r := Ed3kKeyword{Target: target}
		var root, pub, pid, ed2k []byte
		var words, langs, subLangs string
		var stored, exp int64
		if err := rows.Scan(&root, &pub, &pid, &r.Signed, &words, &r.Ext, &r.Size, &r.Sources, &r.Duration, &r.Bitrate, &r.Codec, &langs, &subLangs, &ed2k,
			&r.Host, &r.Site, &stored, &exp); err != nil {
			return p, err
		}
		copy(r.Root[:], root)
		copy(r.PubKey[:], pub)
		copy(r.PublisherID[:], pid)
		r.ED2K = ed2k
		r.Words, r.Langs, r.SubLangs = ed3kParseWordList(words), ed3kParseWordList(langs), ed3kParseWordList(subLangs)
		r.StoredAt, r.Expires = time.UnixMilli(stored), time.UnixMilli(exp)
		p.Records = append(p.Records, r)
	}
	if err := rows.Err(); err != nil {
		return p, err
	}
	if len(p.Records) > limit {
		p.Records, p.More = p.Records[:limit], true
	}
	return p, nil
}

// SearchEd3kNotes pages the notes of a file target.
func (m *MySQLEngine) SearchEd3kNotes(ctx context.Context, target [16]byte, offset, limit int, now time.Time) ([]Ed3kNote, bool, error) {
	if err := m.ensureDB(); err != nil {
		return nil, false, err
	}
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		return nil, false, nil
	}
	rows, err := m.queryContext(ctx, `SELECT pubkey, signed, host, site, expires FROM ed3k_notes
		WHERE target=? AND expires>? ORDER BY page_key LIMIT ? OFFSET ?`, target[:], now.UnixMilli(), limit+1, offset)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []Ed3kNote
	for rows.Next() {
		n := Ed3kNote{Target: target}
		var pub []byte
		var exp int64
		if err := rows.Scan(&pub, &n.Signed, &n.Host, &n.Site, &exp); err != nil {
			return nil, false, err
		}
		copy(n.PubKey[:], pub)
		n.Expires = time.UnixMilli(exp)
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, nil
}

// KeepEd3kSources extends the records kept by a live connection.
func (m *MySQLEngine) KeepEd3kSources(ctx context.Context, keptBy string, until time.Time) error {
	if err := m.ensureDB(); err != nil {
		return err
	}
	return m.execRetry("ed3k keep sources", func() error {
		_, err := m.execContext(ctx, `UPDATE ed3k_sources SET expires=GREATEST(expires, ?) WHERE kept_by=?`, until.UnixMilli(), keptBy)
		return err
	})
}

// KeepEd3kSourcesBatch extends kept sources for many live connections in 500-key
// chunks (`WHERE kept_by IN (...)`) instead of one round-trip per session.
func (m *MySQLEngine) KeepEd3kSourcesBatch(ctx context.Context, keptBys []string, until time.Time) error {
	if len(keptBys) == 0 {
		return nil
	}
	if err := m.ensureDB(); err != nil {
		return err
	}
	const chunkSize = 500
	untilMs := until.UnixMilli()
	for start := 0; start < len(keptBys); start += chunkSize {
		chunk := keptBys[start:min(start+chunkSize, len(keptBys))]
		args := make([]any, 0, len(chunk)+1)
		args = append(args, untilMs)
		for _, id := range chunk {
			args = append(args, id)
		}
		q := `UPDATE ed3k_sources SET expires=GREATEST(expires, ?) WHERE kept_by IN (` + sqlPlaceholders(len(chunk)) + `)`
		if err := m.execRetry("ed3k keep sources batch", func() error {
			_, err := m.execContext(ctx, q, args...)
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

// ReleaseEd3kSources ends the keeping of a closed connection.
func (m *MySQLEngine) ReleaseEd3kSources(ctx context.Context, keptBy string) error {
	if err := m.ensureDB(); err != nil {
		return err
	}
	return m.execRetry("ed3k release sources", func() error {
		_, err := m.execContext(ctx, `UPDATE ed3k_sources SET expires=lifetime_end, kept_by=NULL WHERE kept_by=?`, keptBy)
		return err
	})
}

// ReleaseEd3kSourcesByPrefix ends the keeping of the connections whose names start with prefix.
func (m *MySQLEngine) ReleaseEd3kSourcesByPrefix(ctx context.Context, prefix string) error {
	if err := m.ensureDB(); err != nil {
		return err
	}
	return m.execRetry("ed3k release sources", func() error {
		_, err := m.execContext(ctx, `UPDATE ed3k_sources SET expires=lifetime_end, kept_by=NULL WHERE kept_by LIKE ?`,
			likePrefix(prefix))
		return err
	})
}

// likePrefix is a LIKE pattern that matches the strings starting with p.
func likePrefix(p string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(p) + "%"
}

// ExpireEd3k deletes what has expired and rotates the paging secret.
func (m *MySQLEngine) ExpireEd3k(ctx context.Context, now time.Time) (int, error) {
	if err := m.ensureDB(); err != nil {
		return 0, err
	}
	nowMs := now.UnixMilli()
	total := 0
	for _, table := range []string{"ed3k_sources", "ed3k_notes"} {
		for {
			res, err := m.execContext(ctx, `DELETE FROM `+table+` WHERE expires<=? LIMIT ?`, nowMs, ed3kExpireBatch)
			if err != nil {
				return total, err
			}
			n, _ := res.RowsAffected()
			total += int(n)
			if n < ed3kExpireBatch {
				break
			}
		}
	}
	for {
		n, err := m.ed3kExpireKeywords(ctx, nowMs)
		total += n
		if err != nil {
			return total, err
		}
		if n < ed3kExpireBatch {
			break
		}
	}
	if _, err := m.execContext(ctx, `DELETE t FROM ed3k_targets t WHERE t.full_at<? AND (
		(t.kind=2 AND t.files=0) OR
		(t.kind=1 AND NOT EXISTS (SELECT 1 FROM ed3k_sources s WHERE s.target=t.target)) OR
		(t.kind=3 AND NOT EXISTS (SELECT 1 FROM ed3k_notes n WHERE n.target=t.target)))`,
		now.Add(-ed3kFullMemory(Ed3kKindKeyword)).UnixMilli()); err != nil {
		return total, err
	}
	if err := m.ed3kRotate(ctx, now); err != nil {
		return total, err
	}
	m.ed3kState.mu.Lock()
	m.ed3kState.totalAt = time.Time{}
	m.ed3kState.mu.Unlock()
	return total, nil
}

// Ed3kBridge returns live sources of the ed2k hash whose publisher signed a
// KEYWORD record giving that hash for the file.
func (m *MySQLEngine) Ed3kBridge(ctx context.Context, ed2k [16]byte, limit int, now time.Time) ([]Ed3kBridgeSource, error) {
	if err := m.ensureDB(); err != nil {
		return nil, err
	}
	nowMs := now.UnixMilli()
	rows, err := m.queryContext(ctx, `SELECT DISTINCT s.node_id, s.ep4 FROM ed3k_keywords k
		JOIN ed3k_sources s ON s.target=k.root_target AND s.node_id=k.publisher_id
		WHERE k.ed2k=? AND k.expires>? AND s.expires>? AND s.ed2k_cap=1 AND s.ep4 IS NOT NULL LIMIT ?`,
		ed2k[:], nowMs, nowMs, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Ed3kBridgeSource
	for rows.Next() {
		var id, ep4 []byte
		if err := rows.Scan(&id, &ep4); err != nil {
			return nil, err
		}
		var b Ed3kBridgeSource
		copy(b.NodeID[:], id)
		if b.EP4, _, err = ident.DecodeEndpoint(ep4); err != nil || !b.EP4.IsValid() {
			continue
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// Ed3kStats counts the records.
func (m *MySQLEngine) Ed3kStats(ctx context.Context, now time.Time) (Ed3kStats, error) {
	var st Ed3kStats
	if err := m.ensureDB(); err != nil {
		return st, err
	}
	err := m.queryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM ed3k_sources),
		(SELECT COUNT(*) FROM ed3k_keywords),
		(SELECT COUNT(*) FROM ed3k_notes),
		(SELECT COUNT(*) FROM ed3k_sources WHERE kept_by IS NOT NULL AND lifetime_end<?)`, now.UnixMilli()).
		Scan(&st.Sources, &st.Keywords, &st.Notes, &st.Kept)
	return st, err
}

// ed3kEnsureTarget creates the target row in its own statement, before the
// transaction that locks it: concurrent INSERT IGNOREs of one key inside
// transactions deadlock on their gap locks.
func (m *MySQLEngine) ed3kEnsureTarget(ctx context.Context, kind uint8, target [16]byte, now time.Time) error {
	return m.execRetry("ed3k target row", func() error {
		_, err := m.execContext(ctx, `INSERT IGNORE INTO ed3k_targets (kind,target,files,full_at,created_at,updated_at) VALUES (?,?,0,0,?,?)`,
			kind, target[:], now.UTC(), now.UTC())
		return err
	})
}

// ed3kTx runs fn in a transaction and runs it again from the start when InnoDB
// rolled it back for a deadlock or a lock wait.
//
// Each attempt is one guarded operation: fn gets the guarded context, which ends
// at the guard's deadline, and must pass it to its statements.
func (m *MySQLEngine) ed3kTx(ctx context.Context, what string, fn func(context.Context, *sql.Tx) error) error {
	return m.execRetry(what, func() error {
		return m.txContext(ctx, fn)
	})
}

// ed3kSecret returns the paging secret, creating it on first use and re-reading
// it every minute.
func (m *MySQLEngine) ed3kSecret(ctx context.Context, now time.Time, force bool) ([]byte, error) {
	st := &m.ed3kState
	st.mu.Lock()
	defer st.mu.Unlock()
	if !force && st.secret != nil && now.Sub(st.loadedAt) < ed3kSecretReload {
		return st.secret, nil
	}
	if _, err := m.execContext(ctx, `INSERT IGNORE INTO ed3k_state (id,secret,rotated_at,created_at,updated_at) VALUES (1,?,?,?,?)`,
		ed3kNewSecret(), now.UnixMilli(), now.UTC(), now.UTC()); err != nil {
		return nil, err
	}
	var secret []byte
	if err := m.queryRowContext(ctx, `SELECT secret FROM ed3k_state WHERE id=1`).Scan(&secret); err != nil {
		return nil, err
	}
	st.secret, st.loadedAt = secret, now
	return secret, nil
}

// ed3kTotal is the number of records held, re-counted at most once a minute:
// MaxRecords is a coarse bound.
func (m *MySQLEngine) ed3kTotal(ctx context.Context, now time.Time) int {
	st := &m.ed3kState
	st.mu.Lock()
	defer st.mu.Unlock()
	if now.Sub(st.totalAt) < time.Minute {
		return st.total
	}
	var n int
	if err := m.queryRowContext(ctx, `SELECT COALESCE(SUM(TABLE_ROWS),0) FROM information_schema.TABLES
		WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('ed3k_sources','ed3k_keywords','ed3k_notes')`).Scan(&n); err == nil {
		st.total, st.totalAt = n, now
	}
	return st.total
}

// ed3kRotate replaces the paging secret once it is 24 h old and recomputes the
// page keys. Only the instance whose UPDATE wins does the rekeying.
func (m *MySQLEngine) ed3kRotate(ctx context.Context, now time.Time) error {
	var rotated int64
	if err := m.queryRowContext(ctx, `SELECT rotated_at FROM ed3k_state WHERE id=1`).Scan(&rotated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	if now.Sub(time.UnixMilli(rotated)) < Ed3kSecretPeriod {
		return nil
	}
	secret := ed3kNewSecret()
	res, err := m.execContext(ctx, `UPDATE ed3k_state SET secret=?, rotated_at=?, updated_at=? WHERE id=1 AND rotated_at=?`,
		secret, now.UnixMilli(), now.UTC(), rotated)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil
	}
	m.ed3kState.mu.Lock()
	m.ed3kState.secret, m.ed3kState.loadedAt = secret, now
	m.ed3kState.mu.Unlock()
	rekeys := []struct {
		table, cols string
		key         func(cols [][]byte) [32]byte
	}{
		{"ed3k_sources", "node_id", func(c [][]byte) [32]byte { return Ed3kPageKey(secret, c[0]) }},
		{"ed3k_keywords", "root, pubkey", func(c [][]byte) [32]byte { return Ed3kPageKey(secret, c[0], c[1]) }},
		{"ed3k_notes", "pubkey", func(c [][]byte) [32]byte { return Ed3kPageKey(secret, c[0]) }},
	}
	for _, rk := range rekeys {
		if err := m.ed3kRekey(ctx, rk.table, rk.cols, rk.key); err != nil {
			return err
		}
	}
	return nil
}

func (m *MySQLEngine) ed3kRekey(ctx context.Context, table, cols string, key func([][]byte) [32]byte) error {
	n := len(strings.Split(cols, ","))
	var last uint64
	for {
		rows, err := m.queryContext(ctx, `SELECT id, `+cols+` FROM `+table+` WHERE id>? ORDER BY id LIMIT 1000`, last)
		if err != nil {
			return err
		}
		type upd struct {
			id  uint64
			key [32]byte
		}
		var batch []upd
		for rows.Next() {
			vals := make([][]byte, n)
			dest := []any{&last}
			for i := range vals {
				dest = append(dest, &vals[i])
			}
			if err := rows.Scan(dest...); err != nil {
				rows.Close()
				return err
			}
			batch = append(batch, upd{last, key(vals)})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if len(batch) == 0 {
			return nil
		}
		// Batch all 1000 page_key updates into one CASE statement (1000x fewer RTTs).
		var sb strings.Builder
		sb.WriteString("UPDATE ")
		sb.WriteString(table)
		sb.WriteString(" SET page_key = CASE id")
		args := make([]any, 0, len(batch)*3)
		for _, u := range batch {
			sb.WriteString(" WHEN ? THEN ?")
			k := make([]byte, 32)
			copy(k, u.key[:])
			args = append(args, u.id, k)
		}
		sb.WriteString(" END WHERE id IN (")
		sb.WriteString(sqlPlaceholders(len(batch)))
		sb.WriteByte(')')
		for _, u := range batch {
			args = append(args, u.id)
		}
		if err := m.execRetry("ed3k rekey batch", func() error {
			_, eerr := m.execContext(ctx, sb.String(), args...)
			return eerr
		}); err != nil {
			return err
		}
		if len(batch) < 1000 {
			return nil
		}
	}
}

// ed3kExpireKeywords deletes one batch of expired keyword records and recomputes
// the exact file count of each affected target under its lock so concurrent stores
// or multi-instance sweeps cannot drift ed3k_targets.files.
func (m *MySQLEngine) ed3kExpireKeywords(ctx context.Context, nowMs int64) (int, error) {
	rows, err := m.queryContext(ctx, `SELECT id, target FROM ed3k_keywords WHERE expires<=? LIMIT ?`, nowMs, ed3kExpireBatch)
	if err != nil {
		return 0, err
	}
	var ids []any
	targets := map[string]struct{}{}
	for rows.Next() {
		var id uint64
		var target []byte
		if err := rows.Scan(&id, &target); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
		targets[string(target)] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	if len(ids) == 0 {
		return 0, nil
	}
	if _, err := m.execContext(ctx, `DELETE FROM ed3k_keywords WHERE id IN (?`+strings.Repeat(",?", len(ids)-1)+`)`, ids...); err != nil {
		return 0, err
	}
	targetList := make([][]byte, 0, len(targets))
	for t := range targets {
		targetList = append(targetList, []byte(t))
	}
	slices.SortFunc(targetList, bytes.Compare)
	const targetChunk = 200
	for start := 0; start < len(targetList); start += targetChunk {
		chunk := targetList[start:min(start+targetChunk, len(targetList))]
		tArgs := make([]any, len(chunk))
		for i, tb := range chunk {
			tArgs[i] = tb
		}
		ph := sqlPlaceholders(len(chunk))
		err := m.ed3kTx(ctx, "ed3k expire keyword targets", func(ctx context.Context, tx *sql.Tx) error {
			lockArgs := append([]any{Ed3kKindKeyword}, tArgs...)
			lRows, err := tx.QueryContext(ctx,
				`SELECT id, target FROM ed3k_targets WHERE kind=? AND target IN (`+ph+`) ORDER BY id FOR UPDATE`,
				lockArgs...)
			if err != nil {
				return err
			}
			type tidTarget struct {
				id     uint64
				target string
			}
			var locked []tidTarget
			for lRows.Next() {
				var id uint64
				var tb []byte
				if err := lRows.Scan(&id, &tb); err != nil {
					lRows.Close()
					return err
				}
				locked = append(locked, tidTarget{id: id, target: string(tb)})
			}
			lRows.Close()
			if err := lRows.Err(); err != nil || len(locked) == 0 {
				return err
			}
			cRows, err := tx.QueryContext(ctx,
				`SELECT target, COUNT(DISTINCT root) FROM ed3k_keywords WHERE target IN (`+ph+`) GROUP BY target`,
				tArgs...)
			if err != nil {
				return err
			}
			counts := make(map[string]int, len(locked))
			for cRows.Next() {
				var tb []byte
				var cnt int
				if err := cRows.Scan(&tb, &cnt); err != nil {
					cRows.Close()
					return err
				}
				counts[string(tb)] = cnt
			}
			cRows.Close()
			if err := cRows.Err(); err != nil {
				return err
			}
			var sb strings.Builder
			sb.WriteString("UPDATE ed3k_targets SET files = CASE id")
			uArgs := make([]any, 0, len(locked)*3)
			for _, lt := range locked {
				sb.WriteString(" WHEN ? THEN ?")
				uArgs = append(uArgs, lt.id, counts[lt.target])
			}
			sb.WriteString(" ELSE 0 END WHERE id IN (")
			sb.WriteString(sqlPlaceholders(len(locked)))
			sb.WriteByte(')')
			for _, lt := range locked {
				uArgs = append(uArgs, lt.id)
			}
			_, err = tx.ExecContext(ctx, sb.String(), uArgs...)
			return err
		})
		if err != nil {
			return len(ids), err
		}
	}
	return len(ids), nil
}

// ed3kLockTarget locks the target row for the transaction, creating it when the
// sweeper removed it since ed3kEnsureTarget. It returns the row's id and the
// target's file count.
func ed3kLockTarget(ctx context.Context, tx *sql.Tx, kind uint8, target [16]byte, now time.Time) (uint64, int, error) {
	var id uint64
	var files int
	err := tx.QueryRowContext(ctx, `SELECT id, files FROM ed3k_targets WHERE kind=? AND target=? FOR UPDATE`, kind, target[:]).Scan(&id, &files)
	if !errors.Is(err, sql.ErrNoRows) {
		return id, files, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT IGNORE INTO ed3k_targets (kind,target,files,full_at,created_at,updated_at) VALUES (?,?,0,0,?,?)`,
		kind, target[:], now.UTC(), now.UTC()); err != nil {
		return 0, 0, err
	}
	err = tx.QueryRowContext(ctx, `SELECT id, files FROM ed3k_targets WHERE kind=? AND target=? FOR UPDATE`, kind, target[:]).Scan(&id, &files)
	return id, files, err
}

// ed3kAddressTotals counts the records of a host and of a site over all targets
// and kinds (§11).
func ed3kAddressTotals(ctx context.Context, tx *sql.Tx, host, site string) (int, int, error) {
	var h, s int
	err := tx.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM ed3k_sources WHERE host=?) + (SELECT COUNT(*) FROM ed3k_keywords WHERE host=?) + (SELECT COUNT(*) FROM ed3k_notes WHERE host=?),
		(SELECT COUNT(*) FROM ed3k_sources WHERE site=?) + (SELECT COUNT(*) FROM ed3k_keywords WHERE site=?) + (SELECT COUNT(*) FROM ed3k_notes WHERE site=?)`,
		host, host, host, site, site, site).Scan(&h, &s)
	return h, s, err
}

// ed3kKeywordWhere builds the WHERE clause of a keyword search.
func ed3kKeywordWhere(target [16]byte, q Ed3kQuery, now time.Time) (string, []any) {
	where := []string{"target=?", "expires>?"}
	args := []any{target[:], now.UnixMilli()}
	if q.MinSize > 0 {
		where, args = append(where, "size>=?"), append(args, q.MinSize)
	}
	if q.MaxSize > 0 {
		where, args = append(where, "size<=?"), append(args, q.MaxSize)
	}
	if q.MinSources > 0 {
		where, args = append(where, "sources>=?"), append(args, q.MinSources)
	}
	if exts := q.ExtList(); len(exts) > 0 {
		where = append(where, "ext IN (?"+strings.Repeat(",?", len(exts)-1)+")")
		for _, e := range exts {
			args = append(args, e)
		}
	}
	if q.MinDuration > 0 {
		where, args = append(where, "duration>=?"), append(args, q.MinDuration)
	}
	if q.MinBitrate > 0 {
		where, args = append(where, "bitrate>=?"), append(args, q.MinBitrate)
	}
	if q.Codec != "" {
		where, args = append(where, "codec=?"), append(args, q.Codec)
	}
	for _, c := range []struct {
		col   string
		langs []string
	}{{"langs", q.Langs}, {"sub_langs", q.SubLangs}} {
		if len(c.langs) == 0 {
			continue
		}
		where = append(where, "("+c.col+" LIKE ?"+strings.Repeat(" OR "+c.col+" LIKE ?", len(c.langs)-1)+")")
		for _, l := range c.langs {
			args = append(args, ed3kWordPattern(l))
		}
	}
	for _, w := range q.All {
		where, args = append(where, "words LIKE ?"), append(args, ed3kWordPattern(w))
	}
	for _, w := range q.None {
		where, args = append(where, "words NOT LIKE ?"), append(args, ed3kWordPattern(w))
	}
	return strings.Join(where, " AND "), args
}

// ed3kWordList stores words as 0x1F w1 0x1F w2 … 0x1F, so that a word matches
// only whole: LIKE '%\x1Fword\x1F%'. A word holds no 0x1F, which is a control
// character and never part of a word (§10.1).
func ed3kWordList(words []string) string {
	if len(words) == 0 {
		return "\x1f"
	}
	return "\x1f" + strings.Join(words, "\x1f") + "\x1f"
}

func ed3kParseWordList(s string) []string {
	s = strings.Trim(s, "\x1f")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\x1f")
}

func ed3kWordPattern(w string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%\x1f" + r.Replace(w) + "\x1f%"
}

func ed3kEP4(r Ed3kSource) any {
	if !r.EP4.IsValid() {
		return nil
	}
	return ident.EncodeEndpoint(r.EP4)
}

func nullBytes(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

func (m *MySQLEngine) ed3kPageSecret(ctx context.Context, now time.Time) ([]byte, error) {
	return m.ed3kSecret(ctx, now, false)
}

const ed3kMySQLKeywordCols = `target, root, pubkey, publisher_id, signed, words, ext, size, sources, duration, bitrate, codec, langs, sub_langs, ed2k, host, site, via_signer, stored_at, expires`

func (m *MySQLEngine) ed3kFileKeywords(ctx context.Context, target [16]byte, root [32]byte) ([]Ed3kKeyword, error) {
	rows, err := m.queryContext(ctx, `SELECT `+ed3kMySQLKeywordCols+` FROM ed3k_keywords WHERE target=? AND root=?`, target[:], root[:])
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Ed3kKeyword
	for rows.Next() {
		r, err := scanEd3kKeyword(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (m *MySQLEngine) ed3kFilesKeywords(ctx context.Context, files []ed3kFileRef) ([]Ed3kKeyword, error) {
	if len(files) == 0 {
		return nil, nil
	}
	var b strings.Builder
	args := make([]any, 0, 2*len(files))
	b.WriteString(`SELECT ` + ed3kMySQLKeywordCols + ` FROM ed3k_keywords WHERE (target, root) IN (`)
	for i, f := range files {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString("(?,?)")
		args = append(args, f.Target[:], f.Root[:])
	}
	b.WriteByte(')')
	rows, err := m.queryContext(ctx, b.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Ed3kKeyword
	for rows.Next() {
		r, err := scanEd3kKeyword(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (m *MySQLEngine) ed3kEachKeyword(ctx context.Context, now time.Time, fn func(Ed3kKeyword) error) error {
	var last uint64
	for {
		rows, err := m.queryContext(ctx, `SELECT id, `+ed3kMySQLKeywordCols+` FROM ed3k_keywords
			WHERE id>? AND expires>? ORDER BY id LIMIT 1000`, last, now.UnixMilli())
		if err != nil {
			return err
		}
		var batch []Ed3kKeyword
		for rows.Next() {
			r, err := scanEd3kKeywordWithID(rows, &last)
			if err != nil {
				rows.Close()
				return err
			}
			batch = append(batch, r)
		}
		rows.Close()
		for _, r := range batch {
			if err := fn(r); err != nil {
				return err
			}
		}
		if len(batch) < 1000 {
			return rows.Err()
		}
	}
}

// Ed3kTarget reports a target's file count (KEYWORD) and spill.
func (m *MySQLEngine) Ed3kTarget(ctx context.Context, kind uint8, target [16]byte, now time.Time) (int, bool, error) {
	if err := m.ensureDB(); err != nil {
		return 0, false, err
	}
	var files int
	var fullAt int64
	err := m.queryRowContext(ctx, `SELECT files, full_at FROM ed3k_targets WHERE kind=? AND target=?`,
		kind, target[:]).Scan(&files, &fullAt)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if kind != Ed3kKindKeyword {
		files = 0
	}
	return files, fullAt > 0 && now.Sub(time.UnixMilli(fullAt)) < ed3kFullMemory(kind), err
}

type rowScanner2 interface{ Scan(dest ...any) error }

func scanEd3kKeyword(rows rowScanner2) (Ed3kKeyword, error) {
	return scanEd3kKeywordWithID(rows, nil)
}

func scanEd3kKeywordWithID(rows rowScanner2, id *uint64) (Ed3kKeyword, error) {
	var r Ed3kKeyword
	var target, root, pub, pid, ed2k []byte
	var words, langs, subLangs string
	var stored, exp int64
	dest := []any{&target, &root, &pub, &pid, &r.Signed, &words, &r.Ext, &r.Size, &r.Sources, &r.Duration, &r.Bitrate, &r.Codec, &langs, &subLangs, &ed2k,
		&r.Host, &r.Site, &r.ViaSigner, &stored, &exp}
	if id != nil {
		dest = append([]any{id}, dest...)
	}
	if err := rows.Scan(dest...); err != nil {
		return r, err
	}
	copy(r.Target[:], target)
	copy(r.Root[:], root)
	copy(r.PubKey[:], pub)
	copy(r.PublisherID[:], pid)
	r.ED2K = ed2k
	r.Words, r.Langs, r.SubLangs = ed3kParseWordList(words), ed3kParseWordList(langs), ed3kParseWordList(subLangs)
	r.StoredAt, r.Expires = time.UnixMilli(stored), time.UnixMilli(exp)
	return r, nil
}

// ed3kAddColumns gives an ed3k_keywords table of an older build the media
// columns of Query (§10.3); its records match them once republished.
func (m *MySQLEngine) ed3kAddColumns(ctx context.Context) error {
	for _, c := range []struct{ name, decl string }{
		{"duration", "int(10) unsigned NOT NULL DEFAULT '0' AFTER `sources`"},
		{"bitrate", "int(10) unsigned NOT NULL DEFAULT '0' AFTER `duration`"},
		{"codec", "varbinary(255) NOT NULL DEFAULT '' AFTER `bitrate`"},
		{"langs", "varbinary(1100) NOT NULL DEFAULT '' AFTER `codec`"},
		{"sub_langs", "varbinary(1100) NOT NULL DEFAULT '' AFTER `langs`"},
	} {
		var n int
		if err := m.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.COLUMNS
			WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='ed3k_keywords' AND COLUMN_NAME=?`, c.name).Scan(&n); err != nil {
			return fmt.Errorf("mysql ed3k columns: %w", err)
		}
		if n > 0 {
			continue
		}
		logging.Infof("mysql: starting migration: adding column %s to ed3k_keywords", c.name)
		if _, err := m.db.ExecContext(ctx, "ALTER TABLE ed3k_keywords ADD COLUMN `"+c.name+"` "+c.decl); err != nil {
			return fmt.Errorf("mysql ed3k add column %s: %w", c.name, err)
		}
	}
	return nil
}

func (m *MySQLEngine) storeEd3kKeywordsSingleTarget(ctx context.Context, items []Ed3kKeywordBatchItem, lim Ed3kLimits, now time.Time, secret []byte) ([]Ed3kResult, error) {
	out := make([]Ed3kResult, len(items))
	decided := make([]bool, len(items))
	hashes := make([][32]byte, len(items))
	target := items[0].Record.Target
	pubKey := items[0].Record.PubKey
	host := items[0].Record.Host
	site := items[0].Record.Site

	needVerify := false
	uniqueRoots := make([][32]byte, 0, len(items))
	seenRoot := make(map[[32]byte]struct{}, len(items))
	for i, it := range items {
		hashes[i] = Ed3kSignedHash(it.Record.Signed)
		if it.Verify != nil {
			needVerify = true
		}
		if _, dup := seenRoot[it.Record.Root]; !dup {
			seenRoot[it.Record.Root] = struct{}{}
			uniqueRoots = append(uniqueRoots, it.Record.Root)
		}
	}

	// Pre-check byte-identical records and run Ed25519 verify() outside DB locks.
	if needVerify {
		preArgs := make([]any, 0, len(uniqueRoots)+2)
		preArgs = append(preArgs, target[:], pubKey[:])
		for _, rt := range uniqueRoots {
			b := make([]byte, 32)
			copy(b, rt[:])
			preArgs = append(preArgs, b)
		}
		existingHash := make(map[[32]byte][32]byte, len(uniqueRoots))
		pRows, err := m.queryContext(ctx,
			`SELECT root, signed_hash FROM ed3k_keywords WHERE target=? AND pubkey=? AND root IN (`+sqlPlaceholders(len(uniqueRoots))+`)`,
			preArgs...)
		if err != nil {
			return nil, err
		}
		for pRows.Next() {
			var rb, sh []byte
			if err := pRows.Scan(&rb, &sh); err != nil {
				pRows.Close()
				return nil, err
			}
			var rKey, sKey [32]byte
			copy(rKey[:], rb)
			copy(sKey[:], sh)
			existingHash[rKey] = sKey
		}
		if err := pRows.Err(); err != nil {
			pRows.Close()
			return nil, err
		}
		pRows.Close()

		remaining := 0
		for i, it := range items {
			if sh, ok := existingHash[it.Record.Root]; ok && sh == hashes[i] {
				out[i] = Ed3kOlder
				decided[i] = true
				continue
			}
			if it.Verify != nil {
				if err := it.Verify(); err != nil {
					out[i] = Ed3kRejected
					decided[i] = true
					continue
				}
			}
			remaining++
		}
		if remaining == 0 {
			return out, nil
		}
	}

	// Collect roots still needed after pre-verification.
	activeRoots := make([][32]byte, 0, len(uniqueRoots))
	clear(seenRoot)
	for i, it := range items {
		if decided[i] {
			continue
		}
		if _, dup := seenRoot[it.Record.Root]; !dup {
			seenRoot[it.Record.Root] = struct{}{}
			activeRoots = append(activeRoots, it.Record.Root)
		}
	}
	if len(activeRoots) == 0 {
		return out, nil
	}

	nowMs := now.UnixMilli()
	nowUTC := now.UTC()
	total := m.ed3kTotal(ctx, now)
	if err := m.ed3kEnsureTarget(ctx, Ed3kKindKeyword, target, now); err != nil {
		return nil, err
	}

	rootArgs := make([]any, 0, len(activeRoots)+1)
	rootArgs = append(rootArgs, target[:])
	for _, rt := range activeRoots {
		b := make([]byte, 32)
		copy(b, rt[:])
		rootArgs = append(rootArgs, b)
	}

	err := m.ed3kTx(ctx, "ed3k store keywords batch", func(ctx context.Context, tx *sql.Tx) error {
		tid, files, err := ed3kLockTarget(ctx, tx, Ed3kKindKeyword, target, now)
		if err != nil {
			return err
		}
		hRows, err := tx.QueryContext(ctx,
			`SELECT root, pubkey, site, host, stored_at, expires, signed_hash
			 FROM ed3k_keywords WHERE target=? AND root IN (`+sqlPlaceholders(len(activeRoots))+`)`,
			rootArgs...)
		if err != nil {
			return err
		}
		heldByRoot := make(map[[32]byte][]ed3kHeldKeyword, len(activeRoots))
		type rootPub struct {
			root [32]byte
			pub  [32]byte
		}
		dbHeld := make(map[rootPub]struct{}, len(activeRoots))
		for hRows.Next() {
			var h ed3kHeldKeyword
			var rb, pub, sh []byte
			var stored, exp int64
			if err := hRows.Scan(&rb, &pub, &h.Site, &h.Host, &stored, &exp, &sh); err != nil {
				hRows.Close()
				return err
			}
			var rk [32]byte
			copy(rk[:], rb)
			copy(h.PubKey[:], pub)
			copy(h.SignedHash[:], sh)
			h.StoredAt, h.Expires = time.UnixMilli(stored), time.UnixMilli(exp)
			heldByRoot[rk] = append(heldByRoot[rk], h)
			dbHeld[rootPub{rk, h.PubKey}] = struct{}{}
		}
		hRows.Close()
		if err := hRows.Err(); err != nil {
			return err
		}

		// Determine if any undecided item requires target/address counts (non-renewal).
		needCounts := false
		for i, it := range items {
			if decided[i] {
				continue
			}
			r := it.Record
			var own *ed3kHeldKeyword
			for j := range heldByRoot[r.Root] {
				h := &heldByRoot[r.Root][j]
				if h.PubKey == r.PubKey {
					own = h
					break
				}
			}
			if own == nil || (r.Expires.After(own.Expires) && (own.Host != r.Host || own.Site != r.Site)) {
				needCounts = true
				break
			}
		}

		var keyFiles, siteFiles, hostTotal, siteTotal int
		if needCounts {
			if err := tx.QueryRowContext(ctx, `SELECT
				(SELECT COUNT(*) FROM ed3k_keywords WHERE target=? AND pubkey=?),
				(SELECT COUNT(DISTINCT root) FROM ed3k_keywords WHERE target=? AND site=?),
				(SELECT COUNT(*) FROM ed3k_sources WHERE host=?) + (SELECT COUNT(*) FROM ed3k_keywords WHERE host=?) + (SELECT COUNT(*) FROM ed3k_notes WHERE host=?),
				(SELECT COUNT(*) FROM ed3k_sources WHERE site=?) + (SELECT COUNT(*) FROM ed3k_keywords WHERE site=?) + (SELECT COUNT(*) FROM ed3k_notes WHERE site=?)`,
				target[:], pubKey[:], target[:], site,
				host, host, host, site, site, site).Scan(
				&keyFiles, &siteFiles, &hostTotal, &siteTotal); err != nil {
				return err
			}
		}

		curFiles := files
		curTotal := total
		addedFiles := 0
		markedFull := false
		toDeleteDB := make(map[rootPub]struct{})
		type pendingIns struct {
			rec  Ed3kKeyword
			hash [32]byte
		}
		insertsByKey := make(map[rootPub]pendingIns, len(items))
		insertOrder := make([]rootPub, 0, len(items))

		for i, it := range items {
			if decided[i] {
				continue
			}
			r := it.Record
			hash := hashes[i]
			held := heldByRoot[r.Root]
			byteSame := false
			for _, h := range held {
				if h.PubKey == r.PubKey && h.SignedHash == hash {
					byteSame = true
					break
				}
			}
			if byteSame {
				out[i] = Ed3kOlder
				continue
			}
			v := ed3kKeywordView{
				Files:     curFiles,
				KeyFiles:  keyFiles,
				SiteFiles: siteFiles,
				HostTotal: hostTotal,
				SiteTotal: siteTotal,
				Total:     curTotal,
				Held:      held,
			}
			d := decideKeyword(v, r, lim)
			out[i] = d.Result
			if d.Full {
				markedFull = true
			}
			if d.Result != Ed3kStored {
				continue
			}

			siteHadBefore := false
			for _, h := range held {
				if h.Site == r.Site {
					siteHadBefore = true
					break
				}
			}
			if d.Replace != nil {
				repKey := rootPub{r.Root, *d.Replace}
				if _, inDB := dbHeld[repKey]; inDB {
					toDeleteDB[repKey] = struct{}{}
				}
				delete(insertsByKey, repKey)
				var rep ed3kHeldKeyword
				kept := held[:0]
				for _, h := range held {
					if h.PubKey == *d.Replace {
						rep = h
						continue
					}
					kept = append(kept, h)
				}
				held = kept
				if rep.PubKey != r.PubKey {
					keyFiles++
				}
				if rep.Host != r.Host {
					hostTotal++
				}
				if rep.Site != r.Site {
					siteTotal++
				}
			} else {
				if len(held) == 0 {
					curFiles++
					addedFiles++
				}
				keyFiles++
				hostTotal++
				siteTotal++
				curTotal++
			}
			if !siteHadBefore {
				siteFiles++
			}
			held = append(held, ed3kHeldKeyword{
				PubKey:     r.PubKey,
				SignedHash: hash,
				Site:       r.Site,
				Host:       r.Host,
				StoredAt:   now,
				Expires:    r.Expires,
			})
			heldByRoot[r.Root] = held

			insKey := rootPub{r.Root, r.PubKey}
			if _, exists := insertsByKey[insKey]; !exists {
				insertOrder = append(insertOrder, insKey)
			}
			insertsByKey[insKey] = pendingIns{rec: r, hash: hash}
		}

		// Delete any replaced pre-existing DB rows in one statement.
		if len(toDeleteDB) > 0 {
			var delWhere strings.Builder
			delArgs := make([]any, 0, 1+len(toDeleteDB)*2)
			delArgs = append(delArgs, target[:])
			first := true
			for k := range toDeleteDB {
				if !first {
					delWhere.WriteString(" OR ")
				}
				first = false
				delWhere.WriteString("(root=? AND pubkey=?)")
				rb := make([]byte, 32)
				copy(rb, k.root[:])
				pb := make([]byte, 32)
				copy(pb, k.pub[:])
				delArgs = append(delArgs, rb, pb)
			}
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM ed3k_keywords WHERE target=? AND (`+delWhere.String()+`)`,
				delArgs...); err != nil {
				return err
			}
		}

		// Bulk-insert all stored keywords in one multi-row INSERT.
		var finalIns []pendingIns
		for _, k := range insertOrder {
			if p, ok := insertsByKey[k]; ok {
				finalIns = append(finalIns, p)
				delete(insertsByKey, k)
			}
		}
		if len(finalIns) > 0 {
			insArgs := make([]any, 0, len(finalIns)*25)
			for _, p := range finalIns {
				r := p.rec
				page := Ed3kPageKey(secret, r.Root[:], r.PubKey[:])
				insArgs = append(insArgs,
					r.Target[:], r.Root[:], r.Root[:16], r.PubKey[:], r.PublisherID[:],
					r.Signed, p.hash[:], ed3kWordList(r.Words),
					r.Ext, r.Size, r.Sources, r.Duration, r.Bitrate, r.Codec, ed3kWordList(r.Langs), ed3kWordList(r.SubLangs),
					nullBytes(r.ED2K), r.Host, r.Site, r.ViaSigner,
					nowMs, r.Expires.UnixMilli(), page[:], nowUTC, nowUTC)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO ed3k_keywords
				(target,root,root_target,pubkey,publisher_id,signed,signed_hash,words,ext,size,sources,duration,bitrate,codec,langs,sub_langs,
				 ed2k,host,site,via_signer,stored_at,expires,page_key,created_at,updated_at)
				VALUES `+sqlRows("(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", len(finalIns)),
				insArgs...); err != nil {
				return err
			}
		}

		// Single target row update for files + full_at.
		switch {
		case addedFiles > 0 && markedFull:
			_, err = tx.ExecContext(ctx, `UPDATE ed3k_targets SET files=files+?, full_at=?, updated_at=? WHERE id=?`,
				addedFiles, nowMs, nowUTC, tid)
		case addedFiles > 0:
			_, err = tx.ExecContext(ctx, `UPDATE ed3k_targets SET files=files+?, updated_at=? WHERE id=?`,
				addedFiles, nowUTC, tid)
		case markedFull:
			_, err = tx.ExecContext(ctx, `UPDATE ed3k_targets SET full_at=?, updated_at=? WHERE id=?`,
				nowMs, nowUTC, tid)
		}
		return err
	})
	return out, err
}
