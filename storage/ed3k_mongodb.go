package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"enode/ed3k/ident"
)

// ed3k collections. Documents carry the default ObjectId _id, as the eD2K
// collections do; nothing outside the store refers to them. Times are Unix
// milliseconds.
const (
	collEd3kTargets  = "ed3k_targets"
	collEd3kSources  = "ed3k_sources"
	collEd3kKeywords = "ed3k_keywords"
	collEd3kNotes    = "ed3k_notes"
	collEd3kState    = "ed3k_state"
)

// ed3kTargetLease bounds how long one store holds the lock of a target; a lock
// left by a crashed instance frees itself after it.
const ed3kTargetLease = 10 * time.Second

// ed3kMongoIndexes are created by InitEd3k, never by Init, so a server without
// ed3k never grows these collections.
var ed3kMongoIndexes = []mongoIndex{
	{collection: collEd3kTargets, name: "kind_1_target_1", keys: bson.D{{Key: "kind", Value: 1}, {Key: "target", Value: 1}}, unique: true},
	{collection: collEd3kTargets, name: "full_at_1", keys: bson.D{{Key: "full_at", Value: 1}}},
	{collection: collEd3kSources, name: "target_1_node_id_1", keys: bson.D{{Key: "target", Value: 1}, {Key: "node_id", Value: 1}}, unique: true},
	{collection: collEd3kSources, name: "target_1_page_key_1", keys: bson.D{{Key: "target", Value: 1}, {Key: "page_key", Value: 1}}},
	{collection: collEd3kSources, name: "target_1_host_1", keys: bson.D{{Key: "target", Value: 1}, {Key: "host", Value: 1}}},
	{collection: collEd3kSources, name: "target_1_site_1", keys: bson.D{{Key: "target", Value: 1}, {Key: "site", Value: 1}}},
	{collection: collEd3kSources, name: "target_1_lifetime_end_1", keys: bson.D{{Key: "target", Value: 1}, {Key: "lifetime_end", Value: 1}}},
	{collection: collEd3kSources, name: "expires_1", keys: bson.D{{Key: "expires", Value: 1}}},
	{collection: collEd3kSources, name: "host_1", keys: bson.D{{Key: "host", Value: 1}}},
	{collection: collEd3kSources, name: "site_1", keys: bson.D{{Key: "site", Value: 1}}},
	{collection: collEd3kSources, name: "kept_by_1", keys: bson.D{{Key: "kept_by", Value: 1}}},
	{collection: collEd3kKeywords, name: "target_1_root_1_pubkey_1", keys: bson.D{{Key: "target", Value: 1}, {Key: "root", Value: 1}, {Key: "pubkey", Value: 1}}, unique: true},
	{collection: collEd3kKeywords, name: "target_1_page_key_1", keys: bson.D{{Key: "target", Value: 1}, {Key: "page_key", Value: 1}}},
	{collection: collEd3kKeywords, name: "target_1_pubkey_1", keys: bson.D{{Key: "target", Value: 1}, {Key: "pubkey", Value: 1}}},
	{collection: collEd3kKeywords, name: "target_1_site_1_root_1", keys: bson.D{{Key: "target", Value: 1}, {Key: "site", Value: 1}, {Key: "root", Value: 1}}},
	{collection: collEd3kKeywords, name: "expires_1", keys: bson.D{{Key: "expires", Value: 1}}},
	{collection: collEd3kKeywords, name: "host_1", keys: bson.D{{Key: "host", Value: 1}}},
	{collection: collEd3kKeywords, name: "site_1", keys: bson.D{{Key: "site", Value: 1}}},
	{collection: collEd3kKeywords, name: "ed2k_1", keys: bson.D{{Key: "ed2k", Value: 1}}},
	{collection: collEd3kNotes, name: "target_1_pubkey_1", keys: bson.D{{Key: "target", Value: 1}, {Key: "pubkey", Value: 1}}, unique: true},
	{collection: collEd3kNotes, name: "target_1_page_key_1", keys: bson.D{{Key: "target", Value: 1}, {Key: "page_key", Value: 1}}},
	{collection: collEd3kNotes, name: "target_1_host_1", keys: bson.D{{Key: "target", Value: 1}, {Key: "host", Value: 1}}},
	{collection: collEd3kNotes, name: "target_1_site_1", keys: bson.D{{Key: "target", Value: 1}, {Key: "site", Value: 1}}},
	{collection: collEd3kNotes, name: "expires_1", keys: bson.D{{Key: "expires", Value: 1}}},
	{collection: collEd3kNotes, name: "host_1", keys: bson.D{{Key: "host", Value: 1}}},
	{collection: collEd3kNotes, name: "site_1", keys: bson.D{{Key: "site", Value: 1}}},
}

// mongoEd3k is the MongoDBEngine's ed3k state: the paging secret as last read.
type mongoEd3k struct {
	mu       sync.Mutex
	secret   []byte
	loadedAt time.Time
	total    int
	totalAt  time.Time
}

type mongoEd3kSource struct {
	Target      []byte `bson:"target"`
	NodeID      []byte `bson:"node_id"`
	Peer        []byte `bson:"peer"`
	Host        string `bson:"host"`
	Site        string `bson:"site"`
	EP4         []byte `bson:"ep4,omitempty"`
	ED2K        bool   `bson:"ed2k_cap"`
	LifetimeEnd int64  `bson:"lifetime_end"`
	Expires     int64  `bson:"expires"`
	KeptBy      string `bson:"kept_by,omitempty"`
	PageKey     []byte `bson:"page_key"`
}

type mongoEd3kKeyword struct {
	Target      []byte   `bson:"target"`
	Root        []byte   `bson:"root"`
	RootTarget  []byte   `bson:"root_target"`
	PubKey      []byte   `bson:"pubkey"`
	PublisherID []byte   `bson:"publisher_id"`
	Signed      []byte   `bson:"signed"`
	SignedHash  []byte   `bson:"signed_hash"`
	Words       []string `bson:"words"`
	Ext         string   `bson:"ext"`
	Size        int64    `bson:"size"`
	Sources     int64    `bson:"sources"`
	Duration    int64    `bson:"duration"`
	Bitrate     int64    `bson:"bitrate"`
	Codec       string   `bson:"codec"`
	Langs       []string `bson:"langs,omitempty"`
	SubLangs    []string `bson:"sub_langs,omitempty"`
	ED2K        []byte   `bson:"ed2k,omitempty"`
	Host        string   `bson:"host"`
	Site        string   `bson:"site"`
	ViaSigner   bool     `bson:"via_signer"`
	StoredAt    int64    `bson:"stored_at"`
	Expires     int64    `bson:"expires"`
	PageKey     []byte   `bson:"page_key"`
}

type mongoEd3kNote struct {
	Target     []byte `bson:"target"`
	PubKey     []byte `bson:"pubkey"`
	Signed     []byte `bson:"signed"`
	SignedHash []byte `bson:"signed_hash"`
	Host       string `bson:"host"`
	Site       string `bson:"site"`
	Expires    int64  `bson:"expires"`
	PageKey    []byte `bson:"page_key"`
}

// InitEd3k creates the ed3k indexes and the paging secret.
func (m *MongoDBEngine) InitEd3k(ctx context.Context) error {
	if m.db == nil {
		return errors.New("mongodb not initialized")
	}
	if _, _, err := m.ensureIndexList(ctx, ed3kMongoIndexes, nil); err != nil {
		return fmt.Errorf("mongodb ed3k indexes: %w", err)
	}
	_, err := m.ed3kSecret(ctx, time.Now(), true)
	return err
}

// StoreEd3kSource stores or renews a SOURCE record.
func (m *MongoDBEngine) StoreEd3kSource(ctx context.Context, r Ed3kSource, lim Ed3kLimits, now time.Time) (res Ed3kResult, err error) {
	if err := m.ensureDB(); err != nil {
		return 0, err
	}
	ctx, done, err := m.callAcquire(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { done(err) }()
	lim = lim.WithDefaults()
	secret, err := m.ed3kSecret(ctx, now, false)
	if err != nil {
		return 0, err
	}
	unlock, _, err := m.ed3kLock(ctx, Ed3kKindSource, r.Target)
	if err != nil {
		return 0, err
	}
	defer unlock()
	c := m.db.Collection(collEd3kSources)
	nowMs := now.UnixMilli()
	v := ed3kSourceView{Total: m.ed3kTotal(ctx, now)}
	var held mongoEd3kSource
	switch err := c.FindOne(ctx, bson.M{"target": r.Target[:], "node_id": r.NodeID[:]},
		options.FindOne().SetProjection(bson.M{"_id": 0, "host": 1, "site": 1})).Decode(&held); {
	case err == nil:
		v.Held = &Ed3kSource{Host: held.Host, Site: held.Site}
	case !errors.Is(err, mongo.ErrNoDocuments):
		return 0, err
	}
	others := bson.M{"target": r.Target[:], "node_id": bson.M{"$ne": r.NodeID[:]}}
	// Renewal from the same host and site always succeeds without counting.
	if v.Held == nil || v.Held.Host != r.Host || v.Held.Site != r.Site {
		var (
			wg       sync.WaitGroup
			firstErr error
			errMu    sync.Mutex
		)
		setErr := func(e error) {
			if e == nil {
				return
			}
			errMu.Lock()
			if firstErr == nil {
				firstErr = e
			}
			errMu.Unlock()
		}
		counts := []struct {
			dst    *int
			filter bson.M
		}{
			{&v.Count, bson.M{"target": r.Target[:]}},
			{&v.HostCount, with(others, "host", r.Host)},
			{&v.SiteCount, with(others, "site", r.Site)},
		}
		for _, q := range counts {
			wg.Add(1)
			go func(dst *int, filter bson.M) {
				defer wg.Done()
				n, cerr := c.CountDocuments(ctx, filter)
				if cerr != nil {
					setErr(cerr)
					return
				}
				*dst = int(n)
			}(q.dst, q.filter)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			ht, st, cerr := m.ed3kAddressTotals(ctx, r.Host, r.Site)
			if cerr != nil {
				setErr(cerr)
				return
			}
			v.HostTotal, v.SiteTotal = ht, st
		}()
		wg.Wait()
		if firstErr != nil {
			return 0, firstErr
		}
		// Only probe evictable kept records when the target is actually full.
		if v.Held == nil && v.Count >= lim.SourcesPerTarget {
			ev, err := c.CountDocuments(ctx, with(others, "lifetime_end", bson.M{"$lt": nowMs}), options.Count().SetLimit(1))
			if err != nil {
				return 0, err
			}
			v.Evictable = ev > 0
		}
	}
	d := decideSource(v, r, lim)
	if d.Full {
		if err := m.ed3kMarkFull(ctx, Ed3kKindSource, r.Target, nowMs); err != nil {
			return 0, err
		}
	}
	if d.Result != Ed3kStored {
		return d.Result, nil
	}
	if d.Evict {
		var victim struct {
			ID bson.ObjectID `bson:"_id"`
		}
		err := c.FindOne(ctx, with(others, "lifetime_end", bson.M{"$lt": nowMs}),
			options.FindOne().SetSort(bson.D{{Key: "lifetime_end", Value: 1}}).SetProjection(bson.M{"_id": 1})).Decode(&victim)
		if err == nil {
			if _, err := c.DeleteOne(ctx, bson.M{"_id": victim.ID}); err != nil {
				return 0, err
			}
		}
	}
	page := Ed3kPageKey(secret, r.NodeID[:])
	doc := mongoEd3kSource{Target: r.Target[:], NodeID: r.NodeID[:], Peer: r.Peer, Host: r.Host, Site: r.Site,
		ED2K: r.ED2K, LifetimeEnd: r.LifetimeEnd.UnixMilli(), Expires: r.LifetimeEnd.UnixMilli(), KeptBy: r.KeptBy, PageKey: page[:]}
	if r.EP4.IsValid() {
		doc.EP4 = ident.EncodeEndpoint(r.EP4)
	}
	_, err = c.ReplaceOne(ctx, bson.M{"target": r.Target[:], "node_id": r.NodeID[:]}, doc, options.Replace().SetUpsert(true))
	if err != nil {
		return 0, err
	}
	return Ed3kStored, nil
}

// StoreEd3kKeyword stores a KEYWORD record.
func (m *MongoDBEngine) StoreEd3kKeyword(ctx context.Context, r Ed3kKeyword, lim Ed3kLimits, now time.Time, verify func() error) (res Ed3kResult, err error) {
	out, err := m.StoreEd3kKeywordsBatch(ctx, []Ed3kKeywordBatchItem{{Record: r, Verify: verify}}, lim, now)
	if err != nil {
		return 0, err
	}
	return out[0], nil
}

// StoreEd3kKeywordsBatch stores multiple KEYWORD records under one target lease,
// pre-checking byte-identical records and running Ed25519 verify() outside the
// lease, fetching held rows + counts once, deciding in memory, and writing via
// BulkWrite.
func (m *MongoDBEngine) StoreEd3kKeywordsBatch(ctx context.Context, items []Ed3kKeywordBatchItem, lim Ed3kLimits, now time.Time) (out []Ed3kResult, err error) {
	if len(items) == 0 {
		return nil, nil
	}
	if err := m.ensureDB(); err != nil {
		return nil, err
	}
	lim = lim.WithDefaults()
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
		out = make([]Ed3kResult, len(items))
		for i, it := range items {
			res, serr := m.storeEd3kKeywordsSingleTarget(ctx, []Ed3kKeywordBatchItem{it}, lim, now)
			if serr != nil {
				return out, serr
			}
			out[i] = res[0]
		}
		return out, nil
	}
	return m.storeEd3kKeywordsSingleTarget(ctx, items, lim, now)
}

// StoreEd3kSourcesBatch stores multiple SOURCE records (primary target + Also)
// in bulk with grouped per-target stats and one BulkWrite.
func (m *MongoDBEngine) StoreEd3kSourcesBatch(ctx context.Context, recs []Ed3kSource, lim Ed3kLimits, now time.Time) (out []Ed3kResult, err error) {
	if len(recs) == 0 {
		return nil, nil
	}
	if len(recs) == 1 {
		r, serr := m.StoreEd3kSource(ctx, recs[0], lim, now)
		if serr != nil {
			return nil, serr
		}
		return []Ed3kResult{r}, nil
	}
	if err := m.ensureDB(); err != nil {
		return nil, err
	}
	nodeID := recs[0].NodeID
	host := recs[0].Host
	site := recs[0].Site
	for _, r := range recs[1:] {
		if r.NodeID != nodeID || r.Host != host || r.Site != site {
			out = make([]Ed3kResult, len(recs))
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

	ctx, done, err := m.callAcquire(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { done(err) }()
	lim = lim.WithDefaults()
	secret, err := m.ed3kSecret(ctx, now, false)
	if err != nil {
		return nil, err
	}
	c := m.db.Collection(collEd3kSources)
	nowMs := now.UnixMilli()
	total := m.ed3kTotal(ctx, now)

	uniqueTargets := make([][16]byte, 0, len(recs))
	seenTgt := make(map[[16]byte]struct{}, len(recs))
	tgtIn := make([]any, 0, len(recs))
	for _, r := range recs {
		if _, dup := seenTgt[r.Target]; !dup {
			seenTgt[r.Target] = struct{}{}
			uniqueTargets = append(uniqueTargets, r.Target)
			tb := make([]byte, 16)
			copy(tb, r.Target[:])
			tgtIn = append(tgtIn, tb)
		}
	}

	// Read existing held rows for this node across all targets in 1 Find RTT.
	heldCur, err := c.Find(ctx, bson.M{"node_id": nodeID[:], "target": bson.M{"$in": tgtIn}},
		options.Find().SetProjection(bson.M{"_id": 0, "target": 1, "host": 1, "site": 1}))
	if err != nil {
		return nil, err
	}
	var heldDocs []mongoEd3kSource
	if err := heldCur.All(ctx, &heldDocs); err != nil {
		_ = heldCur.Close(ctx)
		return nil, err
	}
	_ = heldCur.Close(ctx)
	heldByTgt := make(map[[16]byte]*Ed3kSource, len(heldDocs))
	for _, d := range heldDocs {
		var k [16]byte
		copy(k[:], d.Target)
		heldByTgt[k] = &Ed3kSource{Host: d.Host, Site: d.Site}
	}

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
		var (
			wg       sync.WaitGroup
			firstErr error
			errMu    sync.Mutex
		)
		setErr := func(e error) {
			if e == nil {
				return
			}
			errMu.Lock()
			if firstErr == nil {
				firstErr = e
			}
			errMu.Unlock()
		}
		wg.Add(2)
		go func() {
			defer wg.Done()
			ht, st, cerr := m.ed3kAddressTotals(ctx, host, site)
			if cerr != nil {
				setErr(cerr)
				return
			}
			hostTotal, siteTotal = ht, st
		}()
		go func() {
			defer wg.Done()
			pipe := mongo.Pipeline{
				{{Key: "$match", Value: bson.M{"target": bson.M{"$in": tgtIn}}}},
				{{Key: "$group", Value: bson.M{
					"_id":   "$target",
					"count": bson.M{"$sum": 1},
					"host_count": bson.M{"$sum": bson.M{"$cond": bson.A{
						bson.M{"$and": bson.A{
							bson.M{"$ne": bson.A{"$node_id", nodeID[:]}},
							bson.M{"$eq": bson.A{"$host", host}},
						}}, 1, 0,
					}}},
					"site_count": bson.M{"$sum": bson.M{"$cond": bson.A{
						bson.M{"$and": bson.A{
							bson.M{"$ne": bson.A{"$node_id", nodeID[:]}},
							bson.M{"$eq": bson.A{"$site", site}},
						}}, 1, 0,
					}}},
					"evictable": bson.M{"$max": bson.M{"$cond": bson.A{
						bson.M{"$and": bson.A{
							bson.M{"$ne": bson.A{"$node_id", nodeID[:]}},
							bson.M{"$lt": bson.A{"$lifetime_end", nowMs}},
						}}, 1, 0,
					}}},
				}}},
			}
			cur, cerr := c.Aggregate(ctx, pipe)
			if cerr != nil {
				setErr(cerr)
				return
			}
			var aggRows []struct {
				Target    []byte `bson:"_id"`
				Count     int    `bson:"count"`
				HostCount int    `bson:"host_count"`
				SiteCount int    `bson:"site_count"`
				Evictable int    `bson:"evictable"`
			}
			cerr = cur.All(ctx, &aggRows)
			_ = cur.Close(ctx)
			if cerr != nil {
				setErr(cerr)
				return
			}
			for _, ar := range aggRows {
				var k [16]byte
				copy(k[:], ar.Target)
				stats[k] = &tgtStat{
					count:     ar.Count,
					hostCount: ar.HostCount,
					siteCount: ar.SiteCount,
					evictable: ar.Evictable > 0,
				}
			}
		}()
		wg.Wait()
		if firstErr != nil {
			return nil, firstErr
		}
	}

	out = make([]Ed3kResult, len(recs))
	var fullTargets []any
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
			tb := make([]byte, 16)
			copy(tb, r.Target[:])
			fullTargets = append(fullTargets, tb)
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

	if len(fullTargets) > 0 {
		tModels := make([]mongo.WriteModel, len(fullTargets))
		for i, tb := range fullTargets {
			tModels[i] = mongo.NewUpdateOneModel().
				SetFilter(bson.M{"kind": Ed3kKindSource, "target": tb}).
				SetUpdate(bson.M{"$set": bson.M{"full_at": nowMs}, "$setOnInsert": bson.M{"files": 0, "lock_until": int64(0)}}).
				SetUpsert(true)
		}
		if _, err := m.db.Collection(collEd3kTargets).BulkWrite(ctx, tModels, options.BulkWrite().SetOrdered(false)); err != nil {
			return out, err
		}
	}
	for _, et := range evictTargets {
		var victim struct {
			ID bson.ObjectID `bson:"_id"`
		}
		if ferr := c.FindOne(ctx, bson.M{"target": et[:], "node_id": bson.M{"$ne": nodeID[:]}, "lifetime_end": bson.M{"$lt": nowMs}},
			options.FindOne().SetSort(bson.D{{Key: "lifetime_end", Value: 1}}).SetProjection(bson.M{"_id": 1})).Decode(&victim); ferr == nil {
			if _, derr := c.DeleteOne(ctx, bson.M{"_id": victim.ID}); derr != nil {
				return out, derr
			}
		}
	}
	if len(upsertOrder) > 0 {
		page := Ed3kPageKey(secret, nodeID[:])
		models := make([]mongo.WriteModel, 0, len(upsertOrder))
		for _, t := range upsertOrder {
			r := upserts[t]
			doc := mongoEd3kSource{
				Target: append([]byte(nil), r.Target[:]...),
				NodeID: append([]byte(nil), r.NodeID[:]...),
				Peer:   r.Peer, Host: r.Host, Site: r.Site,
				ED2K: r.ED2K, LifetimeEnd: r.LifetimeEnd.UnixMilli(),
				Expires: r.LifetimeEnd.UnixMilli(), KeptBy: r.KeptBy,
				PageKey: append([]byte(nil), page[:]...),
			}
			if r.EP4.IsValid() {
				doc.EP4 = ident.EncodeEndpoint(r.EP4)
			}
			models = append(models, mongo.NewReplaceOneModel().
				SetFilter(bson.M{"target": doc.Target, "node_id": doc.NodeID}).
				SetReplacement(doc).
				SetUpsert(true))
		}
		if _, err := c.BulkWrite(ctx, models, options.BulkWrite().SetOrdered(false)); err != nil {
			return out, err
		}
	}
	return out, nil
}

// StoreEd3kNote stores a NOTE record.
func (m *MongoDBEngine) StoreEd3kNote(ctx context.Context, r Ed3kNote, lim Ed3kLimits, now time.Time, verify func() error) (res Ed3kResult, err error) {
	if err := m.ensureDB(); err != nil {
		return 0, err
	}
	ctx, done, err := m.callAcquire(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { done(err) }()
	lim = lim.WithDefaults()
	secret, err := m.ed3kSecret(ctx, now, false)
	if err != nil {
		return 0, err
	}
	c := m.db.Collection(collEd3kNotes)
	hash := Ed3kSignedHash(r.Signed)
	// Pre-check byte-identical note and run Ed25519 verify() outside the distributed lease.
	if verify != nil {
		var pre struct {
			SignedHash []byte `bson:"signed_hash"`
		}
		ferr := c.FindOne(ctx, bson.M{"target": r.Target[:], "pubkey": r.PubKey[:]},
			options.FindOne().SetProjection(bson.M{"_id": 0, "signed_hash": 1})).Decode(&pre)
		if ferr == nil && bytes.Equal(pre.SignedHash, hash[:]) {
			return Ed3kOlder, nil
		}
		if ferr != nil && !errors.Is(ferr, mongo.ErrNoDocuments) {
			return 0, ferr
		}
		if err := verify(); err != nil {
			return Ed3kRejected, nil
		}
	}
	unlock, _, err := m.ed3kLock(ctx, Ed3kKindNote, r.Target)
	if err != nil {
		return 0, err
	}
	defer unlock()
	v := ed3kNoteView{Total: m.ed3kTotal(ctx, now)}
	var held mongoEd3kNote
	switch err := c.FindOne(ctx, bson.M{"target": r.Target[:], "pubkey": r.PubKey[:]},
		options.FindOne().SetProjection(bson.M{"_id": 0, "signed_hash": 1, "host": 1, "site": 1, "expires": 1})).Decode(&held); {
	case err == nil:
		if bytes.Equal(held.SignedHash, hash[:]) {
			return Ed3kOlder, nil
		}
		v.Held = &Ed3kNote{Host: held.Host, Site: held.Site, Expires: time.UnixMilli(held.Expires)}
	case !errors.Is(err, mongo.ErrNoDocuments):
		return 0, err
	}
	// Renewal from the same host and site (or older expires) needs no counts.
	if v.Held == nil || (r.Expires.After(v.Held.Expires) && (v.Held.Host != r.Host || v.Held.Site != r.Site)) {
		others := bson.M{"target": r.Target[:], "pubkey": bson.M{"$ne": r.PubKey[:]}}
		var (
			wg       sync.WaitGroup
			firstErr error
			errMu    sync.Mutex
		)
		setErr := func(e error) {
			if e == nil {
				return
			}
			errMu.Lock()
			if firstErr == nil {
				firstErr = e
			}
			errMu.Unlock()
		}
		for _, q := range []struct {
			dst    *int
			filter bson.M
		}{
			{&v.Count, bson.M{"target": r.Target[:]}},
			{&v.HostCount, with(others, "host", r.Host)},
			{&v.SiteCount, with(others, "site", r.Site)},
		} {
			wg.Add(1)
			go func(dst *int, filter bson.M) {
				defer wg.Done()
				n, cerr := c.CountDocuments(ctx, filter)
				if cerr != nil {
					setErr(cerr)
					return
				}
				*dst = int(n)
			}(q.dst, q.filter)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			ht, st, cerr := m.ed3kAddressTotals(ctx, r.Host, r.Site)
			if cerr != nil {
				setErr(cerr)
				return
			}
			v.HostTotal, v.SiteTotal = ht, st
		}()
		wg.Wait()
		if firstErr != nil {
			return 0, firstErr
		}
	}
	d := decideNote(v, r, lim)
	if d.Full {
		if err := m.ed3kMarkFull(ctx, Ed3kKindNote, r.Target, now.UnixMilli()); err != nil {
			return 0, err
		}
	}
	if d.Result != Ed3kStored {
		return d.Result, nil
	}
	page := Ed3kPageKey(secret, r.PubKey[:])
	doc := mongoEd3kNote{Target: r.Target[:], PubKey: r.PubKey[:], Signed: r.Signed, SignedHash: hash[:],
		Host: r.Host, Site: r.Site, Expires: r.Expires.UnixMilli(), PageKey: page[:]}
	_, err = c.ReplaceOne(ctx, bson.M{"target": r.Target[:], "pubkey": r.PubKey[:]}, doc, options.Replace().SetUpsert(true))
	if err != nil {
		return 0, err
	}
	return Ed3kStored, nil
}

// SearchEd3kSources pages the live sources of a target.
func (m *MongoDBEngine) SearchEd3kSources(ctx context.Context, target [16]byte, offset, limit int, now time.Time) (out []Ed3kSource, more bool, err error) {
	if err := m.ensureDB(); err != nil {
		return nil, false, err
	}
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		return nil, false, nil
	}
	ctx, done, err := m.callAcquire(ctx)
	if err != nil {
		return nil, false, err
	}
	defer func() { done(err) }()
	cur, err := m.db.Collection(collEd3kSources).Find(ctx,
		bson.M{"target": target[:], "expires": bson.M{"$gt": now.UnixMilli()}},
		options.Find().
			SetProjection(bson.M{"_id": 0, "node_id": 1, "peer": 1, "host": 1, "site": 1, "ep4": 1, "ed2k_cap": 1, "lifetime_end": 1, "kept_by": 1}).
			SetSort(bson.D{{Key: "page_key", Value: 1}}).SetSkip(int64(offset)).SetLimit(int64(limit+1)))
	if err != nil {
		return nil, false, err
	}
	var docs []mongoEd3kSource
	if err := cur.All(ctx, &docs); err != nil {
		return nil, false, err
	}
	out = make([]Ed3kSource, 0, len(docs))
	for _, d := range docs {
		s := Ed3kSource{Target: target, Peer: d.Peer, Host: d.Host, Site: d.Site, ED2K: d.ED2K,
			LifetimeEnd: time.UnixMilli(d.LifetimeEnd), KeptBy: d.KeptBy}
		copy(s.NodeID[:], d.NodeID)
		s.EP4, _, _ = ident.DecodeEndpoint(d.EP4)
		out = append(out, s)
	}
	more = len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, nil
}

// SearchEd3kKeywords pages the records of a keyword target matching q.
func (m *MongoDBEngine) SearchEd3kKeywords(ctx context.Context, target [16]byte, q Ed3kQuery, offset, limit int, now time.Time) (p Ed3kKeywordPage, err error) {
	if err := m.ensureDB(); err != nil {
		return p, err
	}
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		return p, nil
	}
	ctx, done, err := m.callAcquire(ctx)
	if err != nil {
		return p, err
	}
	defer func() { done(err) }()
	var t struct {
		Files  int   `bson:"files"`
		FullAt int64 `bson:"full_at"`
	}
	switch err := m.db.Collection(collEd3kTargets).FindOne(ctx,
		bson.M{"kind": Ed3kKindKeyword, "target": target[:]},
		options.FindOne().SetProjection(bson.M{"_id": 0, "files": 1, "full_at": 1})).Decode(&t); {
	case errors.Is(err, mongo.ErrNoDocuments):
		return p, nil
	case err != nil:
		return p, err
	}
	p.Files = t.Files
	p.Spill = t.FullAt > 0 && now.Sub(time.UnixMilli(t.FullAt)) < ed3kFullMemory(Ed3kKindKeyword)
	cur, err := m.db.Collection(collEd3kKeywords).Find(ctx, ed3kMongoKeywordFilter(target, q, now),
		options.Find().
			SetProjection(bson.M{
				"_id": 0, "root": 1, "pubkey": 1, "publisher_id": 1, "signed": 1,
				"ext": 1, "size": 1, "sources": 1, "duration": 1, "bitrate": 1,
				"codec": 1, "langs": 1, "sub_langs": 1, "ed2k": 1, "host": 1, "site": 1, "via_signer": 1,
				"stored_at": 1, "expires": 1,
			}).
			SetSort(bson.D{{Key: "page_key", Value: 1}}).SetSkip(int64(offset)).SetLimit(int64(limit+1)))
	if err != nil {
		return p, err
	}
	var docs []mongoEd3kKeyword
	if err := cur.All(ctx, &docs); err != nil {
		return p, err
	}
	for _, d := range docs {
		r := Ed3kKeyword{Target: target, Signed: d.Signed, Words: d.Words, Ext: d.Ext, Size: uint64(d.Size),
			Sources: uint32(d.Sources), Duration: uint32(d.Duration), Bitrate: uint32(d.Bitrate), Codec: d.Codec, Langs: d.Langs, SubLangs: d.SubLangs,
			ED2K: d.ED2K, Host: d.Host, Site: d.Site, ViaSigner: d.ViaSigner,
			StoredAt: time.UnixMilli(d.StoredAt), Expires: time.UnixMilli(d.Expires)}
		copy(r.Root[:], d.Root)
		copy(r.PubKey[:], d.PubKey)
		copy(r.PublisherID[:], d.PublisherID)
		p.Records = append(p.Records, r)
	}
	if len(p.Records) > limit {
		p.Records, p.More = p.Records[:limit], true
	}
	return p, nil
}

// SearchEd3kNotes pages the notes of a file target.
func (m *MongoDBEngine) SearchEd3kNotes(ctx context.Context, target [16]byte, offset, limit int, now time.Time) (out []Ed3kNote, more bool, err error) {
	if err := m.ensureDB(); err != nil {
		return nil, false, err
	}
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		return nil, false, nil
	}
	ctx, done, err := m.callAcquire(ctx)
	if err != nil {
		return nil, false, err
	}
	defer func() { done(err) }()
	cur, err := m.db.Collection(collEd3kNotes).Find(ctx,
		bson.M{"target": target[:], "expires": bson.M{"$gt": now.UnixMilli()}},
		options.Find().
			SetProjection(bson.M{"_id": 0, "pubkey": 1, "signed": 1, "host": 1, "site": 1, "expires": 1}).
			SetSort(bson.D{{Key: "page_key", Value: 1}}).SetSkip(int64(offset)).SetLimit(int64(limit+1)))
	if err != nil {
		return nil, false, err
	}
	var docs []mongoEd3kNote
	if err := cur.All(ctx, &docs); err != nil {
		return nil, false, err
	}
	out = make([]Ed3kNote, 0, len(docs))
	for _, d := range docs {
		n := Ed3kNote{Target: target, Signed: d.Signed, Host: d.Host, Site: d.Site, Expires: time.UnixMilli(d.Expires)}
		copy(n.PubKey[:], d.PubKey)
		out = append(out, n)
	}
	more = len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, nil
}

// KeepEd3kSources extends the records kept by a live connection.
func (m *MongoDBEngine) KeepEd3kSources(ctx context.Context, keptBy string, until time.Time) (err error) {
	if err := m.ensureDB(); err != nil {
		return err
	}
	ctx, done, err := m.callAcquire(ctx)
	if err != nil {
		return err
	}
	defer func() { done(err) }()
	_, err = m.db.Collection(collEd3kSources).UpdateMany(ctx,
		bson.M{"kept_by": keptBy, "expires": bson.M{"$lt": until.UnixMilli()}},
		bson.M{"$set": bson.M{"expires": until.UnixMilli()}})
	return err
}

// KeepEd3kSourcesBatch extends kept sources for many live connections in 500-key
// chunks (`kept_by: {$in: ...}`) instead of one round-trip per session.
func (m *MongoDBEngine) KeepEd3kSourcesBatch(ctx context.Context, keptBys []string, until time.Time) (err error) {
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
		cctx, done, aerr := m.callAcquire(ctx)
		if aerr != nil {
			return aerr
		}
		_, err = m.db.Collection(collEd3kSources).UpdateMany(cctx,
			bson.M{"kept_by": bson.M{"$in": chunk}, "expires": bson.M{"$lt": untilMs}},
			bson.M{"$set": bson.M{"expires": untilMs}})
		done(err)
		if err != nil {
			return err
		}
	}
	return nil
}

// ReleaseEd3kSources ends the keeping of a closed connection.
func (m *MongoDBEngine) ReleaseEd3kSources(ctx context.Context, keptBy string) (err error) {
	if err := m.ensureDB(); err != nil {
		return err
	}
	ctx, done, err := m.callAcquire(ctx)
	if err != nil {
		return err
	}
	defer func() { done(err) }()
	_, err = m.db.Collection(collEd3kSources).UpdateMany(ctx, bson.M{"kept_by": keptBy},
		bson.A{bson.M{"$set": bson.M{"expires": "$lifetime_end"}}, bson.M{"$unset": "kept_by"}})
	return err
}

// ReleaseEd3kSourcesByPrefix ends the keeping of the connections whose names start with prefix.
func (m *MongoDBEngine) ReleaseEd3kSourcesByPrefix(ctx context.Context, prefix string) (err error) {
	if err := m.ensureDB(); err != nil {
		return err
	}
	ctx, done, err := m.callAcquire(ctx)
	if err != nil {
		return err
	}
	defer func() { done(err) }()
	_, err = m.db.Collection(collEd3kSources).UpdateMany(ctx,
		bson.M{"kept_by": bson.M{"$regex": "^" + regexp.QuoteMeta(prefix)}},
		bson.A{bson.M{"$set": bson.M{"expires": "$lifetime_end"}}, bson.M{"$unset": "kept_by"}})
	return err
}

// ExpireEd3k deletes what has expired and rotates the paging secret.
func (m *MongoDBEngine) ExpireEd3k(ctx context.Context, now time.Time) (total int, err error) {
	if err := m.ensureDB(); err != nil {
		return 0, err
	}
	ctx, done, err := m.maintenanceAcquire(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { done(err) }()
	nowMs := now.UnixMilli()
	for _, coll := range []string{collEd3kSources, collEd3kNotes} {
		res, err := m.db.Collection(coll).DeleteMany(ctx, bson.M{"expires": bson.M{"$lte": nowMs}})
		if err != nil {
			return total, err
		}
		total += int(res.DeletedCount)
	}
	n, err := m.ed3kExpireKeywords(ctx, nowMs)
	total += n
	if err != nil {
		return total, err
	}
	cutoff := now.Add(-ed3kFullMemory(Ed3kKindKeyword)).UnixMilli()
	targets := m.db.Collection(collEd3kTargets)
	if _, err := targets.DeleteMany(ctx, bson.M{"kind": Ed3kKindKeyword, "files": bson.M{"$lte": 0}, "full_at": bson.M{"$lt": cutoff},
		"lock_until": bson.M{"$lt": time.Now().UnixMilli()}}); err != nil {
		return total, err
	}
	// Use $lookup to locate only genuinely empty source/note targets instead of
	// capping at the first 1,000 live targets (which all have full_at=0 < cutoff).
	for kind, coll := range map[uint8]string{Ed3kKindSource: collEd3kSources, Ed3kKindNote: collEd3kNotes} {
		pipeline := mongo.Pipeline{
			{{Key: "$match", Value: bson.M{"kind": kind, "full_at": bson.M{"$lt": cutoff}, "lock_until": bson.M{"$lt": time.Now().UnixMilli()}}}},
			{{Key: "$lookup", Value: bson.M{
				"from": coll,
				"let":  bson.M{"t": "$target"},
				"pipeline": mongo.Pipeline{
					{{Key: "$match", Value: bson.M{"$expr": bson.M{"$eq": bson.A{"$target", "$$t"}}}}},
					{{Key: "$limit", Value: int64(1)}},
					{{Key: "$project", Value: bson.M{"_id": 1}}},
				},
				"as": "any",
			}}},
			{{Key: "$match", Value: bson.M{"any": bson.M{"$size": 0}}}},
			{{Key: "$project", Value: bson.M{"_id": 1}}},
			{{Key: "$limit", Value: int64(1000)}},
		}
		cur, err := targets.Aggregate(ctx, pipeline)
		if err != nil {
			return total, err
		}
		var docs []struct {
			ID bson.ObjectID `bson:"_id"`
		}
		if err := cur.All(ctx, &docs); err != nil {
			return total, err
		}
		if len(docs) > 0 {
			ids := make([]bson.ObjectID, len(docs))
			for i, d := range docs {
				ids[i] = d.ID
			}
			if _, err := targets.DeleteMany(ctx, bson.M{"_id": bson.M{"$in": ids}, "lock_until": bson.M{"$lt": time.Now().UnixMilli()}}); err != nil {
				return total, err
			}
		}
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
// KEYWORD record giving that hash for the file in a single $lookup round-trip.
func (m *MongoDBEngine) Ed3kBridge(ctx context.Context, ed2k [16]byte, limit int, now time.Time) (out []Ed3kBridgeSource, err error) {
	if err := m.ensureDB(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		return nil, nil
	}
	ctx, done, err := m.callAcquire(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { done(err) }()
	nowMs := now.UnixMilli()
	pipeline := mongo.Pipeline{
		{{Key: "$match", Value: bson.M{"ed2k": ed2k[:], "expires": bson.M{"$gt": nowMs}}}},
		{{Key: "$limit", Value: int64(limit * 4)}},
		{{Key: "$group", Value: bson.M{
			"_id":         "$publisher_id",
			"root_target": bson.M{"$first": "$root_target"},
		}}},
		{{Key: "$lookup", Value: bson.M{
			"from": collEd3kSources,
			"let":  bson.M{"rt": "$root_target", "pid": "$_id"},
			"pipeline": mongo.Pipeline{
				{{Key: "$match", Value: bson.M{
					"$expr": bson.M{"$and": bson.A{
						bson.M{"$eq": bson.A{"$target", "$$rt"}},
						bson.M{"$eq": bson.A{"$node_id", "$$pid"}},
					}},
					"ed2k_cap": true,
					"ep4":      bson.M{"$exists": true},
					"expires":  bson.M{"$gt": nowMs},
				}}},
				{{Key: "$project", Value: bson.M{"_id": 0, "node_id": 1, "ep4": 1}}},
				{{Key: "$limit", Value: int64(1)}},
			},
			"as": "src",
		}}},
		{{Key: "$unwind", Value: "$src"}},
		{{Key: "$project", Value: bson.M{"_id": 0, "node_id": "$src.node_id", "ep4": "$src.ep4"}}},
		{{Key: "$limit", Value: int64(limit)}},
	}
	cur, err := m.db.Collection(collEd3kKeywords).Aggregate(ctx, pipeline,
		options.Aggregate().SetBatchSize(int32(limit+1)))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	var rows []struct {
		NodeID []byte `bson:"node_id"`
		EP4    []byte `bson:"ep4"`
	}
	if err := cur.All(ctx, &rows); err != nil {
		return nil, err
	}
	out = make([]Ed3kBridgeSource, 0, len(rows))
	for _, r := range rows {
		var b Ed3kBridgeSource
		copy(b.NodeID[:], r.NodeID)
		if b.EP4, _, err = ident.DecodeEndpoint(r.EP4); err != nil || !b.EP4.IsValid() {
			continue
		}
		out = append(out, b)
	}
	return out, nil
}

// Ed3kStats counts the records.
func (m *MongoDBEngine) Ed3kStats(ctx context.Context, now time.Time) (st Ed3kStats, err error) {
	if err := m.ensureDB(); err != nil {
		return st, err
	}
	ctx, done, err := m.callAcquire(ctx)
	if err != nil {
		return st, err
	}
	defer func() { done(err) }()
	for _, q := range []struct {
		dst    *int
		coll   string
		filter bson.M
	}{
		{&st.Sources, collEd3kSources, bson.M{}},
		{&st.Keywords, collEd3kKeywords, bson.M{}},
		{&st.Notes, collEd3kNotes, bson.M{}},
		{&st.Kept, collEd3kSources, bson.M{"kept_by": bson.M{"$exists": true}, "lifetime_end": bson.M{"$lt": now.UnixMilli()}}},
	} {
		n, err := m.db.Collection(q.coll).CountDocuments(ctx, q.filter)
		if err != nil {
			return st, err
		}
		*q.dst = int(n)
	}
	return st, nil
}

// ed3kLock takes the lease of a target, creating its document when missing, and
// returns the release and the target's file count. Stores of one target from
// every instance on the database go through it one at a time.
func (m *MongoDBEngine) ed3kLock(ctx context.Context, kind uint8, target [16]byte) (func(), int, error) {
	owner := make([]byte, 8)
	rand.Read(owner)
	token := hex.EncodeToString(owner)
	targets := m.db.Collection(collEd3kTargets)
	delay := 2 * time.Millisecond
	for {
		wall := time.Now().UnixMilli()
		var doc struct {
			Files int `bson:"files"`
		}
		err := targets.FindOneAndUpdate(ctx,
			bson.M{"kind": kind, "target": target[:], "$or": bson.A{
				bson.M{"lock_until": bson.M{"$lt": wall}}, bson.M{"lock_until": bson.M{"$exists": false}}}},
			bson.M{"$set": bson.M{"lock_until": wall + ed3kTargetLease.Milliseconds(), "lock_owner": token},
				"$setOnInsert": bson.M{"files": 0, "full_at": int64(0)}},
			options.FindOneAndUpdate().SetUpsert(true).SetReturnDocument(options.After)).Decode(&doc)
		if err == nil {
			// The release outlives the caller's context without re-acquiring a
			// nested dbGuard slot (which would deadlock half-open probes and
			// exhaust MaxPending). Bounded to 2s; on outage the lease expires itself.
			release := func() {
				rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), min(m.cfg.Timeout, 2*time.Second))
				defer cancel()
				_, _ = targets.UpdateOne(rctx, bson.M{"kind": kind, "target": target[:], "lock_owner": token},
					bson.M{"$set": bson.M{"lock_until": int64(0)}})
			}
			return release, doc.Files, nil
		}
		if !mongo.IsDuplicateKeyError(err) {
			return nil, 0, err
		}
		select {
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		case <-time.After(delay):
		}
		delay = min(delay*2, 100*time.Millisecond)
	}
}

func (m *MongoDBEngine) ed3kMarkFull(ctx context.Context, kind uint8, target [16]byte, nowMs int64) error {
	_, err := m.db.Collection(collEd3kTargets).UpdateOne(ctx, bson.M{"kind": kind, "target": target[:]},
		bson.M{"$set": bson.M{"full_at": nowMs}})
	return err
}

func (m *MongoDBEngine) ed3kAddressTotals(ctx context.Context, host, site string) (int, int, error) {
	colls := []string{collEd3kSources, collEd3kKeywords, collEd3kNotes}
	var (
		hTotals  [3]int64
		sTotals  [3]int64
		wg       sync.WaitGroup
		firstErr error
		errMu    sync.Mutex
	)
	setErr := func(e error) {
		if e == nil {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = e
		}
		errMu.Unlock()
	}
	for i, coll := range colls {
		wg.Add(2)
		go func(idx int, name string) {
			defer wg.Done()
			n, err := m.db.Collection(name).CountDocuments(ctx, bson.M{"host": host})
			if err != nil {
				setErr(err)
				return
			}
			hTotals[idx] = n
		}(i, coll)
		go func(idx int, name string) {
			defer wg.Done()
			n, err := m.db.Collection(name).CountDocuments(ctx, bson.M{"site": site})
			if err != nil {
				setErr(err)
				return
			}
			sTotals[idx] = n
		}(i, coll)
	}
	wg.Wait()
	if firstErr != nil {
		return 0, 0, firstErr
	}
	return int(hTotals[0] + hTotals[1] + hTotals[2]), int(sTotals[0] + sTotals[1] + sTotals[2]), nil
}

// ed3kTotal is the number of records held, from the collections' estimated
// counts, refreshed at most once a minute.
func (m *MongoDBEngine) ed3kTotal(ctx context.Context, now time.Time) int {
	st := &m.ed3kState
	st.mu.Lock()
	defer st.mu.Unlock()
	if now.Sub(st.totalAt) < time.Minute {
		return st.total
	}
	n := 0
	for _, coll := range []string{collEd3kSources, collEd3kKeywords, collEd3kNotes} {
		c, err := m.db.Collection(coll).EstimatedDocumentCount(ctx)
		if err != nil {
			return st.total
		}
		n += int(c)
	}
	st.total, st.totalAt = n, now
	return n
}

func (m *MongoDBEngine) ed3kSecret(ctx context.Context, now time.Time, force bool) ([]byte, error) {
	st := &m.ed3kState
	st.mu.Lock()
	defer st.mu.Unlock()
	if !force && st.secret != nil && now.Sub(st.loadedAt) < ed3kSecretReload {
		return st.secret, nil
	}
	var doc struct {
		Secret []byte `bson:"secret"`
	}
	err := m.db.Collection(collEd3kState).FindOneAndUpdate(ctx, bson.M{"_id": 1},
		bson.M{"$setOnInsert": bson.M{"secret": ed3kNewSecret(), "rotated_at": now.UnixMilli()}},
		options.FindOneAndUpdate().SetUpsert(true).SetReturnDocument(options.After)).Decode(&doc)
	if err != nil {
		return nil, err
	}
	st.secret, st.loadedAt = doc.Secret, now
	return doc.Secret, nil
}

func (m *MongoDBEngine) ed3kRotate(ctx context.Context, now time.Time) error {
	var doc struct {
		RotatedAt int64 `bson:"rotated_at"`
	}
	if err := m.db.Collection(collEd3kState).FindOne(ctx, bson.M{"_id": 1}).Decode(&doc); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil
		}
		return err
	}
	if now.Sub(time.UnixMilli(doc.RotatedAt)) < Ed3kSecretPeriod {
		return nil
	}
	secret := ed3kNewSecret()
	res, err := m.db.Collection(collEd3kState).UpdateOne(ctx, bson.M{"_id": 1, "rotated_at": doc.RotatedAt},
		bson.M{"$set": bson.M{"secret": secret, "rotated_at": now.UnixMilli()}})
	if err != nil || res.ModifiedCount != 1 {
		return err
	}
	m.ed3kState.mu.Lock()
	m.ed3kState.secret, m.ed3kState.loadedAt = secret, now
	m.ed3kState.mu.Unlock()
	rekey := []struct {
		coll   string
		fields []string
	}{
		{collEd3kSources, []string{"node_id"}},
		{collEd3kKeywords, []string{"root", "pubkey"}},
		{collEd3kNotes, []string{"pubkey"}},
	}
	for _, rk := range rekey {
		proj := bson.M{"_id": 1}
		for _, f := range rk.fields {
			proj[f] = 1
		}
		cur, err := m.db.Collection(rk.coll).Find(ctx, bson.M{}, options.Find().SetProjection(proj))
		if err != nil {
			return err
		}
		var models []mongo.WriteModel
		for cur.Next(ctx) {
			var raw bson.Raw = cur.Current
			var parts [][]byte
			for _, f := range rk.fields {
				_, b, _ := raw.Lookup(f).BinaryOK()
				parts = append(parts, b)
			}
			key := Ed3kPageKey(secret, parts...)
			models = append(models, mongo.NewUpdateOneModel().SetFilter(bson.M{"_id": raw.Lookup("_id")}).
				SetUpdate(bson.M{"$set": bson.M{"page_key": key[:]}}))
			if len(models) == 1000 {
				if _, err := m.db.Collection(rk.coll).BulkWrite(ctx, models, options.BulkWrite().SetOrdered(false)); err != nil {
					cur.Close(ctx)
					return err
				}
				models = models[:0]
			}
		}
		if err := cur.Err(); err != nil {
			cur.Close(ctx)
			return err
		}
		cur.Close(ctx)
		if len(models) > 0 {
			if _, err := m.db.Collection(rk.coll).BulkWrite(ctx, models, options.BulkWrite().SetOrdered(false)); err != nil {
				return err
			}
		}
	}
	return nil
}

// ed3kExpireKeywords deletes expired keyword records in bounded batches and
// recomputes exact distinct-root counts for affected targets in one aggregation
// + BulkWrite (avoiding unbounded scans, 16 MiB Distinct caps, and N serial locks).
func (m *MongoDBEngine) ed3kExpireKeywords(ctx context.Context, nowMs int64) (int, error) {
	c := m.db.Collection(collEd3kKeywords)
	totalDeleted := 0
	for {
		cur, err := c.Find(ctx, bson.M{"expires": bson.M{"$lte": nowMs}},
			options.Find().SetProjection(bson.M{"_id": 1, "target": 1}).SetLimit(ed3kExpireBatch))
		if err != nil {
			return totalDeleted, err
		}
		var ids []bson.ObjectID
		targets := map[string][]byte{}
		for cur.Next(ctx) {
			var d struct {
				ID     bson.ObjectID `bson:"_id"`
				Target []byte        `bson:"target"`
			}
			if err := cur.Decode(&d); err != nil {
				_ = cur.Close(ctx)
				return totalDeleted, err
			}
			ids = append(ids, d.ID)
			targets[string(d.Target)] = d.Target
		}
		if err := cur.Err(); err != nil {
			_ = cur.Close(ctx)
			return totalDeleted, err
		}
		_ = cur.Close(ctx)
		if len(ids) == 0 {
			return totalDeleted, nil
		}
		res, err := c.DeleteMany(ctx, bson.M{"_id": bson.M{"$in": ids}})
		if err != nil {
			return totalDeleted, err
		}
		totalDeleted += int(res.DeletedCount)

		tgtSlice := make([]any, 0, len(targets))
		for _, tb := range targets {
			tgtSlice = append(tgtSlice, tb)
		}
		pipe := mongo.Pipeline{
			{{Key: "$match", Value: bson.M{"target": bson.M{"$in": tgtSlice}}}},
			{{Key: "$group", Value: bson.M{"_id": bson.M{"t": "$target", "r": "$root"}}}},
			{{Key: "$group", Value: bson.M{"_id": "$_id.t", "files": bson.M{"$sum": 1}}}},
		}
		aggCur, err := c.Aggregate(ctx, pipe)
		if err != nil {
			return totalDeleted, err
		}
		counts := make(map[string]int, len(targets))
		var aggRows []struct {
			Target []byte `bson:"_id"`
			Files  int    `bson:"files"`
		}
		if err := aggCur.All(ctx, &aggRows); err != nil {
			_ = aggCur.Close(ctx)
			return totalDeleted, err
		}
		_ = aggCur.Close(ctx)
		for _, r := range aggRows {
			counts[string(r.Target)] = r.Files
		}
		models := make([]mongo.WriteModel, 0, len(targets))
		for k, tb := range targets {
			models = append(models, mongo.NewUpdateOneModel().
				SetFilter(bson.M{"kind": Ed3kKindKeyword, "target": tb}).
				SetUpdate(bson.M{"$set": bson.M{"files": counts[k]}}))
		}
		if len(models) > 0 {
			if _, err := m.db.Collection(collEd3kTargets).BulkWrite(ctx, models, options.BulkWrite().SetOrdered(false)); err != nil {
				return totalDeleted, err
			}
		}
		if len(ids) < ed3kExpireBatch {
			return totalDeleted, nil
		}
	}
}

// ed3kMongoKeywordFilter is the filter of a keyword search.
func ed3kMongoKeywordFilter(target [16]byte, q Ed3kQuery, now time.Time) bson.M {
	f := bson.M{"target": target[:], "expires": bson.M{"$gt": now.UnixMilli()}}
	size := bson.M{}
	if q.MinSize > 0 {
		size["$gte"] = int64(clampInt64(q.MinSize))
	}
	if q.MaxSize > 0 {
		size["$lte"] = int64(clampInt64(q.MaxSize))
	}
	if len(size) > 0 {
		f["size"] = size
	}
	if q.MinSources > 0 {
		f["sources"] = bson.M{"$gte": int64(q.MinSources)}
	}
	if exts := q.ExtList(); len(exts) > 0 {
		f["ext"] = bson.M{"$in": exts}
	}
	if q.MinDuration > 0 {
		f["duration"] = bson.M{"$gte": int64(q.MinDuration)}
	}
	if q.MinBitrate > 0 {
		f["bitrate"] = bson.M{"$gte": int64(q.MinBitrate)}
	}
	if q.Codec != "" {
		f["codec"] = q.Codec
	}
	if len(q.Langs) > 0 {
		f["langs"] = bson.M{"$in": q.Langs}
	}
	if len(q.SubLangs) > 0 {
		f["sub_langs"] = bson.M{"$in": q.SubLangs}
	}
	words := bson.M{}
	if len(q.All) > 0 {
		words["$all"] = q.All
	}
	if len(q.None) > 0 {
		words["$nin"] = q.None
	}
	if len(words) > 0 {
		f["words"] = words
	}
	return f
}

// with returns a copy of f with one more condition.
func with(f bson.M, key string, value any) bson.M {
	out := make(bson.M, len(f)+1)
	for k, v := range f {
		out[k] = v
	}
	out[key] = value
	return out
}

func (m *MongoDBEngine) ed3kPageSecret(ctx context.Context, now time.Time) (secret []byte, err error) {
	if err := m.ensureDB(); err != nil {
		return nil, err
	}
	ctx, done, err := m.callAcquire(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { done(err) }()
	return m.ed3kSecret(ctx, now, false)
}

func (m *MongoDBEngine) ed3kFileKeywords(ctx context.Context, target [16]byte, root [32]byte) (out []Ed3kKeyword, err error) {
	if err := m.ensureDB(); err != nil {
		return nil, err
	}
	ctx, done, err := m.callAcquire(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { done(err) }()
	cur, err := m.db.Collection(collEd3kKeywords).Find(ctx, bson.M{"target": target[:], "root": root[:]})
	if err != nil {
		return nil, err
	}
	var docs []mongoEd3kKeyword
	if err := cur.All(ctx, &docs); err != nil {
		return nil, err
	}
	out = make([]Ed3kKeyword, len(docs))
	for i, d := range docs {
		out[i] = d.keyword()
	}
	return out, nil
}

func (m *MongoDBEngine) ed3kFilesKeywords(ctx context.Context, files []ed3kFileRef) (out []Ed3kKeyword, err error) {
	if len(files) == 0 {
		return nil, nil
	}
	if err := m.ensureDB(); err != nil {
		return nil, err
	}
	ctx, done, err := m.callAcquire(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { done(err) }()
	or := make(bson.A, 0, len(files))
	for _, f := range files {
		or = append(or, bson.M{"target": f.Target[:], "root": f.Root[:]})
	}
	cur, err := m.db.Collection(collEd3kKeywords).Find(ctx, bson.M{"$or": or})
	if err != nil {
		return nil, err
	}
	var docs []mongoEd3kKeyword
	if err := cur.All(ctx, &docs); err != nil {
		return nil, err
	}
	out = make([]Ed3kKeyword, len(docs))
	for i, d := range docs {
		out[i] = d.keyword()
	}
	return out, nil
}

func (m *MongoDBEngine) ed3kEachKeyword(ctx context.Context, now time.Time, fn func(Ed3kKeyword) error) (err error) {
	if err := m.ensureDB(); err != nil {
		return err
	}
	ctx, done, err := m.maintenanceAcquire(ctx)
	if err != nil {
		return err
	}
	defer func() { done(err) }()
	cur, err := m.db.Collection(collEd3kKeywords).Find(ctx, bson.M{"expires": bson.M{"$gt": now.UnixMilli()}})
	if err != nil {
		return err
	}
	defer cur.Close(ctx)
	for cur.Next(ctx) {
		var d mongoEd3kKeyword
		if err := cur.Decode(&d); err != nil {
			return err
		}
		if err := fn(d.keyword()); err != nil {
			return err
		}
	}
	return cur.Err()
}

// Ed3kTarget reports a target's file count (KEYWORD) and spill.
func (m *MongoDBEngine) Ed3kTarget(ctx context.Context, kind uint8, target [16]byte, now time.Time) (files int, spill bool, err error) {
	if err := m.ensureDB(); err != nil {
		return 0, false, err
	}
	ctx, done, err := m.callAcquire(ctx)
	if err != nil {
		return 0, false, err
	}
	defer func() { done(err) }()
	var t struct {
		Files  int   `bson:"files"`
		FullAt int64 `bson:"full_at"`
	}
	err = m.db.Collection(collEd3kTargets).FindOne(ctx,
		bson.M{"kind": kind, "target": target[:]},
		options.FindOne().SetProjection(bson.M{"_id": 0, "files": 1, "full_at": 1})).Decode(&t)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return 0, false, nil
	}
	if kind != Ed3kKindKeyword {
		t.Files = 0
	}
	return t.Files, t.FullAt > 0 && now.Sub(time.UnixMilli(t.FullAt)) < ed3kFullMemory(kind), err
}

func (d mongoEd3kKeyword) keyword() Ed3kKeyword {
	r := Ed3kKeyword{Signed: d.Signed, Words: d.Words, Ext: d.Ext, Size: uint64(d.Size), Sources: uint32(d.Sources),
		Duration: uint32(d.Duration), Bitrate: uint32(d.Bitrate), Codec: d.Codec, Langs: d.Langs, SubLangs: d.SubLangs, ED2K: d.ED2K, Host: d.Host, Site: d.Site, ViaSigner: d.ViaSigner,
		StoredAt: time.UnixMilli(d.StoredAt), Expires: time.UnixMilli(d.Expires)}
	copy(r.Target[:], d.Target)
	copy(r.Root[:], d.Root)
	copy(r.PubKey[:], d.PubKey)
	copy(r.PublisherID[:], d.PublisherID)
	return r
}

func (m *MongoDBEngine) storeEd3kKeywordsSingleTarget(ctx context.Context, items []Ed3kKeywordBatchItem, lim Ed3kLimits, now time.Time) (out []Ed3kResult, err error) {
	ctx, done, err := m.callAcquire(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { done(err) }()
	secret, err := m.ed3kSecret(ctx, now, false)
	if err != nil {
		return nil, err
	}
	c := m.db.Collection(collEd3kKeywords)
	out = make([]Ed3kResult, len(items))
	decided := make([]bool, len(items))
	hashes := make([][32]byte, len(items))
	target := items[0].Record.Target
	pubKey := items[0].Record.PubKey
	host := items[0].Record.Host
	site := items[0].Record.Site

	needVerify := false
	seenRoot := make(map[[32]byte]struct{}, len(items))
	uniqueRoots := make([]any, 0, len(items))
	for i, it := range items {
		hashes[i] = Ed3kSignedHash(it.Record.Signed)
		if it.Verify != nil {
			needVerify = true
		}
		if _, dup := seenRoot[it.Record.Root]; !dup {
			seenRoot[it.Record.Root] = struct{}{}
			rb := make([]byte, 32)
			copy(rb, it.Record.Root[:])
			uniqueRoots = append(uniqueRoots, rb)
		}
	}

	// Pre-check byte-identical records and run Ed25519 verify() outside ed3kLock.
	if needVerify {
		pCur, ferr := c.Find(ctx,
			bson.M{"target": target[:], "pubkey": pubKey[:], "root": bson.M{"$in": uniqueRoots}},
			options.Find().SetProjection(bson.M{"_id": 0, "root": 1, "signed_hash": 1}))
		if ferr != nil {
			return nil, ferr
		}
		var preDocs []struct {
			Root       []byte `bson:"root"`
			SignedHash []byte `bson:"signed_hash"`
		}
		if derr := pCur.All(ctx, &preDocs); derr != nil {
			_ = pCur.Close(ctx)
			return nil, derr
		}
		_ = pCur.Close(ctx)
		existingHash := make(map[[32]byte][32]byte, len(preDocs))
		for _, d := range preDocs {
			var rk, sh [32]byte
			copy(rk[:], d.Root)
			copy(sh[:], d.SignedHash)
			existingHash[rk] = sh
		}
		remaining := 0
		for i, it := range items {
			if sh, ok := existingHash[it.Record.Root]; ok && sh == hashes[i] {
				out[i] = Ed3kOlder
				decided[i] = true
				continue
			}
			if it.Verify != nil {
				if verr := it.Verify(); verr != nil {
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

	clear(seenRoot)
	activeRoots := make([]any, 0, len(uniqueRoots))
	for i, it := range items {
		if decided[i] {
			continue
		}
		if _, dup := seenRoot[it.Record.Root]; !dup {
			seenRoot[it.Record.Root] = struct{}{}
			rb := make([]byte, 32)
			copy(rb, it.Record.Root[:])
			activeRoots = append(activeRoots, rb)
		}
	}
	if len(activeRoots) == 0 {
		return out, nil
	}

	unlock, files, err := m.ed3kLock(ctx, Ed3kKindKeyword, target)
	if err != nil {
		return nil, err
	}
	defer unlock()

	nowMs := now.UnixMilli()
	cur, err := c.Find(ctx,
		bson.M{"target": target[:], "root": bson.M{"$in": activeRoots}},
		options.Find().SetProjection(bson.M{
			"_id": 0, "root": 1, "pubkey": 1, "signed_hash": 1,
			"site": 1, "host": 1, "stored_at": 1, "expires": 1,
		}))
	if err != nil {
		return nil, err
	}
	var heldDocs []mongoEd3kKeyword
	if err := cur.All(ctx, &heldDocs); err != nil {
		_ = cur.Close(ctx)
		return nil, err
	}
	_ = cur.Close(ctx)

	type rootPub struct {
		root [32]byte
		pub  [32]byte
	}
	heldByRoot := make(map[[32]byte][]ed3kHeldKeyword, len(activeRoots))
	dbHeld := make(map[rootPub]struct{}, len(heldDocs))
	for _, h := range heldDocs {
		var rk [32]byte
		copy(rk[:], h.Root)
		var x ed3kHeldKeyword
		copy(x.PubKey[:], h.PubKey)
		copy(x.SignedHash[:], h.SignedHash)
		x.Site, x.Host = h.Site, h.Host
		x.StoredAt, x.Expires = time.UnixMilli(h.StoredAt), time.UnixMilli(h.Expires)
		heldByRoot[rk] = append(heldByRoot[rk], x)
		dbHeld[rootPub{rk, x.PubKey}] = struct{}{}
	}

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

	total := m.ed3kTotal(ctx, now)
	var keyFiles, siteFiles, hostTotal, siteTotal int
	if needCounts {
		var (
			wg       sync.WaitGroup
			firstErr error
			errMu    sync.Mutex
		)
		setErr := func(e error) {
			if e == nil {
				return
			}
			errMu.Lock()
			if firstErr == nil {
				firstErr = e
			}
			errMu.Unlock()
		}
		wg.Add(3)
		go func() {
			defer wg.Done()
			n, cerr := c.CountDocuments(ctx, bson.M{"target": target[:], "pubkey": pubKey[:]})
			if cerr != nil {
				setErr(cerr)
				return
			}
			keyFiles = int(n)
		}()
		go func() {
			defer wg.Done()
			pipe := mongo.Pipeline{
				{{Key: "$match", Value: bson.M{"target": target[:], "site": site}}},
				{{Key: "$group", Value: bson.M{"_id": "$root"}}},
				{{Key: "$count", Value: "n"}},
			}
			aCur, cerr := c.Aggregate(ctx, pipe)
			if cerr != nil {
				setErr(cerr)
				return
			}
			var res []struct {
				N int `bson:"n"`
			}
			cerr = aCur.All(ctx, &res)
			_ = aCur.Close(ctx)
			if cerr != nil {
				setErr(cerr)
				return
			}
			if len(res) > 0 {
				siteFiles = res[0].N
			}
		}()
		go func() {
			defer wg.Done()
			ht, st, cerr := m.ed3kAddressTotals(ctx, host, site)
			if cerr != nil {
				setErr(cerr)
				return
			}
			hostTotal, siteTotal = ht, st
		}()
		wg.Wait()
		if firstErr != nil {
			return nil, firstErr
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

	// Execute deletes and inserts in one ordered BulkWrite (deletes first to satisfy unique index).
	var models []mongo.WriteModel
	for k := range toDeleteDB {
		rb := make([]byte, 32)
		copy(rb, k.root[:])
		pb := make([]byte, 32)
		copy(pb, k.pub[:])
		models = append(models, mongo.NewDeleteOneModel().SetFilter(
			bson.M{"target": target[:], "root": rb, "pubkey": pb}))
	}
	for _, k := range insertOrder {
		p, ok := insertsByKey[k]
		if !ok {
			continue
		}
		delete(insertsByKey, k)
		r := p.rec
		page := Ed3kPageKey(secret, r.Root[:], r.PubKey[:])
		words := r.Words
		if words == nil {
			words = []string{}
		}
		doc := mongoEd3kKeyword{
			Target:      append([]byte(nil), r.Target[:]...),
			Root:        append([]byte(nil), r.Root[:]...),
			RootTarget:  append([]byte(nil), r.Root[:16]...),
			PubKey:      append([]byte(nil), r.PubKey[:]...),
			PublisherID: append([]byte(nil), r.PublisherID[:]...),
			Signed:      r.Signed,
			SignedHash:  append([]byte(nil), p.hash[:]...),
			Words:       words,
			Ext:         r.Ext,
			Size:        int64(clampInt64(r.Size)),
			Sources:     int64(r.Sources),
			Duration:    int64(r.Duration),
			Bitrate:     int64(r.Bitrate),
			Codec:       r.Codec,
			Langs:       r.Langs,
			SubLangs:    r.SubLangs,
			ED2K:        r.ED2K,
			Host:        r.Host,
			Site:        r.Site,
			ViaSigner:   r.ViaSigner,
			StoredAt:    nowMs,
			Expires:     r.Expires.UnixMilli(),
			PageKey:     append([]byte(nil), page[:]...),
		}
		models = append(models, mongo.NewInsertOneModel().SetDocument(doc))
	}
	if len(models) > 0 {
		if _, err := c.BulkWrite(ctx, models, options.BulkWrite().SetOrdered(true)); err != nil {
			return out, err
		}
	}
	if addedFiles > 0 || markedFull {
		upd := bson.M{}
		if addedFiles > 0 {
			upd["$inc"] = bson.M{"files": addedFiles}
		}
		if markedFull {
			upd["$set"] = bson.M{"full_at": nowMs}
		}
		if _, err := m.db.Collection(collEd3kTargets).UpdateOne(ctx,
			bson.M{"kind": Ed3kKindKeyword, "target": target[:]}, upd); err != nil {
			return out, err
		}
	}
	return out, nil
}
