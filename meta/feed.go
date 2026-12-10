package meta

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unsafe"

	"enode/logging"
	"enode/storage"

	"connectrpc.com/connect/v2"
	metav1 "github.com/ModderMule/enodemeta/gen/enode/meta/v1"
	"github.com/ModderMule/enodemeta/gen/enode/meta/v1/metav1connect"
)

// Feed holds one daemon's published set in memory, kept current by a Subscribe
// stream, so its releases match a search without a round trip.
//
// The stream starts from a snapshot (after_seq 0) on every process start and resumes
// from the last applied cursor on a reconnect within the process. Rows live only in
// memory, so there is no persisted cursor that could outlive the rows it describes.
// The contract's rules are applied as written in enodemeta/docs/ingest-contract.md:
// reset drops everything held for the daemon, an upsert replaces every row of its
// catalog_id, and snapshot_end ends the snapshot.
type Feed struct {
	network string
	client  metav1connect.MetaIngestClient
	maxRows int
	minWait time.Duration
	maxWait time.Duration

	mu           sync.RWMutex
	byID         map[string]uint32 // catalog_id -> release id
	releases     []feedRelease
	liveReleases int
	deadReleases int
	rows         int
	rowBytes     int64
	cursor       uint64
	// inSnapshot is true between reset and snapshot_end so a dropped stream asks
	// for a fresh snapshot (after_seq 0). Reset already clears releases, so no
	// separate seen-catalog-id map is required.
	inSnapshot bool
	capWarned  bool
	caughtUp   bool

	// Refill after a memory shed. Shed drops releases the cursor has already
	// passed, so the stream would never send them again. Once refillDelay passes
	// with no further shed, the stream is reopened from a snapshot (after_seq 0)
	// in refill mode: the reset does not drop the rows held, every release the
	// snapshot sends is stamped with gen, and snapshot_end removes the held ones it
	// did not send. A shed during a refill caps it: only releases still held are
	// updated, so the refill cannot grow the feed back under pressure.
	refillMinDelay time.Duration
	refillMaxDelay time.Duration
	refillDelay    time.Duration
	refillTimer    *time.Timer
	lastRefill     time.Time
	refillNext     bool
	refilling      bool
	refillCapped   bool
	gen            uint32
	cancelStream   context.CancelFunc

	// Intern tables for repeated release/row strings.
	indexers   []string
	indexerMap map[string]uint16
	types      []string
	typeMap    map[string]uint16

	idx feedIndex
}

// feedRelease stores release-level metadata once across all rows of a catalog_id.
type feedRelease struct {
	catalogID  string
	rootName   string
	magnet     string
	totalSize  uint64
	seeders    uint32
	peers      uint32
	sources    uint32
	completed  uint32
	ageDays    uint32
	flags      uint32
	indexerIdx uint16
	kind       uint8
	version    uint8
	live       bool
	gen        uint32 // Feed.gen when last sent; a refill sweeps older ones
	bytes      int64
	rows       []feedRow
}

// feedRow is a compact per-file row (~72 B, no *MetaInfo, no lname copy, and no
// duplicated release-level strings). extra is allocated only for mixed-kind
// releases where an individual row differs from the release's base metadata.
type feedRow struct {
	hash      [16]byte
	size      uint64
	name      string
	filePath  string
	fileIndex uint32
	typeIdx   uint16
	flags     uint8
	extra     *feedRowExtra
}

const (
	rowFlagIsRoot   uint8 = 1 << iota // name == rel.rootName
	rowFlagSubNamed                   // name == rel.rootName + SubFileSeparator + sub
)

type feedRowExtra struct {
	catalogID  string
	magnet     string
	totalSize  uint64
	seeders    uint32
	peers      uint32
	sources    uint32
	completed  uint32
	ageDays    uint32
	flags      uint32
	indexerIdx uint16
	kind       uint8
	version    uint8
}

const (
	feedReleaseOverhead = int64(unsafe.Sizeof(feedRelease{}))
	feedRowOverhead     = int64(unsafe.Sizeof(feedRow{}))
	feedRowExtraSize    = int64(unsafe.Sizeof(feedRowExtra{}))
)

// NewFeed returns a feed for one daemon. It does nothing until Run.
func NewFeed(network string, client metav1connect.MetaIngestClient, maxRows int, minWait, maxWait time.Duration) *Feed {
	f := &Feed{
		network:    network,
		client:     client,
		maxRows:    maxRows,
		minWait:    minWait,
		maxWait:    maxWait,
		byID:       map[string]uint32{},
		indexers:   []string{""},
		indexerMap: map[string]uint16{"": 0},
		types:      []string{""},
		typeMap:    map[string]uint16{"": 0},
		idx:        newFeedIndex(),

		refillMinDelay: feedRefillMinDelay,
		refillMaxDelay: feedRefillMaxDelay,
	}
	return f
}

// Run keeps the subscription open until ctx ends, reconnecting with exponential
// backoff. A daemon that is down is "no new rows", never an error: the rows already
// held keep answering searches.
func (f *Feed) Run(ctx context.Context) {
	wait := f.minWait
	defer func() {
		f.mu.Lock()
		f.cancelStream = nil
		if f.refillTimer != nil {
			f.refillTimer.Stop()
		}
		f.mu.Unlock()
	}()
	for {
		sctx, cancel := context.WithCancel(ctx)
		f.mu.Lock()
		f.cancelStream = cancel
		f.mu.Unlock()
		received, err := f.subscribe(sctx)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if received {
			wait = f.minWait
		}
		f.mu.RLock()
		refill := f.refillNext
		f.mu.RUnlock()
		if refill {
			// Closed by refillDue: reopen at once from a snapshot.
			continue
		}
		logging.Warnf("meta feed %s: stream ended (%v), reconnecting in %s", f.network, err, wait)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(wait*2, f.maxWait)
	}
}

// Match returns up to limit rows matching expr, best-seeded first. terms are the
// positive keywords of the query, used as a cheap prefilter: a row must contain every
// one of them for the full expression to match it anyway.
func (f *Feed) Match(expr *storage.SearchExpr, terms []string, limit int) []storage.File {
	if limit <= 0 {
		return nil
	}
	lower := make([]string, len(terms))
	for i, t := range terms {
		lower[i] = strings.ToLower(t)
	}

	f.mu.RLock()
	var out []storage.File
	var candidates []storage.File

	checkRelease := func(rel *feedRelease) {
		if !rel.live {
			return
		}
		candidates = candidates[:0]
		for i := range rel.rows {
			if rowMatchesTerms(rel, &rel.rows[i], lower) {
				candidates = append(candidates, f.materializeRowLocked(rel, &rel.rows[i]))
			}
		}
		if len(candidates) > 0 {
			out = append(out, matchRelease(expr, candidates)...)
		}
	}

	if relIDs, narrowed := f.idx.candidates(lower, f.liveReleases); narrowed {
		for _, id := range relIDs {
			if int(id) < len(f.releases) {
				checkRelease(&f.releases[id])
			}
		}
	} else {
		for i := range f.releases {
			checkRelease(&f.releases[i])
		}
	}
	f.mu.RUnlock()

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Meta.Seeders != out[j].Meta.Seeders {
			return out[i].Meta.Seeders > out[j].Meta.Seeders
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// Holds reports whether the feed holds a release under catalogID.
func (f *Feed) Holds(catalogID string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	_, ok := f.byID[catalogID]
	return ok
}

// Rows reports how many rows the feed holds.
func (f *Feed) Rows() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.rows
}

// Len implements memguard.Shedder: number of rows held by the feed.
func (f *Feed) Len() int { return f.Rows() }

// Bytes implements memguard.Shedder: estimated heap bytes retained by the feed
// and its inverted index.
func (f *Feed) Bytes() int64 {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.totalBytesLocked()
}

func (f *Feed) totalBytesLocked() int64 {
	return f.rowBytes + f.idx.bytes + int64(len(f.byID))*48
}

// Shed implements memguard.Shedder: drops lowest-seeded releases until at most
// keep (0..1) of estimated bytes remain, compacting slices and rebuilding the
// inverted index so Go GC reclaims the memory.
func (f *Feed) Shed(keep float64) int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	before := f.totalBytesLocked()
	if before == 0 || f.liveReleases == 0 {
		return 0
	}
	if keep < 0 {
		keep = 0
	} else if keep > 1 {
		keep = 1
	}
	target := int64(float64(before) * keep)
	if before <= target {
		return 0
	}
	if keep == 0 {
		f.resetLocked()
		f.shedRefillLocked()
		return before
	}

	// Order live releases lowest-seeded first so popular releases survive shedding.
	order := make([]uint32, 0, f.liveReleases)
	for i := range f.releases {
		if f.releases[i].live {
			order = append(order, uint32(i))
		}
	}
	sort.Slice(order, func(i, j int) bool {
		a, b := &f.releases[order[i]], &f.releases[order[j]]
		if a.seeders != b.seeders {
			return a.seeders < b.seeders
		}
		return len(a.rows) > len(b.rows)
	})

	// Drop releases until estimated remaining row bytes reach the target ratio.
	rowTarget := int64(float64(f.rowBytes) * keep)
	for _, id := range order {
		if f.rowBytes <= rowTarget {
			break
		}
		rel := &f.releases[id]
		if !rel.live {
			continue
		}
		delete(f.byID, rel.catalogID)
		f.rows -= len(rel.rows)
		f.rowBytes -= rel.bytes
		f.liveReleases--
		f.deadReleases++
		*rel = feedRelease{}
	}
	f.compactLocked()
	f.shedRefillLocked()
	after := f.totalBytesLocked()
	if before > after {
		return before - after
	}
	return 0
}

// FeedStats is what a feed holds and where its stream stands.
type FeedStats struct {
	Releases int
	Rows     int
	Cursor   uint64
	CaughtUp bool
}

// Stats reports what the feed holds, for the admin dashboard.
func (f *Feed) Stats() FeedStats {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return FeedStats{Releases: f.liveReleases, Rows: f.rows, Cursor: f.cursor, CaughtUp: f.caughtUp}
}

// subscribe runs one stream to its end. It reports whether any message arrived, so
// a stream that worked for a while resets the backoff.
func (f *Feed) subscribe(ctx context.Context) (bool, error) {
	f.mu.Lock()
	after := f.cursor
	if f.refillNext {
		f.refillNext = false
		f.refilling = true
		f.refillCapped = false
		logging.Infof("meta feed %s: refilling from a snapshot after a memory shed (%d releases held)",
			f.network, f.liveReleases)
	}
	if f.inSnapshot || f.refilling {
		// The stream broke inside a snapshot, or a refill is due or unfinished.
		// Ask for the whole snapshot again.
		after = 0
	}
	f.mu.Unlock()

	stream, err := f.client.Subscribe(ctx, &metav1.SubscribeRequest{AfterSeq: after, Subscriber: "eNode-go"})
	if err != nil {
		return false, err
	}
	defer func() { _ = stream.Close() }()

	received := false
	for {
		msg, err := stream.Receive()
		if err != nil {
			if connect.CodeOf(err) == connect.CodeUnauthenticated {
				err = errors.New("the daemon refused the token (metaSearch." + f.network + ".token)")
			}
			return received, err
		}
		if !received {
			// Logged on the first message rather than at Subscribe: the stream is
			// opened lazily, so until then nothing has actually connected.
			logging.Infof("meta feed %s: subscribed after_seq=%d", f.network, after)
		}
		received = true
		f.apply(msg)
	}
}

// apply applies one stream message. The cursor advances only after its changes are
// in, which is the contract's "persist after applying" rule held in memory.
func (f *Feed) apply(msg *metav1.SubscribeResponse) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if msg.GetReset_() {
		if f.refilling {
			// Keep answering from the rows held; snapshot_end sweeps the stale ones.
			f.gen++
		} else {
			logging.Infof("meta feed %s: reset, dropping %d rows for a fresh snapshot", f.network, f.rows)
			f.resetLocked()
		}
		f.inSnapshot = true
		f.capWarned = false
	}
	for _, change := range msg.GetChanges() {
		id := change.GetCatalogId()
		if f.refillCapped && change.GetOp() == metav1.ChangeOp_CHANGE_OP_UPSERT {
			if _, held := f.byID[id]; !held {
				continue
			}
		}
		f.removeLocked(id)
		if change.GetOp() != metav1.ChangeOp_CHANGE_OP_UPSERT {
			continue
		}
		f.addLocked(id, change.GetEntries())
	}
	if msg.GetSnapshotEnd() {
		f.inSnapshot = false
		if f.refilling {
			f.finishRefillLocked()
		}
	}
	if msg.GetCursor() > f.cursor {
		f.cursor = msg.GetCursor()
	}
	if msg.GetCaughtUp() && !f.caughtUp {
		f.caughtUp = true
		logging.Infof("meta feed %s: caught up, %d releases / %d rows, cursor %d",
			f.network, f.liveReleases, f.rows, f.cursor)
	}
}

func (f *Feed) resetLocked() {
	f.byID = map[string]uint32{}
	f.releases = nil
	f.liveReleases = 0
	f.deadReleases = 0
	f.rows = 0
	f.rowBytes = 0
	f.idx = newFeedIndex()
}

func (f *Feed) internIndexerLocked(s string) uint16 {
	if idx, ok := f.indexerMap[s]; ok {
		return idx
	}
	if len(f.indexers) >= 1<<16 {
		return 0
	}
	idx := uint16(len(f.indexers))
	f.indexers = append(f.indexers, s)
	f.indexerMap[s] = idx
	return idx
}

func (f *Feed) internTypeLocked(s string) uint16 {
	if idx, ok := f.typeMap[s]; ok {
		return idx
	}
	if len(f.types) >= 1<<16 {
		return 0
	}
	idx := uint16(len(f.types))
	f.types = append(f.types, s)
	f.typeMap[s] = idx
	return idx
}

func (f *Feed) addLocked(id string, entries []*metav1.MetaEntry) {
	files := make([]storage.File, 0, len(entries))
	for _, entry := range entries {
		file, err := EntryToFile(entry)
		if err != nil {
			logging.Debugf("meta feed %s: dropped row of %s: %v", f.network, id, err)
			continue
		}
		files = append(files, file)
	}
	if len(files) == 0 {
		return
	}
	if f.rows+len(files) > f.maxRows {
		if !f.capWarned {
			f.capWarned = true
			logging.Warnf("meta feed %s: maxRows %d reached, further releases are not held (raise metaSearch.%s.feed.maxRows)",
				f.network, f.maxRows, f.network)
		}
		return
	}

	// Capture release-level base fields from the whole-set row (or first row).
	baseIdx := 0
	rootName := ""
	for i := range files {
		if files[i].Meta != nil && isWholeSet(files[i]) {
			baseIdx = i
			rootName = files[i].Name
			break
		}
	}
	base := files[baseIdx]
	bm := base.Meta
	rel := feedRelease{
		catalogID: id,
		rootName:  rootName,
		sources:   base.Sources,
		completed: base.Completed,
		live:      true,
		gen:       f.gen,
		rows:      make([]feedRow, 0, len(files)),
	}
	if bm != nil {
		if bm.CatalogID != "" {
			rel.catalogID = bm.CatalogID
		}
		rel.magnet = bm.Magnet
		rel.totalSize = bm.TotalSize
		rel.seeders = bm.Seeders
		rel.peers = bm.Peers
		rel.ageDays = bm.AgeDays
		rel.flags = bm.Flags
		rel.indexerIdx = f.internIndexerLocked(bm.Indexer)
		rel.kind = bm.Kind
		rel.version = bm.Version
	}

	estBytes := feedReleaseOverhead + int64(len(rel.catalogID)+len(rel.rootName)+len(rel.magnet))
	for i := range files {
		file := files[i]
		var row feedRow
		copy(row.hash[:], file.Hash)
		row.size = file.Size
		row.typeIdx = f.internTypeLocked(file.Type)

		m := file.Meta
		if m != nil {
			row.fileIndex = m.FileIndex
			row.filePath = m.FilePath
		}

		// Avoid duplicating "ReleaseName - FilePath" in memory for multi-file packs.
		if rootName != "" && m != nil {
			if isWholeSet(file) && file.Name == rootName {
				row.flags |= rowFlagIsRoot
			} else if !isWholeSet(file) {
				row.flags |= rowFlagSubNamed
				if row.filePath == "" {
					row.name = file.Name
				}
			} else {
				row.name = file.Name
			}
		} else {
			row.name = file.Name
		}

		// Store per-row override only when this row's release-level fields differ
		// from the release defaults (rare; e.g. mixed-kind web pages).
		if m != nil {
			idxIdx := f.internIndexerLocked(m.Indexer)
			if m.CatalogID != rel.catalogID ||
				m.Magnet != rel.magnet ||
				m.TotalSize != rel.totalSize ||
				m.Seeders != rel.seeders ||
				m.Peers != rel.peers ||
				file.Sources != rel.sources ||
				file.Completed != rel.completed ||
				m.AgeDays != rel.ageDays ||
				m.Flags != rel.flags ||
				idxIdx != rel.indexerIdx ||
				m.Kind != rel.kind ||
				m.Version != rel.version {
				row.extra = &feedRowExtra{
					catalogID:  m.CatalogID,
					magnet:     m.Magnet,
					totalSize:  m.TotalSize,
					seeders:    m.Seeders,
					peers:      m.Peers,
					sources:    file.Sources,
					completed:  file.Completed,
					ageDays:    m.AgeDays,
					flags:      m.Flags,
					indexerIdx: idxIdx,
					kind:       m.Kind,
					version:    m.Version,
				}
				estBytes += feedRowExtraSize + int64(len(row.extra.catalogID)+len(row.extra.magnet))
			}
		}
		estBytes += feedRowOverhead + int64(len(row.name)+len(row.filePath))
		rel.rows = append(rel.rows, row)
	}
	rel.bytes = estBytes

	relID := uint32(len(f.releases))
	f.releases = append(f.releases, rel)
	f.byID[id] = relID
	f.liveReleases++
	f.rows += len(rel.rows)
	f.rowBytes += rel.bytes
	f.idx.indexRelease(relID, &f.releases[relID])
}

func (f *Feed) removeLocked(id string) {
	relID, ok := f.byID[id]
	if !ok {
		return
	}
	delete(f.byID, id)
	rel := &f.releases[relID]
	if rel.live {
		f.rows -= len(rel.rows)
		f.rowBytes -= rel.bytes
		f.liveReleases--
		f.deadReleases++
		*rel = feedRelease{}
	}
	if f.deadReleases > 1024 && f.deadReleases > len(f.releases)/4 {
		f.compactLocked()
	}
}

func (f *Feed) compactLocked() {
	if f.liveReleases == 0 {
		f.resetLocked()
		return
	}
	nextReleases := make([]feedRelease, 0, f.liveReleases)
	nextByID := make(map[string]uint32, f.liveReleases)
	nextIdx := newFeedIndex()
	for id, oldID := range f.byID {
		rel := f.releases[oldID]
		if !rel.live {
			continue
		}
		newID := uint32(len(nextReleases))
		nextReleases = append(nextReleases, rel)
		nextByID[id] = newID
		nextIdx.indexRelease(newID, &nextReleases[newID])
	}
	f.releases = nextReleases
	f.byID = nextByID
	f.deadReleases = 0
	f.idx = nextIdx
}

func (f *Feed) materializeRowLocked(rel *feedRelease, row *feedRow) storage.File {
	var name string
	switch {
	case row.flags&rowFlagIsRoot != 0:
		name = rel.rootName
	case row.flags&rowFlagSubNamed != 0:
		sub := row.filePath
		if sub == "" {
			sub = row.name
		}
		name = rel.rootName + SubFileSeparator + sub
	default:
		name = row.name
	}
	hash := make([]byte, 16)
	copy(hash, row.hash[:])

	metaInfo := &storage.MetaInfo{
		Kind:      rel.kind,
		Version:   rel.version,
		FileIndex: row.fileIndex,
		FilePath:  row.filePath,
		TotalSize: rel.totalSize,
		CatalogID: rel.catalogID,
		Seeders:   rel.seeders,
		Peers:     rel.peers,
		AgeDays:   rel.ageDays,
		Indexer:   f.indexers[rel.indexerIdx],
		Flags:     rel.flags,
		Magnet:    rel.magnet,
	}
	sources, completed := rel.sources, rel.completed
	if ex := row.extra; ex != nil {
		metaInfo.Kind = ex.kind
		metaInfo.Version = ex.version
		metaInfo.TotalSize = ex.totalSize
		metaInfo.CatalogID = ex.catalogID
		metaInfo.Seeders = ex.seeders
		metaInfo.Peers = ex.peers
		metaInfo.AgeDays = ex.ageDays
		metaInfo.Indexer = f.indexers[ex.indexerIdx]
		metaInfo.Flags = ex.flags
		metaInfo.Magnet = ex.magnet
		sources, completed = ex.sources, ex.completed
	}
	return storage.File{
		Hash:      hash,
		Name:      name,
		Size:      row.size,
		Type:      f.types[row.typeIdx],
		Sources:   sources,
		Completed: completed,
		Meta:      metaInfo,
	}
}

// rowMatchesTerms reports whether row's materialized name contains every lowercased
// term, without allocating on ASCII names or sub-file joins in the common case.
func rowMatchesTerms(rel *feedRelease, row *feedRow, lowerTerms []string) bool {
	if len(lowerTerms) == 0 {
		return true
	}
	switch {
	case row.flags&rowFlagIsRoot != 0:
		return containsAllFold(rel.rootName, lowerTerms)
	case row.flags&rowFlagSubNamed != 0:
		sub := row.filePath
		if sub == "" {
			sub = row.name
		}
		var joined string
		for _, t := range lowerTerms {
			if containsFold(rel.rootName, t) || containsFold(sub, t) {
				continue
			}
			// A term containing space or '-' could span SubFileSeparator (" - ").
			if strings.ContainsAny(t, " -") {
				if joined == "" {
					joined = rel.rootName + SubFileSeparator + sub
				}
				if containsFold(joined, t) {
					continue
				}
			}
			return false
		}
		return true
	default:
		return containsAllFold(row.name, lowerTerms)
	}
}

func containsAllFold(s string, lowerTerms []string) bool {
	for _, t := range lowerTerms {
		if !containsFold(s, t) {
			return false
		}
	}
	return true
}

// containsFold reports whether strings.ToLower(s) contains lowerNeedle.
// For ASCII strings it scans without allocating.
func containsFold(s, lowerNeedle string) bool {
	if len(lowerNeedle) == 0 {
		return true
	}
	if len(lowerNeedle) > len(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return strings.Contains(strings.ToLower(s), lowerNeedle)
		}
	}
	for i := 0; i < len(lowerNeedle); i++ {
		if lowerNeedle[i] >= 0x80 {
			return false
		}
	}
	n := len(lowerNeedle)
	first := lowerNeedle[0]
	limit := len(s) - n
	for i := 0; i <= limit; i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != first {
			continue
		}
		match := true
		for j := 1; j < n; j++ {
			b := s[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != lowerNeedle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// feedIndex is a compact release-level trigram-over-vocabulary inverted index
// (same principle as storage.nameIndex) so Feed.Match avoids scanning all rows
// while preserving exact case-insensitive substring semantics (e.g. "e02" inside "s01e02").
type feedIndex struct {
	vocab map[string]uint32
	words []string
	arena [][]byte
	post  [][]uint32
	grams map[uint32][]uint32
	bytes int64
}

const feedArenaChunk = 64 << 10

func newFeedIndex() feedIndex {
	return feedIndex{
		vocab: map[string]uint32{},
		grams: map[uint32][]uint32{},
	}
}

func (x *feedIndex) internWord(w string) uint32 {
	if wid, ok := x.vocab[w]; ok {
		return wid
	}
	// Copy word bytes into flat arena chunk so vocab strings don't pin whole filenames.
	n := len(w)
	var chunk []byte
	if k := len(x.arena); k > 0 && cap(x.arena[k-1])-len(x.arena[k-1]) >= n {
		chunk = x.arena[k-1]
	} else {
		sz := max(feedArenaChunk, n)
		chunk = make([]byte, 0, sz)
		x.arena = append(x.arena, chunk)
		x.bytes += int64(sz)
	}
	off := len(chunk)
	chunk = append(chunk, w...)
	x.arena[len(x.arena)-1] = chunk
	stored := unsafe.String(unsafe.SliceData(chunk[off:]), n)

	wid := uint32(len(x.words))
	x.vocab[stored] = wid
	x.words = append(x.words, stored)
	x.post = append(x.post, nil)
	x.bytes += 64 // map entry + slice slots

	if len(stored) >= 3 {
		var seenBuf [16]uint32
		seen := seenBuf[:0]
		for i := 0; i+3 <= len(stored); i++ {
			g := feedTrigram(stored, i)
			if !slices.Contains(seen, g) {
				seen = append(seen, g)
				x.grams[g] = append(x.grams[g], wid)
				x.bytes += 4
			}
		}
	}
	return wid
}

func (x *feedIndex) indexRelease(relID uint32, rel *feedRelease) {
	seen := map[uint32]struct{}{}
	addString := func(s string) {
		if s == "" {
			return
		}
		for _, run := range feedAlnumRuns(strings.ToLower(s)) {
			wid := x.internWord(run)
			if _, ok := seen[wid]; ok {
				continue
			}
			seen[wid] = struct{}{}
			x.post[wid] = append(x.post[wid], relID)
			x.bytes += 4
		}
	}
	addString(rel.rootName)
	for i := range rel.rows {
		addString(rel.rows[i].name)
		addString(rel.rows[i].filePath)
	}
}

// candidates returns a superset of live release IDs that can match lowerTerms.
// narrowed is false when no term yields a >= 3-byte run or postings are too wide,
// telling Match to fall back to scanning all releases.
func (x *feedIndex) candidates(lowerTerms []string, liveReleases int) ([]uint32, bool) {
	if len(lowerTerms) == 0 || liveReleases == 0 {
		return nil, false
	}
	var runs []string
	for _, t := range lowerTerms {
		for _, r := range feedAlnumRuns(t) {
			if len(r) >= 3 {
				runs = append(runs, r)
			}
		}
	}
	if len(runs) == 0 {
		return nil, false
	}

	// Pick runs with smallest matching word lists first to minimize work.
	type runMatch struct {
		wids  []uint32
		total int
	}
	maxTotal := max(4096, liveReleases/2)
	var matches []runMatch
	for _, r := range runs {
		wids := x.wordsContaining(r)
		if len(wids) == 0 {
			return nil, true // guaranteed zero matches
		}
		tot := 0
		for _, wid := range wids {
			tot += len(x.post[wid])
		}
		matches = append(matches, runMatch{wids: wids, total: tot})
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].total < matches[j].total })
	if matches[0].total > maxTotal {
		return nil, false
	}

	cur := x.unionPostings(matches[0].wids)
	for _, m := range matches[1:] {
		if len(cur) == 0 {
			return nil, true
		}
		if m.total > maxTotal {
			continue
		}
		next := x.unionPostings(m.wids)
		cur = intersectSortedU32(cur, next)
	}
	return cur, true
}

func (x *feedIndex) wordsContaining(run string) []uint32 {
	if len(run) < 3 {
		return nil
	}
	// Intersect trigram posting lists (shortest first).
	var lists [][]uint32
	for i := 0; i+3 <= len(run); i++ {
		l := x.grams[feedTrigram(run, i)]
		if len(l) == 0 {
			return nil
		}
		lists = append(lists, l)
	}
	sort.Slice(lists, func(i, j int) bool { return len(lists[i]) < len(lists[j]) })
	cands := lists[0]
	for _, l := range lists[1:] {
		cands = intersectSortedU32(cands, l)
		if len(cands) == 0 {
			return nil
		}
	}
	var out []uint32
	for _, wid := range cands {
		if strings.Contains(x.words[wid], run) {
			out = append(out, wid)
		}
	}
	return out
}

func (x *feedIndex) unionPostings(wids []uint32) []uint32 {
	if len(wids) == 0 {
		return nil
	}
	if len(wids) == 1 {
		return x.post[wids[0]]
	}
	total := 0
	for _, wid := range wids {
		total += len(x.post[wid])
	}
	out := make([]uint32, 0, total)
	for _, wid := range wids {
		out = append(out, x.post[wid]...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func intersectSortedU32(a, b []uint32) []uint32 {
	out := make([]uint32, 0, min(len(a), len(b)))
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		if a[i] == b[j] {
			out = append(out, a[i])
			i++
			j++
		} else if a[i] < b[j] {
			i++
		} else {
			j++
		}
	}
	return out
}

func feedTrigram(s string, i int) uint32 {
	return uint32(s[i])<<16 | uint32(s[i+1])<<8 | uint32(s[i+2])
}

func feedAlnumRuns(lower string) []string {
	var runs []string
	start := -1
	for i, r := range lower {
		if unicode.IsLetter(r) || unicode.IsNumber(r) {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			runs = append(runs, lower[start:i])
			start = -1
		}
	}
	if start >= 0 {
		runs = append(runs, lower[start:])
	}
	return runs
}

// Refill delays after a shed: the first refill waits feedRefillMinDelay with no
// further shed; a shed soon after a refill doubles the wait, up to
// feedRefillMaxDelay, so a heap that keeps running high is not refilled over and
// over.
const (
	feedRefillMinDelay = 10 * time.Minute
	feedRefillMaxDelay = 6 * time.Hour
)

// shedRefillLocked schedules a refill after a shed dropped releases. Every shed
// pushes the refill back by the full delay. A shed during a refill caps it.
func (f *Feed) shedRefillLocked() {
	if f.refilling {
		f.refillCapped = true
	}
	now := time.Now()
	switch {
	case f.refillDelay == 0:
		f.refillDelay = f.refillMinDelay
	case !f.lastRefill.IsZero() && now.Sub(f.lastRefill) < 2*f.refillDelay:
		f.refillDelay = min(f.refillDelay*2, f.refillMaxDelay)
	case !f.lastRefill.IsZero() && now.Sub(f.lastRefill) > f.refillMaxDelay:
		f.refillDelay = f.refillMinDelay
	}
	if f.refillTimer == nil {
		f.refillTimer = time.AfterFunc(f.refillDelay, f.refillDue)
		return
	}
	f.refillTimer.Reset(f.refillDelay)
}

// refillDue closes the stream so Run reopens it from a snapshot in refill mode.
func (f *Feed) refillDue() {
	f.mu.Lock()
	if f.refilling || f.cancelStream == nil {
		f.mu.Unlock()
		return
	}
	f.refillNext = true
	cancel := f.cancelStream
	f.mu.Unlock()
	cancel()
}

// finishRefillLocked ends a refill at snapshot_end: a release held from before
// that the snapshot did not send is gone upstream and is removed.
func (f *Feed) finishRefillLocked() {
	// Collected first: removeLocked may compact, which renumbers releases.
	var stale []string
	for id, relID := range f.byID {
		if rel := &f.releases[relID]; rel.live && rel.gen != f.gen {
			stale = append(stale, id)
		}
	}
	for _, id := range stale {
		f.removeLocked(id)
	}
	swept := len(stale)
	logging.Infof("meta feed %s: refill done, %d releases / %d rows held, %d gone upstream (capped=%v)",
		f.network, f.liveReleases, f.rows, swept, f.refillCapped)
	f.refilling = false
	f.refillCapped = false
	f.lastRefill = time.Now()
}
