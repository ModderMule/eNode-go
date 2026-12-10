package ed2k

import (
	"container/list"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"enode/storage"
)

const (
	defaultSourceCacheTTL    = 5 * time.Second
	defaultSourceNegCacheTTL = 2 * time.Second
	defaultSearchCacheTTL    = 10 * time.Second
	defaultRelatedCacheTTL   = 15 * time.Second

	defaultSourceCacheMaxEntries = 16384
	defaultSourceCacheMaxBytes   = 16 << 20
	defaultSearchCacheMaxEntries = 4096
	defaultSearchCacheMaxBytes   = 32 << 20
)

// readCache caches short-lived source lookups, searches, and related-file
// queries in front of remote database/indexer engines, with singleflight
// coalescing so Zipf bursts on viral files or popular queries hit the remote
// server once instead of N times.
type readCache struct {
	enabled bool

	sourceTTL    time.Duration
	sourceNegTTL time.Duration
	searchTTL    time.Duration
	relatedTTL   time.Duration

	srcMaxEntries    int
	srcMaxBytes      int64
	searchMaxEntries int
	searchMaxBytes   int64

	srcMu     sync.Mutex
	srcItems  map[sourceCacheKey]*list.Element
	srcByHash map[[16]byte]map[sourceCacheKey]struct{}
	srcLRU    list.List
	srcBytes  int64
	srcSF     singleflight.Group

	searchMu    sync.Mutex
	searchItems map[string]*list.Element
	searchLRU   list.List
	searchBytes int64
	searchSF    singleflight.Group
}

type sourceCacheKey struct {
	hash   [16]byte
	size   uint64
	byHash bool
}

type sourceCacheEntry struct {
	key     sourceCacheKey
	sources []storage.Source
	expires time.Time
	bytes   int64
}

type searchCacheEntry struct {
	key     string
	files   []storage.File
	expires time.Time
	bytes   int64
}

// ReadCacheShedder returns the memguard.Shedder view of the runtime's remote
// read cache (source + search LRU), or nil when the cache is inactive.
func (s *ServerRuntime) ReadCacheShedder() interface {
	Len() int
	Bytes() int64
	Shed(keep float64) int64
} {
	if s == nil || s.readCache == nil || !s.readCache.enabled {
		return nil
	}
	return s.readCache
}

// Len reports total cached entries across both source and search caches.
func (c *readCache) Len() int {
	c.srcMu.Lock()
	n := len(c.srcItems)
	c.srcMu.Unlock()
	c.searchMu.Lock()
	n += len(c.searchItems)
	c.searchMu.Unlock()
	return n
}

// Bytes reports estimated memory held by both source and search caches.
func (c *readCache) Bytes() int64 {
	c.srcMu.Lock()
	b := c.srcBytes
	c.srcMu.Unlock()
	c.searchMu.Lock()
	b += c.searchBytes
	c.searchMu.Unlock()
	return b
}

// Shed drops expired and then oldest entries until total bytes <= keep * total.
func (c *readCache) Shed(keep float64) int64 {
	if keep < 0 {
		keep = 0
	}
	if keep > 1 {
		keep = 1
	}
	totalBefore := c.Bytes()
	target := int64(float64(totalBefore) * keep)
	now := time.Now()
	freed := int64(0)
	// First drop expired from both caches.
	freed += c.shedSources(now, -1)
	freed += c.shedSearches(now, -1)
	total := c.Bytes()
	if total <= target {
		return freed
	}
	// Proportionally shed oldest entries from searches first (larger entries), then sources.
	need := total - target
	c.searchMu.Lock()
	sb := c.searchBytes
	c.searchMu.Unlock()
	searchTarget := max(sb-need, 0)
	f1 := c.shedSearches(now, searchTarget)
	freed += f1
	need -= f1
	if need > 0 {
		c.srcMu.Lock()
		srcB := c.srcBytes
		c.srcMu.Unlock()
		freed += c.shedSources(now, max(srcB-need, 0))
	}
	return freed
}

func newReadCache(engine storage.Engine) *readCache {
	return newReadCacheWithEnabled(isRemoteStorage(engine))
}

func newReadCacheWithEnabled(enabled bool) *readCache {
	return &readCache{
		enabled:          enabled,
		sourceTTL:        defaultSourceCacheTTL,
		sourceNegTTL:     defaultSourceNegCacheTTL,
		searchTTL:        defaultSearchCacheTTL,
		relatedTTL:       defaultRelatedCacheTTL,
		srcMaxEntries:    defaultSourceCacheMaxEntries,
		srcMaxBytes:      defaultSourceCacheMaxBytes,
		searchMaxEntries: defaultSearchCacheMaxEntries,
		searchMaxBytes:   defaultSearchCacheMaxBytes,
		srcItems:         make(map[sourceCacheKey]*list.Element),
		srcByHash:        make(map[[16]byte]map[sourceCacheKey]struct{}),
		searchItems:      make(map[string]*list.Element),
	}
}

func isRemoteStorage(engine storage.Engine) bool {
	if engine == nil {
		return false
	}
	switch storage.UnwrapEngine(engine).(type) {
	case *storage.MySQLEngine, *storage.MongoDBEngine:
		return true
	}
	return false
}

func (c *readCache) getSources(engine storage.Engine, hash []byte, size uint64) []storage.Source {
	if !c.enabled || len(hash) != 16 {
		return engine.GetSources(hash, size)
	}
	var key sourceCacheKey
	copy(key.hash[:], hash)
	key.size = size
	if srcs, ok := c.lookupSource(key, time.Now()); ok {
		return srcs
	}
	sfKey := sourceSFKey(key)
	v, _, _ := c.srcSF.Do(sfKey, func() (any, error) {
		if srcs, ok := c.lookupSource(key, time.Now()); ok {
			return srcs, nil
		}
		srcs := engine.GetSources(hash, size)
		c.storeSource(key, srcs, time.Now())
		return srcs, nil
	})
	return cloneSources(v.([]storage.Source))
}

func (c *readCache) getSourcesByHash(engine storage.Engine, hash []byte) []storage.Source {
	if !c.enabled || len(hash) != 16 {
		return engine.GetSourcesByHash(hash)
	}
	var key sourceCacheKey
	copy(key.hash[:], hash)
	key.byHash = true
	if srcs, ok := c.lookupSource(key, time.Now()); ok {
		return srcs
	}
	sfKey := sourceSFKey(key)
	v, _, _ := c.srcSF.Do(sfKey, func() (any, error) {
		if srcs, ok := c.lookupSource(key, time.Now()); ok {
			return srcs, nil
		}
		srcs := engine.GetSourcesByHash(hash)
		c.storeSource(key, srcs, time.Now())
		return srcs, nil
	})
	return cloneSources(v.([]storage.Source))
}

func (c *readCache) getSourcesBatch(engine storage.Engine, keys []storage.SourceLookupKey) map[storage.SourceLookupKey][]storage.Source {
	if len(keys) == 0 {
		return nil
	}
	if !c.enabled {
		return storage.GetSourcesBatch(engine, keys)
	}
	if len(keys) == 1 {
		if srcs := c.getSources(engine, keys[0].Hash[:], keys[0].Size); len(srcs) > 0 {
			return map[storage.SourceLookupKey][]storage.Source{keys[0]: srcs}
		}
		return nil
	}
	now := time.Now()
	out := make(map[storage.SourceLookupKey][]storage.Source, len(keys))
	var misses []storage.SourceLookupKey
	for _, k := range keys {
		ck := sourceCacheKey{hash: k.Hash, size: k.Size}
		if srcs, ok := c.lookupSource(ck, now); ok {
			if len(srcs) > 0 {
				out[k] = srcs
			}
			continue
		}
		misses = append(misses, k)
	}
	if len(misses) == 0 {
		return out
	}
	if len(misses) == 1 {
		if srcs := c.getSources(engine, misses[0].Hash[:], misses[0].Size); len(srcs) > 0 {
			out[misses[0]] = srcs
		}
		return out
	}
	fetched := storage.GetSourcesBatch(engine, misses)
	now = time.Now()
	for _, k := range misses {
		srcs := fetched[k]
		c.storeSource(sourceCacheKey{hash: k.Hash, size: k.Size}, srcs, now)
		if len(srcs) > 0 {
			out[k] = srcs
		}
	}
	return out
}

func (c *readCache) getSourcesByHashes(engine storage.Engine, hashes [][]byte) map[[16]byte][]storage.Source {
	if len(hashes) == 0 {
		return nil
	}
	if !c.enabled {
		return storage.GetSourcesByHashes(engine, hashes)
	}
	if len(hashes) == 1 {
		if len(hashes[0]) != 16 {
			return nil
		}
		var hk [16]byte
		copy(hk[:], hashes[0])
		if srcs := c.getSourcesByHash(engine, hashes[0]); len(srcs) > 0 {
			return map[[16]byte][]storage.Source{hk: srcs}
		}
		return nil
	}
	now := time.Now()
	out := make(map[[16]byte][]storage.Source, len(hashes))
	var misses [][]byte
	for _, h := range hashes {
		if len(h) != 16 {
			continue
		}
		var hk [16]byte
		copy(hk[:], h)
		ck := sourceCacheKey{hash: hk, byHash: true}
		if srcs, ok := c.lookupSource(ck, now); ok {
			if len(srcs) > 0 {
				out[hk] = srcs
			}
			continue
		}
		misses = append(misses, h)
	}
	if len(misses) == 0 {
		return out
	}
	if len(misses) == 1 {
		var hk [16]byte
		copy(hk[:], misses[0])
		if srcs := c.getSourcesByHash(engine, misses[0]); len(srcs) > 0 {
			out[hk] = srcs
		}
		return out
	}
	fetched := storage.GetSourcesByHashes(engine, misses)
	now = time.Now()
	for _, h := range misses {
		var hk [16]byte
		copy(hk[:], h)
		srcs := fetched[hk]
		c.storeSource(sourceCacheKey{hash: hk, byHash: true}, srcs, now)
		if len(srcs) > 0 {
			out[hk] = srcs
		}
	}
	return out
}

func (c *readCache) invalidateHashes(files []storage.File) {
	if !c.enabled || len(files) == 0 {
		return
	}
	c.srcMu.Lock()
	defer c.srcMu.Unlock()
	for _, f := range files {
		if len(f.Hash) != 16 {
			continue
		}
		var hk [16]byte
		copy(hk[:], f.Hash)
		keys := c.srcByHash[hk]
		if len(keys) == 0 {
			continue
		}
		for k := range keys {
			if el, ok := c.srcItems[k]; ok {
				c.removeSourceLocked(el)
			}
		}
	}
}

func (c *readCache) findBySearch(engine storage.Engine, expr *storage.SearchExpr) []storage.File {
	if !c.enabled || expr == nil {
		return engine.FindBySearch(expr)
	}
	key := "S:" + canonicalSearchKey(expr)
	if files, ok := c.lookupSearch(key, time.Now()); ok {
		return files
	}
	v, _, _ := c.searchSF.Do(key, func() (any, error) {
		if files, ok := c.lookupSearch(key, time.Now()); ok {
			return files, nil
		}
		files := engine.FindBySearch(expr)
		c.storeSearch(key, files, c.searchTTL, time.Now())
		return files, nil
	})
	return slices.Clone(v.([]storage.File))
}

func (c *readCache) relatedFiles(engine storage.Engine, seeds []storage.FileKey, minClients, maxClients int) []storage.File {
	if !c.enabled || len(seeds) == 0 {
		return engine.RelatedFiles(seeds, minClients, maxClients)
	}
	key := canonicalRelatedKey(seeds, minClients, maxClients)
	if files, ok := c.lookupSearch(key, time.Now()); ok {
		return files
	}
	v, _, _ := c.searchSF.Do(key, func() (any, error) {
		if files, ok := c.lookupSearch(key, time.Now()); ok {
			return files, nil
		}
		files := engine.RelatedFiles(seeds, minClients, maxClients)
		c.storeSearch(key, files, c.relatedTTL, time.Now())
		return files, nil
	})
	return slices.Clone(v.([]storage.File))
}

func (c *readCache) lookupSource(key sourceCacheKey, now time.Time) ([]storage.Source, bool) {
	c.srcMu.Lock()
	defer c.srcMu.Unlock()
	el, ok := c.srcItems[key]
	if !ok {
		return nil, false
	}
	ent := el.Value.(*sourceCacheEntry)
	if now.After(ent.expires) {
		c.removeSourceLocked(el)
		return nil, false
	}
	c.srcLRU.MoveToFront(el)
	return cloneSources(ent.sources), true
}

func (c *readCache) storeSource(key sourceCacheKey, srcs []storage.Source, now time.Time) {
	ttl := c.sourceTTL
	if len(srcs) == 0 {
		ttl = c.sourceNegTTL
	}
	stored := cloneSources(srcs)
	sz := estimateSourcesBytes(stored)
	c.srcMu.Lock()
	defer c.srcMu.Unlock()
	if el, ok := c.srcItems[key]; ok {
		ent := el.Value.(*sourceCacheEntry)
		c.srcBytes += sz - ent.bytes
		ent.sources = stored
		ent.expires = now.Add(ttl)
		ent.bytes = sz
		c.srcLRU.MoveToFront(el)
	} else {
		ent := &sourceCacheEntry{key: key, sources: stored, expires: now.Add(ttl), bytes: sz}
		el := c.srcLRU.PushFront(ent)
		c.srcItems[key] = el
		c.srcBytes += sz
		if c.srcByHash[key.hash] == nil {
			c.srcByHash[key.hash] = map[sourceCacheKey]struct{}{}
		}
		c.srcByHash[key.hash][key] = struct{}{}
	}
	for (len(c.srcItems) > c.srcMaxEntries || c.srcBytes > c.srcMaxBytes) && c.srcLRU.Len() > 1 {
		c.removeSourceLocked(c.srcLRU.Back())
	}
}

func (c *readCache) removeSourceLocked(el *list.Element) {
	ent := el.Value.(*sourceCacheEntry)
	c.srcLRU.Remove(el)
	delete(c.srcItems, ent.key)
	c.srcBytes -= ent.bytes
	if set := c.srcByHash[ent.key.hash]; set != nil {
		delete(set, ent.key)
		if len(set) == 0 {
			delete(c.srcByHash, ent.key.hash)
		}
	}
}

func (c *readCache) shedSources(now time.Time, target int64) int64 {
	c.srcMu.Lock()
	defer c.srcMu.Unlock()
	before := c.srcBytes
	for el := c.srcLRU.Back(); el != nil; {
		prev := el.Prev()
		ent := el.Value.(*sourceCacheEntry)
		if now.After(ent.expires) {
			c.removeSourceLocked(el)
		}
		el = prev
	}
	if target >= 0 {
		for c.srcBytes > target && c.srcLRU.Len() > 0 {
			c.removeSourceLocked(c.srcLRU.Back())
		}
	}
	return before - c.srcBytes
}

func (c *readCache) lookupSearch(key string, now time.Time) ([]storage.File, bool) {
	c.searchMu.Lock()
	defer c.searchMu.Unlock()
	el, ok := c.searchItems[key]
	if !ok {
		return nil, false
	}
	ent := el.Value.(*searchCacheEntry)
	if now.After(ent.expires) {
		c.removeSearchLocked(el)
		return nil, false
	}
	c.searchLRU.MoveToFront(el)
	return slices.Clone(ent.files), true
}

func (c *readCache) storeSearch(key string, files []storage.File, ttl time.Duration, now time.Time) {
	stored := slices.Clone(files)
	sz := estimateFilesBytes(stored) + int64(len(key)) + 96
	c.searchMu.Lock()
	defer c.searchMu.Unlock()
	if el, ok := c.searchItems[key]; ok {
		ent := el.Value.(*searchCacheEntry)
		c.searchBytes += sz - ent.bytes
		ent.files = stored
		ent.expires = now.Add(ttl)
		ent.bytes = sz
		c.searchLRU.MoveToFront(el)
	} else {
		ent := &searchCacheEntry{key: key, files: stored, expires: now.Add(ttl), bytes: sz}
		el := c.searchLRU.PushFront(ent)
		c.searchItems[key] = el
		c.searchBytes += sz
	}
	for (len(c.searchItems) > c.searchMaxEntries || c.searchBytes > c.searchMaxBytes) && c.searchLRU.Len() > 1 {
		c.removeSearchLocked(c.searchLRU.Back())
	}
}

func (c *readCache) removeSearchLocked(el *list.Element) {
	ent := el.Value.(*searchCacheEntry)
	c.searchLRU.Remove(el)
	delete(c.searchItems, ent.key)
	c.searchBytes -= ent.bytes
}

func (c *readCache) shedSearches(now time.Time, target int64) int64 {
	c.searchMu.Lock()
	defer c.searchMu.Unlock()
	before := c.searchBytes
	for el := c.searchLRU.Back(); el != nil; {
		prev := el.Prev()
		ent := el.Value.(*searchCacheEntry)
		if now.After(ent.expires) {
			c.removeSearchLocked(el)
		}
		el = prev
	}
	if target >= 0 {
		for c.searchBytes > target && c.searchLRU.Len() > 0 {
			c.removeSearchLocked(c.searchLRU.Back())
		}
	}
	return before - c.searchBytes
}

func sourceSFKey(key sourceCacheKey) string {
	var b strings.Builder
	b.Grow(48)
	if key.byHash {
		b.WriteByte('H')
	} else {
		b.WriteByte('F')
	}
	b.WriteString(hex.EncodeToString(key.hash[:]))
	if !key.byHash {
		b.WriteByte(':')
		b.WriteString(strconv.FormatUint(key.size, 10))
	}
	return b.String()
}

func canonicalSearchKey(expr *storage.SearchExpr) string {
	var b strings.Builder
	writeCanonicalSearch(&b, expr)
	return b.String()
}

func writeCanonicalSearch(b *strings.Builder, expr *storage.SearchExpr) {
	if expr == nil {
		b.WriteString("nil")
		return
	}
	switch expr.Kind {
	case storage.SearchText:
		b.WriteString("T(")
		b.WriteString(strings.ToLower(strings.TrimSpace(expr.Text)))
		b.WriteByte(')')
	case storage.SearchAnd, storage.SearchOr:
		if expr.Kind == storage.SearchAnd {
			b.WriteString("A(")
		} else {
			b.WriteString("O(")
		}
		l := canonicalSearchKey(expr.Left)
		r := canonicalSearchKey(expr.Right)
		if l > r {
			l, r = r, l
		}
		b.WriteString(l)
		b.WriteByte(',')
		b.WriteString(r)
		b.WriteByte(')')
	case storage.SearchAndNot:
		b.WriteString("N(")
		writeCanonicalSearch(b, expr.Left)
		b.WriteByte(',')
		writeCanonicalSearch(b, expr.Right)
		b.WriteByte(')')
	case storage.SearchString:
		fmt.Fprintf(b, "S(%x:%s)", expr.TagType, strings.ToLower(expr.ValueString))
	case storage.SearchUInt32, storage.SearchUInt64:
		fmt.Fprintf(b, "U(%d:%x:%d)", expr.Kind, expr.TagType, expr.ValueUint)
	case storage.SearchHash:
		fmt.Fprintf(b, "H(%x:%d)", expr.ValueString, expr.ValueUint)
	case storage.SearchRelated:
		b.WriteString("R(")
		for i, k := range expr.Related {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(b, "%x:%d", k.Hash, k.Size)
		}
		b.WriteByte(')')
	default:
		fmt.Fprintf(b, "K(%d)", expr.Kind)
	}
}

func canonicalRelatedKey(seeds []storage.FileKey, minClients, maxClients int) string {
	parts := make([]string, len(seeds))
	for i, s := range seeds {
		parts[i] = fmt.Sprintf("%x:%d", s.Hash, s.Size)
	}
	sort.Strings(parts)
	return fmt.Sprintf("R:%d:%d:%s", minClients, maxClients, strings.Join(parts, ","))
}

func cloneSources(in []storage.Source) []storage.Source {
	if len(in) == 0 {
		return nil
	}
	return slices.Clone(in)
}

func estimateSourcesBytes(srcs []storage.Source) int64 {
	return 128 + int64(len(srcs))*88
}

func estimateFilesBytes(files []storage.File) int64 {
	var total int64 = 128
	for _, f := range files {
		total += 160 + int64(len(f.Name)+len(f.Title)+len(f.Artist)+len(f.Album)+len(f.Codec)+len(f.Type))
	}
	return total
}
