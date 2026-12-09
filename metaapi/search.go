package metaapi

import (
	"context"
	"slices"
	"strings"
	"sync"

	"enode/internal/ratelimit"
	"enode/meta"
	"enode/storage"

	"connectrpc.com/connect/v2"
	metav1 "github.com/ModderMule/enodemeta/gen/enode/meta/v1"
	"google.golang.org/protobuf/proto"
)

// MsgCodes of MetaApi.Search. Each must exist in every locales/*.json file.
const (
	CodeSearchQueryRequired = "search.query_required"
	CodeSearchQueryTooLong  = "search.query_too_long"
	CodeSearchUnavailable   = "search.unavailable"
	CodeSearchDisabled      = "search.disabled"
)

// Search request bounds.
const (
	defaultSearchLimit = 50
	maxQueryBytes      = 256
	// ed2kHashLen is the width of an MD4, which is what identifies an eD2K entry.
	ed2kHashLen = 16
)

// CatalogSource answers MetaApi.Search, network by network. *meta.Searcher is one,
// for the catalogue daemons.
type CatalogSource interface {
	SearchCatalog(ctx context.Context, network string, req *metav1.SearchRequest, chunk int) (meta.Chunk, error)
	CatalogNetworks() []string
}

// OwnFiles answers which eD2K files the server's own users share now. A
// storage.Engine is one.
type OwnFiles interface {
	SharedFiles(hashes [][]byte) []storage.File
}

// SearchConfig turns MetaApi.Search on.
type SearchConfig struct {
	Catalog CatalogSource
	// OwnFiles is the server's file store. With it, a Kad row for a file a user
	// shares here is answered with the server's name and source counts; without
	// it, rows go out as the daemon sent them.
	OwnFiles OwnFiles
	// Withheld reports a row the server's content filter refuses to serve, by eD2K
	// hash (nil for any other kind) and name; a release holding one is left out.
	// QueryBlocked reports a query answered with nothing. Nil means no filter.
	Withheld     func(hash []byte, name string) bool
	QueryBlocked func(query string) bool
	// RequireAccount asks for an active account; it only applies with accounts on.
	RequireAccount bool
	// MaxLimit caps releases per page; Window is the deepest release reachable.
	MaxLimit            int
	Window              int
	PerIPPerMinute      int
	PerAccountPerMinute int
}

// catalogSearch is the Service's search half.
type catalogSearch struct {
	cfg    SearchConfig
	limits limits
}

// limits are one call type's rate limiters.
type limits struct {
	ip      *ratelimit.Limiter
	account *ratelimit.Limiter
}

// networkKinds are the MetaKinds each network's rows carry.
var networkKinds = map[string][]metav1.MetaKind{
	networkTorrent: {metav1.MetaKind_META_KIND_BT_V1, metav1.MetaKind_META_KIND_BT_V2},
	networkUsenet:  {metav1.MetaKind_META_KIND_NZB},
	// A web daemon sends what its pages offer besides links too (amendment 27).
	networkWeb: {metav1.MetaKind_META_KIND_WEB, metav1.MetaKind_META_KIND_ED2K, metav1.MetaKind_META_KIND_BT_V1,
		metav1.MetaKind_META_KIND_BT_V2, metav1.MetaKind_META_KIND_CONTAINER},
	networkKad:     {metav1.MetaKind_META_KIND_ED2K},
	networkServers: {metav1.MetaKind_META_KIND_ED2K},
}

// networkOrder is the order the networks answer in, whatever order the source
// lists them in: it is the order their releases alternate in, and the earlier of
// two networks keeps a file both have. The servers come before Kad, so a file a
// server knows is answered as the server's. Web comes last: it was added after the
// contract fixed the order of the other four. An eD2K file or a torrent a web page
// offered is answered as the server's, Kad's or torrent-crawler's when one of them
// has it too.
var networkOrder = []string{networkTorrent, networkUsenet, networkServers, networkKad, networkWeb}

// Search pages through the torrent, Usenet, server and Kad catalogues. See the
// contract's MetaApi.Search for the paging rules.
func (s *Service) Search(ctx context.Context, req *metav1.SearchRequest) (*metav1.SearchResponse, error) {
	auth, ip := callAuth(ctx, s.trustForwardedFor)
	if err := s.AdmitIP(ip); err != nil {
		return nil, err
	}
	if s.search == nil {
		return nil, s.toConnectError(&FetchError{Code: connect.CodeUnimplemented, MsgCode: CodeSearchDisabled})
	}
	required := s.accounts != nil && s.search.cfg.RequireAccount
	if _, err := s.authorize(ctx, auth, ip, s.search.limits, required); err != nil {
		return nil, err
	}
	s.stats.Searches.Add(1)
	resp, err := s.search.run(ctx, req)
	if err != nil {
		return nil, s.toConnectError(err)
	}
	return resp, nil
}

// SearchNetworks lists the networks Search can query, in the MetaNetwork spelling.
func (s *Service) SearchNetworks() []metav1.MetaNetwork {
	if s.search == nil {
		return nil
	}
	var out []metav1.MetaNetwork
	for _, n := range s.search.networks() {
		switch n {
		case networkTorrent:
			out = append(out, metav1.MetaNetwork_META_NETWORK_TORRENT)
		case networkUsenet:
			out = append(out, metav1.MetaNetwork_META_NETWORK_USENET)
		case networkKad:
			out = append(out, metav1.MetaNetwork_META_NETWORK_KAD)
		case networkServers:
			out = append(out, metav1.MetaNetwork_META_NETWORK_SERVERS)
		case networkWeb:
			out = append(out, metav1.MetaNetwork_META_NETWORK_WEB)
		}
	}
	return out
}

func (c *catalogSearch) run(ctx context.Context, req *metav1.SearchRequest) (*metav1.SearchResponse, error) {
	if len(req.GetQuery()) > maxQueryBytes {
		return nil, &FetchError{Code: connect.CodeInvalidArgument, MsgCode: CodeSearchQueryTooLong}
	}
	if len(strings.Fields(req.GetQuery())) == 0 {
		return nil, &FetchError{Code: connect.CodeInvalidArgument, MsgCode: CodeSearchQueryRequired}
	}
	if c.cfg.QueryBlocked != nil && c.cfg.QueryBlocked(req.GetQuery()) {
		return &metav1.SearchResponse{}, nil
	}
	limit := int(req.GetLimit())
	if limit == 0 {
		limit = defaultSearchLimit
	}
	limit = min(limit, c.cfg.MaxLimit)
	offset := int(req.GetOffset())
	if offset >= c.cfg.Window {
		return &metav1.SearchResponse{}, nil
	}
	limit = min(limit, c.cfg.Window-offset)

	streams := c.streams(ctx, req, offset+limit)
	if len(streams) == 0 {
		return &metav1.SearchResponse{}, nil
	}
	page, more := mergePage(streams, offset, limit, mergeOrder(req))

	failed := 0
	for _, st := range streams {
		if st.err != nil {
			failed++
		}
	}
	if failed == len(streams) && len(page) == 0 {
		return nil, &FetchError{Code: connect.CodeUnavailable, MsgCode: CodeSearchUnavailable, cause: streams[0].err}
	}

	c.ownFilesWin(page)

	resp := &metav1.SearchResponse{Window: uint32(c.cfg.Window)}
	resp.Total, resp.TotalExact = total(streams)
	// Withheld after paging, so the offsets a client pages by still count the rows
	// the networks returned; a page can come back short.
	for _, release := range page {
		if c.withheld(release) {
			continue
		}
		resp.Entries = append(resp.Entries, release...)
	}
	if next := offset + len(page); more && next < c.cfg.Window {
		resp.NextOffset = uint32(next)
	}
	return resp, nil
}

// streams returns one release stream per network the request selects, with the
// request's kinds narrowed to that network's. The chunks a page of want releases
// needs are fetched concurrently across streams, so a page over several networks
// waits for the slowest daemon, not for each in turn.
func (c *catalogSearch) streams(ctx context.Context, req *metav1.SearchRequest, want int) []*releaseStream {
	var out []*releaseStream
	for _, network := range c.networks() {
		if !networkSelected(req.GetNetwork(), network) {
			continue
		}
		kinds := networkKinds[network]
		if len(req.GetKinds()) > 0 {
			kinds = slices.DeleteFunc(slices.Clone(kinds), func(k metav1.MetaKind) bool {
				return !slices.Contains(req.GetKinds(), k)
			})
			if len(kinds) == 0 {
				continue
			}
		}
		nreq := proto.Clone(req).(*metav1.SearchRequest)
		if len(req.GetKinds()) > 0 {
			canonical := slices.Clone(kinds)
			slices.Sort(canonical)
			nreq.Kinds = slices.Compact(canonical)
		}
		// Only the web daemon answers with several kinds (amendment 27); the
		// others are of one kind, which the request's kinds already chose.
		narrowed := len(req.GetKinds()) > 0 && network == networkWeb
		out = append(out, &releaseStream{
			native:    slices.Contains(kinds, metav1.MetaKind_META_KIND_ED2K),
			torrents:  slices.Contains(kinds, metav1.MetaKind_META_KIND_BT_V1) || slices.Contains(kinds, metav1.MetaKind_META_KIND_BT_V2),
			maxChunks: c.cfg.Window/meta.ChunkSize + 1,
			load: func(k int) (meta.Chunk, error) {
				chunk, err := c.cfg.Catalog.SearchCatalog(ctx, network, nreq, k)
				if err != nil || !narrowed {
					return chunk, err
				}
				// A daemon of several kinds may answer with all of them; only those
				// asked for are kept.
				return onlyKinds(chunk, kinds), nil
			},
		})
	}
	// Prefetch what an even split of the first want releases needs from each stream.
	var wg sync.WaitGroup
	for _, st := range out {
		wg.Add(1)
		go func(st *releaseStream) {
			defer wg.Done()
			st.at(want / len(out))
		}(st)
	}
	wg.Wait()
	return out
}

// networks are the source's networks in networkOrder. One the order does not name
// is not searched.
func (c *catalogSearch) networks() []string {
	offered := c.cfg.Catalog.CatalogNetworks()
	var out []string
	for _, network := range networkOrder {
		if slices.Contains(offered, network) {
			out = append(out, network)
		}
	}
	return out
}

// releaseStream is one network's releases for one search, read chunk by chunk as
// the merge asks for them.
type releaseStream struct {
	load      func(k int) (meta.Chunk, error)
	maxChunks int
	// native marks a stream that can hold eD2K files, and torrents one that can
	// hold torrents: two networks may both know one.
	native   bool
	torrents bool
	chunks   []meta.Chunk
	done     bool
	err      error
}

// at returns the stream's i-th release, loading chunks until it is reached or the
// stream ends. A failed load ends the stream and keeps the error.
func (st *releaseStream) at(i int) (meta.Release, bool) {
	for {
		n := 0
		for _, ch := range st.chunks {
			if i < n+len(ch.Releases) {
				return ch.Releases[i-n], true
			}
			n += len(ch.Releases)
		}
		if st.done {
			return nil, false
		}
		if len(st.chunks) >= st.maxChunks || (len(st.chunks) > 0 && !st.chunks[len(st.chunks)-1].More) {
			st.done = true
			return nil, false
		}
		ch, err := st.load(len(st.chunks))
		if err != nil {
			st.err, st.done = err, true
			return nil, false
		}
		st.chunks = append(st.chunks, ch)
	}
}

// mergePage merges the streams' releases and returns the releases at
// [offset, offset+limit) and whether any stream has more past them. With a nil
// before, it alternates the streams, one release from each in turn; otherwise it
// takes whichever stream's next release sorts first, which interleaves streams
// that each arrive in that order into one list in that order. A tie goes to the
// earlier stream. A stream that runs out drops out.
//
// An eD2K file is merged once: a release whose hash and size an earlier one had is
// skipped. So is a torrent: a release whose catalog_id, its info hash, an earlier
// one had. The merge always starts at the first release, so what is skipped is the
// same on every page.
func mergePage(streams []*releaseStream, offset, limit int, before releaseLess) (page []meta.Release, more bool) {
	want := offset + limit
	next := make([]int, len(streams))
	seen := map[fileKey]bool{}
	// peek is stream i's next release that is not a file already merged.
	peek := func(i int) (meta.Release, bool) {
		for {
			release, ok := streams[i].at(next[i])
			if !ok {
				return nil, false
			}
			if key, native := releaseFile(release); !native || !seen[key] {
				return release, true
			}
			next[i]++
		}
	}
	take := func(i int, release meta.Release) {
		if key, native := releaseFile(release); native {
			seen[key] = true
		}
		next[i]++
	}
	var merged []meta.Release
	for len(merged) < want {
		progressed := false
		if before != nil {
			best := -1
			var bestRelease meta.Release
			for i := range streams {
				release, ok := peek(i)
				if ok && (best < 0 || before(release, bestRelease)) {
					best, bestRelease = i, release
				}
			}
			if best >= 0 {
				merged = append(merged, bestRelease)
				take(best, bestRelease)
				progressed = true
			}
		} else {
			for i := range streams {
				if len(merged) == want {
					break
				}
				if release, ok := peek(i); ok {
					merged = append(merged, release)
					take(i, release)
					progressed = true
				}
			}
		}
		if !progressed {
			break
		}
	}
	for i := range streams {
		if _, ok := peek(i); ok {
			more = true
			break
		}
	}
	if offset < len(merged) {
		page = merged[offset:]
	}
	return page, more
}

// fileKey is an eD2K file's identity, its hash and its size, or a torrent's, its
// catalog_id.
type fileKey struct {
	hash string
	size uint64
}

// releaseFile is the eD2K file or the torrent a release is, and false for any
// other release.
func releaseFile(release meta.Release) (fileKey, bool) {
	if len(release) > 0 {
		switch release[0].GetKind() {
		case metav1.MetaKind_META_KIND_BT_V1, metav1.MetaKind_META_KIND_BT_V2:
			return fileKey{hash: "bt\x00" + release[0].GetCatalogId()}, true
		}
	}
	if len(release) != 1 {
		return fileKey{}, false
	}
	hash := ed2kHash(release[0])
	if hash == nil {
		return fileKey{}, false
	}
	return fileKey{string(hash), release[0].GetSize()}, true
}

// releaseLess reports whether release a sorts before release b.
type releaseLess func(a, b meta.Release) bool

// mergeOrder is how a request's networks merge: by key for the sorts every
// network answers and every MetaEntry carries the key of — DATE (age_days) and
// SIZE (total_size) — and alternately, nil, for everything else. Relevance scores
// are not comparable between daemons, and a sort one network lacks comes back from
// it in relevance order, which a keyed merge would scramble.
func mergeOrder(req *metav1.SearchRequest) releaseLess {
	ascending := req.GetSortAscending()
	switch req.GetSort() {
	case metav1.SearchSort_SEARCH_SORT_DATE:
		// Newest first is the smallest age; ascending is oldest first.
		return func(a, b meta.Release) bool {
			if ascending {
				return releaseKey(a).GetAgeDays() > releaseKey(b).GetAgeDays()
			}
			return releaseKey(a).GetAgeDays() < releaseKey(b).GetAgeDays()
		}
	case metav1.SearchSort_SEARCH_SORT_SIZE:
		return func(a, b meta.Release) bool {
			if ascending {
				return releaseSize(a) < releaseSize(b)
			}
			return releaseSize(a) > releaseSize(b)
		}
	default:
		return nil
	}
}

// releaseKey is the row a release's sort keys are read from. Every row of a
// release carries the release's total size and age, so the first will do.
func releaseKey(release meta.Release) *metav1.MetaEntry {
	if len(release) == 0 {
		return nil
	}
	return release[0]
}

// releaseSize is a release's size for the SIZE merge. A native row (an eD2K file)
// is one file and may leave total_size unset, so its size stands in.
func releaseSize(release meta.Release) uint64 {
	key := releaseKey(release)
	if total := key.GetTotalSize(); total != 0 {
		return total
	}
	return key.GetSize()
}

// total adds the daemons' counts, or reports 0 ("not counted") when any stream
// failed or returned releases without a count. The sum is exact only when every
// daemon's count was: one lower bound makes the whole sum one, and a network
// whose first chunk was never loaded was not counted at all. Two networks that
// both hold eD2K files may hold the same one, which is answered once: their sum is
// then an upper bound.
func total(streams []*releaseStream) (sum uint64, exact bool) {
	exact = true
	native, torrents := 0, 0
	for _, st := range streams {
		if st.native {
			native++
		}
		if st.torrents {
			torrents++
		}
	}
	if native > 1 || torrents > 1 {
		exact = false
	}
	for _, st := range streams {
		if st.err != nil {
			return 0, false
		}
		if len(st.chunks) == 0 {
			exact = false
			continue
		}
		first := st.chunks[0]
		if first.Total == 0 && len(first.Releases) > 0 {
			return 0, false
		}
		sum += first.Total
		exact = exact && first.TotalExact
	}
	return sum, exact
}

// ownFilesWin is the eD2K search's "the server's own file wins" for the API: an
// eD2K entry for a file a user shares on this server is answered with the
// server's name and source counts. The eD2K search drops the Kad row because its
// own row is in the same answer. This search has no row of the server's to send
// instead, so the entry stays where it is and says what the server knows.
//
// It runs on the page, after the catalogue cache: what is answered follows the
// file store as it is now, and one lookup covers the page. The entries are the
// cache's, shared with every other search of the same words, so a changed one is
// a copy. The same hash at another size is another file and is left alone.
func (c *catalogSearch) ownFilesWin(page []meta.Release) {
	if c.cfg.OwnFiles == nil {
		return
	}
	var hashes [][]byte
	for _, release := range page {
		for _, entry := range release {
			if hash := ed2kHash(entry); hash != nil {
				hashes = append(hashes, hash)
			}
		}
	}
	if len(hashes) == 0 {
		return
	}
	own := make(map[fileKey]storage.File)
	for _, f := range c.cfg.OwnFiles.SharedFiles(hashes) {
		own[fileKey{string(f.Hash), f.Size}] = f
	}
	if len(own) == 0 {
		return
	}
	for i, release := range page {
		var changed meta.Release
		for j, entry := range release {
			f, ok := own[fileKey{string(ed2kHash(entry)), entry.GetSize()}]
			if !ok {
				continue
			}
			if changed == nil {
				changed = slices.Clone(release)
			}
			mine := proto.Clone(entry).(*metav1.MetaEntry)
			mine.Name, mine.Peers, mine.Seeders = f.Name, f.Sources, f.Completed
			changed[j] = mine
		}
		if changed != nil {
			page[i] = changed
		}
	}
}

// withheld reports whether the content filter refuses any row of a release.
func (c *catalogSearch) withheld(release meta.Release) bool {
	if c.cfg.Withheld == nil {
		return false
	}
	for _, entry := range release {
		if c.cfg.Withheld(ed2kHash(entry), entry.GetName()) {
			return true
		}
	}
	return false
}

// ed2kHash is the MD4 of an eD2K entry, and nil for any other kind.
func ed2kHash(entry *metav1.MetaEntry) []byte {
	if entry.GetKind() != metav1.MetaKind_META_KIND_ED2K {
		return nil
	}
	if id := entry.GetIdentity(); len(id) == ed2kHashLen {
		return id
	}
	if hash := entry.GetMetaHash(); len(hash) == ed2kHashLen {
		return hash
	}
	return nil
}

// onlyKinds is a chunk with the rows of other kinds left out, and a release left
// with none dropped. The chunk is the catalogue cache's, shared, so it is copied.
func onlyKinds(chunk meta.Chunk, kinds []metav1.MetaKind) meta.Chunk {
	out := chunk
	out.Releases = nil
	for _, release := range chunk.Releases {
		var kept meta.Release
		for _, entry := range release {
			if slices.Contains(kinds, entry.GetKind()) {
				kept = append(kept, entry)
			}
		}
		if len(kept) > 0 {
			out.Releases = append(out.Releases, kept)
		}
	}
	return out
}

func networkSelected(want metav1.MetaNetwork, network string) bool {
	switch want {
	case metav1.MetaNetwork_META_NETWORK_UNSPECIFIED:
		return true
	case metav1.MetaNetwork_META_NETWORK_TORRENT:
		return network == networkTorrent
	case metav1.MetaNetwork_META_NETWORK_USENET:
		return network == networkUsenet
	case metav1.MetaNetwork_META_NETWORK_KAD:
		return network == networkKad
	case metav1.MetaNetwork_META_NETWORK_SERVERS:
		return network == networkServers
	case metav1.MetaNetwork_META_NETWORK_WEB:
		return network == networkWeb
	default:
		return false
	}
}
