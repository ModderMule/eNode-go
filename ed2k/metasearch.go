package ed2k

import (
	"context"
	"math"

	"enode/storage"
)

// MetaSearcher supplies torrent, Usenet, Kad and web rows for a search (package meta). It is
// an interface so this package takes no dependency on the catalogue daemons'
// transport, and so tests can stand in a fixed answer.
//
// Search must return within its own deadline and must not fail: a slow or missing
// daemon yields fewer rows, never an error, because the eD2K answer is sent either way.
// nativeOnly limits it to native rows — real eD2K files found on Kad — for a
// requester that gets no pseudo-hash rows.
//
// AdvertisedFiles is the file count the searcher adds to the server status total
// (metaSearch.<network>.countInServerStatus). It is read on every status reply, so
// it must answer from memory, never from a daemon.
//
// NetworkUsers is a daemon's estimate of how many users its whole network has,
// by network name ("kad", "torrent"), 0 when there is none. It is read on every
// status reply too, when a statsBoost switch asks for it.
type MetaSearcher interface {
	Search(ctx context.Context, expr *storage.SearchExpr, udp, nativeOnly bool) []storage.File
	AdvertisedFiles() int
	NetworkUsers(network string) int
}

// SetMetaSearcher attaches the meta searcher. advertiseToLegacy sends its torrent,
// Usenet and web rows to every client; when false only a client that asked for them receives
// them — the SrvCapMetaSearch login bit on TCP, the SrvCapUDPMetaSearch flag of
// OP_GLOBSEARCHREQ3 on UDP. Its Kad rows are ordinary eD2K files and go to every
// client either way.
//
// Like SetGossipHandler it must be called before the listeners bind: the field is
// read without a lock by every search. nil leaves searches exactly as they were.
func (s *ServerRuntime) SetMetaSearcher(m MetaSearcher, advertiseToLegacy bool) {
	s.meta = m
	s.metaAdvertiseLegacy.Store(advertiseToLegacy)
}

// SetMetaAdvertiseLegacy changes metaSearch.advertiseToLegacyClients on a running
// server; a config reload calls it. The searcher itself stays attached.
func (s *ServerRuntime) SetMetaAdvertiseLegacy(advertiseToLegacy bool) {
	s.metaAdvertiseLegacy.Store(advertiseToLegacy)
}

// AdvertisedFiles is the file total sent in OP_SERVERSTATUS and OP_GLOBSERVSTATRES:
// the cached eD2K count plus what the meta searcher counts toward it, plus any
// statsBoost files offset. Counts() keeps
// returning the eD2K figure alone, so the dashboard can show both.
func (s *ServerRuntime) AdvertisedFiles() int {
	_, files := s.counters.Counts()
	return s.advertisedFiles(files)
}

// metaSearchFor reports whether a requester gets pseudo-hash rows (torrent, Usenet, web).
// capable is whether it announced it can act on them.
func (s *ServerRuntime) metaSearchFor(capable bool) bool {
	return s.meta != nil && (s.metaAdvertiseLegacy.Load() || capable)
}

// startMetaSearch begins the meta half of a search alongside the storage query, so
// the two run concurrently and the reply waits for the slower of them, not their
// sum. A requester that gets no pseudo-hash rows is still answered with the native
// ones. Returns nil, nil when no meta searcher is attached; callers cancel the
// returned func immediately if local results already fill the result cap.
func (s *ServerRuntime) startMetaSearch(expr *storage.SearchExpr, capable, udp bool) (<-chan []storage.File, context.CancelFunc) {
	if s.meta == nil {
		return nil, nil
	}
	nativeOnly := !s.metaSearchFor(capable)
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan []storage.File, 1)
	go func() {
		ch <- s.meta.Search(ctx, expr, udp, nativeOnly)
	}()
	return ch, cancel
}

// mergeMetaResults appends the meta rows to the eD2K results up to storage.MaxSearchResults.
func mergeMetaResults(files []storage.File, metaCh <-chan []storage.File) []storage.File {
	return mergeMetaResultsCapped(files, metaCh, nil, storage.MaxSearchResults)
}

// mergeMetaResultsCapped appends meta rows to files up to limit. When files
// already reaches limit, cancel is called immediately and metaCh is not waited
// on — eliminating up to 800–1500 ms tail latency waiting on crawlers whose rows
// would be discarded anyway.
func mergeMetaResultsCapped(files []storage.File, metaCh <-chan []storage.File, cancel context.CancelFunc, limit int) []storage.File {
	if cancel != nil {
		defer cancel()
	}
	if metaCh == nil {
		return files
	}
	if limit > 0 && len(files) >= limit {
		if cancel != nil {
			cancel()
		}
		return files
	}
	meta := <-metaCh
	if len(meta) == 0 {
		return files
	}
	seen := make(map[string]struct{}, len(files))
	for _, f := range files {
		seen[string(f.Hash)] = struct{}{}
	}
	if limit <= 0 || limit > storage.MaxSearchResults {
		limit = storage.MaxSearchResults
	}
	for _, m := range meta {
		if len(files) >= limit {
			break
		}
		if _, dup := seen[string(m.Hash)]; dup {
			continue
		}
		seen[string(m.Hash)] = struct{}{}
		files = append(files, m)
	}
	return files
}

// udpSearchFlags returns the CT_SERVER_UDPSEARCH_FLAGS value from an OP_GLOBSEARCHREQ3
// tag block. The tag's id, 0x0e, is decoded under TagSearchTree's name.
func udpSearchFlags(tags []NamedTag) uint32 {
	for _, t := range tags {
		if t.Name != tagName(TagSearchTree) {
			continue
		}
		if v, ok := t.Value.(uint64); ok {
			return uint32(v)
		}
		return 0
	}
	return 0
}

// advertisedFiles adds the meta file count and the statsBoost files offset to an
// eD2K file count, clamped to the
// uint32 both status packets carry. Clients only display the figure, except that
// eMule's automatic search type prefers the server over Kad on a large server with
// more than 5M files (docs/meta-search.md).
func (s *ServerRuntime) advertisedFiles(ed2kFiles int) int {
	total := uint64(max(ed2kFiles, 0))
	if s.meta != nil {
		total += uint64(max(s.meta.AdvertisedFiles(), 0))
	}
	total += uint64(max(s.statsBoost().Files, 0))
	return int(min(total, math.MaxUint32))
}
