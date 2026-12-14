package meta

import (
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"

	"enode/storage"

	metav1 "github.com/ModderMule/enodemeta/gen/enode/meta/v1"
)

// Query is what an eD2K search tree forwards to a daemon's Search: the keywords every
// result must contain, plus the constraints the MetaIngest request can express.
//
// The request is deliberately narrower than the tree. A daemon's Search takes "all of
// these keywords", so an OR branch cannot be forwarded and is dropped, which widens
// the query rather than narrowing it. Every row that comes back is then run through
// storage.MatchSearchExpr against the full tree, so the answer a client sees is exact
// even where the request was not.
type Query struct {
	Terms   []string
	Exclude []string
	// ExcludeNetworks are the meta networks the search excludes by name (`-torrent`,
	// `NOT (usenet OR kad)`), lowercased: a word of Exclude that names a network.
	// Such a network is not asked at all. The word also stays in Exclude, so the
	// other networks and the eD2K results still drop rows whose name contains it.
	ExcludeNetworks []string
	FileType        string
	MinSize         uint64
	MaxSize         uint64
	// MinSources is the client's availability floor (eMule's "Availability"), sent as
	// Search.min_seeders: each daemon compares it with what its rows count as
	// sources, and a Usenet daemon ignores it.
	MinSources uint32
}

// BuildQuery extracts the forwardable part of a search tree. It reports false when
// no positive keyword survives: a daemon's Search needs one, and asking without one
// would fetch its best-ranked releases for a query that named nothing.
func BuildQuery(expr *storage.SearchExpr) (Query, bool) {
	var q Query
	q.walk(expr)
	// A short word (`1x`) narrows a search but does not make one: on its own it would
	// fetch the daemon's best-ranked releases for next to nothing. See
	// storage.WordIndexable.
	if !slices.ContainsFunc(q.Terms, storage.WordIndexable) {
		q.Terms = nil
	}
	// Punctuation is in no word index.
	q.Terms = slices.DeleteFunc(q.Terms, func(t string) bool { return len(storage.NameWords(strings.ToLower(t))) == 0 })
	q.Terms = dedupeFold(q.Terms)
	q.Exclude = dedupeFold(q.Exclude)
	q.ExcludeNetworks = dedupeFold(q.ExcludeNetworks)
	return q, len(q.Terms) > 0
}

// Request renders the query as a MetaIngest SearchRequest asking for up to limit
// releases.
func (q Query) Request(limit int) *metav1.SearchRequest {
	return &metav1.SearchRequest{
		Query:      strings.Join(q.Terms, " "),
		Exclude:    q.Exclude,
		MinSize:    q.MinSize,
		MaxSize:    q.MaxSize,
		Type:       q.FileType,
		MinSeeders: q.MinSources,
		Limit:      uint32(limit),
	}
}

// Key identifies the query for the result cache: two searches with the same key send
// the same request. Terms are compared case-insensitively and in any order, which is
// how a daemon's full-text match treats them.
func (q Query) Key() string {
	terms := sortedLower(q.Terms)
	exclude := sortedLower(q.Exclude)
	var b strings.Builder
	b.WriteString(strings.Join(terms, "\x1f"))
	b.WriteByte(0)
	b.WriteString(strings.Join(exclude, "\x1f"))
	b.WriteByte(0)
	b.WriteString(strings.ToLower(q.FileType))
	b.WriteByte(0)
	b.WriteString(strconv.FormatUint(q.MinSize, 10))
	b.WriteByte(0)
	b.WriteString(strconv.FormatUint(q.MaxSize, 10))
	b.WriteByte(0)
	b.WriteString(strconv.FormatUint(uint64(q.MinSources), 10))
	b.WriteByte(0)
	b.WriteString(strings.Join(sortedLower(q.ExcludeNetworks), "\x1f"))
	return b.String()
}

// ExcludesNetwork reports whether the search excludes the meta network by name.
func (q Query) ExcludesNetwork(network string) bool {
	return slices.Contains(q.ExcludeNetworks, network)
}

// walk collects the constraints on the path of AND nodes from the root. A constraint
// under an OR is not required of every result, so it is not forwarded.
func (q *Query) walk(expr *storage.SearchExpr) {
	if expr == nil {
		return
	}
	switch expr.Kind {
	case storage.SearchText:
		q.Terms = append(q.Terms, storage.SearchTerms(expr.Text)...)
	case storage.SearchString:
		switch expr.TagType {
		case storage.SearchTermTag:
			q.Terms = append(q.Terms, storage.SearchTerms(expr.ValueString)...)
		case storage.SearchFileTypeTag:
			q.FileType = expr.ValueString
		}
	case storage.SearchUInt32, storage.SearchUInt64:
		tag, op, ok := storage.NumericConstraint(expr)
		if !ok {
			return
		}
		if tag == storage.SearchTagSources {
			q.sourcesFloor(op, expr.ValueUint)
			return
		}
		if tag != storage.SearchTagSize {
			return
		}
		// The daemon's min_size and max_size are inclusive, so the strict forms are
		// shifted by one. NotEqual cannot be expressed as a range and is left to the
		// post-filter.
		v := expr.ValueUint
		switch op {
		case storage.SearchOpGreater:
			q.raiseMin(v + 1)
		case storage.SearchOpGreaterEqual:
			q.raiseMin(v)
		case storage.SearchOpLess:
			if v > 0 {
				q.lowerMax(v - 1)
			}
		case storage.SearchOpLessEqual:
			q.lowerMax(v)
		case storage.SearchOpEqual:
			q.raiseMin(v)
			q.lowerMax(v)
		}
	case storage.SearchAnd:
		q.walk(expr.Left)
		q.walk(expr.Right)
	case storage.SearchAndNot:
		q.walk(expr.Left)
		if terms, ok := excludeTerms(expr.Right); ok {
			q.Exclude = append(q.Exclude, terms...)
			for _, term := range terms {
				if network := strings.ToLower(term); isNetworkName(network) {
					q.ExcludeNetworks = append(q.ExcludeNetworks, network)
				}
			}
		}
	}
}

// excludeTerms returns the words whose presence alone must drop a result. That holds
// for a single-word leaf and for an OR of them — NOT (a OR b) drops anything with a
// or b. It does not hold for NOT (a AND b) or a multi-word leaf, which only drop a
// result containing every word; forwarding those words one by one would discard rows
// the client asked for, so they are left to the post-filter.
func excludeTerms(expr *storage.SearchExpr) ([]string, bool) {
	if expr == nil {
		return nil, false
	}
	switch expr.Kind {
	case storage.SearchText:
		return singleTerm(expr.Text)
	case storage.SearchString:
		if expr.TagType == storage.SearchTermTag {
			return singleTerm(expr.ValueString)
		}
	case storage.SearchOr:
		left, okLeft := excludeTerms(expr.Left)
		right, okRight := excludeTerms(expr.Right)
		if okLeft && okRight {
			return append(left, right...), true
		}
	}
	return nil, false
}

// isNetworkName reports whether a lowercased search word names a meta network.
func isNetworkName(word string) bool {
	return slices.Contains(networkNames, word)
}

func singleTerm(text string) ([]string, bool) {
	terms := storage.SearchTerms(text)
	if len(terms) != 1 {
		return nil, false
	}
	return terms, true
}

func dedupeFold(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := in[:0]
	for _, s := range in {
		k := strings.ToLower(s)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, s)
	}
	return out
}

func sortedLower(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToLower(s)
	}
	sort.Strings(out)
	return out
}

// raiseMin tightens the inclusive lower size bound to min.
func (q *Query) raiseMin(min uint64) {
	if min > q.MinSize {
		q.MinSize = min
	}
}

// lowerMax tightens the inclusive upper size bound to max. 0 means "no bound", so a
// constraint of size <= 0 is dropped rather than read as unbounded.
func (q *Query) lowerMax(max uint64) {
	if max > 0 && (q.MaxSize == 0 || max < q.MaxSize) {
		q.MaxSize = max
	}
}

// sourcesFloor tightens MinSources from a sources constraint. Only a lower bound can
// be forwarded; an upper bound or NotEqual is left to the post-filter.
func (q *Query) sourcesFloor(op uint8, v uint64) {
	var floor uint64
	switch op {
	case storage.SearchOpGreater:
		floor = v + 1
	case storage.SearchOpGreaterEqual, storage.SearchOpEqual:
		floor = v
	default:
		return
	}
	floor = min(floor, math.MaxUint32)
	if uint32(floor) > q.MinSources {
		q.MinSources = uint32(floor)
	}
}
