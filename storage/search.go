package storage

import (
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

type SearchKind int

const (
	SearchText SearchKind = iota
	SearchAnd
	SearchOr
	SearchAndNot
	SearchString
	SearchUInt32
	SearchUInt64
	// SearchHash is a file-hash leaf parsed from an `ed2k::<hash>` term (see
	// ParseHashTerm): ValueString holds the raw 16-byte hash, ValueUint the size or 0
	// for any size.
	SearchHash
	// SearchRelated is a `related::<hash>` term (see ParseRelatedTerm), its seeds in
	// Related. It matches every file: the related lookup itself is not a per-file
	// predicate and runs outside the engines' FindBySearch (see FindRelated).
	SearchRelated
)

type SearchExpr struct {
	Kind        SearchKind
	Text        string
	TagType     uint32
	ValueString string
	ValueUint   uint64
	Left        *SearchExpr
	Right       *SearchExpr
	// Related holds the seed files of a SearchRelated leaf.
	Related []FileKey
}

const (
	searchTypeText     uint32 = 0x0000ff
	searchTypeAnd      uint32 = 0x000000
	searchTypeOr       uint32 = 0x000001
	searchTypeAndNot   uint32 = 0x000002
	searchTypeFileType uint32 = 0x030001
	searchTypeExt      uint32 = 0x040001
	searchTypeArtist   uint32 = 0xd00001
	searchTypeAlbum    uint32 = 0xd10001
	searchTypeTitle    uint32 = 0xd20001
	searchTypeCodec    uint32 = 0xd50001
	searchTypeSizeGt   uint32 = 0x02000101
	searchTypeSizeLt   uint32 = 0x02000102
	searchTypeSources  uint32 = 0x15000101
	searchTypeBitrate  uint32 = 0xd4000101
	searchTypeDuration uint32 = 0xd3000101
	searchTypeComplete uint32 = 0x30000101
)

// Comparison operators of a numeric search leaf (srchybrid/Opcodes.h:482-487). eMule
// sends every filter it offers in the search window as GreaterEqual or LessEqual
// (srchybrid/SearchResultsWnd.cpp:1035-1053); Greater and Less are the older dserver
// forms, still sent by other clients.
const (
	SearchOpEqual        uint8 = 0
	SearchOpGreater      uint8 = 1
	SearchOpLess         uint8 = 2
	SearchOpGreaterEqual uint8 = 3
	SearchOpLessEqual    uint8 = 4
	SearchOpNotEqual     uint8 = 5
)

// Tag ids a numeric leaf can constrain (srchybrid/Opcodes.h). Any other id, such as
// FT_FILERATING, has no stored column and prunes.
const (
	SearchTagSize     uint8 = 0x02
	SearchTagSources  uint8 = 0x15
	SearchTagComplete uint8 = 0x30
	SearchTagLength   uint8 = 0xd3
	SearchTagBitrate  uint8 = 0xd4
)

// SearchTermTag, SearchFileTypeTag, SearchExtTag, SearchSizeGtTag and SearchSizeLtTag
// are the tag types a caller outside this package needs to read a parsed tree: a
// SearchString leaf with SearchTermTag is a keyword, the others are constraints. A
// numeric leaf is better read through NumericConstraint, which covers every operator.
const (
	SearchTermTag     = searchTypeText
	SearchFileTypeTag = searchTypeFileType
	SearchExtTag      = searchTypeExt
	SearchSizeGtTag   = searchTypeSizeGt
	SearchSizeLtTag   = searchTypeSizeLt
)

// SearchTerms splits a keyword leaf into the terms the engines match one by one.
func SearchTerms(text string) []string {
	return splitTerms(text)
}

// wordIndexMinRun is the shortest run a word index is asked for on its own: a search
// of nothing longer would fetch next to everything, and MongoDB's stopwords would
// drop much of it.
const wordIndexMinRun = 3

// WordIndexable reports whether term is worth a word index lookup of its own: some
// word of it is at least wordIndexMinRun long, or in a continuous script, which the
// indexes take a character at a time.
func WordIndexable(term string) bool {
	return slices.ContainsFunc(NameWords(strings.ToLower(term)), func(w NameWord) bool {
		return w.Continuous || utf8.RuneCountInString(w.Text) >= wordIndexMinRun
	})
}

// NumericConstraint decodes a numeric leaf. Its TagType is the four bytes that follow
// the value on the wire — operator(1), tag-name length(2, always 1), tag id(1) — read
// as one little-endian uint32 (srchybrid/SearchResultsWnd.cpp:902-919). ok is false for
// a non-numeric leaf, a multi-byte tag name, or an operator outside 0-5.
func NumericConstraint(expr *SearchExpr) (tag, op uint8, ok bool) {
	if expr == nil || (expr.Kind != SearchUInt32 && expr.Kind != SearchUInt64) {
		return 0, 0, false
	}
	if (expr.TagType>>8)&0xffff != 1 {
		return 0, 0, false
	}
	op = uint8(expr.TagType)
	if op > SearchOpNotEqual {
		return 0, 0, false
	}
	return uint8(expr.TagType >> 24), op, true
}

// whereNode is a partially built WHERE clause. Three states matter and must not
// be conflated:
//
//	prune       — the node expresses no constraint (an unsupported tag). It is
//	              dropped and its siblings survive.
//	contradiction — a real constraint that nothing can satisfy (an all-whitespace
//	              text term). It propagates through AND, not through OR.
//	constraint  — ordinary SQL.
//
// Collapsing the first two into "" is what made a single unsupported tag
// discard the entire query, so callers got zero rows for a search that should
// have matched.
type whereNode struct {
	sql   string
	args  []any
	prune bool
}

func (n whereNode) contradiction() bool { return !n.prune && n.sql == "" }

var (
	prunedNode        = whereNode{prune: true}
	contradictionNode = whereNode{}
)

// BuildSearchWhere renders a search expression to a MySQL/MariaDB WHERE clause.
// dialect selects the full-text strategy for name terms (DialectMariaDB or
// DialectMySQL); see nameLeaf. An empty dialect is treated as DialectMariaDB.
func BuildSearchWhere(expr *SearchExpr, dialect string) (string, []any) {
	// A tree that a word with boundaries already anchors reads few rows, so text in a
	// continuous script can be checked with a LIKE there instead of looked up.
	anchored, _, _ := searchAnchor(expr, func(terms []string) bool {
		return hasIndexableRun(terms, dialect, false)
	}, false)
	node := sqlSearch{dialect: dialect, lookupContinuous: !anchored}.node(expr)
	// A tree that is entirely unsupported carries no constraint at all. Return
	// the empty clause so engines keep their existing "no results" guard rather
	// than running an unfiltered scan.
	if node.prune {
		return "", nil
	}
	return node.sql, node.args
}

func buildSearchWhere(expr *SearchExpr, dialect string) (string, []any) {
	return BuildSearchWhere(expr, dialect)
}

// sqlSearch renders one search expression.
type sqlSearch struct {
	dialect string
	// lookupContinuous asks the mariadb word index for text in a continuous script.
	// It only finds where such text starts, so it is the last resort.
	lookupContinuous bool
}

func (q sqlSearch) node(expr *SearchExpr) whereNode {
	if expr == nil {
		return prunedNode
	}
	switch expr.Kind {
	case SearchText:
		return q.nameLeaf(expr.Text)
	case SearchString:
		if expr.TagType == searchTypeText {
			return q.nameLeaf(expr.ValueString)
		}
		if isCollectionLeaf(expr) {
			return whereNode{sql: "(s.name LIKE ?)", args: []any{"%." + collectionExt}}
		}
		switch expr.TagType {
		case searchTypeFileType:
			return whereNode{sql: "(s.type = ?)", args: []any{NormalizeSearchFileType(expr.ValueString)}}
		case searchTypeExt:
			return whereNode{sql: "(s.ext = ?)", args: []any{expr.ValueString}}
		case searchTypeCodec:
			return whereNode{sql: "(s.codec = ?)", args: []any{expr.ValueString}}
		default:
			if col, ok := mediaStringField(expr.TagType); ok {
				return mediaLeaf("s."+col, expr.ValueString)
			}
			return prunedNode
		}
	case SearchUInt32, SearchUInt64:
		tag, op, ok := NumericConstraint(expr)
		if !ok {
			return prunedNode
		}
		col, ok := sqlNumericColumn(tag)
		if !ok {
			return prunedNode
		}
		return whereNode{sql: "(" + col + " " + sqlOperators[op] + " ?)", args: []any{expr.ValueUint}}
	case SearchHash:
		// Served by the hash_size index; the same in both dialects.
		if expr.ValueUint == 0 {
			return whereNode{sql: "(f.hash = ?)", args: []any{[]byte(expr.ValueString)}}
		}
		return whereNode{sql: "(f.hash = ? AND f.size = ?)", args: []any{[]byte(expr.ValueString), expr.ValueUint}}
	case SearchAnd, SearchOr:
		return combineWhereNodes(expr.Kind, q.node(expr.Left), q.node(expr.Right))
	case SearchAndNot:
		// The left side has narrowed the rows, so the right one needs no lookup; one
		// would exclude less than it should.
		right := q
		right.lookupContinuous = false
		return combineWhereNodes(expr.Kind, q.node(expr.Left), right.node(expr.Right))
	default:
		return prunedNode
	}
}

func MatchSearchExpr(expr *SearchExpr, file File) bool {
	if expr == nil {
		return false
	}
	return (*searchMatcher)(nil).match(expr, file)
}

// CompareSearchValue applies a numeric leaf's operator: have <op> want. op must be one
// NumericConstraint accepted.
func CompareSearchValue(op uint8, have, want uint64) bool {
	switch op {
	case SearchOpEqual:
		return have == want
	case SearchOpGreater:
		return have > want
	case SearchOpLess:
		return have < want
	case SearchOpGreaterEqual:
		return have >= want
	case SearchOpLessEqual:
		return have <= want
	default:
		return have != want
	}
}

// SearchNeedsScan reports whether running expr would need a leading-wildcard
// name scan that no full-text lookup narrows first. dialect names the index; MongoDB
// takes DialectMySQL's cutoff. The SQL and MongoDB engines drop such a search rather
// than scan the whole table; the memory engine still answers it from RAM.
//
// The check is made on the whole tree, not leaf by leaf: eMule sends `x men` as
// AND(x, men), and the `x` LIKE is harmless there because it only filters the
// rows the `men` MATCH already found.
func SearchNeedsScan(expr *SearchExpr, dialect string) bool {
	_, scan, _ := searchAnchor(expr, func(terms []string) bool { return hasIndexableRun(terms, dialect, true) }, false)
	return scan
}

// SearchNeedsScanFullText is SearchNeedsScan for an engine that keeps
// artist/album/title in its full-text index (Manticore): there a media tag is a
// dictionary lookup like a name keyword, so it anchors the search on its own
// instead of needing an indexed name keyword beside it. An OR of a keyword and an
// attribute (`spider OR type=Video`) still scans: no engine can run it from an
// index. minLen is the shortest word worth a lookup of its own.
func SearchNeedsScanFullText(expr *SearchExpr, minLen int) bool {
	_, scan, _ := searchAnchor(expr, func(terms []string) bool { return hasIndexableWord(terms, minLen) }, true)
	return scan
}

// matchNode evaluates an expression against one file, returning whether
// it matched and whether the node should be pruned (carried no constraint).
// lowerName is file.Name lowercased, computed once by match.
//
// It mirrors sqlSearch.node's rules exactly. Before this existed the memory
// engine returned plain false for an unsupported leaf, so `supported OR
// unsupported` matched here but returned nothing from MySQL and MongoDB — the
// three engines gave different answers for identical input.
func (sm *searchMatcher) matchNode(expr *SearchExpr, file File, lowerName string) (matches, prune bool) {
	if expr == nil {
		return false, true
	}
	switch expr.Kind {
	case SearchText:
		return sm.needle(expr, expr.Text).match(lowerName), false
	case SearchString:
		if expr.TagType == searchTypeText {
			return sm.needle(expr, expr.ValueString).match(lowerName), false
		}
		// The type is checked too: a meta result for a whole release keeps the daemon's.
		if isCollectionLeaf(expr) {
			return fileExt(file.Name) == collectionExt || strings.EqualFold(file.Type, collectionFileType), false
		}
		switch expr.TagType {
		case searchTypeFileType:
			// Both sides: meta results keep the daemon's own Arc/Iso types.
			return strings.EqualFold(NormalizeSearchFileType(file.Type), NormalizeSearchFileType(expr.ValueString)), false
		case searchTypeExt:
			return strings.EqualFold(fileExt(file.Name), expr.ValueString), false
		case searchTypeCodec:
			return strings.EqualFold(file.Codec, expr.ValueString), false
		case searchTypeArtist:
			return sm.matchField(expr, file.Artist), false
		case searchTypeAlbum:
			return sm.matchField(expr, file.Album), false
		case searchTypeTitle:
			return sm.matchField(expr, file.Title), false
		default:
			return false, true
		}
	case SearchUInt32, SearchUInt64:
		tag, op, ok := NumericConstraint(expr)
		if !ok {
			return false, true
		}
		var have uint64
		switch tag {
		case SearchTagSize:
			have = file.Size
		case SearchTagSources:
			have = uint64(file.Sources)
		case SearchTagComplete:
			have = uint64(file.Completed)
		case SearchTagBitrate:
			have = uint64(file.Bitrate)
		case SearchTagLength:
			have = uint64(file.Runtime)
		default:
			return false, true
		}
		return CompareSearchValue(op, have, expr.ValueUint), false
	case SearchHash:
		return matchHashLeaf(expr, file), false
	case SearchAnd, SearchOr, SearchAndNot:
		leftMatch, leftPrune := sm.matchNode(expr.Left, file, lowerName)
		rightMatch, rightPrune := sm.matchNode(expr.Right, file, lowerName)

		if expr.Kind == SearchAndNot {
			if rightPrune {
				return leftMatch, leftPrune
			}
			if leftPrune {
				return false, true
			}
			return leftMatch && !rightMatch, false
		}
		if leftPrune {
			return rightMatch, rightPrune
		}
		if rightPrune {
			return leftMatch, false
		}
		if expr.Kind == SearchOr {
			return leftMatch || rightMatch, false
		}
		return leftMatch && rightMatch, false
	default:
		return false, true
	}
}

// combineWhereNodes joins two operands, dropping any that carry no constraint.
//
// Substituting a truth value for a pruned operand would be wrong: neutral-true
// under AND NOT turns `A AND NOT <unsupported>` into `A AND NOT TRUE`, which is
// empty. Removing the node from the tree is a different operation, and it is
// the one that preserves the user's intent.
func combineWhereNodes(kind SearchKind, left, right whereNode) whereNode {
	if kind == SearchAndNot {
		// Nothing meaningful to negate: keep the positive side as-is. That covers
		// both an unsupported right operand and NOT(matches-nothing), which is
		// unconstrained rather than universally true.
		if right.prune || right.contradiction() {
			return left
		}
		// Dropping the left operand would leave a bare NOT, which matches very
		// nearly the whole table — far wider than anything the client asked for.
		if left.prune {
			return prunedNode
		}
		if left.contradiction() {
			return contradictionNode
		}
		return joinWhereNodes(left, right, " AND NOT ")
	}

	if left.prune {
		return right
	}
	if right.prune {
		return left
	}

	if kind == SearchOr {
		// A contradiction is absorbed by the other branch rather than poisoning
		// it — this is where the memory engine and the SQL engines used to
		// disagree on identical input.
		if left.contradiction() {
			return right
		}
		if right.contradiction() {
			return left
		}
		return joinWhereNodes(left, right, " OR ")
	}

	if left.contradiction() || right.contradiction() {
		return contradictionNode
	}
	return joinWhereNodes(left, right, " AND ")
}

func joinWhereNodes(left, right whereNode, op string) whereNode {
	args := make([]any, 0, len(left.args)+len(right.args))
	args = append(args, left.args...)
	args = append(args, right.args...)
	return whereNode{sql: "(" + left.sql + op + right.sql + ")", args: args}
}

func splitTerms(text string) []string {
	return strings.Fields(strings.TrimSpace(text))
}

// escapeLike backslash-escapes the LIKE metacharacters % and _ (and the escape
// character itself) so a search term matches them literally — the way the memory
// engine (strings.Contains) and MongoDB (regexp.QuoteMeta) already do. Without
// this the three engines disagree: `50%` is a wildcard on MySQL but a literal
// elsewhere, the same class of cross-engine divergence as M9/C3.
//
// No explicit `ESCAPE` clause is emitted. LIKE's default escape character is the
// backslash regardless of sql_mode (NO_BACKSLASH_ESCAPES governs string- and
// identifier-literal parsing, not the LIKE operator, and these terms arrive as
// bound parameters, not literals). An explicit `ESCAPE '\\'` would be
// self-defeating — that clause is itself a string literal that NO_BACKSLASH_ESCAPES
// turns into two backslashes, which is not a single escape character.
func escapeLike(term string) string {
	return likeEscaper.Replace(term)
}

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

func fileExt(name string) string {
	ext := filepath.Ext(name)
	if ext == "" {
		return ""
	}
	return strings.ToLower(strings.TrimPrefix(ext, "."))
}

// nameLeaf builds the WHERE fragment for a keyword leaf: a boolean-mode MATCH that
// finds the rows through the full-text index, and a check per word that makes the
// result exact, since neither index gives whole words on its own.
//
//	DialectMariaDB — `+word*` prefix operators on the word index. Not `+word`: the
//	                 index keeps `nics_2024` and `nics电影` as one token.
//	DialectMySQL   — `+"word"` phrase operators on the ngram index, which find the
//	                 word anywhere in a name.
//
// The check is wordsRegexp, or a LIKE for text in a continuous script, which
// matches anywhere. A word below the index's minimum token size has only its check,
// with a LIKE in front because that is cheaper than the REGEXP. A term with no word
// in it (punctuation) is matched literally.
//
// The mariadb index has no way to find text inside a token, so text in a continuous
// script is looked up there only when nothing else in the tree anchors the search
// (lookupContinuous), and then found only where a stretch of it starts.
func (q sqlSearch) nameLeaf(text string) whereNode {
	needle := newTextNeedle(text)
	if needle == nil {
		// An all-whitespace term is a real constraint that nothing meets —
		// distinct from an unsupported tag, and it must not be dropped.
		return contradictionNode
	}
	var lookups []string
	var checks whereParts
	for _, words := range needle.words {
		runs := q.lookupRuns(words)
		for _, run := range runs {
			lookups = append(lookups, ftPhrase(run, q.dialect))
		}
		checks.addWords("s.name", words, len(runs) > 0)
	}
	for _, words := range needle.phrases {
		checks.add("s.name REGEXP ?", wordsRegexp(words))
	}
	for _, literal := range needle.literals {
		checks.add("s.name LIKE ?", "%"+escapeLike(literal)+"%")
	}
	var parts whereParts
	if len(lookups) > 0 {
		parts.add("MATCH(s.name) AGAINST (? IN BOOLEAN MODE)", strings.Join(lookups, " "))
	}
	parts.sql = append(parts.sql, checks.sql...)
	parts.args = append(parts.args, checks.args...)
	return parts.node()
}

// lookupRuns returns what the full-text index is asked for to find words.
func (q sqlSearch) lookupRuns(words []NameWord) []string {
	if q.dialect != DialectMySQL && hasContinuous(words) && !q.lookupContinuous {
		return nil
	}
	return indexableTexts(words, q.dialect)
}

// mediaLeaf matches an artist, album or title leaf by its words, like a name. These
// columns have no index. An empty value constrains nothing.
func mediaLeaf(column, value string) whereNode {
	needle := newTextNeedle(value)
	if needle == nil {
		return whereNode{sql: "(" + column + " LIKE ?)", args: []any{"%"}}
	}
	var parts whereParts
	for _, words := range needle.words {
		parts.addWords(column, words, false)
	}
	for _, words := range needle.phrases {
		parts.add(column+" REGEXP ?", wordsRegexp(words))
	}
	for _, literal := range needle.literals {
		parts.add(column+" LIKE ?", "%"+escapeLike(literal)+"%")
	}
	return parts.node()
}

// whereParts collects conditions to be AND-ed, one argument each.
type whereParts struct {
	sql  []string
	args []any
}

func (p *whereParts) add(sql string, arg any) {
	p.sql = append(p.sql, sql)
	p.args = append(p.args, arg)
}

// addWords adds the check for words; lookedUp says the index already found names
// holding them.
func (p *whereParts) addWords(column string, words []NameWord, lookedUp bool) {
	onlyContinuous := len(words) == 1 && words[0].Continuous
	if !lookedUp || onlyContinuous {
		for _, w := range words {
			p.add(column+" LIKE ?", "%"+escapeLike(w.Text)+"%")
		}
	}
	if !onlyContinuous {
		p.add(column+" REGEXP ?", wordsRegexp(words))
	}
}

func (p *whereParts) node() whereNode {
	return whereNode{sql: "(" + strings.Join(p.sql, " AND ") + ")", args: p.args}
}

// ftMinTokenSize is the shortest term the full-text index can tokenize, which
// bounds when MATCH can stand in for a LIKE scan. It must track the server
// setting: ngram_token_size (default 2) for the mysql/ngram index, and
// innodb_ft_min_token_size (default 3) for the mariadb/word index.
func ftMinTokenSize(dialect string) int {
	if dialect == DialectMySQL {
		return 2
	}
	return 3
}

// ftPhrase renders one run as a required boolean-mode operator. The run holds only
// letters, digits and marks, so it can carry no boolean operator or quote that would
// corrupt the AGAINST expression.
func ftPhrase(run, dialect string) string {
	if dialect == DialectMySQL {
		// A quoted phrase forces the bigrams to be adjacent, i.e. a contiguous
		// substring, rather than merely co-occurring.
		return `+"` + run + `"`
	}
	return "+" + run + "*"
}

// sqlOperators maps a numeric leaf's operator to SQL, indexed by SearchOp*.
var sqlOperators = [...]string{"=", ">", "<", ">=", "<=", "<>"}

// sqlNumericColumn is the column a numeric leaf's tag constrains. The counters live on
// files (f), the media properties on the offering source (s).
func sqlNumericColumn(tag uint8) (string, bool) {
	switch tag {
	case SearchTagSize:
		return "f.size", true
	case SearchTagSources:
		return "f.sources", true
	case SearchTagComplete:
		return "f.completed", true
	case SearchTagBitrate:
		return "s.bitrate", true
	case SearchTagLength:
		return "s.length", true
	}
	return "", false
}

// mediaStringField names the stored field an artist/album/title leaf matches: the
// same name in all three engines (a sources column, a source document field).
func mediaStringField(tagType uint32) (string, bool) {
	switch tagType {
	case searchTypeArtist:
		return "artist", true
	case searchTypeAlbum:
		return "album", true
	case searchTypeTitle:
		return "title", true
	}
	return "", false
}

// indexableTexts returns the parts of one run long enough for the full-text index to
// look up. nameLeaf and searchAnchor both use it, so the SQL builder and the scan
// guard can never disagree about what is indexed. Combining marks stay in: both
// indexes hold them as part of the word.
func indexableTexts(words []NameWord, dialect string) []string {
	var texts []string
	if dialect == DialectMySQL {
		for _, w := range words {
			texts = append(texts, w.Text)
		}
	} else {
		// The words of one run touch, so the word index holds them as one token.
		text := ""
		for _, w := range words {
			text += w.Text
		}
		texts = []string{text}
	}
	return slices.DeleteFunc(texts, func(text string) bool {
		return utf8.RuneCountInString(text) < ftMinTokenSize(dialect)
	})
}

// hasIndexableRun reports whether any term has a run the index can look up, those
// holding text in a continuous script only if continuous is set.
func hasIndexableRun(terms []string, dialect string, continuous bool) bool {
	for _, t := range terms {
		for _, words := range wordRuns(strings.ToLower(t)) {
			if (continuous || !hasContinuous(words)) && len(indexableTexts(words, dialect)) > 0 {
				return true
			}
		}
	}
	return false
}

// hasIndexableWord is hasIndexableRun for an index of NameWords.
func hasIndexableWord(terms []string, minLen int) bool {
	for _, t := range terms {
		for _, w := range NameWords(strings.ToLower(t)) {
			if utf8.RuneCountInString(w.Text) >= minLen {
				return true
			}
		}
	}
	return false
}

// searchAnchor classifies a node for SearchNeedsScan; indexed tells whether a keyword
// leaf's terms hold one the index can look up:
//
//	anchored — every row the node matches is reached through a full-text lookup.
//	scan     — the node needs a leading-wildcard name scan over rows nothing
//	           else has narrowed.
//	prune    — the node carries no constraint and is removed from the tree,
//	           exactly as combineWhereNodes removes it.
//
// Type, ext, codec and numeric leaves are neutral: neither anchored nor scanning.
// The exception is a search for collections, a name suffix on MySQL and MongoDB.
// Artist/album/title scan (a leading-wildcard LIKE/regex on MySQL/MongoDB) unless
// mediaIndexed says the engine looks them up in its full-text index, where they
// anchor like a name keyword. An OR anchors only when both branches do: an
// anchored branch OR-ed with an unanchored one reads every row.
func searchAnchor(expr *SearchExpr, indexed func(terms []string) bool, mediaIndexed bool) (anchored, scan, prune bool) {
	if expr == nil {
		return false, false, true
	}
	switch expr.Kind {
	case SearchText:
		terms := splitTerms(expr.Text)
		if len(terms) == 0 {
			// A contradiction matches nothing and so never scans.
			return true, false, false
		}
		if indexed(terms) {
			return true, false, false
		}
		return false, true, false
	case SearchString:
		if expr.TagType == searchTypeText {
			return searchAnchor(&SearchExpr{Kind: SearchText, Text: expr.ValueString}, indexed, mediaIndexed)
		}
		if isCollectionLeaf(expr) && !mediaIndexed {
			// The end of the name, which no MySQL or MongoDB index finds.
			return false, true, false
		}
		switch expr.TagType {
		case searchTypeFileType, searchTypeExt, searchTypeCodec:
			return false, false, false
		}
		if _, ok := mediaStringField(expr.TagType); ok {
			if mediaIndexed {
				// An empty value constrains nothing and is pruned, as manticoreNode
				// prunes it; otherwise the field is looked up like a name keyword.
				if strings.TrimSpace(expr.ValueString) == "" {
					return false, false, true
				}
				return searchAnchor(&SearchExpr{Kind: SearchText, Text: expr.ValueString}, indexed, mediaIndexed)
			}
			// Media string tags (artist/album/title) emit leading-wildcard LIKE/regex
			// scans on MySQL/MongoDB and must be anchored by an indexed sibling.
			return false, true, false
		}
		return false, false, true
	case SearchUInt32, SearchUInt64:
		tag, _, ok := NumericConstraint(expr)
		if !ok {
			return false, false, true
		}
		if _, ok := sqlNumericColumn(tag); !ok {
			return false, false, true
		}
		return false, false, false
	case SearchHash:
		// A point lookup on the hash index: anchored, never a scan.
		return true, false, false
	case SearchAnd, SearchOr, SearchAndNot:
		la, ls, lp := searchAnchor(expr.Left, indexed, mediaIndexed)
		ra, rs, rp := searchAnchor(expr.Right, indexed, mediaIndexed)
		if expr.Kind == SearchAndNot {
			// Only the positive side narrows; the negated side is evaluated on
			// whatever rows the left side produced.
			if rp {
				return la, ls, lp
			}
			if lp {
				return false, false, true
			}
			return la, !la && (ls || rs), false
		}
		if lp {
			return ra, rs, rp
		}
		if rp {
			return la, ls, false
		}
		if expr.Kind == SearchOr {
			// Mixing an anchored text/hash branch with an unanchored branch (e.g.
			// SearchText("spider") OR type="Video") defeats full-text hoisting in
			// MongoDB and turns the OR into a collection/table scan.
			return la && ra, ls || rs || (la != ra), false
		}
		anchored = la || ra
		return anchored, !anchored && (ls || rs), false
	default:
		return false, false, true
	}
}

// searchMatcher matches one expression against many files. It gives the answers
// MatchSearchExpr gives, but splits each text leaf once instead of once per file,
// which was most of what matching a file cost. A nil matcher works and remembers
// nothing.
type searchMatcher struct {
	// needles holds each text leaf's words; nil for a leaf with no term in it.
	needles map[*SearchExpr]*textNeedle
}

func (sm *searchMatcher) match(expr *SearchExpr, file File) bool {
	// The name is lowercased once per file rather than once per text leaf: matching
	// costs leaves x files, and the per-leaf copy dominated it.
	matches, prune := sm.matchNode(expr, file, strings.ToLower(file.Name))
	// A query made entirely of unsupported tags constrains nothing, so it
	// matches nothing — the same answer the SQL engines give for that tree.
	if prune {
		return false
	}
	return matches
}

// needle returns leaf's text split into what a name must hold.
func (sm *searchMatcher) needle(leaf *SearchExpr, text string) *textNeedle {
	if sm == nil {
		return newTextNeedle(text)
	}
	n, ok := sm.needles[leaf]
	if !ok {
		n = newTextNeedle(text)
		if sm.needles == nil {
			sm.needles = map[*SearchExpr]*textNeedle{}
		}
		sm.needles[leaf] = n
	}
	return n
}

// matchField matches an artist, album or title leaf. Its value is words of the
// field, not all of it; an empty one constrains nothing.
func (sm *searchMatcher) matchField(leaf *SearchExpr, value string) bool {
	if strings.TrimSpace(leaf.ValueString) == "" {
		return true
	}
	return sm.needle(leaf, leaf.ValueString).match(strings.ToLower(value))
}

// quotedTexts returns what stands between each pair of quotes.
func quotedTexts(text string) []string {
	var out []string
	for {
		_, rest, ok := strings.Cut(text, `"`)
		if !ok {
			return out
		}
		quoted, after, ok := strings.Cut(rest, `"`)
		if !ok {
			return out
		}
		out = append(out, quoted)
		text = after
	}
}
