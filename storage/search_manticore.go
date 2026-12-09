package storage

import (
	"encoding/binary"
	"math"
	"strings"
	"unicode"
)

// manticoreMinInfix is the min_infix_len the default table options set: the
// shortest run a `*run*` wildcard expands. A shorter run matched as a wildcard
// finds nothing at all, so it is looked up as a whole keyword instead.
const manticoreMinInfix = 2

// manticoreQueryOpts controls how buildManticoreQueryOpts matches the table's
// infix configuration.
type manticoreQueryOpts struct {
	minInfix      int
	infixNameOnly bool
}

var defaultManticoreQueryOpts = manticoreQueryOpts{
	minInfix:      manticoreMinInfix,
	infixNameOnly: true,
}

// manticoreTypeCodes maps canonical eD2K file types to compact uint attribute values.
var manticoreTypeCodes = [...]string{"", "Image", "Audio", "Video", "Pro", "Doc"}

func manticoreFileType(typ string) (uint32, bool) {
	norm := NormalizeSearchFileType(typ)
	for i, name := range manticoreTypeCodes {
		if name == norm {
			return uint32(i), true
		}
	}
	return 0, false
}

func manticoreFileTypeName(code uint32) string {
	if int(code) < len(manticoreTypeCodes) {
		return manticoreTypeCodes[code]
	}
	return ""
}

// splitHash128 encodes a 16-byte hash into two signed bigints for Manticore.
func splitHash128(h []byte) (hi, lo int64, ok bool) {
	if len(h) != hashLen {
		return 0, 0, false
	}
	return int64(binary.BigEndian.Uint64(h[:8])), int64(binary.BigEndian.Uint64(h[8:])), true
}

// joinHash128 reconstructs a 16-byte hash from Manticore's hash_hi/hash_lo bigints.
func joinHash128(hi, lo int64) []byte {
	out := make([]byte, hashLen)
	binary.BigEndian.PutUint64(out[:8], uint64(hi))
	binary.BigEndian.PutUint64(out[8:], uint64(lo))
	return out
}

// manticoreQuery is a search tree rendered for Manticore. A tree turns into three
// parts because Manticore evaluates them in three different places:
//
//	match  — the MATCH() expression over the text fields (name, title, artist, album)
//	filter — the WHERE expression over the per-source attributes, with its args
//	agg    — the constraints on a file's source counters, which only exist once the
//	         sources are grouped per file
type manticoreQuery struct {
	match  string
	filter string
	args   []any
	agg    *aggNode
}

// manticoreOutcome says what a tree became.
type manticoreOutcome int

const (
	// manticoreRun: the query is complete and can be run.
	manticoreRun manticoreOutcome = iota
	// manticoreEmpty: the tree constrains nothing or nothing can satisfy it. The
	// SQL engines return no rows for either, and so does this.
	manticoreEmpty
	// manticoreUnsupported: Manticore cannot express the tree — a keyword OR-ed
	// with an attribute, or a negated keyword with no keyword to subtract it from.
	// The caller runs it on the database when FallbackToEngine is on, and returns
	// no results otherwise.
	manticoreUnsupported
)

// aggNode is a constraint over a file's grouped counters, as a tree because a
// client can combine them freely. A single leaf is pushed into HAVING; anything
// larger is checked in Go on the grouped rows (Manticore's HAVING takes exactly
// one condition).
type aggNode struct {
	kind  SearchKind // SearchAnd, SearchOr, SearchAndNot, or SearchUInt64 for a leaf
	tag   uint8      // SearchTagSources or SearchTagComplete
	op    uint8
	value uint64
	left  *aggNode
	right *aggNode
}

// buildManticoreQuery renders a search tree for Manticore using default options.
func buildManticoreQuery(expr *SearchExpr) (manticoreQuery, manticoreOutcome) {
	return buildManticoreQueryOpts(expr, defaultManticoreQueryOpts)
}

func buildManticoreQueryOpts(expr *SearchExpr, opts manticoreQueryOpts) (manticoreQuery, manticoreOutcome) {
	if opts.minInfix <= 0 {
		opts.minInfix = manticoreMinInfix
	}
	node := manticoreNode(expr, opts)
	switch {
	case node.unsupported:
		return manticoreQuery{}, manticoreUnsupported
	case node.prune, node.contradiction:
		return manticoreQuery{}, manticoreEmpty
	}
	return manticoreQuery{match: node.match, filter: node.filter, args: node.args, agg: node.agg}, manticoreRun
}

// having returns the HAVING clause and args to push into Manticore.
// Manticore's HAVING grammar supports a single `col op val` comparison on a
// SELECT aggregate alias (`sources` or `completed`) and rejects compound AND/OR
// or nested aggregate expressions. For a single leaf, we push it verbatim. For a
// compound AND / AND NOT tree, we push the most selective mandatory leaf into
// HAVING so Manticore filters before LIMIT 1000, while Go checks the full tree.
func (q manticoreQuery) having() (string, []any) {
	if q.agg == nil {
		return "", nil
	}
	if q.agg.kind == SearchUInt64 {
		return aggColumn(q.agg.tag) + " " + sqlOperators[q.agg.op] + " ?", []any{clampInt64(q.agg.value)}
	}
	leaf := bestMandatoryAggLeaf(q.agg)
	if leaf == nil {
		return "", nil
	}
	return aggColumn(leaf.tag) + " " + sqlOperators[leaf.op] + " ?", []any{clampInt64(leaf.value)}
}

// needsAggPostFilter reports whether Go must still evaluate q.agg after HAVING.
func (q manticoreQuery) needsAggPostFilter() bool {
	return q.agg != nil && q.agg.kind != SearchUInt64
}

// bestMandatoryAggLeaf collects leaves that MUST hold for the whole agg tree to
// hold (descending through SearchAnd and the positive side of SearchAndNot) and
// returns the most selective one to push into Manticore's single-predicate HAVING.
func bestMandatoryAggLeaf(a *aggNode) *aggNode {
	var leaves []*aggNode
	var collect func(*aggNode)
	collect = func(n *aggNode) {
		if n == nil {
			return
		}
		switch n.kind {
		case SearchUInt64:
			leaves = append(leaves, n)
		case SearchAnd:
			collect(n.left)
			collect(n.right)
		case SearchAndNot:
			collect(n.left)
		}
	}
	collect(a)
	var best *aggNode
	bestScore := -1
	for _, leaf := range leaves {
		score := aggLeafSelectivity(leaf)
		if score > bestScore {
			best = leaf
			bestScore = score
		}
	}
	return best
}

func aggLeafSelectivity(leaf *aggNode) int {
	score := 0
	switch leaf.op {
	case SearchOpEqual:
		score += 40
	case SearchOpGreater, SearchOpGreaterEqual:
		score += 30
	case SearchOpLess, SearchOpLessEqual:
		score += 10
	}
	if leaf.tag == SearchTagComplete {
		score += 5
	}
	if leaf.value > 0 {
		score += 2
	}
	return score
}

// matches evaluates the agg tree against one grouped row.
func (a *aggNode) matches(sources, completed uint64) bool {
	if a == nil {
		return true
	}
	switch a.kind {
	case SearchAnd:
		return a.left.matches(sources, completed) && a.right.matches(sources, completed)
	case SearchOr:
		return a.left.matches(sources, completed) || a.right.matches(sources, completed)
	case SearchAndNot:
		return a.left.matches(sources, completed) && !a.right.matches(sources, completed)
	default:
		have := sources
		if a.tag == SearchTagComplete {
			have = completed
		}
		return CompareSearchValue(a.op, have, a.value)
	}
}

// mNode is one subtree on its way to a manticoreQuery. prune and contradiction
// mean exactly what they mean for whereNode, and are combined by the same rules,
// so every engine prunes the same tree the same way.
type mNode struct {
	prune         bool
	contradiction bool
	unsupported   bool

	match  string
	filter string
	args   []any
	agg    *aggNode
}

var (
	mPruned        = mNode{prune: true}
	mContradiction = mNode{contradiction: true}
	mUnsupported   = mNode{unsupported: true}
)

func manticoreNode(expr *SearchExpr, opts manticoreQueryOpts) mNode {
	if expr == nil {
		return mPruned
	}
	switch expr.Kind {
	case SearchText:
		return manticoreTextLeaf("name", expr.Text, opts)
	case SearchString:
		if expr.TagType == searchTypeText {
			return manticoreTextLeaf("name", expr.ValueString, opts)
		}
		switch expr.TagType {
		case searchTypeFileType:
			code, ok := manticoreFileType(expr.ValueString)
			if !ok {
				return mContradiction
			}
			return mNode{filter: "type = ?", args: []any{code}}
		case searchTypeExt:
			return mNode{filter: "ext = ?", args: []any{strings.ToLower(expr.ValueString)}}
		case searchTypeCodec:
			return mNode{filter: "codec = ?", args: []any{strings.ToLower(expr.ValueString)}}
		}
		if field, ok := mediaStringField(expr.TagType); ok {
			// An empty value is LIKE '%%' on the database, which every row meets:
			// it constrains nothing, so it is pruned like an unknown tag.
			if strings.TrimSpace(expr.ValueString) == "" {
				return mPruned
			}
			return manticoreTextLeaf(field, expr.ValueString, opts)
		}
		return mPruned
	case SearchUInt32, SearchUInt64:
		tag, op, ok := NumericConstraint(expr)
		if !ok {
			return mPruned
		}
		switch tag {
		case SearchTagSources, SearchTagComplete:
			return mNode{agg: &aggNode{kind: SearchUInt64, tag: tag, op: op, value: expr.ValueUint}}
		}
		attr, ok := manticoreNumericAttr(tag)
		if !ok {
			return mPruned
		}
		return mNode{filter: attr + " " + sqlOperators[op] + " ?", args: []any{clampInt64(expr.ValueUint)}}
	case SearchHash:
		hi, lo, ok := splitHash128([]byte(expr.ValueString))
		if !ok {
			return mContradiction
		}
		if expr.ValueUint == 0 {
			return mNode{filter: "(hash_hi = ? AND hash_lo = ?)", args: []any{hi, lo}}
		}
		return mNode{filter: "(hash_hi = ? AND hash_lo = ? AND size = ?)", args: []any{hi, lo, clampInt64(expr.ValueUint)}}
	case SearchAnd, SearchOr, SearchAndNot:
		return combineManticoreNodes(expr.Kind, manticoreNode(expr.Left, opts), manticoreNode(expr.Right, opts))
	default:
		return mPruned
	}
}

// combineManticoreNodes follows combineWhereNodes step for step on prune and
// contradiction, then joins what is left part by part.
func combineManticoreNodes(kind SearchKind, left, right mNode) mNode {
	if kind == SearchAndNot {
		if right.prune || right.contradiction {
			return left
		}
		if left.prune {
			return mPruned
		}
		if left.contradiction {
			return mContradiction
		}
		if left.unsupported || right.unsupported {
			return mUnsupported
		}
		return andNotManticoreNodes(left, right)
	}

	if left.prune {
		return right
	}
	if right.prune {
		return left
	}

	if kind == SearchOr {
		if left.contradiction {
			return right
		}
		if right.contradiction {
			return left
		}
		if left.unsupported || right.unsupported {
			return mUnsupported
		}
		return orManticoreNodes(left, right)
	}

	if left.contradiction || right.contradiction {
		return mContradiction
	}
	if left.unsupported || right.unsupported {
		return mUnsupported
	}
	return andManticoreNodes(left, right)
}

// andManticoreNodes joins each part on its own: MATCH terms side by side, WHERE
// expressions with AND, counter constraints into an AND node.
func andManticoreNodes(left, right mNode) mNode {
	return mNode{
		match:  joinParts(left.match, right.match, " "),
		filter: joinParts(left.filter, right.filter, " AND "),
		args:   append(append([]any(nil), left.args...), right.args...),
		agg:    joinAgg(SearchAnd, left.agg, right.agg),
	}
}

// orManticoreNodes joins two nodes of one kind. A keyword OR-ed with an attribute
// is the one thing Manticore cannot run: MATCH and WHERE are both conjuncts of
// the statement, never alternatives.
func orManticoreNodes(left, right mNode) mNode {
	lk, rk := left.kinds(), right.kinds()
	if lk != rk || bitsSet(lk) != 1 {
		return mUnsupported
	}
	switch lk {
	case partMatch:
		// Each side in its own brackets: in Manticore's syntax OR binds tighter
		// than the implicit AND, so `a b | c` would mean a AND (b OR c).
		return mNode{match: "((" + left.match + ") | (" + right.match + "))"}
	case partFilter:
		return mNode{
			filter: "(" + left.filter + " OR " + right.filter + ")",
			args:   append(append([]any(nil), left.args...), right.args...),
		}
	default:
		return mNode{agg: joinAgg(SearchOr, left.agg, right.agg)}
	}
}

// andNotManticoreNodes subtracts a node of one kind. A keyword can only be
// subtracted from a MATCH that has a keyword of its own: Manticore refuses a
// query that is nothing but a negation.
func andNotManticoreNodes(left, right mNode) mNode {
	switch right.kinds() {
	case partMatch:
		if left.match == "" {
			return mUnsupported
		}
		out := left
		out.match = left.match + " -(" + right.match + ")"
		return out
	case partFilter:
		out := left
		out.filter = joinParts(left.filter, "NOT ("+right.filter+")", " AND ")
		out.args = append(append([]any(nil), left.args...), right.args...)
		return out
	case partAgg:
		out := left
		base := left.agg
		if base == nil {
			// Nothing to subtract from, so "not right" on its own.
			base = aggTrue
		}
		out.agg = &aggNode{kind: SearchAndNot, left: base, right: right.agg}
		return out
	default:
		return mUnsupported
	}
}

// aggTrue is the left side of a negation that stands alone: sources >= 0, which
// every file meets.
var aggTrue = &aggNode{kind: SearchUInt64, tag: SearchTagSources, op: SearchOpGreaterEqual}

// manticoreTextLeaf renders a keyword leaf as a MATCH group limited to one field.
//
// The words are split into runs exactly as the other engines split them
// (termRuns), and each run becomes:
//
//	*run*  — a substring of a word, the memory engine's semantics, through the
//	         min_infix_len index
//	run    — a whole word, for a run shorter than min_infix_len, which a wildcard
//	         would not find at all
//	"run"  — a phrase, for a run in a script without spaces (CJK, Thai): the
//	         ngram tokenizer indexes every character on its own, so the phrase
//	         is the characters in order
//
// A run holds only letters and digits (alnumRuns), so it can carry none of the
// characters Manticore's query syntax reserves. A term with no run at all — pure
// punctuation such as the `&` of `locke & key` — is matched literally by the
// other engines, but the tokenizer indexes no punctuation, so it is dropped here:
// the rest of the leaf answers, a little wider than the database would. A leaf
// that is nothing but punctuation matches nothing, as a search too short to index.
func manticoreTextLeaf(field, text string, opts manticoreQueryOpts) mNode {
	terms := splitTerms(text)
	if len(terms) == 0 {
		return mContradiction
	}
	allowInfix := !opts.infixNameOnly || field == "name"
	var parts []string
	for _, term := range terms {
		for _, run := range alnumRuns(term) {
			parts = append(parts, manticoreRunTerms(strings.ToLower(run), opts.minInfix, allowInfix)...)
		}
	}
	if len(parts) == 0 {
		return mContradiction
	}
	for _, ph := range textPhrases(text) {
		parts = append(parts, manticorePhrase(ph, opts.minInfix, allowInfix))
	}
	return mNode{match: "(@" + field + " " + strings.Join(parts, " ") + ")"}
}

// manticorePhrase renders a quoted phrase as a Manticore phrase: `"*matrix
// reloaded*"`. The first run may start and the last may end inside a word, the
// runs between are whole words, as containsPhrase has it. Words glued together
// with no separator (TheMatrixReloaded) are one token and not found: best effort.
func manticorePhrase(runs []string, minInfix int, allowInfix bool) string {
	var segs []string
	for _, run := range runs {
		segs = append(segs, manticoreScriptSegments(run)...)
	}
	wild := func(seg string) bool {
		if !allowInfix {
			return false
		}
		r := []rune(seg)
		return len(r) >= minInfix && !isContinuousScript(r[0])
	}
	if wild(segs[0]) {
		segs[0] = "*" + segs[0]
	}
	if last := len(segs) - 1; wild(segs[last]) {
		segs[last] += "*"
	}
	return `"` + strings.Join(segs, " ") + `"`
}

// manticoreScriptSegments splits a run where it changes between a spaced and an
// unspaced script, since the tokenizer splits it there too.
func manticoreScriptSegments(run string) []string {
	var out []string
	var b strings.Builder
	cont := false
	for _, r := range run {
		if c := isContinuousScript(r); c != cont && b.Len() > 0 {
			out = append(out, b.String())
			b.Reset()
		}
		cont = isContinuousScript(r)
		b.WriteRune(r)
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}

// manticoreRunTerms renders a run as MATCH terms, one per script segment.
func manticoreRunTerms(run string, minInfix int, allowInfix bool) []string {
	var out []string
	for _, seg := range manticoreScriptSegments(run) {
		switch {
		case isContinuousScript([]rune(seg)[0]):
			out = append(out, `"`+seg+`"`)
		case !allowInfix || len([]rune(seg)) < minInfix:
			out = append(out, seg)
		default:
			out = append(out, "*"+seg+"*")
		}
	}
	return out
}

// isContinuousScript reports whether r belongs to a script written without
// spaces, the set Manticore's ngram_chars='cont' covers.
func isContinuousScript(r rune) bool {
	return unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul,
		unicode.Thai, unicode.Lao, unicode.Khmer, unicode.Myanmar, unicode.Tibetan)
}

// manticoreNumericAttr is the attribute a numeric leaf constrains. Sources and
// completed are not attributes but grouped counters, handled by the caller.
func manticoreNumericAttr(tag uint8) (string, bool) {
	switch tag {
	case SearchTagSize:
		return "size", true
	case SearchTagBitrate:
		return "bitrate", true
	case SearchTagLength:
		return "length", true
	}
	return "", false
}

// aggColumn is the select alias a counter constraint is checked against.
func aggColumn(tag uint8) string {
	if tag == SearchTagComplete {
		return "completed"
	}
	return "sources"
}

// clampInt64 keeps a client's value inside Manticore's signed bigint: a size
// above it compares as nothing at all otherwise.
func clampInt64(v uint64) uint64 {
	return min(v, math.MaxInt64)
}

// partKinds is which parts a node carries.
type partKinds uint8

const (
	partMatch partKinds = 1 << iota
	partFilter
	partAgg
)

func (n mNode) kinds() partKinds {
	var k partKinds
	if n.match != "" {
		k |= partMatch
	}
	if n.filter != "" {
		k |= partFilter
	}
	if n.agg != nil {
		k |= partAgg
	}
	return k
}

func bitsSet(k partKinds) int {
	n := 0
	for ; k != 0; k &= k - 1 {
		n++
	}
	return n
}

func joinParts(left, right, sep string) string {
	switch {
	case left == "":
		return right
	case right == "":
		return left
	case sep == " AND ":
		return "(" + left + sep + right + ")"
	}
	return left + sep + right
}

func joinAgg(kind SearchKind, left, right *aggNode) *aggNode {
	switch {
	case left == nil:
		return right
	case right == nil:
		return left
	}
	return &aggNode{kind: kind, left: left, right: right}
}
