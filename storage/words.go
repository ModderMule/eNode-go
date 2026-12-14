package storage

import (
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
)

// Every engine, the Manticore index and the re-check of meta and peer rows
// (MatchSearchExpr) match whole words: `nics` finds `Quad.NICs.pdf`, not
// `Electronics.pdf`. A word is a run of letters and digits with the combining marks
// on them, ignoring case. A script written without spaces has no words to tell
// apart, so text in one (DefaultContinuousScripts) matches anywhere; a switch
// between such a script and any other is a word boundary: `电影2024` holds `2024`.

// DefaultContinuousScripts is storage.continuousScripts when unset: the scripts
// written without spaces between words, under their Unicode names. Hangul is listed
// although Korean has spaces: its particles are glued to the word.
var DefaultContinuousScripts = []string{
	"Han", "Hiragana", "Katakana", "Bopomofo", "Hangul", "Yi",
	"Thai", "Lao", "Khmer", "Myanmar", "Tibetan",
	"Tai_Le", "New_Tai_Lue", "Tai_Tham", "Tai_Viet",
	"Javanese", "Balinese",
}

// kanaCommon is what Unicode files under Common although it only occurs inside
// Japanese words: the closing mark, the prolonged sound marks and the half-width
// voicing marks.
var kanaCommon = []rune{0x3006, 0x30FC, 0xFF70, 0xFF9E, 0xFF9F}

type runeRange struct{ lo, hi rune }

// scriptSet is the code points of a list of scripts, as ascending ranges.
type scriptSet []runeRange

var continuousSet atomic.Pointer[scriptSet]

func init() {
	if err := SetContinuousScripts(nil); err != nil {
		panic(err)
	}
}

// SetContinuousScripts sets the scripts whose text matches anywhere in a name. nil
// is the default list, an empty list means none. Call it before an engine is made:
// the engines index names by it.
func SetContinuousScripts(names []string) error {
	set, err := newScriptSet(names)
	if err != nil {
		return err
	}
	continuousSet.Store(&set)
	return nil
}

// CheckContinuousScripts reports a name in the list that is not a Unicode script.
func CheckContinuousScripts(names []string) error {
	_, err := newScriptSet(names)
	return err
}

// NameWord is one word of a name. Continuous marks text in a script without spaces:
// not a word but a stretch of them, which a query may match any part of.
type NameWord struct {
	Text       string
	Continuous bool
}

// NameWords splits a lowercased name or query term into its words, in order. The
// words share lower's bytes.
func NameWords(lower string) []NameWord {
	var out []NameWord
	eachWord(lower, func(text string, continuous bool) {
		out = append(out, NameWord{Text: text, Continuous: continuous})
	})
	return out
}

func newScriptSet(names []string) (scriptSet, error) {
	if names == nil {
		names = DefaultContinuousScripts
	}
	var set scriptSet
	for _, name := range names {
		table, canonical := lookupScript(name)
		if table == nil {
			return nil, fmt.Errorf("unknown script %q (Unicode script names, such as Thai or New_Tai_Lue)", name)
		}
		for _, r := range table.R16 {
			set = appendRange(set, rune(r.Lo), rune(r.Hi), rune(r.Stride))
		}
		for _, r := range table.R32 {
			set = appendRange(set, rune(r.Lo), rune(r.Hi), rune(r.Stride))
		}
		if canonical == "Hiragana" || canonical == "Katakana" {
			for _, r := range kanaCommon {
				set = append(set, runeRange{r, r})
			}
		}
	}
	slices.SortFunc(set, func(a, b runeRange) int { return int(a.lo - b.lo) })
	merged := set[:0]
	for _, r := range set {
		if n := len(merged); n > 0 && r.lo <= merged[n-1].hi+1 {
			merged[n-1].hi = max(merged[n-1].hi, r.hi)
			continue
		}
		merged = append(merged, r)
	}
	return merged, nil
}

// lookupScript finds a script by its Unicode name, ignoring case and taking a space
// or a dash for the underscore.
func lookupScript(name string) (*unicode.RangeTable, string) {
	want := strings.NewReplacer(" ", "_", "-", "_").Replace(strings.TrimSpace(name))
	for script, table := range unicode.Scripts {
		if strings.EqualFold(script, want) {
			return table, script
		}
	}
	return nil, ""
}

func appendRange(set scriptSet, lo, hi, stride rune) scriptSet {
	if stride == 1 {
		return append(set, runeRange{lo, hi})
	}
	for r := lo; r <= hi; r += stride {
		set = append(set, runeRange{r, r})
	}
	return set
}

func (s scriptSet) contains(r rune) bool {
	if len(s) == 0 || r < s[0].lo {
		return false
	}
	_, found := slices.BinarySearchFunc(s, r, func(rg runeRange, r rune) int {
		switch {
		case rg.hi < r:
			return -1
		case rg.lo > r:
			return 1
		}
		return 0
	})
	return found
}

// isContinuousScript reports whether r belongs to a script written without spaces.
func isContinuousScript(r rune) bool {
	return continuousSet.Load().contains(r)
}

// runeClass says what a rune is to the word splitter.
type runeClass uint8

const (
	classGap        runeClass = iota // between words
	classWord                        // letter or digit of a script with spaces
	classContinuous                  // letter or digit of a script without
	classMark                        // combining mark: belongs to the rune before it
)

func classOf(r rune, continuous scriptSet) runeClass {
	if r < utf8.RuneSelf {
		if 'a' <= r && r <= 'z' || '0' <= r && r <= '9' || 'A' <= r && r <= 'Z' {
			return classWord
		}
		return classGap
	}
	switch {
	case unicode.IsLetter(r) || unicode.IsDigit(r):
		if continuous.contains(r) {
			return classContinuous
		}
		return classWord
	case unicode.IsMark(r):
		return classMark
	}
	return classGap
}

// eachWord calls fn with every word of s in order. A mark with no letter before it
// is a gap.
func eachWord(s string, fn func(text string, continuous bool)) {
	set := *continuousSet.Load()
	start, current := -1, classGap
	for i, r := range s {
		class := classOf(r, set)
		if class == classMark {
			if start >= 0 {
				continue
			}
			class = classGap
		}
		if class == current {
			continue
		}
		if start >= 0 {
			fn(s[start:i], current == classContinuous)
		}
		start, current = i, class
		if class == classGap {
			start = -1
		}
	}
	if start >= 0 {
		fn(s[start:], current == classContinuous)
	}
}

// containsWords reports whether the words follow each other in lowerName with
// nothing but gaps between them. A word of a script with spaces has to be a whole
// word there; a continuous one may start and end anywhere.
func containsWords(lowerName string, words []NameWord) bool {
	if len(words) == 1 && words[0].Continuous {
		return strings.Contains(lowerName, words[0].Text)
	}
	set := *continuousSet.Load()
	first := words[0].Text
	for start := 0; start < len(lowerName); {
		i := strings.Index(lowerName[start:], first)
		if i < 0 {
			return false
		}
		i += start
		if (words[0].Continuous || startsWord(lowerName, i, set)) && wordsAt(lowerName, i, words, set) {
			return true
		}
		_, size := utf8.DecodeRuneInString(lowerName[i:])
		start = i + size
	}
	return false
}

// wordsAt reports whether words stand at pos one after the other. The start of the
// first is the caller's to check; the end of each makes the start of the next.
func wordsAt(s string, pos int, words []NameWord, set scriptSet) bool {
	for i, w := range words {
		if i > 0 {
			pos = skipGaps(s, pos, set)
		}
		if !strings.HasPrefix(s[pos:], w.Text) {
			return false
		}
		pos += len(w.Text)
		if !w.Continuous && !endsWord(s, pos, set) {
			return false
		}
	}
	return true
}

// startsWord reports whether no word of a script with spaces runs into s[pos:].
func startsWord(s string, pos int, set scriptSet) bool {
	for pos > 0 {
		r, size := utf8.DecodeLastRuneInString(s[:pos])
		switch classOf(r, set) {
		case classWord:
			return false
		case classMark:
			pos -= size
		default:
			return true
		}
	}
	return true
}

// endsWord reports whether a word of a script with spaces that ends at pos does not
// go on there.
func endsWord(s string, pos int, set scriptSet) bool {
	if pos >= len(s) {
		return true
	}
	r, _ := utf8.DecodeRuneInString(s[pos:])
	class := classOf(r, set)
	return class == classGap || class == classContinuous
}

func skipGaps(s string, pos int, set scriptSet) int {
	for pos < len(s) {
		r, size := utf8.DecodeRuneInString(s[pos:])
		if class := classOf(r, set); class != classGap && class != classMark {
			break
		}
		pos += size
	}
	return pos
}

// textNeedle is a keyword leaf prepared for matching: what a name must hold.
type textNeedle struct {
	// words holds the words of each alphanumeric run of each term: one, or several
	// where the script changes inside the run.
	words [][]NameWord
	// phrases holds the words of each quoted phrase of more than one. Each of them is
	// in words too.
	phrases [][]NameWord
	// literals are the terms with no word in them (the `&` of `locke & key`).
	literals []string
}

// newTextNeedle splits a keyword leaf. nil is a leaf with no term in it, which
// matches nothing. Separators inside a term (`spider-man`, `ac/dc`, `o'brien`)
// match any separator, so its words are asked for one by one; only a run that
// changes script (`电影2024`) stays together.
func newTextNeedle(text string) *textNeedle {
	terms := splitTerms(strings.ToLower(text))
	if len(terms) == 0 {
		return nil
	}
	n := &textNeedle{}
	for _, term := range terms {
		runs := wordRuns(term)
		if len(runs) == 0 {
			n.literals = append(n.literals, term)
			continue
		}
		n.words = append(n.words, runs...)
	}
	for _, phrase := range quotedTexts(text) {
		if words := NameWords(strings.ToLower(phrase)); len(words) > 1 {
			n.phrases = append(n.phrases, words)
		}
	}
	return n
}

// match reports whether a lowercased name holds everything the leaf asks for.
func (n *textNeedle) match(lowerName string) bool {
	if n == nil {
		return false
	}
	for _, words := range n.words {
		if !containsWords(lowerName, words) {
			return false
		}
	}
	for _, words := range n.phrases {
		if !containsWords(lowerName, words) {
			return false
		}
	}
	for _, literal := range n.literals {
		if !strings.Contains(lowerName, literal) {
			return false
		}
	}
	return true
}

// wordRuns splits a lowercased term into its runs, each as its words: one, or
// several where the script changes inside the run.
func wordRuns(term string) [][]NameWord {
	var runs [][]NameWord
	end := -1
	for _, w := range NameWords(term) {
		// NameWords returns slices of term, so a word that starts where the last one
		// ended touches it.
		start := strings.Index(term[max(end, 0):], w.Text) + max(end, 0)
		if start == end {
			runs[len(runs)-1] = append(runs[len(runs)-1], w)
		} else {
			runs = append(runs, []NameWord{w})
		}
		end = start + len(w.Text)
	}
	return runs
}

func hasContinuous(words []NameWord) bool {
	return slices.ContainsFunc(words, func(w NameWord) bool { return w.Continuous })
}
