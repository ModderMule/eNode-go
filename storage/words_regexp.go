package storage

import (
	"regexp"
	"strings"
	"sync/atomic"
	"unicode"
)

// The database engines narrow a search down with their own full-text index and then
// check each name with the regular expression built here, which MySQL 8 (ICU),
// MariaDB and MongoDB (PCRE) read alike. It gives the memory engine's answer
// (containsWords), except that accents are ignored, as the collations and Manticore do.

// wordRegexpParts are the pieces that depend on the script list, built on first use.
type wordRegexpParts struct {
	set         *scriptSet
	left, right string          // boundaries of a word in a script with spaces
	folds       map[rune]string // letter without accents -> its accented forms
}

var wordRegexps atomic.Pointer[wordRegexpParts]

// wordsRegexp matches the names containsWords accepts for words: one after the other
// with nothing but gaps between them, each a whole word unless its script has no
// spaces.
func wordsRegexp(words []NameWord) string {
	p := loadWordRegexpParts()
	var b strings.Builder
	b.WriteString(`(?i)`)
	for i, w := range words {
		if i > 0 {
			b.WriteString(`[^\p{L}\p{Nd}]*`)
		}
		if w.Continuous {
			b.WriteString(regexp.QuoteMeta(w.Text))
			continue
		}
		b.WriteString(p.left)
		for _, r := range w.Text {
			p.writeLetter(&b, r)
		}
		b.WriteString(p.right)
	}
	return b.String()
}

func loadWordRegexpParts() *wordRegexpParts {
	set := continuousSet.Load()
	if p := wordRegexps.Load(); p != nil && p.set == set {
		return p
	}
	p := &wordRegexpParts{set: set, folds: map[rune]string{}}
	const wordChar = `[\p{L}\p{Nd}\p{M}]`
	p.left, p.right = `(?<!`+wordChar+`)`, `(?!`+wordChar+`)`
	if class := set.regexpClass(); class != "" {
		p.left = `(?:` + p.left + `|(?<=` + class + `))`
		p.right = `(?:` + p.right + `|(?=` + class + `))`
	}
	// Latin, Greek and Cyrillic, and their extensions up to U+1FFF.
	for r := rune(0x80); r < 0x2000; r++ {
		if !unicode.IsLetter(r) || unicode.ToLower(r) != r || set.contains(r) {
			continue
		}
		if base := manticoreFold(r, *set); base != r {
			p.folds[base] += string(r)
		}
	}
	wordRegexps.Store(p)
	return p
}

// writeLetter writes a lowercased letter as the class of all its accented forms.
func (p *wordRegexpParts) writeLetter(b *strings.Builder, r rune) {
	base := r
	if r >= 0x80 && unicode.IsLetter(r) {
		base = manticoreFold(r, *p.set)
	}
	if forms := p.folds[base]; forms != "" {
		b.WriteString("[" + string(base) + forms + "]")
		return
	}
	b.WriteString(regexp.QuoteMeta(string(r)))
}

// regexpClass renders the set as a character class, literally: the servers' own
// script tables may be older than Go's and refuse a name they do not know. Ranges
// with no letter, digit or mark between them are joined, which keeps it short; what
// that adds is a word boundary anyway.
func (s scriptSet) regexpClass() string {
	if len(s) == 0 {
		return ""
	}
	joined := scriptSet{s[0]}
	for _, r := range s[1:] {
		last := &joined[len(joined)-1]
		if r.lo-last.hi < 0x400 && onlyGaps(last.hi+1, r.lo) {
			last.hi = r.hi
			continue
		}
		joined = append(joined, r)
	}
	var b strings.Builder
	b.WriteByte('[')
	for _, r := range joined {
		b.WriteRune(r.lo)
		if r.hi > r.lo {
			b.WriteByte('-')
			b.WriteRune(r.hi)
		}
	}
	b.WriteByte(']')
	return b.String()
}

// onlyGaps reports whether no code point of [lo, hi) belongs to a word.
func onlyGaps(lo, hi rune) bool {
	for r := lo; r < hi; r++ {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) {
			return false
		}
	}
	return true
}
