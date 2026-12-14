package storage

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// Manticore's own character sets cannot split names the way the memory engine does:
// `cont` covers Chinese, Japanese, Korean and Thai, while Khmer, Lao, Tibetan and
// others sit in `non_cont`, which cuts their words up at every vowel sign — Hindi
// and Tamil too. A character may be in only one of the two and an alias cannot be
// subtracted from, so both are spelled out here from storage.continuousScripts.

// manticoreMaxRune is the last code point Manticore's tables take.
const manticoreMaxRune = 0x2FFFF

var (
	manticoreNonContRe    = regexp.MustCompile(`(?i)charset_table\s*=\s*(['"])\s*non_cont\s*['"]`)
	manticoreContRe       = regexp.MustCompile(`(?i)ngram_chars\s*=\s*(['"])\s*cont\s*['"]`)
	manticoreIgnoreRe     = regexp.MustCompile(`(?i)ignore_chars\s*=`)
	manticoreNgramClauses = regexp.MustCompile(`(?i)ngram_(chars|len)\s*=\s*('[^']*'|"[^"]*")`)
)

// manticoreTableOptions puts the generated sets in place of the aliases `non_cont`
// and `cont` in the CREATE TABLE options. Options that do not use both aliases are
// the operator's own and returned as they are.
func manticoreTableOptions(options string) string {
	if !manticoreNonContRe.MatchString(options) || !manticoreContRe.MatchString(options) {
		return options
	}
	spaced, continuous, ignored := manticoreCharsets(*continuousSet.Load())
	options = manticoreNonContRe.ReplaceAllLiteralString(options, "charset_table='"+spaced+"'")
	if continuous == "" {
		options = manticoreNgramClauses.ReplaceAllLiteralString(options, "")
	} else {
		options = manticoreContRe.ReplaceAllLiteralString(options, "ngram_chars='"+continuous+"'")
	}
	if !manticoreIgnoreRe.MatchString(options) {
		options += " ignore_chars='" + ignored + "'"
	}
	return options
}

// manticoreCharsets renders the charset_table (letters, digits and marks of scripts
// with spaces, each mapped to its folded form), the ngram_chars (those of continuous
// scripts, one token each) and the ignore_chars (marks of no script of their own,
// such as a combining accent or an emoji's variation selector).
func manticoreCharsets(set scriptSet) (spaced, continuous, ignored string) {
	const (
		none = iota
		plain
		folded
		ngram
		ignore
	)
	class := func(r rune) int {
		mark := unicode.IsMark(r)
		switch {
		case !mark && !unicode.IsLetter(r) && !unicode.IsDigit(r):
			return none
		case set.contains(r):
			return ngram
		case mark && unicode.Is(unicode.Inherited, r):
			return ignore
		case manticoreFold(r, set) != r:
			return folded
		}
		return plain
	}
	var lists [ignore + 1][]string
	start, current := rune(0), none
	for r := rune(1); r <= manticoreMaxRune+1; r++ {
		next := none
		if r <= manticoreMaxRune {
			next = class(r)
		}
		if next == folded {
			lists[plain] = append(lists[plain], fmt.Sprintf("U+%X->U+%X", r, manticoreFold(r, set)))
		}
		if next == current {
			continue
		}
		if current != none && current != folded {
			lists[current] = append(lists[current], manticoreRange(start, r-1))
		}
		start, current = r, next
	}
	return strings.Join(lists[plain], ", "), strings.Join(lists[ngram], ", "), strings.Join(lists[ignore], ", ")
}

func manticoreRange(lo, hi rune) string {
	if lo == hi {
		return fmt.Sprintf("U+%X", lo)
	}
	return fmt.Sprintf("U+%X..U+%X", lo, hi)
}

// manticoreFolds is the letters with no Unicode decomposition that `non_cont` folded
// as well, so that `Lodz` keeps finding `Łódź`.
var manticoreFolds = map[rune]rune{
	'ß': 's', 'æ': 'a', 'œ': 'o', 'ø': 'o', 'đ': 'd', 'ð': 'd', 'ħ': 'h', 'ı': 'i',
	'ł': 'l', 'ŧ': 't', 'ĸ': 'k', 'ŉ': 'n', 'ĳ': 'i', 'ŀ': 'l', 'ς': 'σ',
	// The one letter whose decomposition is another letter to its readers.
	'й': 'й',
}

// manticoreFold maps a character to the one it is indexed as: lower case, without
// accents, native digits as ASCII.
func manticoreFold(r rune, set scriptSet) rune {
	lower := unicode.ToLower(r)
	if unicode.IsDigit(r) {
		for _, t := range unicode.Nd.R16 {
			if rune(t.Lo) <= r && r <= rune(t.Hi) {
				return '0' + (r-rune(t.Lo))%10
			}
		}
	}
	if f, ok := manticoreFolds[lower]; ok {
		return f
	}
	decomposed := []rune(norm.NFKD.String(string(lower)))
	for _, m := range decomposed[1:] {
		if !unicode.IsMark(m) {
			return lower
		}
	}
	// The target has to be a character of the table itself.
	base := unicode.ToLower(decomposed[0])
	if set.contains(base) || !unicode.IsLetter(base) && !unicode.IsDigit(base) {
		return lower
	}
	if f, ok := manticoreFolds[base]; ok {
		return f
	}
	return base
}
