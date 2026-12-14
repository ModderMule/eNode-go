package storage

import (
	"reflect"
	"testing"
)

// nameRe is the check a name has to pass for words.
func nameRe(words string) string { return wordsRegexp(NameWords(words)) }

const (
	sqlMatch = "MATCH(s.name) AGAINST (? IN BOOLEAN MODE)"
	sqlLike  = " AND s.name LIKE ?"
	sqlRe    = " AND s.name REGEXP ?"
)

// TestNameLeafDialects pins the SQL each dialect emits for name search: a MATCH that
// narrows the rows through the index, then a whole-word REGEXP per word, or a LIKE
// for text in a script without spaces. A word below the dialect's token size
// (mariadb 3, mysql 2) has only its check, behind a LIKE.
func TestNameLeafDialects(t *testing.T) {
	cases := []struct {
		name     string
		dialect  string
		text     string
		wantSQL  string
		wantArgs []any
	}{
		{"mariadb word", DialectMariaDB, "star", "(" + sqlMatch + sqlRe + ")", []any{"+star*", nameRe("star")}},
		{"mariadb splits punctuation", DialectMariaDB, "star-wars", "(" + sqlMatch + sqlRe + sqlRe + ")",
			[]any{"+star* +wars*", nameRe("star"), nameRe("wars")}},
		{"mariadb short word", DialectMariaDB, "hi", "(s.name LIKE ?" + sqlRe + ")", []any{"%hi%", nameRe("hi")}},
		{"mariadb short word beside an indexed one", DialectMariaDB, "x-men", "(" + sqlMatch + sqlLike + sqlRe + sqlRe + ")",
			[]any{"+men*", "%x%", nameRe("x"), nameRe("men")}},
		{"mariadb punctuation only", DialectMariaDB, "%%%", "(s.name LIKE ?)", []any{`%\%\%\%%`}},
		{"mariadb continuous text alone is looked up", DialectMariaDB, "電影天堂", "(" + sqlMatch + sqlLike + ")",
			[]any{"+電影天堂*", "%電影天堂%"}},
		{"mariadb continuous text beside a word is only checked", DialectMariaDB, "電影天堂 star",
			"(" + sqlMatch + sqlLike + sqlRe + ")", []any{"+star*", "%電影天堂%", nameRe("star")}},
		{"mysql word", DialectMySQL, "star", "(" + sqlMatch + sqlRe + ")", []any{`+"star"`, nameRe("star")}},
		{"mysql short word beside an indexed one", DialectMySQL, "x-men", "(" + sqlMatch + sqlLike + sqlRe + sqlRe + ")",
			[]any{`+"men"`, "%x%", nameRe("x"), nameRe("men")}},
		{"mysql continuous text", DialectMySQL, "電影 star", "(" + sqlMatch + sqlLike + sqlRe + ")",
			[]any{`+"電影" +"star"`, "%電影%", nameRe("star")}},
		{"mysql script change inside a term", DialectMySQL, "電影2024", "(" + sqlMatch + sqlRe + ")",
			[]any{`+"電影" +"2024"`, nameRe("電影2024")}},
		{"mysql single char", DialectMySQL, "a", "(s.name LIKE ?" + sqlRe + ")", []any{"%a%", nameRe("a")}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			expr := &SearchExpr{Kind: SearchText, Text: tc.text}
			sql, args := BuildSearchWhere(expr, tc.dialect)
			t.Logf("input: dialect=%s text=%q", tc.dialect, tc.text)
			t.Logf("output: sql=%q args=%v", sql, args)

			if sql != tc.wantSQL {
				t.Fatalf("sql = %q, want %q", sql, tc.wantSQL)
			}
			if !reflect.DeepEqual(args, tc.wantArgs) {
				t.Fatalf("args = %v, want %v", args, tc.wantArgs)
			}
			// Placeholders and args must stay in step.
			placeholders := 0
			for _, c := range sql {
				if c == '?' {
					placeholders++
				}
			}
			if placeholders != len(args) {
				t.Fatalf("%d placeholders but %d args", placeholders, len(args))
			}
		})
	}
}

// TestNameLeafEmptyDialectIsMariaDB confirms the zero value routes to the portable
// word-based path rather than emitting no MATCH at all.
func TestNameLeafEmptyDialectIsMariaDB(t *testing.T) {
	expr := &SearchExpr{Kind: SearchText, Text: "star"}
	sql, args := BuildSearchWhere(expr, "")
	want, wantArgs := BuildSearchWhere(expr, DialectMariaDB)
	t.Logf("input: dialect=\"\" text=%q", "star")
	t.Logf("output: sql=%q args=%v", sql, args)
	if sql != want || !reflect.DeepEqual(args, wantArgs) {
		t.Fatalf("empty dialect did not behave as mariadb: sql=%q args=%v", sql, args)
	}
}

// TestContinuousLookupOnlyAsLastResort: the mariadb word index finds continuous text
// only where a stretch of it starts, so it is asked only when no word in the tree
// narrows the rows, and never below a NOT.
func TestContinuousLookupOnlyAsLastResort(t *testing.T) {
	han, word := textExpr("電影天堂"), textExpr("star")
	for _, tc := range []struct {
		kind        SearchKind
		left, right *SearchExpr
		want        []any
	}{
		{SearchAnd, han, word, []any{"%電影天堂%", "+star*", nameRe("star")}},
		{SearchAnd, typeExpr("Video"), han, []any{"Video", "+電影天堂*", "%電影天堂%"}},
		{SearchOr, han, word, []any{"+電影天堂*", "%電影天堂%", "+star*", nameRe("star")}},
		{SearchAndNot, textExpr("天堂電影"), han, []any{"+天堂電影*", "%天堂電影%", "%電影天堂%"}},
	} {
		expr := &SearchExpr{Kind: tc.kind, Left: tc.left, Right: tc.right}
		sql, args := BuildSearchWhere(expr, DialectMariaDB)
		t.Logf("input: %s output: sql=%q args=%v", describeExpr(expr), sql, args)
		if !reflect.DeepEqual(args, tc.want) {
			t.Fatalf("args = %v, want %v", args, tc.want)
		}
	}
}

// TestShortRunNotDropped pins that the `x` of `x-men` still constrains the match
// instead of being dropped for being too short to index. Dropping it used to
// widen `x-men` to any name containing `men`.
func TestShortRunNotDropped(t *testing.T) {
	expr := &SearchExpr{Kind: SearchText, Text: "x-men"}
	cases := []struct {
		name string
		want bool
	}{
		{"X-Men.avi", true},
		{"x.men.2000.mkv", true},
		{"Men.in.Black.avi", false},
	}
	for _, tc := range cases {
		got := MatchSearchExpr(expr, File{Name: tc.name})
		t.Logf("input: search=%q name=%q output: match=%v", "x-men", tc.name, got)
		if got != tc.want {
			t.Fatalf("match(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}
