package storage

import (
	"reflect"
	"strings"
	"testing"
)

func TestNameWords(t *testing.T) {
	w := func(text string) NameWord { return NameWord{Text: text} }
	c := func(text string) NameWord { return NameWord{Text: text, Continuous: true} }
	for _, tc := range []struct {
		name string
		want []NameWord
	}{
		{"Quad.NICs_v2.pdf", []NameWord{w("quad"), w("nics"), w("v2"), w("pdf")}},
		{"café noir", []NameWord{w("café"), w("noir")}}, // a mark is part of its letter
		{"हिन्दी फ़िल्म", []NameWord{w("हिन्दी"), w("फ़िल्म")}},
		{"电影2024abc", []NameWord{c("电影"), w("2024abc")}}, // a script switch is a boundary
		{"ភាពយន្តខ្មែរ.mkv", []NameWord{c("ភាពយន្តខ្មែរ"), w("mkv")}},
		{"カード", []NameWord{c("カード")}}, // ー is Common script
		{"❤️nics", []NameWord{w("nics")}},
		{" .-_ ", nil},
	} {
		got := NameWords(strings.ToLower(tc.name))
		t.Logf("input: %q output: %v", tc.name, got)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%q: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestMatchWholeWords(t *testing.T) {
	for _, tc := range []struct {
		term, name string
		want       bool
	}{
		{"nics", "Quad.NICs.pdf", true},
		{"nics", "Popular Electronics 1993.pdf", false},
		{"nics", "Electronics for NICs", true}, // a later occurrence
		{"nics", "nics", true},
		{"spider-man", "Spider.Man.avi", true},
		{"spider-man", "Spiderman.avi", false},
		{"हिन", "हिन्दी", false}, // cut at a vowel sign is not a word
		{"हिन्दी", "हिन्दी फ़िल्म", true},
		{"ខ្មែរ", "ភាពយន្តខ្មែរថ្មី.mkv", true}, // Khmer is written without spaces
		{"ยนตร์", "ภาพยนตร์ไทย", true},
		{"ເງົາ", "ຮູບເງົາລາວ", true},
		{"影2024", "电影2024.mkv", true},
		{"影2024", "电影20245.mkv", false},
		{"影2024", "电影.xx.2024.mkv", false}, // one run stays together
		{"-", "a-b", true},                 // no word: literal
	} {
		got := MatchSearchExpr(&SearchExpr{Kind: SearchText, Text: tc.term}, File{Name: tc.name})
		t.Logf("input: %q in %q output: %v", tc.term, tc.name, got)
		if got != tc.want {
			t.Errorf("%q in %q: got %v, want %v", tc.term, tc.name, got, tc.want)
		}
	}
}

// storage.continuousScripts decides which scripts are exempt from whole words.
func TestSetContinuousScripts(t *testing.T) {
	defer func() { _ = SetContinuousScripts(nil) }()
	match := func() bool {
		return MatchSearchExpr(&SearchExpr{Kind: SearchText, Text: "영화"}, File{Name: "한국영화.mkv"})
	}
	for _, tc := range []struct {
		scripts []string
		want    bool
	}{{nil, true}, {[]string{}, false}, {[]string{"Thai"}, false}, {[]string{" hangul "}, true}, {[]string{"new tai-lue", "Hangul"}, true}} {
		if err := SetContinuousScripts(tc.scripts); err != nil {
			t.Fatal(err)
		}
		got := match()
		t.Logf("input: scripts=%q output: 영화 in 한국영화 %v", tc.scripts, got)
		if got != tc.want {
			t.Errorf("%q: got %v, want %v", tc.scripts, got, tc.want)
		}
	}
	err := CheckContinuousScripts([]string{"Klingon"})
	t.Logf("input: Klingon output: %v", err)
	if err == nil {
		t.Error("an unknown script was accepted")
	}
}

func TestManticoreTableOptions(t *testing.T) {
	got := manticoreTableOptions(DefaultManticoreTableOptions)
	t.Logf("input: %s output: %d bytes, %s", DefaultManticoreTableOptions, len(got), shortSetting(got))
	if strings.Contains(got, "cont'") || !strings.Contains(got, "ngram_len='1'") || !strings.Contains(got, "ignore_chars='U+300..") {
		t.Errorf("aliases were not replaced: %.200s", got)
	}
	for _, want := range []string{"U+D8->U+6F", "U+401->U+435", "U+660->U+30", "U+3B1..U+3C1"} { // Ø→o Ё→е ٠→0
		if !strings.Contains(got, want) {
			t.Errorf("charset lacks %s", want)
		}
	}
	for _, own := range []string{"charset_table='0..9, a..z'", "min_infix_len='2'"} {
		if out := manticoreTableOptions(own); out != own {
			t.Errorf("own options %q were changed to %.80q", own, out)
		}
	}
	for _, r := range "й" {
		if manticoreFold(r, *continuousSet.Load()) != r {
			t.Error("й was folded to и")
		}
	}
}
