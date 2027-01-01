package ed2k

import (
	"testing"

	"enode/storage"
)

// The type an offer is stored and searched under: the publisher's when it sent a valid
// one, the filename's otherwise (issue #8).
func TestOfferedFileTypeIsSearchable(t *testing.T) {
	cases := []struct{ name, offered, filter string }{
		{"sample.m2ts", "", "Video"},
		{"sample.MOBI", "", "Doc"},
		{"sample.cbz", "", "Pro"},
		{"sample.pdf", "", "Doc"},
		{"sample.djvu", "", "Doc"},
		{"sample.ogg", "", "Audio"},
		{"sample.ogg", "Video", "Video"},
		{"sample.cbz", "Arc", "Pro"},
		{"sample.emulecollection", "EmuleCollection", "EmuleCollection"},
	}
	for _, tc := range cases {
		f := storage.NormalizeFile(fileFromRecord(FileRecord{Name: tc.name, Type: tc.offered}, storage.ClientInfo{}))
		got := storage.MatchSearchExpr(&storage.SearchExpr{
			Kind:  storage.SearchAnd,
			Left:  &storage.SearchExpr{Kind: storage.SearchText, Text: "sample"},
			Right: &storage.SearchExpr{Kind: storage.SearchString, TagType: storage.SearchFileTypeTag, ValueString: tc.filter},
		}, f)
		t.Logf("input: %s offered=%q filter=%s, output: stored=%q match=%t", tc.name, tc.offered, tc.filter, f.Type, got)
		if !got {
			t.Errorf("%s offered as %q is hidden by the %s filter", tc.name, tc.offered, tc.filter)
		}
	}
}
