package storage

import (
	"slices"
	"strings"
	"testing"
)

// A publisher that sends no type must be found by the type filter its clients would
// send (issue #8). The first rows are the issue's own.
func TestGetFileTypeFollowsClientTables(t *testing.T) {
	cases := map[string]string{
		"m2ts": "Video", "mobi": "Doc", "cbz": "Pro", "pdf": "Doc", "djvu": "Doc", "ogg": "Audio", "mp3": "Audio",
		"wmv": "Video", "webm": "Video", "ts": "Video", "dvr-ms": "Video", "ogm": "Video",
		"opus": "Audio", "m4b": "Audio", "webp": "Image", "epub": "Doc", "txt": "Doc", "nfo": "Doc",
		"exe": "Pro", "msi": "Pro", "gz": "Pro", "par2": "Pro", "cbr": "Pro", "mdf": "Pro", "iso": "Pro",
		"emulecollection": "", "unknownext": "",
	}
	for ext, want := range cases {
		for _, name := range []string{"sample." + ext, "sample." + strings.ToUpper(ext)} {
			got := GetFileType(name)
			t.Logf("input: %q, output: %q", name, got)
			if got != want {
				t.Errorf("GetFileType(%q) = %q, want %q", name, got, want)
			}
		}
	}
}

// collectionSearchFiles are offers as clients send them; "sample" is in every name.
var collectionSearchFiles = []File{
	{Name: "sample.emulecollection", Type: "EmuleCollection"},
	{Name: "sample.EMULECOLLECTION", Type: "EmuleCollection"},
	{Name: "sample.untyped.emulecollection"},
	{Name: "sample.emulecollection.txt", Type: "Doc"},
	{Name: "sample emulecollection"},
	{Name: "sample.xemulecollection"},
	{Name: "sample.mp3", Type: "Audio"},
}

var collectionNames = []string{"sample.EMULECOLLECTION", "sample.emulecollection", "sample.untyped.emulecollection"}

// collectionSearchCases are searches for collections alone and inside boolean trees.
func collectionSearchCases() []struct {
	name string
	expr *SearchExpr
	want []string
} {
	and := func(kind SearchKind, filter *SearchExpr) *SearchExpr {
		return &SearchExpr{Kind: kind, Left: textLeaf("sample"), Right: filter}
	}
	either := &SearchExpr{Kind: SearchOr, Left: typeExpr("EmuleCollection"), Right: typeExpr("Audio")}
	return []struct {
		name string
		expr *SearchExpr
		want []string
	}{
		{"type", and(SearchAnd, typeExpr("EmuleCollection")), collectionNames},
		{"type in another case", and(SearchAnd, typeExpr("emulecollection")), collectionNames},
		{"extension", and(SearchAnd, extLeaf("emulecollection")), collectionNames},
		{"collection or audio", and(SearchAnd, either), append(slices.Clone(collectionNames), "sample.mp3")},
		{"not a collection", and(SearchAndNot, typeExpr("EmuleCollection")),
			[]string{"sample emulecollection", "sample.emulecollection.txt", "sample.mp3", "sample.xemulecollection"}},
		{"audio only", and(SearchAnd, typeExpr("Audio")), []string{"sample.mp3"}},
	}
}

// checkCollectionSearches offers collectionSearchFiles to e and runs every case on it.
// settled waits for an engine that indexes later; nil when offers show at once.
func checkCollectionSearches(t *testing.T, e Engine, settled func()) {
	t.Helper()
	client := ClientInfo{ID: 730, IPv4: 0x0100007f, Port: 4662, Hash: []byte("0123456789abcdef")}
	client.StoreID, _ = e.Connect(client)
	for i, f := range collectionSearchFiles {
		f.Hash, f.Size, f.Completed = fileHash(i), uint64(5000+i), 1
		e.AddFile(f, client)
	}
	if settled != nil {
		settled()
	}
	for _, tc := range collectionSearchCases() {
		var got []string
		for _, f := range e.FindBySearch(tc.expr) {
			got = append(got, f.Name)
		}
		slices.Sort(got)
		slices.Sort(tc.want)
		t.Logf("input: %s, output: %q", tc.name, got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Filtering by EmuleCollection found nothing: neither sources.type nor sources.ext can
// hold what was compared (issue #6).
func TestCollectionSearchMemory(t *testing.T) {
	checkCollectionSearches(t, NewMemoryEngine(), nil)
}

// A meta result for a whole release has no extension, only the daemon's type.
func TestCollectionSearchMatchesDaemonType(t *testing.T) {
	f := File{Name: "sample release", Type: "Emulecollection"}
	got := MatchSearchExpr(typeExpr("EmuleCollection"), f)
	t.Logf("input: %+v, output: %t", f, got)
	if !got {
		t.Fatal("a release typed as a collection was dropped")
	}
}

func TestCollectionLeafPerBackend(t *testing.T) {
	for _, leaf := range []*SearchExpr{typeExpr("EmuleCollection"), extLeaf("EMULECOLLECTION")} {
		sql, args := BuildSearchWhere(leaf, DialectMariaDB)
		mongo, needsFile, prune := mongoFilterNode(leaf)
		q, outcome := buildManticoreQuery(leaf)
		t.Logf("input: %s, output: sql=%s %v mongo=%v manticore=%s %v", leaf.ValueString, sql, args, mongo, q.filter, q.args)
		if sql != "(s.name LIKE ?)" || len(args) != 1 || args[0] != "%.emulecollection" {
			t.Errorf("sql = %s %v", sql, args)
		}
		if mongo["name"] == nil || needsFile || prune {
			t.Errorf("mongo = %v", mongo)
		}
		if outcome != manticoreRun || q.filter != "ext = ?" || q.args[0] != manticoreExt("x.EmuleCollection") {
			t.Errorf("manticore = %s %v outcome %v", q.filter, q.args, outcome)
		}
	}
	if got := NormalizeExt("x.emulecollection"); got != "" {
		t.Errorf("NormalizeExt = %q, which does not fit sources.ext", got)
	}
}

// A collection filter is a leading-wildcard LIKE, so without a keyword to narrow it the
// databases must drop it instead of reading every source. Manticore filters an attribute.
func TestCollectionSearchAloneIsAScan(t *testing.T) {
	leaf, other := typeExpr("EmuleCollection"), typeExpr("Audio")
	cases := []struct {
		name string
		expr *SearchExpr
		want bool
	}{
		{"alone", leaf, true},
		{"with a size", &SearchExpr{Kind: SearchAnd, Left: leaf, Right: numericLeaf(SearchTagSize, SearchOpGreater, 1)}, true},
		{"or another type", &SearchExpr{Kind: SearchOr, Left: leaf, Right: other}, true},
		{"with a keyword", &SearchExpr{Kind: SearchAnd, Left: textLeaf("sample"), Right: leaf}, false},
		{"keyword without collections", &SearchExpr{Kind: SearchAndNot, Left: textLeaf("sample"), Right: leaf}, false},
		{"an ordinary type alone", other, false},
	}
	for _, tc := range cases {
		maria, mysql := SearchNeedsScan(tc.expr, DialectMariaDB), SearchNeedsScan(tc.expr, DialectMySQL)
		full := SearchNeedsScanFullText(tc.expr, manticoreMinWord)
		t.Logf("input: %s, output: mariadb=%t mysql=%t manticore=%t", tc.name, maria, mysql, full)
		if maria != tc.want || mysql != tc.want || full {
			t.Errorf("%s: scan mariadb=%t mysql=%t manticore=%t, want %t %t false", tc.name, maria, mysql, full, tc.want, tc.want)
		}
	}
}

func TestCollectionSearchDatabases(t *testing.T) {
	requireIntegration(t)
	t.Run("mariadb", func(t *testing.T) {
		e, _ := startFTEngine(t, ftMariaDB)
		checkCollectionSearches(t, e, nil)
	})
	t.Run("mysql", func(t *testing.T) {
		e, _ := startFTEngine(t, ftMySQL)
		checkCollectionSearches(t, e, nil)
	})
	t.Run("mongodb", func(t *testing.T) {
		checkCollectionSearches(t, startMongoEngine(t, "enode_collection_test"), nil)
	})
	t.Run("manticore", func(t *testing.T) {
		dsn := startManticore(t)
		db, _ := startMySQL(t, "enode")
		inner, err := NewMySQLEngine(db.cfg)
		if err != nil {
			t.Fatal(err)
		}
		m := wrapManticore(t, inner, dsn)
		waitFor(t, "the startup pass", m.ready.Load)
		checkCollectionSearches(t, m, func() {
			waitFor(t, "the offers to reach the index", func() bool { return countDocs(t, m) == len(collectionSearchFiles) })
		})
	})
}
