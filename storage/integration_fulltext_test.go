package storage

import (
	"database/sql"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"enode/tests"

	"github.com/ory/dockertest/v3"
	"github.com/ory/dockertest/v3/docker"
)

// ftSeedNames holds one name with the word `star`; the rest only have it as a part of
// a word.
var ftSeedNames = []string{
	"star.mkv", "stars.txt", "starcraft.iso", "stardust.flac",
	"superstar.mp3", "rockstar.avi",
}

// ftShortRunNames separate a short-run search from its indexable part: `x-men`
// must find X-Men but not Men.in.Black, which only contains the `men` run.
var ftShortRunNames = []string{"X-Men.avi", "Men.in.Black.avi"}

type ftDialectParams struct {
	repo, tag, dialect string
	env                []string
}

// TestSQLFullTextSearchDialects proves both dialects on real servers: whole words,
// found through the full-text index rather than a leading-`%` scan.
func TestSQLFullTextSearchDialects(t *testing.T) {
	requireIntegration(t)
	t.Run("mariadb word index", func(t *testing.T) { runFTDialectTest(t, ftMariaDB) })
	t.Run("mysql ngram index", func(t *testing.T) { runFTDialectTest(t, ftMySQL) })
}

var (
	ftMariaDB = ftDialectParams{repo: "mariadb", tag: "10.11", dialect: DialectMariaDB,
		env: []string{"MARIADB_ROOT_PASSWORD=root", "MARIADB_DATABASE=enode"}}
	ftMySQL = ftDialectParams{repo: "mysql", tag: "8.0", dialect: DialectMySQL,
		env: []string{"MYSQL_ROOT_PASSWORD=root", "MYSQL_DATABASE=enode"}}
)

// ftWordNames and ftWordQueries hold the database engines to the memory engine's
// matching: whole words, but any part of text in a script without spaces.
var ftWordNames = []string{
	"Quad.NICs.pdf", "Electronics.pdf", "Quad_NICs_2024.pdf", "nics電影.avi", "X-Men.2000.avi", "Max.Men.avi",
	"最新電影天堂2024.mkv", "電影天堂.mkv", "電影 天堂 star.mkv", "電影院 stars.mkv",
	"ดูหนังออนไลน์ star.mkv", "หนัง.mkv", "ភាពយន្តខ្មែរ star.avi", "ភាពយន្ត.avi",
	"ໜັງລາວ star.avi", "бука азбука.txt", "азбука.txt", "The Dark Knight.avi", "Dark.the.Knight.avi",
	"हिन्दी star.mkv", "हिन्द star.mkv", "Straße 1½ star.txt", "カラーテレビ star.avi", "한국영화를 star.avi",
}

var ftWordQueries = []string{
	"nics", "NICs 2024", "quad", "men", "x-men", "2000", "star", "stars",
	"電影天堂", "天堂 star", "電影 star", "電影天堂2024", "หนัง star", "ខ្មែរ star", "ភាពយន្ត", "ລາວ star",
	"бука", "азбука", `"dark knight"`, `"knight dark"`, "हिन्दी star", "हिन्द star", "हिन्दी", "straße star", "ラー star", "영화 star",
}

// TestDatabaseEnginesMatchWholeWords runs ftWordQueries on each database. No engine may
// find a name the memory engine does not. What the index of one cannot find is listed
// in misses, so that a change there shows up.
func TestDatabaseEnginesMatchWholeWords(t *testing.T) {
	requireIntegration(t)
	for _, tc := range []struct {
		name   string
		start  func(t *testing.T) Engine
		misses map[string][]string
	}{
		{"mariadb", func(t *testing.T) Engine { e, _ := startFTEngine(t, ftMariaDB); return e }, map[string][]string{
			// The word index keeps `_` inside a word and finds text in a continuous
			// script only at the start of a stretch.
			"nics": {"Quad_NICs_2024.pdf"}, "NICs 2024": {"Quad_NICs_2024.pdf"},
			"電影天堂": {"最新電影天堂2024.mkv"}, "電影天堂2024": {"最新電影天堂2024.mkv"},
		}},
		{"mysql", func(t *testing.T) Engine { e, _ := startFTEngine(t, ftMySQL); return e }, map[string][]string{}},
		{"mongodb", func(t *testing.T) Engine { return startMongoEngine(t, "enode_words_test") }, map[string][]string{
			// The text index keeps `_` and a following continuous script inside a word.
			"nics": {"Quad_NICs_2024.pdf", "nics電影.avi"}, "NICs 2024": {"Quad_NICs_2024.pdf"},
			"quad": {"Quad_NICs_2024.pdf"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			engine, mem := tc.start(t), Engine(NewMemoryEngine())
			for _, e := range []Engine{engine, mem} {
				client := ClientInfo{ID: 720, IPv4: 0x0100007f, Port: 4662, Hash: []byte("0123456789abcdef")}
				client.StoreID, _ = e.Connect(client)
				// Accents are ignored by the databases only.
				for i, name := range append(slices.Clone(ftWordNames), "Café.Olé.txt", "Cafeteria.txt") {
					e.AddFile(File{Hash: ftSeedHash(300 + i), Name: name, Size: uint64(4000 + i), Completed: 1,
						SourceID: client.ID, SourcePort: client.Port, Artist: name}, client)
				}
			}
			check := func(label string, expr *SearchExpr, misses []string) {
				got, want := fileNames(engine.FindBySearch(expr)), fileNames(mem.FindBySearch(expr))
				t.Logf("input: %s output: %q", label, got)
				want = slices.DeleteFunc(want, func(n string) bool { return slices.Contains(misses, n) })
				if !slices.Equal(got, want) {
					t.Errorf("%s: got %q, want %q", label, got, want)
				}
			}
			for _, q := range ftWordQueries {
				check(q, textExpr(q), tc.misses[q])
			}
			star := textExpr("star")
			check("star NOT 電影", &SearchExpr{Kind: SearchAndNot, Left: star, Right: textExpr("電影")}, nil)
			check("star NOT stars", &SearchExpr{Kind: SearchAndNot, Left: star, Right: textExpr("stars")}, nil)
			for _, artist := range []string{"天堂", "ska", "dark"} {
				check("star/dark artist "+artist, &SearchExpr{Kind: SearchAnd,
					Left:  &SearchExpr{Kind: SearchOr, Left: star, Right: textExpr("dark")},
					Right: &SearchExpr{Kind: SearchString, TagType: searchTypeArtist, ValueString: artist}}, nil)
			}
			for _, q := range []string{"cafe", "café"} {
				got := fileNames(engine.FindBySearch(textExpr(q)))
				t.Logf("input: %s output: %q", q, got)
				if !slices.Equal(got, []string{"Café.Olé.txt"}) {
					t.Errorf("%s: got %q", q, got)
				}
			}
		})
	}
}

// ftStopwordNames are file names built around words on InnoDB's default stopword
// list that carry meaning in a title. No name contains another query word as an
// infix, so substring matching (memory) and word-prefix matching (mariadb) must
// give the same answer for every query in ftStopwordQueries.
var ftStopwordNames = []string{
	"Doctor.Who.S01E01.avi",
	"The.Who.Live.at.Leeds.mp3",
	"Will.and.Grace.S02E03.avi",
	"About.Time.2013.mkv",
	"From.Dusk.Till.Dawn.1996.avi",
	"What.Women.Want.2000.avi",
	"Where.Eagles.Dare.1968.mkv",
	"When.Harry.Met.Sally.1989.avi",
	"This.Is.Spinal.Tap.1984.avi",
	"www.example.com.release.zip",
	"Gone.With.The.Wind.1939.mkv",
}

// ftStopwordQueries are searches a user would type for those names. Each holds a
// default stopword of at least three letters (shorter ones are below the index's
// token size anyway), alone and beside an ordinary word.
var ftStopwordQueries = []string{
	"who", "doctor who", "the who",
	"will", "will grace",
	"about", "about time",
	"from", "from dusk",
	"what", "what women",
	"where", "where eagles",
	"when", "when harry",
	"this", "this spinal",
	"with", "gone with wind",
	"www", "com", "example com",
}

// TestMariaDBFullTextStopwords records a known limit of the mariadb dialect: the
// word index built from misc/enode.sql keeps InnoDB's default stopword list, so a
// search holding a listed word returns nothing, while the memory engine finds the
// file. It pins that behaviour rather than the wanted one (see
// specializeFulltextIndex); if the index is ever built without stopwords this
// test fails and the expectation has to be turned around.
func TestMariaDBFullTextStopwords(t *testing.T) {
	requireIntegration(t)
	engine, port := startFTEngine(t, ftDialectParams{
		repo: "mariadb", tag: "10.11", dialect: DialectMariaDB,
		env: []string{"MARIADB_ROOT_PASSWORD=root", "MARIADB_DATABASE=enode"},
	})

	db, err := sql.Open("mysql", fmt.Sprintf("root:root@tcp(localhost:%d)/enode", port))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var enabled string
	if err := db.QueryRow(`SELECT @@GLOBAL.innodb_ft_enable_stopword`).Scan(&enabled); err != nil {
		t.Fatalf("read innodb_ft_enable_stopword: %v", err)
	}
	var stopwords []string
	rows, err := db.Query(`SELECT value FROM information_schema.INNODB_FT_DEFAULT_STOPWORD`)
	if err != nil {
		t.Fatalf("read default stopword list: %v", err)
	}
	for rows.Next() {
		var w string
		if err := rows.Scan(&w); err == nil {
			stopwords = append(stopwords, w)
		}
	}
	rows.Close()
	t.Logf("input: server innodb_ft_enable_stopword=%s, %d default stopwords %v", enabled, len(stopwords), stopwords)

	mem := NewMemoryEngine()
	client := ClientInfo{ID: 710, IPv4: 0x0100007f, Port: 4662, Hash: []byte("0123456789abcdef")}
	storeID, err := engine.Connect(client)
	if err != nil {
		t.Fatal(err)
	}
	client.StoreID = storeID
	memClient := client
	memClient.StoreID, _ = mem.Connect(memClient)
	for i, name := range ftStopwordNames {
		f := File{
			Hash: ftSeedHash(200 + i), Name: name, Size: uint64(3000 + i), Completed: 1,
			SourceID: client.ID, SourcePort: client.Port,
		}
		engine.AddFile(f, client)
		mem.AddFile(f, memClient)
		t.Logf("input: seeded %q", name)
	}

	for _, q := range ftStopwordQueries {
		expr := &SearchExpr{Kind: SearchText, Text: q}
		want := fileNames(mem.FindBySearch(expr))
		got := fileNames(engine.FindBySearch(expr))
		t.Logf("output: search=%q mariadb=%v memory=%v", q, got, want)
		if len(want) == 0 {
			t.Fatalf("search %q finds nothing on the memory engine; the seed is wrong", q)
		}
		if len(got) != 0 {
			t.Errorf("search %q: mariadb returned %v, want nothing while stopwords are on", q, got)
		}
	}
}

func runFTDialectTest(t *testing.T, p ftDialectParams) {
	engine, port := startFTEngine(t, p)

	client := ClientInfo{ID: 700, IPv4: 0x0100007f, Port: 4662, Hash: []byte("0123456789abcdef")}
	storeID, err := engine.Connect(client)
	if err != nil {
		t.Fatal(err)
	}
	client.StoreID = storeID

	for i, name := range ftSeedNames {
		f := File{
			Hash: ftSeedHash(i), Name: name, Size: uint64(1000 + i), Completed: 1,
			SourceID: client.ID, SourcePort: client.Port,
		}
		engine.AddFile(f, client)
		t.Logf("input: seeded %q", name)
	}

	expr := &SearchExpr{Kind: SearchText, Text: "star"}
	got := fileNames(engine.FindBySearch(expr))
	t.Logf("output: dialect=%s search=%q -> %v", p.dialect, "star", got)
	assertSameSet(t, "sql result", got, []string{"star.mkv"})

	// No-scan proof: the generated search rides the fulltext index, not a scan.
	where, args := BuildSearchWhere(expr, p.dialect)
	assertFulltextPlan(t, port, where, args)

	// Short runs. Neither name contains "star", so the result above is unaffected.
	for i, name := range ftShortRunNames {
		f := File{
			Hash: ftSeedHash(100 + i), Name: name, Size: uint64(2000 + i), Completed: 1,
			SourceID: client.ID, SourcePort: client.Port,
		}
		engine.AddFile(f, client)
		t.Logf("input: seeded %q", name)
	}

	// The `x` of `x-men` is too short to index, so it rides on the `men` MATCH
	// as a check of its own: still indexed, and it still excludes Men.in.Black.
	xmen := &SearchExpr{Kind: SearchText, Text: "x-men"}
	got = fileNames(engine.FindBySearch(xmen))
	t.Logf("output: dialect=%s search=%q -> %v", p.dialect, "x-men", got)
	assertSameSet(t, "short-run result", got, []string{"X-Men.avi"})
	where, args = BuildSearchWhere(xmen, p.dialect)
	assertFulltextPlan(t, port, where, args)

	// A search with no indexable run at all would be a table scan: dropped.
	only := &SearchExpr{Kind: SearchText, Text: "x"}
	dropped := engine.FindBySearch(only)
	t.Logf("output: dialect=%s search=%q -> %v", p.dialect, "x", fileNames(dropped))
	if len(dropped) != 0 {
		t.Fatalf("search %q should be dropped, got %v", "x", fileNames(dropped))
	}
}

// assertFulltextPlan opens a raw connection and EXPLAINs a representative select
// built from the same WHERE the engine uses, asserting a `type: fulltext` access
// path (and never `ALL`). MySQL 8 and MariaDB 10 both label it `fulltext`.
func assertFulltextPlan(t *testing.T, port int, where string, args []any) {
	t.Helper()
	dsn := fmt.Sprintf("root:root@tcp(localhost:%d)/enode?parseTime=true", port)
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	rows, err := db.Query("EXPLAIN SELECT s.id FROM sources s WHERE "+where, args...)
	if err != nil {
		t.Fatalf("EXPLAIN failed: %v", err)
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	typeIdx := -1
	for i, c := range cols {
		if strings.EqualFold(c, "type") {
			typeIdx = i
		}
	}
	if typeIdx < 0 {
		t.Fatalf("EXPLAIN output has no type column: %v", cols)
	}

	usesFulltext := false
	for rows.Next() {
		raw := make([]sql.RawBytes, len(cols))
		ptrs := make([]any, len(cols))
		for i := range raw {
			ptrs[i] = &raw[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		typ := string(raw[typeIdx])
		t.Logf("EXPLAIN access type = %q", typ)
		if strings.EqualFold(typ, "ALL") {
			t.Fatalf("search does a full table scan (type=ALL), not a fulltext lookup")
		}
		if strings.EqualFold(typ, "fulltext") {
			usesFulltext = true
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !usesFulltext {
		t.Fatalf("search does not use the fulltext index (no type=fulltext row)")
	}
}

func ftSeedHash(i int) []byte {
	// 16 bytes: "ftseedhash" (10) + 6 digits.
	return []byte(fmt.Sprintf("ftseedhash%06d", i))
}

func fileNames(files []File) []string {
	names := make([]string, 0, len(files))
	for _, f := range files {
		names = append(names, f.Name)
	}
	sort.Strings(names)
	return names
}

func assertSameSet(t *testing.T, label string, got, want []string) {
	t.Helper()
	g := append([]string(nil), got...)
	w := append([]string(nil), want...)
	sort.Strings(g)
	sort.Strings(w)
	if len(g) != len(w) {
		t.Fatalf("%s: got %v, want %v", label, g, w)
	}
	for i := range w {
		if g[i] != w[i] {
			t.Fatalf("%s: got %v, want %v", label, g, w)
		}
	}
}

// startFTEngine starts the server p names in a container and returns an engine
// that has created its schema there, plus the published port.
func startFTEngine(t *testing.T, p ftDialectParams) (*MySQLEngine, int) {
	t.Helper()
	pool, err := dockertest.NewPool("")
	if err != nil {
		t.Skipf("docker not available: %v", err)
	}
	resource, err := tests.RunReachable(t, pool, &dockertest.RunOptions{
		Repository: p.repo, Tag: p.tag, Env: p.env,
	}, func(hc *docker.HostConfig) {
		hc.AutoRemove = true
		hc.RestartPolicy = docker.RestartPolicy{Name: "no"}
	}, "3306/tcp", tests.ServerGreets)
	if err != nil {
		t.Fatalf("start %s:%s container: %v", p.repo, p.tag, err)
	}
	t.Cleanup(func() { _ = pool.Purge(resource) })

	port := mustAtoi(tests.PublishedPort(t, pool, resource, "3306/tcp"))
	engine, err := NewMySQLEngine(MySQLConfig{
		Host: "localhost", Port: port, User: "root", Pass: "root", Database: "enode",
		MaxOpenConns: 4, MaxIdleConns: 2, Dialect: p.dialect,
		SchemaFile: tests.FixRelativeTestingPath("misc/enode.sql"),
	})
	if err != nil {
		t.Fatal(err)
	}
	pool.MaxWait = 3 * time.Minute
	if err := pool.Retry(func() error { return engine.Init() }); err != nil {
		t.Fatalf("%s not ready: %v", p.repo, err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	return engine, port
}
