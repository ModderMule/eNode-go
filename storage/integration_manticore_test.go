package storage

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"enode/tests"

	"github.com/ory/dockertest/v3"
	"github.com/ory/dockertest/v3/docker"
)

// startManticore runs a Manticore container and returns its DSN once it answers.
func startManticore(t *testing.T) string {
	t.Helper()
	pool, err := dockertest.NewPool("")
	if err != nil {
		t.Skipf("docker not available: %v", err)
	}
	resource, err := tests.RunReachable(t, pool, &dockertest.RunOptions{
		Repository: "manticoresearch/manticore",
		Tag:        "latest",
	}, func(hc *docker.HostConfig) {
		hc.AutoRemove = true
		hc.RestartPolicy = docker.RestartPolicy{Name: "no"}
	}, "9306/tcp", tests.ServerGreets)
	if err != nil {
		t.Fatalf("start manticore container: %v", err)
	}
	t.Cleanup(func() { _ = pool.Purge(resource) })
	return fmt.Sprintf("tcp(localhost:%s)/", tests.PublishedPort(t, pool, resource, "9306/tcp"))
}

// wrapManticore puts Manticore in front of inner and initialises both.
func wrapManticore(t *testing.T, inner Engine, dsn string) *ManticoreEngine {
	t.Helper()
	return wrapManticoreWith(t, inner, ManticoreConfig{Enabled: true, DSN: dsn, FallbackToEngine: false})
}

// wrapManticoreWith is wrapManticore with a configuration of the caller's.
func wrapManticoreWith(t *testing.T, inner Engine, cfg ManticoreConfig) *ManticoreEngine {
	t.Helper()
	m, err := NewManticoreEngine(inner, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Init(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

// waitFor polls cond until it holds or the deadline passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// countDocs is the number of documents in the engine's table.
func countDocs(t *testing.T, m *ManticoreEngine) int {
	t.Helper()
	var n int
	if err := m.db.QueryRow("SELECT COUNT(*) FROM " + m.cfg.Table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestManticoreMatchesMemoryEngine runs random search trees against Manticore and
// against the memory engine holding the same files, and requires the same files
// back wherever the two promise the same semantics: substring matching of runs
// of two or more characters. One-letter runs (a whole word on Manticore) and
// case folding outside ASCII (each tokenizer folds its own way) are skipped.
func TestManticoreMatchesMemoryEngine(t *testing.T) {
	requireIntegration(t)
	dsn := startManticore(t)
	db, _ := startMySQL(t, "enode")
	inner, err := NewMySQLEngine(db.cfg)
	if err != nil {
		t.Fatal(err)
	}
	m := wrapManticore(t, inner, dsn)
	waitFor(t, "the startup pass", m.ready.Load)
	ref := NewMemoryEngine()

	rng := rand.New(rand.NewPCG(5, 6))
	const users, files = 8, 400
	clients := make([]ClientInfo, users)
	refClients := make([]ClientInfo, users)
	for u := range clients {
		ci := ClientInfo{ID: uint32(1000 + u), Port: 4662, Hash: userHash(u)}
		refClients[u] = ci
		ci.StoreID, _ = m.Connect(ci)
		refClients[u].StoreID, _ = ref.Connect(refClients[u])
		clients[u] = ci
	}
	for i := range files {
		file := File{Hash: fileHash(i), Size: uint64(1000 + i), Name: randomName(rng), Completed: uint32(rng.IntN(2))}
		u := rng.IntN(users)
		m.AddFiles([]File{file}, clients[u])
		ref.AddFile(file, refClients[u])
	}
	waitFor(t, "the offers to reach the index", func() bool { return countDocs(t, m) == files })

	compared, skipped := 0, 0
	for range 3000 {
		expr := randomExpr(rng, 3)
		if !manticoreComparable(expr) || SearchNeedsScanFullText(expr, manticoreMinWord) {
			skipped++
			continue
		}
		if _, outcome := buildManticoreQuery(expr); outcome == manticoreUnsupported {
			skipped++
			continue
		}
		got := fileHashes(m.FindBySearch(expr))
		want := fileHashes(ref.FindBySearch(expr))
		if !slices.Equal(got, want) {
			q, _ := buildManticoreQuery(expr)
			t.Fatalf("%s: manticore %d file(s), memory %d\nmatch=%q filter=%q args=%v\nonly manticore: %v\nonly memory: %v",
				indexExprString(expr), len(got), len(want), q.match, q.filter, q.args,
				difference(got, want), difference(want, got))
		}
		compared++
	}
	t.Logf("output: %d trees agreed, %d skipped", compared, skipped)
	if compared < 500 {
		t.Fatalf("only %d trees compared", compared)
	}
}

// TestManticoreQuotedPhrase runs quoted phrases on Manticore itself and requires
// the memory engine's answer.
func TestManticoreQuotedPhrase(t *testing.T) {
	requireIntegration(t)
	dsn := startManticore(t)
	db, _ := startMySQL(t, "enode")
	inner, err := NewMySQLEngine(db.cfg)
	if err != nil {
		t.Fatal(err)
	}
	m := wrapManticore(t, inner, dsn)
	waitFor(t, "the startup pass", m.ready.Load)
	ref := NewMemoryEngine()
	ci := ClientInfo{ID: 1000, Port: 4662, Hash: userHash(0)}
	refCi := ci
	ci.StoreID, _ = m.Connect(ci)
	refCi.StoreID, _ = ref.Connect(refCi)
	names := []string{"The.Matrix.Reloaded.2003.mkv", "matrix_reloaded.avi", "Matrix - Reloaded dvd",
		"Reloaded.Matrix.avi", "Matrix.2.Reloaded.avi", "matrix matrix reloaded", "TheMatrix Reloadedz",
		"The.Dark.Knight.mkv", "The Darkest Knight", "Batman TheDark Knightfall", "x men.avi", "東京物語 spider-man"}
	for i, name := range names {
		f := File{Hash: fileHash(i), Size: uint64(1000 + i), Name: name}
		m.AddFiles([]File{f}, ci)
		ref.AddFile(f, refCi)
	}
	waitFor(t, "the offers to reach the index", func() bool { return countDocs(t, m) == len(names) })
	for _, text := range []string{`"matrix reloaded"`, `"matrix reloaded" dvd`,
		`"the darkest knight"`, `"dark knight"`, `"x men"`, `"語 spider man"`} {
		expr := &SearchExpr{Kind: SearchText, Text: text}
		if _, outcome := buildManticoreQuery(expr); outcome != manticoreRun {
			t.Fatalf("%s: outcome %v", text, outcome)
		}
		before := m.unsupported.Load()
		got := fileHashes(m.FindBySearch(expr))
		want := fileHashes(ref.FindBySearch(expr))
		t.Logf("input: %s output: %d file(s)", text, len(got))
		if m.unsupported.Load() != before || !slices.Equal(got, want) || len(got) == 0 {
			t.Fatalf("%s: manticore %v, memory %v", text, got, want)
		}
	}
	// Parts of words match on neither.
	for _, text := range []string{`"atrix reload"`, `"matrix reloadedz"`, "knigh"} {
		expr := &SearchExpr{Kind: SearchText, Text: text}
		got, want := m.FindBySearch(expr), ref.FindBySearch(expr)
		t.Logf("input: %s output: manticore %d, memory %d file(s)", text, len(got), len(want))
		if len(got) != 0 || len(want) != 0 {
			t.Fatalf("%s: part of a word matched", text)
		}
	}
	// NOT "phrase" keeps the names without it.
	expr := &SearchExpr{Kind: SearchAndNot, Left: &SearchExpr{Kind: SearchText, Text: "matrix"},
		Right: &SearchExpr{Kind: SearchText, Text: `"matrix reloaded"`}}
	if got, want := fileHashes(m.FindBySearch(expr)), fileHashes(ref.FindBySearch(expr)); !slices.Equal(got, want) {
		t.Fatalf("AndNot: manticore %v, memory %v", got, want)
	}
}

// TestManticoreLifecycleMySQL follows sources through offer, disconnect, cleanup
// and reconcile, and checks a startup pass fills an empty table.
func TestManticoreLifecycleMySQL(t *testing.T) {
	requireIntegration(t)
	dsn := startManticore(t)
	db, _ := startMySQL(t, "enode")
	testManticoreLifecycle(t, db, func() Engine {
		inner, err := NewMySQLEngine(db.cfg)
		if err != nil {
			t.Fatal(err)
		}
		return inner
	}, dsn, false)
}

// TestManticoreLifecycleColumnar is the MySQL lifecycle on a per-column columnar
// table: offers, disconnects and source-address updates must all still land.
func TestManticoreLifecycleColumnar(t *testing.T) {
	requireIntegration(t)
	dsn := startManticore(t)
	db, _ := startMySQL(t, "enode")
	testManticoreLifecycle(t, db, func() Engine {
		inner, err := NewMySQLEngine(db.cfg)
		if err != nil {
			t.Fatal(err)
		}
		return inner
	}, dsn, true)
}

// TestManticoreLifecycleMongo is the same on the mongodb engine, whose
// BrowseSources and disconnect differ.
func TestManticoreLifecycleMongo(t *testing.T) {
	requireIntegration(t)
	dsn := startManticore(t)
	db := startMongoEngine(t, "enode")
	testManticoreLifecycle(t, db, func() Engine {
		inner, err := NewMongoDBEngine(db.cfg)
		if err != nil {
			t.Fatal(err)
		}
		return inner
	}, dsn, false)
}

// TestManticoreMigratesDrift: a table of ours made with other options is
// recreated at setup without -reindex-manticore, and a correct one is left alone.
func TestManticoreMigratesDrift(t *testing.T) {
	requireIntegration(t)
	dsn := startManticore(t)
	m, err := NewManticoreEngine(NewMemoryEngine(), ManticoreConfig{Enabled: true, DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	defer m.db.Close()
	if _, err := m.db.Exec(manticoreCreateStatement(m.cfg.Table, "min_infix_len='3'", false)); err != nil {
		t.Fatal(err)
	}
	err = m.setup(t.Context())
	t.Logf("output: setup on a drifted table: %v", err)
	if err != nil {
		t.Fatalf("setup on a drifted table: %v, want it migrated", err)
	}
	if _, err := m.db.Exec("INSERT INTO " + m.cfg.Table + " (id, name) VALUES (1, 'kept')"); err != nil {
		t.Fatal(err)
	}
	if err := m.setup(t.Context()); err != nil {
		t.Fatalf("the migrated table is refused: %v", err)
	}
	var kept int
	if err := m.db.QueryRow("SELECT COUNT(*) FROM " + m.cfg.Table).Scan(&kept); err != nil {
		t.Fatal(err)
	}
	t.Logf("output: documents after a second setup on a current table: %d", kept)
	if kept != 1 {
		t.Fatalf("a current table was recreated: %d documents, want 1", kept)
	}
	var tables int
	rows, err := m.db.Query("SHOW TABLES")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		tables++
	}
	rows.Close()
	if tables != 2 {
		t.Fatalf("%d tables, want the index and its state table: a probe table was left behind", tables)
	}
}

// TestManticoreDefersDriftMigration: a handover successor (DeferMigrations) leaves
// a drifted table and its documents alone, since the predecessor still searches
// it, and recreates it once RunDeferredMigrations lets it.
func TestManticoreDefersDriftMigration(t *testing.T) {
	requireIntegration(t)
	dsn := startManticore(t)
	m, err := NewManticoreEngine(NewMemoryEngine(), ManticoreConfig{Enabled: true, DSN: dsn, DeferMigrations: true})
	if err != nil {
		t.Fatal(err)
	}
	defer m.db.Close()
	if _, err := m.db.Exec(manticoreCreateStatement(m.cfg.Table, "min_infix_len='3'", false)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.db.Exec("INSERT INTO " + m.cfg.Table + " (id, name) VALUES (1, 'predecessor')"); err != nil {
		t.Fatal(err)
	}
	t.Logf("input: drifted table with 1 document, DeferMigrations=true")

	err = m.setup(t.Context())
	t.Logf("output: setup while deferred: %v", err)
	if !errors.Is(err, errManticoreMigrationDeferred) {
		t.Fatalf("setup on a drifted table while deferred: %v, want errManticoreMigrationDeferred", err)
	}
	var kept int
	if err := m.db.QueryRow("SELECT COUNT(*) FROM " + m.cfg.Table).Scan(&kept); err != nil {
		t.Fatalf("the table is gone while deferred: %v", err)
	}
	if kept != 1 || m.up.Load() {
		t.Fatalf("while deferred: %d documents (want 1), up=%v (want false)", kept, m.up.Load())
	}

	m.RunDeferredMigrations(t.Context())
	if err := m.setup(t.Context()); err != nil {
		t.Fatalf("setup after RunDeferredMigrations: %v, want it migrated", err)
	}
	if err := m.db.QueryRow("SELECT COUNT(*) FROM " + m.cfg.Table).Scan(&kept); err != nil {
		t.Fatal(err)
	}
	t.Logf("output: documents after the deferred migration: %d, up=%v", kept, m.up.Load())
	if kept != 0 || !m.up.Load() {
		t.Fatalf("after RunDeferredMigrations: %d documents (want the table recreated), up=%v", kept, m.up.Load())
	}
}

// TestManticoreReadyNeedsFinishedPass: a table holding documents is not searched
// until a pass has finished on it, so a restart halfway through the first fill
// does not answer searches from a partial index. The record survives a restart
// and goes with -reindex-manticore.
func TestManticoreReadyNeedsFinishedPass(t *testing.T) {
	requireIntegration(t)
	dsn := startManticore(t)
	m, err := NewManticoreEngine(NewMemoryEngine(), ManticoreConfig{Enabled: true, DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	defer m.db.Close()
	setup := func(step string) {
		t.Helper()
		if err := m.setup(t.Context()); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		t.Logf("output: %s: ready=%v pass=%d last finished=%+v", step, m.ready.Load(), m.pass.Load(), m.Status().LastPass)
	}

	setup("empty table")
	if m.ready.Load() {
		t.Fatal("an empty table is ready")
	}
	doc := m.sourceDoc(IndexedSource{File: File{Hash: fileHash(1), Size: 1, Name: "partial.avi"},
		ClientHash: userHash(1), TimeOffer: time.Unix(1000, 0)})
	if err := m.replace([]manticoreDoc{doc}, 1); err != nil {
		t.Fatal(err)
	}
	setup("documents, no finished pass")
	if m.ready.Load() || m.pass.Load() != 1 {
		t.Fatal("a table no pass has finished on is ready")
	}
	finished := ManticorePass{Number: 1, Written: 1, Took: 1500 * time.Millisecond, Finished: time.Unix(2000, 0)}
	if err := m.storeFinishedPass(finished); err != nil {
		t.Fatal(err)
	}
	setup("finished pass recorded")
	if !m.ready.Load() || m.Status().LastPass != finished {
		t.Fatalf("got ready=%v last pass %+v, want ready and %+v", m.ready.Load(), m.Status().LastPass, finished)
	}
	m.cfg.Recreate = true
	setup("recreated")
	if m.ready.Load() || m.Status().LastPass.Number != 0 {
		t.Fatal("the recreated table kept the record of a pass")
	}
}

func testManticoreLifecycle(t *testing.T, db Engine, fresh func() Engine, dsn string, columnar bool) {
	t.Helper()
	alice := ClientInfo{ID: 0x0a000001, IPv4: 0x0a000001, Port: 4662, Hash: userHash(1)}
	bob := ClientInfo{ID: 0x0a000002, IPv4: 0x0a000002, Port: 4672, Hash: userHash(2)}
	early := File{Hash: fileHash(100), Size: 100, Name: "Early.Bird.Spécial 東京.avi", Completed: 1}

	// Offered before Manticore is in front: the startup pass must find it.
	alice.StoreID, _ = db.Connect(alice)
	db.AddFiles([]File{early}, alice)

	m := wrapManticoreWith(t, fresh(), ManticoreConfig{Enabled: true, DSN: dsn, Columnar: columnar})
	waitFor(t, "the startup pass", m.ready.Load)
	got := m.FindBySearch(textLeaf("early bird"))
	t.Logf("output: after startup pass %+v", got)
	if len(got) != 1 || got[0].SourceID != 0 {
		t.Fatalf("startup pass: %+v, want the file, offline (Init resets every source)", got)
	}
	if got := m.FindBySearch(textLeaf("東京")); len(got) != 1 {
		t.Fatalf("CJK search found %d file(s)", len(got))
	}
	for _, term := range []string{"spécial", "SPECIAL", "spe\u0301cial"} {
		if got := m.FindBySearch(textLeaf(term)); len(got) != 1 {
			t.Fatalf("%q found %d file(s)", term, len(got))
		}
	}
	if got := m.FindBySearch(textLeaf("spéc")); len(got) != 0 {
		t.Fatalf("part of a word found %d file(s)", len(got))
	}

	shared := File{Hash: fileHash(1), Size: 700, Name: "Spider-Man (2002) it's.avi", Completed: 1}
	alice.StoreID, _ = m.Connect(alice)
	bob.StoreID, _ = m.Connect(bob)
	m.AddFiles([]File{shared}, alice)
	m.AddFiles([]File{{Hash: shared.Hash, Size: shared.Size, Name: "spider man.avi"}}, bob)
	search := &SearchExpr{Kind: SearchAnd, Left: textLeaf("spider-man"),
		Right: numericLeaf(SearchTagSources, SearchOpGreaterEqual, 2)}
	waitFor(t, "both sources", func() bool { return len(m.FindBySearch(search)) == 1 })
	got = m.FindBySearch(search)
	t.Logf("output: two sources %+v", got)
	// Either client may stand for the file: both offered within the same second,
	// which is time_offer's resolution.
	if got[0].Sources != 2 || got[0].Completed != 1 || got[0].Size != 700 ||
		(got[0].SourceID != alice.ID && got[0].SourceID != bob.ID) {
		t.Fatalf("got %+v, want 2 sources, 1 complete, an online client as the source", got[0])
	}
	if got := m.FindBySearch(textLeaf("it's")); len(got) != 1 {
		t.Fatalf("a quote in the query found %d file(s)", len(got))
	}

	m.Disconnect(bob)
	waitFor(t, "bob offline", func() bool {
		r := m.FindBySearch(search)
		return len(r) == 1 && r[0].SourceID == alice.ID
	})
	m.Disconnect(alice)
	waitFor(t, "every source offline", func() bool {
		r := m.FindBySearch(search)
		return len(r) == 1 && r[0].SourceID == 0 && r[0].Sources == 2
	})

	// An orphan the database never had goes on the next pass.
	orphan := m.sourceDoc(IndexedSource{File: File{Hash: fileHash(999), Size: 1, Name: "orphan.avi"},
		ClientHash: userHash(9), TimeOffer: time.Unix(1000, 0)})
	if err := m.replace([]manticoreDoc{orphan}, 0); err != nil {
		t.Fatal(err)
	}
	if len(m.FindBySearch(textLeaf("orphan"))) != 1 {
		t.Fatal("the orphan was not written")
	}
	m.reconcile()
	if got := m.FindBySearch(textLeaf("orphan")); len(got) != 0 {
		t.Fatalf("reconcile left the orphan: %+v", got)
	}
	if len(m.FindBySearch(search)) != 1 {
		t.Fatal("reconcile removed a source the database has")
	}

	// Stale offline sources go with the database's sweep.
	time.Sleep(2100 * time.Millisecond)
	if _, err := m.CleanupStale(time.Second, CleanupOptions{KeepZeroSourceFiles: true}); err != nil {
		t.Fatal(err)
	}
	if got := m.FindBySearch(search); len(got) != 0 {
		t.Fatalf("a file without sources matched sources >= 2: %+v", got)
	}
	byName := textLeaf("spider-man")
	got = m.FindBySearch(byName)
	t.Logf("output: kept file after its sources expired: %+v", got)
	if len(got) != 1 || got[0].Sources != 0 || got[0].Completed != 0 {
		t.Fatalf("got %+v, want the file kept with no source", got)
	}
	m.reconcile()
	if got = m.FindBySearch(byName); len(got) != 1 || got[0].Sources != 0 {
		t.Fatalf("after a reconcile pass got %+v, want the file kept with no source", got)
	}
	// Offered again, only the real source counts.
	var err error
	if alice.StoreID, err = m.Connect(alice); err != nil {
		t.Fatal(err)
	}
	m.AddFiles([]File{{Hash: got[0].Hash, Size: got[0].Size, Name: got[0].Name}}, alice)
	waitFor(t, "the file offered again", func() bool {
		r := m.FindBySearch(byName)
		return len(r) == 1 && r[0].Sources == 1 && r[0].SourceID == alice.ID
	})
	m.Disconnect(alice)
	waitFor(t, "alice offline again", func() bool {
		r := m.FindBySearch(byName)
		return len(r) == 1 && r[0].SourceID == 0
	})
	time.Sleep(2100 * time.Millisecond)
	if _, err := m.CleanupStale(time.Second, CleanupOptions{KeepZeroSourceFiles: false}); err != nil {
		t.Fatal(err)
	}
	if got := m.FindBySearch(byName); len(got) != 0 {
		t.Fatalf("cleanup left %+v", got)
	}
	t.Logf("output: docs left after cleanup: %d", countDocs(t, m))
}

// manticoreComparable reports whether every keyword run in expr is one both
// engines match the same way.
func manticoreComparable(expr *SearchExpr) bool {
	if expr == nil {
		return true
	}
	text := ""
	switch {
	case expr.Kind == SearchText:
		text = expr.Text
	case expr.Kind == SearchString && expr.TagType == searchTypeText:
		text = expr.ValueString
	}
	for _, term := range splitTerms(text) {
		if len(NameWords(term)) == 0 {
			// Dropped by Manticore, matched literally by the memory engine.
			return false
		}
		// Manticore folds accents away (Ägypten is agypten), the memory engine does not.
		if strings.ContainsFunc(term, func(r rune) bool { return unicode.Is(unicode.Latin, r) && r > unicode.MaxASCII }) {
			return false
		}
	}
	return manticoreComparable(expr.Left) && manticoreComparable(expr.Right)
}

func fileHashes(files []File) []string {
	out := make([]string, len(files))
	for i, f := range files {
		out[i] = fmt.Sprintf("%x/%d", f.Hash, f.Size)
	}
	slices.Sort(out)
	return out
}

func difference(a, b []string) []string {
	var out []string
	for _, s := range a {
		if !slices.Contains(b, s) {
			out = append(out, s)
		}
	}
	return out
}

// TestManticoreRefusesForeignTable: a table without our text fields is not ours
// and is refused untouched.
func TestManticoreRefusesForeignTable(t *testing.T) {
	requireIntegration(t)
	dsn := startManticore(t)
	m, err := NewManticoreEngine(NewMemoryEngine(), ManticoreConfig{Enabled: true, DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	defer m.db.Close()
	if _, err := m.db.Exec("CREATE TABLE " + m.cfg.Table + " (body text, n bigint)"); err != nil {
		t.Fatal(err)
	}
	err = m.setup(t.Context())
	t.Logf("output: setup on a foreign table: %v", err)
	if !errors.Is(err, ErrManticoreSchemaDrift) {
		t.Fatalf("got %v, want ErrManticoreSchemaDrift", err)
	}
}

// TestManticoreMigratesLegacyIDs: a filled table whose state table has no key
// secret was written under an older build's unkeyed ids and is recreated.
func TestManticoreMigratesLegacyIDs(t *testing.T) {
	requireIntegration(t)
	dsn := startManticore(t)
	m, err := NewManticoreEngine(NewMemoryEngine(), ManticoreConfig{Enabled: true, DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	defer m.db.Close()
	if _, err := m.db.Exec(manticoreCreateStatement(m.cfg.Table, m.cfg.TableOptions, m.cfg.Columnar)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.db.Exec("CREATE TABLE " + manticoreStateTable(m.cfg.Table) + " (pass bigint, written bigint, orphans bigint, took_ms bigint, finished timestamp)"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.db.Exec("INSERT INTO " + m.cfg.Table + " (id, name) VALUES (12345, 'fnv')"); err != nil {
		t.Fatal(err)
	}
	if err := m.setup(t.Context()); err != nil {
		t.Fatalf("setup: %v", err)
	}
	var n int
	if err := m.db.QueryRow("SELECT COUNT(*) FROM " + m.cfg.Table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	t.Logf("input: filled table, state without key_secret; output: documents after setup=%d", n)
	if n != 0 {
		t.Fatalf("legacy table kept %d documents, want it recreated", n)
	}
}

// TestManticoreColumnarUpdates: with columnar on, a table an older build made
// table-wide columnar is migrated to per-column columnar, and the server's three
// in-place UPDATEs (reset, disconnect, source address) succeed on it.
func TestManticoreColumnarUpdates(t *testing.T) {
	requireIntegration(t)
	dsn := startManticore(t)
	m, err := NewManticoreEngine(NewMemoryEngine(), ManticoreConfig{Enabled: true, DSN: dsn, Columnar: true})
	if err != nil {
		t.Fatal(err)
	}
	defer m.db.Close()
	if _, err := m.db.Exec(manticoreCreateStatement(m.cfg.Table, m.cfg.TableOptions+" engine='columnar'", false)); err != nil {
		t.Fatal(err)
	}
	if err := m.setup(t.Context()); err != nil {
		t.Fatalf("setup on a table-wide columnar table: %v, want it migrated", err)
	}
	shape, err := m.readShape(t.Context(), m.cfg.Table)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("output: online=%v size=%v", shape.Columns["online"], shape.Columns["size"])
	if slices.Contains(shape.Columns["online"].Properties, "columnar") || !slices.Contains(shape.Columns["size"].Properties, "columnar") {
		t.Fatalf("not per-column columnar: online=%v size=%v", shape.Columns["online"], shape.Columns["size"])
	}
	if _, err := m.db.Exec("INSERT INTO " + m.cfg.Table + " (id, name, size, client_key, online, src_id, src_port) VALUES (1, 'columnar test', 42, 7, 1, 1, 1)"); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		"UPDATE " + m.cfg.Table + " SET src_id = 2, src_port = 4662 WHERE client_key = 7",
		"UPDATE " + m.cfg.Table + " SET online = 0, time_offer = 1000 WHERE client_key IN (7) AND online = 1",
		"UPDATE " + m.cfg.Table + " SET online = 1 WHERE client_key IN (7)",
		"UPDATE " + m.cfg.Table + " SET online = 0 WHERE online = 1",
	} {
		_, err := m.db.Exec(statement)
		t.Logf("input: %s, output: %v", statement, err)
		if err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	var hits int
	if err := m.db.QueryRow("SELECT COUNT(*) FROM " + m.cfg.Table + " WHERE MATCH('columnar') AND src_port = 4662 AND size = 42").Scan(&hits); err != nil {
		t.Fatal(err)
	}
	if hits != 1 {
		t.Fatalf("search on the columnar table found %d documents, want 1", hits)
	}
	if err := m.setup(t.Context()); err != nil {
		t.Fatalf("the migrated columnar table is refused: %v", err)
	}
	var kept int
	if err := m.db.QueryRow("SELECT COUNT(*) FROM " + m.cfg.Table).Scan(&kept); err != nil {
		t.Fatal(err)
	}
	if kept != 1 {
		t.Fatalf("a current columnar table was recreated: %d documents, want 1", kept)
	}
}
