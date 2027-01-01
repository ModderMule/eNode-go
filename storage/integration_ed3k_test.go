package storage

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	mrand "math/rand/v2"
	"slices"
	"testing"
	"time"

	"enode/tests"

	"github.com/ory/dockertest/v3"
	"github.com/ory/dockertest/v3/docker"
)

// The Ed3kStore conformance suite (ed3k_test.go) on the database engines.
// Run with ENODE_INTEGRATION=1 and Docker.

func TestMySQLEd3kStore(t *testing.T) {
	requireIntegration(t)
	engine, _ := startMySQL(t, "enode")
	testEd3kStore(t, engine)
}

// TestMariaDBEd3kStore covers the default dialect: the ed3k DDL and queries must
// not use anything MySQL-only.
func TestMariaDBEd3kStore(t *testing.T) {
	requireIntegration(t)
	engine := startMariaDB(t, "enode")
	testEd3kStore(t, engine)

	// a table of an older build gets the language columns; its records match a
	// language once republished
	ctx, now, target := context.Background(), time.Now().Truncate(time.Second), rnd16()
	r := testKeyword(target, rnd32(), rnd32(), "up-site", now.Add(time.Hour))
	r.Langs, r.SubLangs = Ed3kLangForms("pt-BR"), Ed3kLangForms("de")
	if res, err := engine.StoreEd3kKeyword(ctx, r, Ed3kLimits{}, now, nil); res != Ed3kStored || err != nil {
		t.Fatalf("store: %v %v", res, err)
	}
	if _, err := engine.db.ExecContext(ctx, "ALTER TABLE ed3k_keywords DROP COLUMN langs, DROP COLUMN sub_langs"); err != nil {
		t.Fatal(err)
	}
	if err := engine.InitEd3k(ctx); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	find := func(q Ed3kQuery) int {
		p, err := engine.SearchEd3kKeywords(ctx, target, q, 0, 10, now)
		if err != nil {
			t.Fatal(err)
		}
		return len(p.Records)
	}
	all, pt := find(Ed3kQuery{}), find(Ed3kQuery{Langs: []string{"pt"}, SubLangs: []string{"de"}})
	r.Signed, r.Expires = []byte("republished"), r.Expires.Add(time.Hour)
	res, err := engine.StoreEd3kKeyword(ctx, r, Ed3kLimits{}, now, nil)
	again := find(Ed3kQuery{Langs: []string{"pt"}, SubLangs: []string{"de"}})
	t.Logf("upgraded: %d held, %d in pt with de subtitles; republished (%v, %v): %d", all, pt, res, err, again)
	if all != 1 || pt != 0 || again != 1 {
		t.Fatalf("upgrade: %d %d %d", all, pt, again)
	}
}

func TestMongoEd3kStore(t *testing.T) {
	requireIntegration(t)
	testEd3kStore(t, startMongoEngine(t, "enode_ed3k"))
}

// startMariaDB brings up mariadb:11 and returns an initialized engine.
func startMariaDB(t *testing.T, database string) *MySQLEngine {
	t.Helper()
	pool, err := dockertest.NewPool("")
	if err != nil {
		t.Skipf("docker not available: %v", err)
	}
	resource, err := tests.RunReachable(t, pool, &dockertest.RunOptions{
		Repository: "mariadb",
		Tag:        "11",
		Env:        []string{"MARIADB_ROOT_PASSWORD=root", "MARIADB_DATABASE=" + database},
	}, func(hc *docker.HostConfig) {
		hc.AutoRemove = true
		hc.RestartPolicy = docker.RestartPolicy{Name: "no"}
	}, "3306/tcp", tests.ServerGreets)
	if err != nil {
		t.Fatalf("start mariadb container: %v", err)
	}
	t.Cleanup(func() { _ = pool.Purge(resource) })
	port := tests.PublishedPort(t, pool, resource, "3306/tcp")
	pool.MaxWait = 2 * time.Minute
	if err := pool.Retry(func() error {
		db, err := sql.Open("mysql", fmt.Sprintf("root:root@tcp(localhost:%s)/%s", port, database))
		if err != nil {
			return err
		}
		defer db.Close()
		return db.Ping()
	}); err != nil {
		t.Fatalf("mariadb not ready: %v", err)
	}
	engine, err := NewMySQLEngine(MySQLConfig{
		Host: "localhost", Port: mustAtoi(port), User: "root", Pass: "root", Database: database,
		MaxOpenConns: 8, MaxIdleConns: 2, Dialect: DialectMariaDB,
		SchemaFile: tests.FixRelativeTestingPath("misc/enode.sql"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Init(); err != nil {
		t.Fatalf("init: %v", err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	return engine
}

// TestManticoreEd3kStore runs the suite through the Manticore mirror, then checks
// that word searches ran on Manticore and answer exactly as the database does.
func TestManticoreEd3kStore(t *testing.T) {
	requireIntegration(t)
	dsn := startManticore(t)
	inner := NewMemoryEngine()
	m := wrapManticore(t, inner, dsn)
	testEd3kStore(t, m)
	waitFor(t, "the ed3k mirror", m.Ed3kMirrorReady)
	t.Logf("mirror ready=%v, searches answered by Manticore=%d", m.Ed3kMirrorReady(), m.Ed3kMirrorMatched())
	if m.Ed3kMirrorMatched() == 0 {
		t.Fatal("no keyword search ran on Manticore")
	}

	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	target := rnd16()
	vocab := []string{"big", "sleep", "noir", "1946", "mkv", "ça", "été", "東京", "物語", "x2"}
	r := mrand.New(mrand.NewPCG(1, 2))
	for i := range 60 {
		k := testKeyword(target, rnd32(), rnd32(), fmt.Sprintf("m-site-%d", i), now.Add(time.Hour))
		k.Words = nil
		for _, w := range vocab {
			if r.IntN(3) == 0 {
				k.Words = append(k.Words, w)
			}
		}
		k.Size = uint64(r.IntN(1000))
		k.Ext = []string{"mkv", "avi"}[r.IntN(2)]
		k.Langs = Ed3kLangForms([]string{"", "en", "pt-BR,en", "de,fil"}[r.IntN(4)])
		k.SubLangs = Ed3kLangForms([]string{"", "de", "en,pt-BR", "fi"}[r.IntN(4)])
		if res, err := m.StoreEd3kKeyword(ctx, k, Ed3kLimits{}, now, nil); res != Ed3kStored || err != nil {
			t.Fatalf("store %d: %v %v", i, res, err)
		}
	}
	before := m.Ed3kMirrorMatched()
	for i := range 40 {
		q := Ed3kQuery{All: []string{vocab[r.IntN(len(vocab))]}}
		if r.IntN(2) == 0 {
			q.None = []string{vocab[r.IntN(len(vocab))]}
		}
		if r.IntN(3) == 0 {
			q.Ext = "avi"
		}
		if r.IntN(3) == 0 {
			q.MinSize, q.MaxSize = 100, 700
		}
		if r.IntN(3) == 0 {
			q.Langs = [][]string{{"pt"}, {"en", "de"}, {"fi"}}[r.IntN(3)]
		}
		if r.IntN(3) == 0 {
			q.SubLangs = [][]string{{"pt"}, {"en", "de"}, {"fi"}}[r.IntN(3)]
		}
		for off := 0; off < 30; off += 7 {
			got, err := m.SearchEd3kKeywords(ctx, target, q, off, 7, now)
			if err != nil {
				t.Fatal(err)
			}
			want, _ := inner.SearchEd3kKeywords(ctx, target, q, off, 7, now)
			if !sameKeywordPages(got, want) {
				t.Fatalf("query %d %+v offset %d: manticore %d (more=%v) vs database %d (more=%v)",
					i, q, off, len(got.Records), got.More, len(want.Records), want.More)
			}
		}
	}
	t.Logf("40 random queries × 5 pages agree; %d answered by Manticore", m.Ed3kMirrorMatched()-before)
}

func sameKeywordPages(a, b Ed3kKeywordPage) bool {
	if len(a.Records) != len(b.Records) || a.More != b.More || a.Files != b.Files {
		return false
	}
	for i := range a.Records {
		if a.Records[i].PubKey != b.Records[i].PubKey || !bytes.Equal(a.Records[i].Signed, b.Records[i].Signed) {
			return false
		}
	}
	return true
}

// TestManticoreEd3kSyncFilesDropsEvicted: the async mirror path syncs whole files
// from the database, so a record another publisher evicted loses its document.
func TestManticoreEd3kSyncFilesDropsEvicted(t *testing.T) {
	requireIntegration(t)
	dsn := startManticore(t)
	inner := NewMemoryEngine()
	m := wrapManticore(t, inner, dsn)
	ctx := context.Background()
	if err := m.InitEd3k(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the ed3k mirror", m.Ed3kMirrorReady)
	now := time.Now().Truncate(time.Second)
	target, root := rnd16(), rnd32()
	for i := range 3 {
		k := testKeyword(target, root, rnd32(), fmt.Sprintf("site-%d", i), now.Add(time.Hour))
		if res, err := m.StoreEd3kKeyword(ctx, k, Ed3kLimits{}, now.Add(time.Duration(i)*time.Second), nil); res != Ed3kStored || err != nil {
			t.Fatalf("store %d: %v %v", i, res, err)
		}
	}
	// A fourth publisher takes the least fresh place on the database only, as an
	// async store does before its flush.
	k := testKeyword(target, root, rnd32(), "site-3", now.Add(time.Hour))
	if res, err := inner.StoreEd3kKeyword(ctx, k, Ed3kLimits{}, now.Add(10*time.Second), nil); res != Ed3kStored || err != nil {
		t.Fatalf("store evicting: %v %v", res, err)
	}
	count := func() int {
		var n int
		if err := m.db.QueryRow("SELECT COUNT(*) FROM "+m.Ed3kTable()+" WHERE file_key=?", m.ed3kFileKey(target, root)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := count()
	m.ed3k.mu.Lock()
	secret := m.ed3k.secret
	m.ed3k.mu.Unlock()
	if err := m.ed3kSyncFiles(ctx, inner, secret, []ed3kFileRef{{Target: target, Root: root}}); err != nil {
		t.Fatal(err)
	}
	after := count()
	t.Logf("input: 3 mirrored records, a 4th evicting one on the database; output: documents before=%d after sync=%d", before, after)
	if before != 3 || after != 3 {
		t.Fatalf("documents before=%d after=%d, want 3 and 3", before, after)
	}
	var docs []uint64
	rows, err := m.db.Query("SELECT id FROM "+m.Ed3kTable()+" WHERE file_key=?", m.ed3kFileKey(target, root))
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id uint64
		_ = rows.Scan(&id)
		docs = append(docs, id)
	}
	rows.Close()
	if !slices.Contains(docs, m.ed3kDocID(k)) {
		t.Fatalf("the new record's document is missing: %v", docs)
	}
}

// TestMariaDBEd3kFilesKeywords: the batched kept-records read returns the
// records of every named file and none of the others.
func TestMariaDBEd3kFilesKeywords(t *testing.T) {
	requireIntegration(t)
	testEd3kFilesKeywords(t, startMariaDB(t, "enode"))
}

// TestMongoEd3kFilesKeywords is TestMariaDBEd3kFilesKeywords on MongoDB.
func TestMongoEd3kFilesKeywords(t *testing.T) {
	requireIntegration(t)
	testEd3kFilesKeywords(t, startMongoEngine(t, "enode"))
}

func testEd3kFilesKeywords(t *testing.T, engine interface {
	Ed3kStore
	ed3kMirrorSource
}) {
	ctx := context.Background()
	if err := engine.InitEd3k(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	target := rnd16()
	var files []ed3kFileRef
	for i := range 3 {
		root := rnd32()
		files = append(files, ed3kFileRef{Target: target, Root: root})
		for j := range 2 {
			k := testKeyword(target, root, rnd32(), fmt.Sprintf("site-%d-%d", i, j), now.Add(time.Hour))
			if res, err := engine.StoreEd3kKeyword(ctx, k, Ed3kLimits{}, now, nil); res != Ed3kStored || err != nil {
				t.Fatalf("store: %v %v", res, err)
			}
		}
	}
	got, err := engine.ed3kFilesKeywords(ctx, files[:2])
	t.Logf("input: 3 files x 2 records, ask for 2 files; output: %d records err=%v", len(got), err)
	if err != nil || len(got) != 4 {
		t.Fatalf("got %d records err=%v, want 4", len(got), err)
	}
	for _, r := range got {
		if r.Root == files[2].Root {
			t.Fatal("a record of a file not asked for came back")
		}
	}
}
