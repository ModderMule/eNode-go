package storage

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// newTestManticore wraps a memory engine; nothing connects to Manticore, which is
// all these tests need.
func newTestManticore(t *testing.T, cfg ManticoreConfig) *ManticoreEngine {
	t.Helper()
	m, err := NewManticoreEngine(NewMemoryEngine(), cfg)
	if err != nil {
		t.Fatalf("NewManticoreEngine: %v", err)
	}
	t.Cleanup(func() { _ = m.db.Close() })
	return m
}

func TestManticoreDSN(t *testing.T) {
	for _, in := range []string{"tcp(127.0.0.1:9306)/", "user:pw@tcp(host:9306)/enode?timeout=5s"} {
		got, err := manticoreDSN(in)
		t.Logf("input: %q, output: %q err=%v", in, got, err)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(got, "interpolateParams=true") || strings.Contains(got, "/enode") {
			t.Fatalf("dsn %q must interpolate and name no database", got)
		}
	}
	if _, err := manticoreDSN("::not a dsn"); err == nil {
		t.Fatal("an invalid dsn was accepted")
	}
}

// TestManticoreKeys pins the document identity: one per (file, client), one group
// per file, always a positive non-zero bigint.
func TestManticoreKeys(t *testing.T) {
	m := newTestManticore(t, ManticoreConfig{Enabled: true})
	file := File{Hash: fileHash(1), Size: 700, Name: "a.avi"}
	a := m.sourceDoc(IndexedSource{File: file, ClientHash: userHash(1)})
	b := m.sourceDoc(IndexedSource{File: file, ClientHash: userHash(2)})
	other := m.sourceDoc(IndexedSource{File: File{Hash: fileHash(1), Size: 701}, ClientHash: userHash(1)})
	t.Logf("output: a=%d/%d b=%d/%d other=%d/%d", a.id, a.fileKey, b.id, b.fileKey, other.id, other.fileKey)
	if a.id == b.id || a.fileKey != b.fileKey {
		t.Fatal("two clients of one file must share the file key and nothing else")
	}
	if other.fileKey == a.fileKey {
		t.Fatal("a second size of a hash is a different file")
	}
	if again := m.sourceDoc(IndexedSource{File: file, ClientHash: userHash(1)}); again.id != a.id {
		t.Fatal("a re-offer must rewrite the same document")
	}
	for _, key := range []uint64{a.id, a.fileKey, a.clientKey, m.key()} {
		if key == 0 || key > 1<<63-1 {
			t.Fatalf("key %d is not a positive bigint", key)
		}
	}
}

// TestOfferDocs checks an offer is indexed as the database engines store it.
func TestOfferDocs(t *testing.T) {
	m := newTestManticore(t, ManticoreConfig{Enabled: true})
	info := ClientInfo{ID: 1234, Port: 4662, Hash: userHash(3)}
	files := []File{
		{Hash: fileHash(1), Size: 10, Name: "Clip.AVI", Type: "EmuleCollection", Completed: 1},
		{Hash: fileHash(2), Size: 20, Name: "first.mp3"},
		{Hash: fileHash(2), Size: 20, Name: "second.mp3"},
	}
	now := time.Unix(1700000000, 0)
	docs := m.offerDocs(files, info, now)
	for _, d := range docs {
		t.Logf("output: %+v", d)
	}
	if len(docs) != 2 {
		t.Fatalf("got %d documents, want 2: a duplicate in one offer is one source", len(docs))
	}
	clip := docs[0]
	videoCode, _ := manticoreFileType("Video")
	if clip.typeCode != videoCode || clip.ext != "avi" || !clip.complete || !clip.online || clip.timeOffer != now.Unix() ||
		clip.srcID != 1234 || clip.srcPort != 4662 {
		t.Fatalf("clip document %+v", clip)
	}
	if docs[1].name != "second.mp3" {
		t.Fatalf("the later duplicate must win, got %q", docs[1].name)
	}
}

// TestManticoreSearchesDatabaseUntilReady: an index that is still being filled
// would answer with nothing, so the database answers when FallbackToEngine is on.
func TestManticoreSearchesDatabaseUntilReady(t *testing.T) {
	m := newTestManticore(t, ManticoreConfig{Enabled: true, FallbackToEngine: true})
	info := ClientInfo{ID: 1, Port: 4662, Hash: userHash(1)}
	info.StoreID, _ = m.Engine.Connect(info)
	m.Engine.AddFile(File{Hash: fileHash(1), Size: 1, Name: "needle.avi"}, info)
	got := m.FindBySearch(textLeaf("needle"))
	t.Logf("input: needle, output: %d result(s)", len(got))
	if len(got) != 1 {
		t.Fatalf("got %d results from the database, want 1", len(got))
	}
}

// TestManticoreNeverSearchesDatabaseWithoutFallback: with FallbackToEngine off no
// search reaches the database, neither before the index is filled nor for a tree
// Manticore cannot express.
func TestManticoreNeverSearchesDatabaseWithoutFallback(t *testing.T) {
	// A keyword OR-ed with an attribute under an AND: not a top-level OR, so it
	// cannot be split into statements either.
	unsupported := &SearchExpr{Kind: SearchAnd, Left: textLeaf("needle"),
		Right: &SearchExpr{Kind: SearchOr, Left: textLeaf("haystack"), Right: extLeaf("avi")}}
	for _, fallback := range []bool{false, true} {
		m := newTestManticore(t, ManticoreConfig{Enabled: true, FallbackToEngine: fallback})
		info := ClientInfo{ID: 1, Port: 4662, Hash: userHash(1)}
		info.StoreID, _ = m.Engine.Connect(info)
		m.Engine.AddFile(File{Hash: fileHash(1), Size: 1, Name: "needle.avi"}, info)

		notReady := len(m.FindBySearch(textLeaf("needle")))
		m.ready.Store(true)
		inexpressible := len(m.FindBySearch(unsupported))
		t.Logf("input: fallback=%v, output: not ready %d result(s), inexpressible %d result(s), unsupported counter %d",
			fallback, notReady, inexpressible, m.unsupported.Load())

		want := 0
		if fallback {
			want = 1
		}
		if notReady != want || inexpressible != want {
			t.Fatalf("fallback=%v: got %d and %d results, want %d from the database", fallback, notReady, inexpressible, want)
		}
		if m.unsupported.Load() != 1 {
			t.Fatalf("unsupported counter %d, want 1", m.unsupported.Load())
		}
	}
}

// TestManticoreQueueFullMarksDirty: an offer never waits on the index. What does
// not fit the queue is dropped and left to the reconcile pass.
func TestManticoreQueueFullMarksDirty(t *testing.T) {
	m := newTestManticore(t, ManticoreConfig{Enabled: true, QueueSize: 1})
	info := ClientInfo{ID: 1, Port: 4662, Hash: userHash(1)}
	files := []File{{Hash: fileHash(1), Size: 1, Name: "a.avi"}, {Hash: fileHash(2), Size: 2, Name: "b.avi"}}
	m.enqueue(manticoreOp{docs: m.offerDocs(files[:1], info, time.Now())})
	if m.dirty.Load() {
		t.Fatal("the first op fits the queue")
	}
	m.enqueue(manticoreOp{docs: m.offerDocs(files, info, time.Now())})
	t.Logf("output: dropped=%d dirty=%v", m.dropped.Load(), m.dirty.Load())
	if !m.dirty.Load() || m.dropped.Load() != 2 {
		t.Fatalf("dropped=%d dirty=%v, want 2 and true", m.dropped.Load(), m.dirty.Load())
	}
}

// TestManticoreWritesNothingBeforeSetup: a write before the table is checked is
// dropped and repaired by the pass that follows setup.
func TestManticoreWritesNothingBeforeSetup(t *testing.T) {
	m := newTestManticore(t, ManticoreConfig{Enabled: true})
	m.write(m.offerDocs([]File{{Hash: fileHash(1), Size: 1, Name: "a.avi"}}, ClientInfo{Hash: userHash(1)}, time.Now()))
	t.Logf("output: dropped=%d dirty=%v", m.dropped.Load(), m.dirty.Load())
	if !m.dirty.Load() || m.dropped.Load() != 1 {
		t.Fatal("a write before setup must be dropped and mark the index dirty")
	}
}

func TestUnwrapEngine(t *testing.T) {
	m := newTestManticore(t, ManticoreConfig{Enabled: true})
	if _, ok := UnwrapEngine(m).(*MemoryEngine); !ok {
		t.Fatal("UnwrapEngine did not reach the database engine")
	}
	inner := NewMemoryEngine()
	if UnwrapEngine(inner) != Engine(inner) {
		t.Fatal("an unwrapped engine must come back as it is")
	}
}

func TestNewEngineWrapsOnlyDatabaseEngines(t *testing.T) {
	mem, err := NewEngine(Config{Engine: "memory", Manticore: ManticoreConfig{Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := mem.(*MemoryEngine); !ok {
		t.Fatalf("memory engine was wrapped: %T", mem)
	}
	db, err := NewEngine(Config{Engine: "mysql", MySQL: MySQLConfig{Host: "h", Port: 1, User: "u", Database: "d"},
		Manticore: ManticoreConfig{Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("output: memory=%T mysql=%T", mem, db)
	if _, ok := db.(*ManticoreEngine); !ok {
		t.Fatalf("mysql engine with manticore enabled is %T", db)
	}
	plain, _ := NewEngine(Config{Engine: "mysql", MySQL: MySQLConfig{Host: "h", Port: 1, User: "u", Database: "d"}})
	if _, ok := plain.(*MySQLEngine); !ok {
		t.Fatalf("manticore off must leave the engine as it is, got %T", plain)
	}
}

// TestManticoreStatusBeforeSetup: an index that never connected reports itself
// down, without asking Manticore for a count, and keeps the DSN off the page.
func TestManticoreStatusBeforeSetup(t *testing.T) {
	dsn := "enode:secret@tcp(127.0.0.1:1)/"
	m := newTestManticore(t, ManticoreConfig{Enabled: true, DSN: dsn})
	m.setError(fmt.Errorf("connecting to %s: invalid connection", dsn))
	m.lost(3, fmt.Errorf("writing 3 source(s): broken pipe"))
	st := m.Status()
	t.Logf("output: %+v", st)
	if st.Up || st.Ready || st.Filling || st.Documents != -1 || st.Dropped != 3 || !st.Dirty {
		t.Fatalf("status %+v", st)
	}
	m.setError(fmt.Errorf("connecting to %s: invalid connection", dsn))
	st = m.Status()
	t.Logf("output: last error %q at %s", st.LastError, st.LastErrorAt)
	if strings.Contains(st.LastError, "secret") || !strings.Contains(st.LastError, "invalid connection") || st.LastErrorAt.IsZero() {
		t.Fatalf("last error %q", st.LastError)
	}
	m.setError(nil)
	if st = m.Status(); st.LastError != "" || !st.LastErrorAt.IsZero() {
		t.Fatalf("a cleared error is still reported: %q", st.LastError)
	}
}

// TestManticoreFirstPassDelay: a restart rewrites a filled index only once its
// last pass is an interval old, and fills an unfinished one at once.
func TestManticoreFirstPassDelay(t *testing.T) {
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name      string
		ready     bool
		interval  time.Duration
		finished  time.Time
		wantDelay time.Duration
		wantSched bool
	}{
		{name: "no finished pass fills at once", interval: 24 * time.Hour, wantSched: true},
		{name: "no finished pass fills even with the periodic pass off", wantSched: true},
		{name: "recent pass waits for the rest of the interval", ready: true, interval: 24 * time.Hour,
			finished: now.Add(-3 * time.Hour), wantDelay: 21 * time.Hour, wantSched: true},
		{name: "overdue pass runs at once", ready: true, interval: 24 * time.Hour,
			finished: now.Add(-30 * time.Hour), wantSched: true},
		{name: "periodic pass off schedules none", ready: true, finished: now.Add(-30 * time.Hour)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newTestManticore(t, ManticoreConfig{Enabled: true})
			m.cfg.ReconcileInterval = tc.interval
			m.ready.Store(tc.ready)
			m.lastPass = ManticorePass{Number: 1, Finished: tc.finished}
			delay, sched := m.firstPassDelay(now)
			t.Logf("input: ready=%v interval=%s finished=%s, output: delay=%s scheduled=%v",
				tc.ready, tc.interval, tc.finished.Format(time.RFC3339), delay, sched)
			if delay != tc.wantDelay || sched != tc.wantSched {
				t.Fatalf("got %s %v, want %s %v", delay, sched, tc.wantDelay, tc.wantSched)
			}
		})
	}
}

// TestMergeFiles: the sides of a split OR are merged one file per hash and size,
// in order, up to the limit.
func TestMergeFiles(t *testing.T) {
	a := []File{{Hash: fileHash(1), Size: 1, Name: "a"}, {Hash: fileHash(2), Size: 2, Name: "b"}}
	b := []File{{Hash: fileHash(2), Size: 2, Name: "b again"}, {Hash: fileHash(2), Size: 3, Name: "b other size"}, {Hash: fileHash(3), Size: 1, Name: "c"}}
	names := func(files []File) []string {
		out := []string{}
		for _, f := range files {
			out = append(out, f.Name)
		}
		return out
	}
	got := names(mergeFiles(a, b, 10))
	t.Logf("input: %v + %v, output: %v", names(a), names(b), got)
	if want := []string{"a", "b", "b other size", "c"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := names(mergeFiles(a, b, 3)); len(got) != 3 {
		t.Fatalf("limit 3: got %v", got)
	}
}
