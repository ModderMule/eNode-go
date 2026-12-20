package storage

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// A file without sources goes once it has been so for ZeroSourceFileAge, however many
// sizes its hash has, and a new offer starts the time over.
func TestMemoryZeroSourceFileLifetime(t *testing.T) {
	m, owner, file := idleMemoryFile(t)
	opts := CleanupOptions{KeepZeroSourceFiles: true, ZeroSourceFileAge: 48 * time.Hour}
	sweep := func(step string, wantRemoved, wantLeft int) {
		t.Helper()
		res, err := m.CleanupStale(time.Hour, opts)
		t.Logf("%s: input age limit=%s -> output removed=%d left=%d err=%v", step, opts.ZeroSourceFileAge, res.Files, m.FilesCount(), err)
		if err != nil || res.Files != wantRemoved || m.FilesCount() != wantLeft {
			t.Fatalf("%s: removed %d, left %d, want %d and %d", step, res.Files, m.FilesCount(), wantRemoved, wantLeft)
		}
	}
	sweep("first sweep", 0, 2)
	ageMemoryFile(m, file, 47*time.Hour)
	sweep("47h idle", 0, 2)

	var err error
	if owner.StoreID, err = m.Connect(owner); err != nil {
		t.Fatal(err)
	}
	m.AddFile(file, owner)
	sweep("offered again", 0, 2)
	m.Disconnect(owner)
	sweep("idle again", 0, 2)
	if since := m.idleSinceLocked(m.files[hashArray(file.Hash)]); time.Since(time.Unix(since, 0)) > time.Minute {
		t.Fatalf("idle since %d, want the time to start over", since)
	}
	ageMemoryFile(m, file, 49*time.Hour)
	sweep("49h idle", 2, 0)
}

// Zero keeps files forever.
func TestMemoryZeroSourceFileForever(t *testing.T) {
	m, _, file := idleMemoryFile(t)
	ageMemoryFile(m, file, 10000*time.Hour)
	res, err := m.CleanupStale(time.Hour, CleanupOptions{KeepZeroSourceFiles: true})
	t.Logf("input: 10000h idle, ZeroSourceFileAge=0 -> output: %+v err=%v", res, err)
	if err != nil || res.Files != 0 {
		t.Fatalf("removed %d files, want 0", res.Files)
	}
}

// The lifetime survives a restart from a snapshot and a handover.
func TestMemoryZeroSourceFileLifetimeSurvivesRestart(t *testing.T) {
	m, _, file := idleMemoryFile(t)
	ageMemoryFile(m, file, 49*time.Hour)
	want := m.idleSinceLocked(m.files[hashArray(file.Hash)])

	path := filepath.Join(t.TempDir(), "s.gob")
	if _, err := m.WriteSnapshot(path, true); err != nil {
		t.Fatal(err)
	}
	loaded := NewMemoryEngine()
	if _, err := loaded.LoadSnapshot(path); err != nil {
		t.Fatal(err)
	}
	var stream bytes.Buffer
	if err := m.ExportHandoff(&stream); err != nil {
		t.Fatal(err)
	}
	taken := NewMemoryEngine()
	if err := taken.ImportHandoff(&stream); err != nil {
		t.Fatal(err)
	}
	for name, e := range map[string]*MemoryEngine{"snapshot": loaded, "handoff": taken} {
		got := e.idleSinceLocked(e.files[hashArray(file.Hash)])
		res, err := e.CleanupStale(time.Hour, CleanupOptions{KeepZeroSourceFiles: true, ZeroSourceFileAge: 48 * time.Hour})
		t.Logf("%s: input idle since %d -> output %d, sweep %+v err=%v", name, want, got, res, err)
		if got != want || res.Files != 2 {
			t.Fatalf("%s: idle since %d, removed %d; want %d and 2", name, got, res.Files, want)
		}
	}
}

// A disconnect dates the sources, so a session open for longer than maxAge does not
// lose its files to the next sweep.
func TestMySQLDisconnectDatesSources(t *testing.T) {
	requireIntegration(t)
	engine, db := startMySQL(t, "enode_disconnect_dates")
	gone, old, _ := zeroSourceFixture(t, engine)
	var err error
	if gone.StoreID, err = engine.Connect(gone); err != nil {
		t.Fatal(err)
	}
	engine.AddFiles([]File{old}, gone)
	mustExec(t, db, `UPDATE sources SET time_offer = NOW() - INTERVAL 72 HOUR`)
	engine.Disconnect(gone)
	res, err := engine.CleanupStale(48*time.Hour, CleanupOptions{})
	var left int
	if serr := db.QueryRow(`SELECT COUNT(*) FROM sources s JOIN files f ON f.id = s.id_file WHERE f.hash = ?`, old.Hash).Scan(&left); serr != nil {
		t.Fatal(serr)
	}
	t.Logf("input: offered 72h ago, disconnected now, maxAge=48h -> output: %+v err=%v, sources left=%d", res, err, left)
	if err != nil || left != 1 {
		t.Fatalf("%d sources left, want 1", left)
	}
}

func TestMySQLKeepsZeroSourceFilesSearchable(t *testing.T) {
	requireIntegration(t)
	engine, db := startMySQL(t, "enode_kept_files")
	checkKeptFilesSQL(t, engine, db)
}

func TestMariaDBKeepsZeroSourceFilesSearchable(t *testing.T) {
	requireIntegration(t)
	engine := startMariaDB(t, "enode_kept_files")
	checkKeptFilesSQL(t, engine, engine.db)
}

func checkKeptFilesSQL(t *testing.T, engine *MySQLEngine, db *sql.DB) {
	t.Helper()
	age := func(hours int) {
		for _, q := range []string{`UPDATE clients SET time_login = NOW() - INTERVAL %d HOUR WHERE online = 0`,
			`UPDATE sources SET time_offer = NOW() - INTERVAL %d HOUR WHERE online = 0`,
			`UPDATE files SET time_offer = NOW() - INTERVAL %d HOUR`} {
			mustExec(t, db, fmt.Sprintf(q, hours))
		}
	}
	counts := func() (files, sources, counted int) {
		if err := db.QueryRow(`SELECT (SELECT COUNT(*) FROM files), (SELECT COUNT(*) FROM sources),
			(SELECT COALESCE(SUM(sources), 0) FROM files)`).Scan(&files, &sources, &counted); err != nil {
			t.Fatal(err)
		}
		return
	}
	checkKeptFiles(t, engine, age, counts)
}

func TestMongoKeepsZeroSourceFilesSearchable(t *testing.T) {
	requireIntegration(t)
	engine := startMongoEngine(t, "enode_kept_files")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	age := func(hours int) {
		when := time.Now().Add(-time.Duration(hours) * time.Hour)
		for _, u := range []struct {
			collection, field string
			filter            bson.M
		}{{"clients", "time_login", bson.M{"online": false}}, {"sources", "time_offer", bson.M{"online": false}}, {"files", "time_offer", bsonAll()}} {
			if _, err := engine.db.Collection(u.collection).UpdateMany(ctx, u.filter, bsonSetTime(u.field, when)); err != nil {
				t.Fatal(err)
			}
		}
	}
	counts := func() (files, sources, counted int) {
		nf, err := engine.db.Collection("files").CountDocuments(ctx, bsonAll())
		if err != nil {
			t.Fatal(err)
		}
		ns, err := engine.db.Collection("sources").CountDocuments(ctx, bsonAll())
		if err != nil {
			t.Fatal(err)
		}
		var docs []struct {
			Sources int `bson:"sources"`
		}
		cur, err := engine.db.Collection("files").Find(ctx, bsonAll())
		if err == nil {
			err = cur.All(ctx, &docs)
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range docs {
			counted += d.Sources
		}
		return int(nf), int(ns), counted
	}
	checkKeptFiles(t, engine, age, counts)
}

// checkKeptFiles takes files through their whole life on a database engine: two
// sources that expire, the time without any, a new offer, and the end.
func checkKeptFiles(t *testing.T, engine Engine, age func(hours int), counts func() (files, sources, counted int)) {
	t.Helper()
	const n = 5
	keep := CleanupOptions{KeepZeroSourceFiles: true, ZeroSourceFileAge: 168 * time.Hour, BatchSize: 2}
	var files []File
	for i := range n {
		files = append(files, File{Hash: []byte(fmt.Sprintf("keptfile%08d", i)), Size: uint64(100 + i), Name: fmt.Sprintf("keepsake %d.avi", i), Completed: 1})
	}
	a := ClientInfo{ID: 901, IPv4: 0x0100007f, Port: 4662, Hash: []byte("aaaaaaaaaaaaaaaa")}
	b := ClientInfo{ID: 902, IPv4: 0x0200007f, Port: 4663, Hash: []byte("bbbbbbbbbbbbbbbb")}
	session := func(c *ClientInfo, offer []File) {
		var err error
		if c.StoreID, err = engine.Connect(*c); err != nil {
			t.Fatal(err)
		}
		engine.AddFiles(offer, *c)
		engine.Disconnect(*c)
	}
	check := func(step string, opts CleanupOptions, found, rows, counted int) {
		t.Helper()
		res, err := engine.CleanupStale(48*time.Hour, opts)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		hits := engine.FindBySearch(textLeaf("keepsake"))
		f, s, c := counts()
		t.Logf("%s: input keep=%t age=%s -> output swept %+v; search finds %d, files=%d source rows=%d counted=%d",
			step, opts.KeepZeroSourceFiles, opts.ZeroSourceFileAge, res, len(hits), f, s, c)
		if len(hits) != found || f != found || s != rows || c != counted {
			t.Fatalf("%s: want found=files=%d rows=%d counted=%d", step, found, rows, counted)
		}
		sum := 0
		for _, h := range hits {
			sum += int(h.Sources)
			if srcs := engine.GetSources(h.Hash, h.Size); len(srcs) != 0 {
				t.Fatalf("%s: GetSources returned %+v for a file nobody shares", step, srcs)
			}
		}
		if sum != counted {
			t.Fatalf("%s: results show %d sources, want %d", step, sum, counted)
		}
	}
	session(&a, files)
	session(&b, files)
	check("sources still held", keep, n, 2*n, 2*n)
	age(72)
	check("sources expired", keep, n, n, 0)
	check("second sweep changes nothing", keep, n, n, 0)
	session(&a, files[:2])
	check("two offered again", keep, n, n+2, 2)
	age(100)
	check("their source expired again", keep, n, n, 0)
	age(169)
	check("past the file lifetime", keep, 0, 0, 0)

	// Equal lifetimes need no kept row, and off removes rows kept before.
	session(&a, files)
	age(49)
	check("equal lifetimes", CleanupOptions{KeepZeroSourceFiles: true, ZeroSourceFileAge: 48 * time.Hour}, 0, 0, 0)
	session(&a, files)
	age(10000)
	check("forever", CleanupOptions{KeepZeroSourceFiles: true}, n, n, 0)
	check("switched off", CleanupOptions{}, 0, 0, 0)
}

// idleMemoryFile returns an engine with one hash at two sizes, offered by a session
// that has left.
func idleMemoryFile(t *testing.T) (*MemoryEngine, ClientInfo, File) {
	t.Helper()
	m := NewMemoryEngine()
	owner := ClientInfo{Hash: []byte("0123456789abcdef"), ID: 0x0100007F, Port: 4662}
	var err error
	if owner.StoreID, err = m.Connect(owner); err != nil {
		t.Fatal(err)
	}
	file := File{Hash: []byte("fedcba9876543210"), Size: 1024, Name: "foo.bin"}
	other := file
	other.Size = 2048
	m.AddFiles([]File{file, other}, owner)
	m.Disconnect(owner)
	return m, owner, file
}

func ageMemoryFile(m *MemoryEngine, file File, age time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.setIdleSinceLocked(m.files[hashArray(file.Hash)], time.Now().Add(-age).Unix())
}

func mustExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}
