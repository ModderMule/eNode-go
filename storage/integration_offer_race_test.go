package storage

import (
	"context"
	"fmt"
	"io"
	"testing"
	"time"
)

// Two offers that overlap while their files are new. The first one reserves its ids,
// then waits on a file a third writer has not committed yet; meanwhile the second
// stores files under higher ids. When the first goes on, it meets one of those as a
// duplicate, and MariaDB must not number the files behind it from that id on: they
// would collide with the second offer's rows and never be stored.
func TestMariaDBOverlappingOffersKeepEveryFile(t *testing.T) {
	requireIntegration(t)
	testOverlappingOffers(t, startMariaDB(t, "enode_race"), false)
}

// The same through the path of a server without INSERT ... RETURNING.
func TestMariaDBOverlappingOffersWithoutReturning(t *testing.T) {
	requireIntegration(t)
	testOverlappingOffers(t, startMariaDB(t, "enode_race_old"), true)
}

func TestMySQLOverlappingOffersKeepEveryFile(t *testing.T) {
	requireIntegration(t)
	engine, _ := startMySQL(t, "enode_race")
	testOverlappingOffers(t, engine, true)
}

func testOverlappingOffers(t *testing.T, engine *MySQLEngine, noReturning bool) {
	t.Helper()
	engine.noReturning.Store(noReturning)
	file := func(n int) File {
		return File{Hash: []byte(fmt.Sprintf("offerrace%07d", n)), Size: uint64(1000 + n),
			Name: fmt.Sprintf("race %d.avi", n), Type: "Video"}
	}
	offer := func(numbers ...int) []File {
		var files []File
		for _, n := range numbers {
			files = append(files, file(n))
		}
		return files
	}
	connect := func(id uint32, hash string) ClientInfo {
		info := ClientInfo{ID: id, IPv4: id, Port: 4662, Hash: []byte(hash)}
		storeID, err := engine.Connect(info)
		if err != nil {
			t.Fatalf("connect %s: %v", hash, err)
		}
		info.StoreID = storeID
		return info
	}
	a, b := connect(101, "offerraceclientA"), connect(102, "offerraceclientB")

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	blocker, err := engine.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	first := file(1)
	if _, err := blocker.ExecContext(ctx, `INSERT INTO files(hash,size) VALUES (?,?)`, first.Hash, first.Size); err != nil {
		t.Fatal(err)
	}

	offerA, offerB := offer(1, 60, 70, 71, 72), offer(60, 61, 62, 63)
	t.Logf("input: noReturning=%v, offer A files 1,60,70,71,72 waits on file 1, offer B stores 60,61,62,63 meanwhile", noReturning)
	// The chunk directly: AddFiles would retry a failed batch file by file and hide it.
	done := make(chan error, 1)
	go func() { done <- engine.addFilesChunk(prepareOfferBatch(offerA), a) }()
	// A is in its INSERT once the server shows the statement running.
	for {
		var waiting int
		if err := engine.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.processlist
			WHERE info LIKE 'INSERT INTO files%' AND id <> CONNECTION_ID()`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	engine.AddFiles(offerB, b)
	if err := blocker.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Errorf("offer A failed as a batch: %v", err)
	}

	for _, c := range []struct {
		name  string
		info  ClientInfo
		files []File
	}{{"A", a, offerA}, {"B", b, offerB}} {
		for _, f := range c.files {
			found := false
			for _, s := range engine.GetSources(f.Hash, f.Size) {
				found = found || s.ID == c.info.ID
			}
			t.Logf("output: offer %s, %s stored with its source=%v", c.name, f.Name, found)
			if !found {
				t.Errorf("offer %s lost %s", c.name, f.Name)
			}
		}
	}
}

// A file missing after its insert must cost the batch a retry, not the whole offer.
func TestMissingFileRowIsNoOutage(t *testing.T) {
	for _, c := range []struct {
		name  string
		err   error
		retry bool
	}{
		{"file row missing", fmt.Errorf("lookup file ids: %w", errFileRowMissing), true},
		{"connection lost", io.ErrUnexpectedEOF, false},
	} {
		got := isDataFallbackError(c.err, mysqlOutage)
		t.Logf("input: %s (%v), output: retry file by file=%v", c.name, c.err, got)
		if got != c.retry {
			t.Errorf("%s: retry=%v, want %v", c.name, got, c.retry)
		}
	}
}
