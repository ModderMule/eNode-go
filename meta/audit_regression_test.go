package meta

import (
	"context"
	"errors"
	"fmt"
	"math"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"enode/storage"

	metav1 "github.com/ModderMule/enodemeta/gen/enode/meta/v1"
)

// TestAuditRegressionCachePanicAndFirstCallerCancel pins:
//  1. A panic inside load() cleans up inflight so subsequent callers never deadlock;
//  2. First caller context cancellation does not block wait or poison coalesced callers
//     when load uses a detached context.
func TestAuditRegressionCachePanicAndFirstCallerCancel(t *testing.T) {
	c := NewCache(CacheLimits{MaxEntries: 16}, 100, time.Minute)

	// 1. Panic inside load() must remove inflight entry cleanly.
	func() {
		defer func() { _ = recover() }()
		_, _ = c.Get(context.Background(), "panic-key", func() ([]storage.File, error) {
			panic("boom")
		})
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		rows, err := c.Get(context.Background(), "panic-key", func() ([]storage.File, error) {
			return []storage.File{{Name: "recovered.mkv"}}, nil
		})
		if err != nil || len(rows) != 1 {
			t.Errorf("post-panic Get failed: rows=%v err=%v", rows, err)
		}
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cache deadlocked forever on key after panic in load()")
	}

	// 2. First caller canceling its context must unblock promptly AND allow a second
	//    coalesced caller to receive the result of the shared load.
	started := make(chan struct{})
	release := make(chan struct{})
	ctx1, cancel1 := context.WithCancel(context.Background())

	var wg sync.WaitGroup
	wg.Add(2)
	var err1 error
	var rows2 []storage.File
	var err2 error

	go func() {
		defer wg.Done()
		_, err1 = c.Get(ctx1, "shared-key", func() ([]storage.File, error) {
			close(started)
			<-release
			return []storage.File{{Name: "shared.mkv"}}, nil
		})
	}()
	<-started
	go func() {
		defer wg.Done()
		rows2, err2 = c.Get(context.Background(), "shared-key", func() ([]storage.File, error) {
			return nil, errors.New("should have coalesced")
		})
	}()
	time.Sleep(15 * time.Millisecond)
	cancel1() // first caller cancels while load is still running
	close(release)
	wg.Wait()

	if !errors.Is(err1, context.Canceled) {
		t.Fatalf("first caller got err=%v, want context.Canceled", err1)
	}
	if err2 != nil || len(rows2) != 1 || rows2[0].Name != "shared.mkv" {
		t.Fatalf("second caller failed: rows=%v err=%v", rows2, err2)
	}
}

// TestAuditRegressionFeedCompactAndShedder verifies that Feed:
//  1. deduplicates release-level metadata & drops lname so 5,000 multi-file rows
//     fit well under 2 MiB;
//  2. supports memguard shedding (Shed/Bytes/Len);
//  3. answers both whole-word and substring queries (e.g. "e02" inside "s01e02")
//     correctly through its inverted index.
func TestAuditRegressionFeedCompactAndShedder(t *testing.T) {
	type shedder interface {
		Shed(keep float64) int64
		Bytes() int64
		Len() int
	}

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	f := newTestFeed(10000)
	const nReleases = 200
	const filesPerRelease = 25 // 1 root + 24 sub-files = 5,000 rows
	changes := make([]*metav1.ReleaseChange, 0, nReleases)
	magnet := "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Some.Very.Long.Release.Name.1080p.BluRay.x264-GROUP&tr=udp%3A%2F%2Ftracker.example.org%3A6969%2Fannounce"
	for i := range nReleases {
		root := torrentEntry(fmt.Sprintf("Series.%03d.Complete.Season.1080p.BluRay.x264-GRP", i), uint32(10+i))
		root.Magnet = magnet
		root.Indexer = "dht-crawler-indexer"
		subs := make([]string, filesPerRelease-1)
		for j := range subs {
			subs[j] = fmt.Sprintf("Season01/series.%03d.s01e%02d.1080p.bluray.mkv", i, j+1)
		}
		pack := packEntries(root, subs...)
		for _, e := range pack {
			e.Magnet = magnet
			e.Indexer = "dht-crawler-indexer"
		}
		changes = append(changes, &metav1.ReleaseChange{
			Seq:       uint64(i + 1),
			CatalogId: pack[0].GetCatalogId(),
			Op:        metav1.ChangeOp_CHANGE_OP_UPSERT,
			Entries:   pack,
		})
	}
	f.apply(&metav1.SubscribeResponse{Reset_: true, Changes: changes, Cursor: nReleases, SnapshotEnd: true, CaughtUp: true})

	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(f)

	var retained int64
	if after.HeapAlloc > before.HeapAlloc {
		retained = int64(after.HeapAlloc - before.HeapAlloc)
	}
	if retained > 2_200_000 {
		t.Errorf("5000 feed rows retained %d bytes (> 2.2 MB); Feed not compacted", retained)
	}

	// Substring query inside a sub-file name must still match via inverted index.
	expr := node(storage.SearchAnd, text("series.042"), text("e12"))
	got := f.Match(expr, []string{"series.042", "e12"}, 10)
	if len(got) != 1 || !strings.Contains(got[0].Name, "s01e12") {
		t.Fatalf("substring match = %s, want series.042 s01e12", fileNames(got))
	}

	sh, ok := any(f).(shedder)
	if !ok {
		t.Fatalf("Feed does not implement memguard.Shedder (Shed/Bytes/Len)")
	}
	if sh.Bytes() <= 0 || sh.Len() != nReleases*filesPerRelease {
		t.Fatalf("before shed: bytes=%d len=%d", sh.Bytes(), sh.Len())
	}
	freed := sh.Shed(0.5)
	if freed <= 0 || sh.Len() >= nReleases*filesPerRelease {
		t.Fatalf("Shed(0.5) freed=%d len=%d, expected reduction", freed, sh.Len())
	}
}

// TestAuditRegressionSourceCountersFetchersHLL verifies sourceCounters counts
// distinct client fetchers in fixed ~16 KiB memory (HyperLogLog) instead of
// retaining a 100k-entry string map.
func TestAuditRegressionSourceCountersFetchersHLL(t *testing.T) {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	var c sourceCounters
	const n = 50_000
	for i := range n {
		c.recordFetch(fmt.Sprintf("ip:10.%d.%d.%d", (i>>16)&255, (i>>8)&255, i&255))
	}

	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(&c)

	var retained int64
	if after.HeapAlloc > before.HeapAlloc {
		retained = int64(after.HeapAlloc - before.HeapAlloc)
	}
	if retained > 128<<10 {
		t.Errorf("50,000 fetchers retained %d bytes (> 128 KiB); still storing string map", retained)
	}
	got, capped := c.fetcherCount()
	if capped {
		t.Errorf("capped=%t, want false for HLL estimator", capped)
	}
	relErr := math.Abs(float64(got)-float64(n)) / float64(n)
	if relErr > 0.05 {
		t.Errorf("fetcherCount=%d (relErr=%.4f), want within 5%% of %d", got, relErr, n)
	}
}
