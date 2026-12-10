package spamfilter

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

	"enode/logging"
)

func TestPart3ObserveConcurrentAndPruneFastPath(t *testing.T) {
	d := New()
	now := time.Unix(1700000000, 0)
	var mu sync.Mutex
	d.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	logPath := filepath.Join(t.TempDir(), "verdicts.jsonl")
	if err := d.SetLog(logPath, logging.RotateOptions{MaxSizeMB: 1}); err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	// Concurrent clean + flagged observations across goroutines.
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var s Session
			pub := Publisher{Address: "198.51.100.1"}
			clean := Record{Hash: []byte{byte(id), 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, Name: "ordinary_document.pdf", Size: 500000}
			bad := Record{Hash: []byte{byte(id), 0xff, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, Name: "Movie.avi", Size: 734003200, Type: "Video", LengthSec: 10, BitrateKbps: 5, Codec: "xvid"}
			for range 20 {
				d.Observe(&s, pub, []Record{clean})
			}
			d.Observe(&s, pub, []Record{bad})
		}(g)
	}
	wg.Wait()
	listedBefore := len(d.Files(0))

	// Advance past detectionTTL and send a single clean observation -> prune fast-path must trigger.
	mu.Lock()
	now = now.Add(detectionTTL + 2*time.Minute)
	mu.Unlock()
	var sClean Session
	d.Observe(&sClean, Publisher{Address: "198.51.100.2"}, []Record{{Hash: make([]byte, 16), Name: "clean.txt", Size: 100}})
	listedAfter := len(d.Files(0))

	t.Logf("input: 8 concurrent goroutines (20 clean + 1 bad each), then clean observe after TTL; output: listedBefore=%d listedAfter=%d assessed=%d",
		listedBefore, listedAfter, d.Stats().Assessed)
	if listedBefore != 8 {
		t.Fatalf("listedBefore=%d, want 8", listedBefore)
	}
	if listedAfter != 0 {
		t.Fatalf("listedAfter=%d, want 0 (prune must run on clean fast path once pruneEvery elapses)", listedAfter)
	}
}
