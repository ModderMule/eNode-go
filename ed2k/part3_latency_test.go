package ed2k

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"enode/storage"
)

func TestPart3ReadCacheSingleflightInvalidationAndShed(t *testing.T) {
	eng := &countingSourceEngine{
		MemoryEngine: storage.NewMemoryEngine(),
		delay:        25 * time.Millisecond,
	}
	c := storage.ClientInfo{Hash: make([]byte, 16), ID: 0x01020304, Port: 4662}
	c.Hash[0] = 1
	_, _ = eng.Connect(c)
	h := [16]byte{0x42}
	eng.AddFiles([]storage.File{{Hash: h[:], Name: "popular.mkv", Size: 4096}}, c)

	rc := newReadCacheWithEnabled(true)
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			srcs := rc.getSources(eng, h[:], 4096)
			if len(srcs) != 1 {
				t.Errorf("got %d sources, want 1", len(srcs))
			}
		}()
	}
	wg.Wait()
	callsAfterBurst := eng.getSourcesCalls.Load()
	// Warm hit should cost 0 extra calls.
	_ = rc.getSources(eng, h[:], 4096)
	callsAfterHit := eng.getSourcesCalls.Load()
	// Invalidate and fetch again -> must hit engine once more.
	rc.invalidateHashes([]storage.File{{Hash: h[:]}})
	_ = rc.getSources(eng, h[:], 4096)
	callsAfterInvalidate := eng.getSourcesCalls.Load()

	// Verify Shed drops cached entries and frees bytes.
	bytesBefore := rc.Bytes()
	freed := rc.Shed(0)
	bytesAfter := rc.Bytes()

	t.Logf("input: 20 concurrent GetSources + warm hit + invalidate + Shed(0); output: burstCalls=%d hitCalls=%d afterInv=%d bytes=%d->%d freed=%d",
		callsAfterBurst, callsAfterHit, callsAfterInvalidate, bytesBefore, bytesAfter, freed)
	if callsAfterBurst != 1 {
		t.Fatalf("singleflight failed: %d engine calls for 20 concurrent requests, want 1", callsAfterBurst)
	}
	if callsAfterHit != 1 {
		t.Fatalf("warm cache hit still called engine: %d", callsAfterHit)
	}
	if callsAfterInvalidate != 2 {
		t.Fatalf("invalidateHash did not force refresh: calls=%d, want 2", callsAfterInvalidate)
	}
	if bytesBefore <= 0 || freed <= 0 || bytesAfter != 0 {
		t.Fatalf("Shed(0) did not clear cache: before=%d freed=%d after=%d", bytesBefore, freed, bytesAfter)
	}
}

func TestPart3CounterCacheStaleWhileRevalidateAndConcurrent(t *testing.T) {
	eng := &slowCountsEngine{
		MemoryEngine: storage.NewMemoryEngine(),
		delay:        60 * time.Millisecond,
		clients:      10,
		files:        100,
	}
	cc := newCounterCache(eng, 20*time.Millisecond)
	cc.staleWhileRevalidate = true

	// Cold read must run ClientsCountChecked and FilesCountEstimateChecked concurrently (~60ms, not ~120ms).
	startCold := time.Now()
	c1, f1 := cc.Counts()
	coldDur := time.Since(startCold)

	// Wait past TTL and bump backend counts.
	time.Sleep(30 * time.Millisecond)
	eng.mu.Lock()
	eng.clients, eng.files = 25, 250
	eng.mu.Unlock()

	// Warm stale read must return immediately (< 20ms) with stale values while refreshing async.
	startStale := time.Now()
	c2, f2 := cc.Counts()
	staleDur := time.Since(startStale)

	// Wait for background refresh to complete, then read refreshed counts.
	time.Sleep(100 * time.Millisecond)
	c3, f3 := cc.Counts()

	t.Logf("input: 60ms engine delay, 20ms TTL; output: cold=(%d,%d) in %v, stale=(%d,%d) in %v, refreshed=(%d,%d)",
		c1, f1, coldDur, c2, f2, staleDur, c3, f3)
	if c1 != 10 || f1 != 100 {
		t.Fatalf("cold counts=(%d,%d), want (10,100)", c1, f1)
	}
	if coldDur >= 110*time.Millisecond {
		t.Fatalf("cold refresh appears sequential (%v >= 110ms for 60ms queries)", coldDur)
	}
	if c2 != 10 || f2 != 100 || staleDur >= 25*time.Millisecond {
		t.Fatalf("stale-while-revalidate blocked or wrong: (%d,%d) in %v", c2, f2, staleDur)
	}
	if c3 != 25 || f3 != 250 {
		t.Fatalf("background refresh did not update counts: (%d,%d), want (25,250)", c3, f3)
	}
}

func TestPart3MetaSearchEarlyCancelOnCap(t *testing.T) {
	rt := NewServerRuntime(TCPRuntimeConfig{}, UDPRuntimeConfig{}, storage.NewMemoryEngine())
	cancelled := make(chan struct{}, 1)
	rt.SetMetaSearcher(&blockingMetaSearcher{cancelled: cancelled}, true)

	metaCh, cancel := rt.startMetaSearch(&storage.SearchExpr{}, true, true)
	local := make([]storage.File, 100)
	for i := range local {
		h := make([]byte, 16)
		h[0] = byte(i + 1)
		local[i] = storage.File{Hash: h, Name: "local.bin"}
	}

	start := time.Now()
	merged := mergeMetaResultsCapped(local, metaCh, cancel, 100)
	elapsed := time.Since(start)

	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("meta search context was not cancelled when local results met cap")
	}
	t.Logf("input: 100 local files with cap=100 + blocking meta searcher; output: merged=%d in %v (cancelled=true)", len(merged), elapsed)
	if len(merged) != 100 || elapsed >= 50*time.Millisecond {
		t.Fatalf("mergeMetaResultsCapped waited or truncated: len=%d elapsed=%v", len(merged), elapsed)
	}
}

func TestPart3AsyncDisconnectPerHashSerialization(t *testing.T) {
	eng := &blockingDisconnectEngine{
		MemoryEngine: storage.NewMemoryEngine(),
		started:      make(chan struct{}, 1),
		release:      make(chan struct{}),
	}
	rt := NewServerRuntime(TCPRuntimeConfig{}, UDPRuntimeConfig{}, eng)
	rt.asyncDisconnect = true
	rt.startDisconnectWorkers()

	var h [16]byte
	h[0] = 0x77
	info := storage.ClientInfo{Hash: h[:], StoreID: 1}
	rt.dispatchDisconnect(info)

	<-eng.started // Disconnect is now in-flight on a background worker.
	waited := make(chan struct{})
	go func() {
		rt.waitPendingDisconnect(h[:])
		close(waited)
	}()

	select {
	case <-waited:
		t.Fatal("waitPendingDisconnect returned before in-flight Disconnect completed")
	case <-time.After(30 * time.Millisecond):
	}
	close(eng.release)
	select {
	case <-waited:
	case <-time.After(time.Second):
		t.Fatal("waitPendingDisconnect did not unblock after Disconnect finished")
	}
	rt.DrainDisconnects(time.Second)
	t.Logf("input: async Disconnect for hash %x; output: calls=%d serialized=true", h[:4], eng.disconnectCalls.Load())
	if eng.disconnectCalls.Load() != 1 {
		t.Fatalf("disconnect calls=%d, want 1", eng.disconnectCalls.Load())
	}
}

func TestPart3TCPSearchRateLimitAndStructSize(t *testing.T) {
	size := unsafe.Sizeof(tcpClient{})
	rt := NewServerRuntime(TCPRuntimeConfig{SearchRateLimitPerMinute: 3}, UDPRuntimeConfig{}, storage.NewMemoryEngine())
	c := &tcpClient{server: rt, connectedAt: time.Now()}

	allowed := 0
	for range 5 {
		if c.allowTCPSearch() {
			allowed++
		}
	}
	// Negative limit disables the cap.
	rtUnlimited := NewServerRuntime(TCPRuntimeConfig{SearchRateLimitPerMinute: -1}, UDPRuntimeConfig{}, storage.NewMemoryEngine())
	c2 := &tcpClient{server: rtUnlimited, connectedAt: time.Now()}
	unlimitedAllowed := 0
	for range 10 {
		if c2.allowTCPSearch() {
			unlimitedAllowed++
		}
	}

	t.Logf("input: limit=3 (5 reqs), limit=-1 (10 reqs); output: allowed=%d unlimited=%d sizeof(tcpClient)=%d",
		allowed, unlimitedAllowed, size)
	if allowed != 3 {
		t.Fatalf("allowed=%d, want 3", allowed)
	}
	if unlimitedAllowed != 10 {
		t.Fatalf("unlimitedAllowed=%d, want 10", unlimitedAllowed)
	}
	if size > 448 {
		t.Fatalf("sizeof(tcpClient)=%d exceeds 448-byte budget", size)
	}
}

type countingSourceEngine struct {
	*storage.MemoryEngine
	delay           time.Duration
	getSourcesCalls atomic.Int64
}

func (e *countingSourceEngine) GetSources(hash []byte, size uint64) []storage.Source {
	e.getSourcesCalls.Add(1)
	if e.delay > 0 {
		time.Sleep(e.delay)
	}
	return e.MemoryEngine.GetSources(hash, size)
}

type slowCountsEngine struct {
	*storage.MemoryEngine
	delay   time.Duration
	mu      sync.Mutex
	clients int
	files   int
}

func (e *slowCountsEngine) ClientsCountChecked() (int, error) {
	time.Sleep(e.delay)
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.clients, nil
}

func (e *slowCountsEngine) FilesCountEstimateChecked() (int, error) {
	time.Sleep(e.delay)
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.files, nil
}

type blockingMetaSearcher struct {
	cancelled chan struct{}
}

func (b *blockingMetaSearcher) Search(ctx context.Context, _ *storage.SearchExpr, _, _ bool) []storage.File {
	<-ctx.Done()
	select {
	case b.cancelled <- struct{}{}:
	default:
	}
	return nil
}

func (b *blockingMetaSearcher) AdvertisedFiles() int      { return 0 }
func (b *blockingMetaSearcher) NetworkUsers(_ string) int { return 0 }

type blockingDisconnectEngine struct {
	*storage.MemoryEngine
	started         chan struct{}
	release         chan struct{}
	disconnectCalls atomic.Int64
}

func (e *blockingDisconnectEngine) Disconnect(info storage.ClientInfo) {
	e.disconnectCalls.Add(1)
	select {
	case e.started <- struct{}{}:
	default:
	}
	<-e.release
	e.MemoryEngine.Disconnect(info)
}
