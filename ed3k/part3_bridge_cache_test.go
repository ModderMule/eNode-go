package ed3k

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"enode/storage"
)

func TestPart3BridgeNegativeAndPositiveCache(t *testing.T) {
	ctx := context.Background()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	mem := storage.NewMemoryEngine()
	store := &countingBridgeStore{Ed3kStore: mem}

	now := time.Now()
	presentHash := [16]byte{0x11, 0x22}
	absentHash := [16]byte{0x99, 0x88}
	nodeID := [16]byte{0x05}
	root := [32]byte{0xaa}
	var fileTarget [16]byte
	copy(fileTarget[:], root[:16])
	ep := netip.MustParseAddrPort("198.51.100.9:4662")
	_, _ = mem.StoreEd3kSource(ctx, storage.Ed3kSource{
		Target: fileTarget, NodeID: nodeID, Peer: []byte("p"), Host: ep.String(), Site: ep.String(),
		EP4: ep, ED2K: true, LifetimeEnd: now.Add(time.Hour),
	}, storage.DefaultEd3kLimits, now)
	_, _ = mem.StoreEd3kKeyword(ctx, storage.Ed3kKeyword{
		Target: [16]byte{1}, Root: root, PubKey: [32]byte{0x05}, PublisherID: nodeID,
		Signed: []byte{1}, ED2K: presentHash[:], Host: ep.String(), Site: ep.String(),
		Expires: now.Add(time.Hour),
	}, storage.DefaultEd3kLimits, now, nil)

	n, err := New(Config{Key: priv, Network: testNet, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	defer n.bridge.close()
	// Stub dial so no real network call runs.
	n.bridge.dial = func(context.Context, netip.AddrPort) error { return nil }

	for range 20 {
		if got := n.BridgeSources(ctx, absentHash, 5); len(got) != 0 {
			t.Fatalf("absent hash returned %d sources", len(got))
		}
	}
	absentCalls := store.calls.Load()

	store.calls.Store(0)
	for range 10 {
		_ = n.BridgeSources(ctx, presentHash, 5)
	}
	presentCalls := store.calls.Load()

	t.Logf("input: 20 absent + 10 present BridgeSources queries; output: absentDBCalls=%d presentDBCalls=%d",
		absentCalls, presentCalls)
	if absentCalls != 1 {
		t.Fatalf("negative bridge cache missed: %d DB calls for 20 absent queries, want 1", absentCalls)
	}
	if presentCalls != 1 {
		t.Fatalf("positive bridge cache missed: %d DB calls for 10 present queries, want 1", presentCalls)
	}
}

type countingBridgeStore struct {
	storage.Ed3kStore
	calls atomic.Int64
}

func (c *countingBridgeStore) Ed3kBridge(ctx context.Context, ed2k [16]byte, limit int, now time.Time) ([]storage.Ed3kBridgeSource, error) {
	c.calls.Add(1)
	return c.Ed3kStore.Ed3kBridge(ctx, ed2k, limit, now)
}
