package ed3k

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"testing"
	"time"

	"enode/ed3k/ed3kpb"
	"enode/ed3k/ident"
	"enode/ed3k/transport"
	"enode/ed3k/wire"
	"enode/storage"
)

// TestAuditRegressionRelayPerPairBeforePerLeaf verifies one initiator IP cannot
// drain a leaf's 30/min perLeaf relay budget before its own 3/min perPair cap.
func TestAuditRegressionRelayPerPairBeforePerLeaf(t *testing.T) {
	n := startNode(t)
	leaf := dial(t, n)
	leaf.hello(3)
	leaf.exchange(wire.TypeRelay, &ed3kpb.Relay{Reserve: true})
	attacker := dial(t, n)
	attacker.hello(1)

	// Send 35 punches from one attacker host (limit 3/min perPair).
	// Before fix: perLeaf (30/min) is consumed first, so all 30 perLeaf tokens are drained!
	punch := &ed3kpb.Punch{
		PeerId: leaf.id[:],
		Ep4:    ident.EncodeEndpoint(netip.MustParseAddrPort("127.0.0.1:4662")),
		Nonce:  1,
	}
	for range 35 {
		st, err := attacker.c.OpenStreamSync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		_ = wire.WriteFrame(st, wire.TypePunch, punch)
		_ = st.Close()
		// Read quickly only for BUSY replies (first 3 wait up to punchWait unless leaf answers;
		// answer them from leaf or simply close leaf? Even simpler: let leaf reject with DENIED!).
		_ = st.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		_, _ = wire.ReadFrame(wire.NewReader(st))
		st.CancelRead(0)
	}
	// After 35 attempts from attacker (perPair=3), leaf should still have perLeaf tokens left.
	if !n.relay.perLeaf.Allow(leaf.id.String()) {
		t.Fatalf("one attacker IP exhausted leaf %s's entire 30/min perLeaf relay budget", leaf.id)
	}
}

// TestAuditRegressionBudgetHostLimitAndBounds verifies budget checks host rate
// limit before polluting newNode and does not append refused timestamps unboundedly.
func TestAuditRegressionBudgetHostLimitAndBounds(t *testing.T) {
	b := newBudget(Budget{MaxConns: 1000, PerHost: 256, PerSite: 1024, NewPerHostMin: 5, NewPerNodeIDMin: 10}, false)
	host := netip.MustParseAddr("198.51.100.9")
	now := time.Now()
	for i := range 50 {
		var id ident.NodeID
		id[0] = byte(i + 1)
		b.admit(id, host, now)
	}
	hk := ident.HostKey(host, false)
	if got := len(b.newHost[hk]); got > b.cfg.NewPerHostMin+1 {
		t.Fatalf("refused attempts grew newHost slice unboundedly: len=%d (limit %d)", got, b.cfg.NewPerHostMin)
	}
	if got := len(b.newNode); got > b.cfg.NewPerHostMin {
		t.Fatalf("host-rate-limited attempts polluted newNode map with %d entries (want <= %d)", got, b.cfg.NewPerHostMin)
	}
}

// TestAuditRegressionTransportWindowCaps pins bounded QUIC receive windows.
func TestAuditRegressionTransportWindowCaps(t *testing.T) {
	qc := transport.QUICConfig(transport.IdleIndex)
	if qc.MaxStreamReceiveWindow == 0 || qc.MaxStreamReceiveWindow > 1<<20 {
		t.Fatalf("MaxStreamReceiveWindow = %d, want >0 and <= 1 MiB", qc.MaxStreamReceiveWindow)
	}
	if qc.MaxConnectionReceiveWindow == 0 || qc.MaxConnectionReceiveWindow > 2<<20 {
		t.Fatalf("MaxConnectionReceiveWindow = %d, want >0 and <= 2 MiB", qc.MaxConnectionReceiveWindow)
	}
}

type failOnCallBridgeStore struct {
	storage.Ed3kStore
	called bool
}

func (f *failOnCallBridgeStore) Ed3kBridge(ctx context.Context, ed2k [16]byte, limit int, now time.Time) ([]storage.Ed3kBridgeSource, error) {
	f.called = true
	return nil, nil
}

// TestAuditRegressionBridgeLimitZero verifies BridgeSources(limit <= 0) returns
// nil without issuing an unbounded store query.
func TestAuditRegressionBridgeLimitZero(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	st := &failOnCallBridgeStore{Ed3kStore: storage.NewMemoryEngine()}
	n, err := New(Config{Key: priv, Network: testNet, Store: st})
	if err != nil {
		t.Fatal(err)
	}
	if got := n.BridgeSources(context.Background(), [16]byte{1}, 0); got != nil {
		t.Fatalf("got %v, want nil", got)
	}
	if st.called {
		t.Fatal("BridgeSources(limit=0) called store.Ed3kBridge with limit=0")
	}
}

// TestAuditRegressionRelayRejectsClosedSession verifies a closing session cannot
// race relay.reserve after relay.release and permanently leak a relay slot.
func TestAuditRegressionRelayRejectsClosedSession(t *testing.T) {
	r := newRelay(DefaultRelay, false)
	s := &session{}
	s.id[0] = 0x42
	s.closed.Store(true)
	if r.reserve(s, netip.MustParseAddr("198.51.100.5")) {
		t.Fatal("relay.reserve succeeded for an already-closed session")
	}
	if r.count() != 0 {
		t.Fatalf("relay count=%d, want 0", r.count())
	}
}
