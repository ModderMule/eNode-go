package ed3k

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"enode/ed3k/ident"
	"enode/storage"
)

// The one-way bridge from ed3k to eD2K (docs/ed2k-tags.md §6 of the spec): a
// node that stored a SOURCE record here may be listed as an eD2K source of a file
// when its Hello has ED2K, it is open in IPv4 on a direct connection, a KEYWORD
// record signed by its key gives the eD2K hash of that file, and the server's own
// TCP connect to its observed address at that port succeeds: ed3k listens on the
// UDP port whose number is the eD2K TCP port (§14.1), and "open" in ed3k is a UDP
// result that says nothing of TCP.

// Bridge defaults.
const (
	DefaultBridgeTestTTL = 30 * time.Minute
	bridgeDialTimeout    = 5 * time.Second
	bridgeTests          = 16 // concurrent TCP tests
	maxBridgeTested      = 16384
	bridgeSweepCooldown  = time.Minute
)

// BridgeSource is an ed3k node listed on eD2K.
type BridgeSource struct {
	NodeID ident.NodeID
	EP4    netip.AddrPort // also the eD2K TCP endpoint
}

type bridgeTest struct {
	ok      bool
	at      time.Time
	running bool
}

type bridge struct {
	store     storage.Ed3kStore
	dial      func(ctx context.Context, ep netip.AddrPort) error
	sem       chan struct{}
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	mu        sync.Mutex
	ttl       time.Duration
	lastSweep time.Time
	tested    map[netip.AddrPort]*bridgeTest
	listed    atomic.Uint64
}

// SetBridgeTestTTL sets how long a TCP test result is kept.
func (n *Node) SetBridgeTestTTL(ttl time.Duration) {
	if ttl > 0 {
		n.bridge.mu.Lock()
		n.bridge.ttl = ttl
		n.bridge.mu.Unlock()
	}
}

// BridgeSources returns up to limit ed3k nodes to list as eD2K sources of the
// file with this MD4 hash. A node whose TCP test has not run yet is tested in
// the background and left out of this answer.
func (n *Node) BridgeSources(ctx context.Context, ed2k [16]byte, limit int) []BridgeSource {
	if limit <= 0 {
		return nil
	}
	b := n.bridge
	now := time.Now()
	cands, err := b.store.Ed3kBridge(ctx, ed2k, limit*2, now)
	if err != nil || len(cands) == 0 {
		return nil
	}
	var out []BridgeSource
	b.mu.Lock()
	defer b.mu.Unlock()
	ttl := b.ttl
	for _, c := range cands {
		if len(out) >= limit {
			break
		}
		t := b.tested[c.EP4]
		if t != nil && !t.running && now.Sub(t.at) < ttl {
			if t.ok {
				out = append(out, BridgeSource{NodeID: c.NodeID, EP4: c.EP4})
			}
			continue
		}
		if t == nil || !t.running {
			b.start(c.EP4, now)
		}
	}
	b.listed.Add(uint64(len(out)))
	return out
}

func newBridge(store storage.Ed3kStore) *bridge {
	ctx, cancel := context.WithCancel(context.Background())
	return &bridge{
		store:  store,
		ttl:    DefaultBridgeTestTTL,
		dial:   tcpReachable,
		sem:    make(chan struct{}, bridgeTests),
		ctx:    ctx,
		cancel: cancel,
		tested: map[netip.AddrPort]*bridgeTest{},
	}
}

func (b *bridge) close() {
	b.cancel()
	b.wg.Wait()
}

// start runs one TCP test in the background; b.mu is held.
func (b *bridge) start(ep netip.AddrPort, now time.Time) {
	if b.ctx.Err() != nil {
		return
	}
	select {
	case b.sem <- struct{}{}:
	default:
		return // enough tests running; a later request asks again
	}
	t := b.tested[ep]
	if t == nil {
		if len(b.tested) >= maxBridgeTested {
			b.sweepLocked(now, true)
		}
		if len(b.tested) >= maxBridgeTested {
			<-b.sem
			return
		}
		t = &bridgeTest{}
		b.tested[ep] = t
	}
	t.running = true
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		defer func() { <-b.sem }()
		ctx, cancel := context.WithTimeout(b.ctx, bridgeDialTimeout)
		ok := b.dial(ctx, ep) == nil
		cancel()
		doneAt := time.Now()
		b.mu.Lock()
		t.ok, t.at, t.running = ok, doneAt, false
		if doneAt.Sub(b.lastSweep) >= bridgeSweepCooldown || len(b.tested) > maxBridgeTested {
			b.sweepLocked(doneAt, len(b.tested) > maxBridgeTested)
		}
		b.mu.Unlock()
	}()
}

// sweepLocked drops stale entries and, when force is set and still at cap,
// evicts the oldest completed entry. Caller holds b.mu.
func (b *bridge) sweepLocked(now time.Time, force bool) {
	b.lastSweep = now
	cutoff := 2 * b.ttl
	for k, v := range b.tested {
		if !v.running && now.Sub(v.at) > cutoff {
			delete(b.tested, k)
		}
	}
	if !force || len(b.tested) < maxBridgeTested {
		return
	}
	var oldestKey netip.AddrPort
	var oldest time.Time
	found := false
	for k, v := range b.tested {
		if v.running {
			continue
		}
		if !found || v.at.Before(oldest) {
			oldestKey, oldest, found = k, v.at, true
		}
	}
	if found {
		delete(b.tested, oldestKey)
	}
}

func tcpReachable(ctx context.Context, ep netip.AddrPort) error {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp4", ep.String())
	if err != nil {
		return err
	}
	return c.Close()
}
