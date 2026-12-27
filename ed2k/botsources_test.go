package ed2k

import (
	"encoding/binary"
	"hash/maphash"
	"net"
	"strings"
	"testing"
	"time"

	"enode/storage"
)

func askHash(n int) []byte {
	h := make([]byte, 16)
	binary.LittleEndian.PutUint64(h, uint64(n))
	return h
}

func TestAskDetectorRules(t *testing.T) {
	ip := net.ParseIP("203.0.113.9")
	cases := []struct {
		name string
		asks int
		gap  time.Duration
		file func(i int) int
		rule string
	}{
		{"scanner: 3000 files once, 50 min", 3000, time.Second, func(i int) int { return i }, "scanner"},
		{"hammer: 2 files, 4 a second", 4000, 250 * time.Millisecond, func(i int) int { return i % 2 }, "hammer"},
		{"ordinary eMule: 15 files every 5 min for a day", 4320, 20 * time.Second, func(i int) int { return i % 300 }, ""},
		{"1000 downloads asked again every 13 min", 4500, 780 * time.Millisecond, func(i int) int { return i % 1000 }, ""},
		{"90 stalled downloads once a minute", 5000, 666 * time.Millisecond, func(i int) int { return i % 90 }, ""},
		{"3000 new downloads at once, then quiet", 3000, time.Millisecond, func(i int) int { return i }, ""},
	}
	for _, c := range cases {
		d := newAskDetector()
		clock := time.Unix(1_700_000_000, 0)
		d.now = func() time.Time { return clock }
		var rule, reason string
		flagged := 0
		for i := range c.asks {
			clock = clock.Add(c.gap)
			if r, why := d.record(ip, askHash(c.file(i))); r != "" {
				rule, reason = r, why
				flagged++
			}
		}
		t.Logf("input: %s output: rule=%q flagged=%d %s", c.name, rule, flagged, reason)
		if rule != c.rule || flagged > 2 {
			t.Errorf("%s: rule %q flagged %d times, want %q", c.name, rule, flagged, c.rule)
		}
	}
}

func TestDistinctCounter(t *testing.T) {
	d := newAskDetector()
	for _, n := range []int{1, 50, 700, 1000, 20000} {
		var c distinctCounter
		for i := range n * 3 {
			c.add(maphash.Bytes(d.seed, askHash(i%n)))
		}
		got := c.estimate()
		t.Logf("input: %d different files, 3 times each output: %.0f", n, got)
		if got < float64(n)*0.75 || got > float64(n)*1.25 {
			t.Errorf("%d files estimated as %.0f", n, got)
		}
	}
}

// TestTCPSourceRequestsAreObserved drives OP_GETSOURCES through a session: the scan is
// listed, every request still answered, and a peer server is not listed.
func TestTCPSourceRequestsAreObserved(t *testing.T) {
	for _, peerServer := range []bool{false, true} {
		rt := NewServerRuntime(TCPRuntimeConfig{}, UDPRuntimeConfig{BotDetection: BotDetectionConfig{Enabled: true}}, storage.NewMemoryEngine())
		clock := time.Unix(1_700_000_000, 0)
		rt.asks.now = func() time.Time { return clock }
		conn := &recordingConn{}
		c := newTCPClient(rt, conn, false)
		c.peerIP = net.ParseIP("203.0.113.9")
		if peerServer {
			g := NewGossipHandler(GossipConfig{MaxFailures: 3}, []PeerAddr{{IP: c.peerIP, Port: 4661}})
			g.NoteDescription(PeerAddr{IP: c.peerIP, Port: 4661}, "peer", "")
			rt.SetGossipHandler(g)
		}
		const asks = 2500
		for i := range asks {
			clock = clock.Add(time.Second)
			c.handleGetSources(NewBufferFromBytes(append(askHash(i), 1, 0, 0, 0)), false)
		}
		bots := rt.Bots()
		conn.mu.Lock()
		answered := len(conn.written)
		conn.mu.Unlock()
		t.Logf("input: %d OP_GETSOURCES for different files, peer server=%v output: %d answered, bots=%+v", asks, peerServer, answered, bots)
		if answered != asks {
			t.Errorf("%d of %d requests answered", answered, asks)
		}
		if peerServer != (len(bots) == 0) {
			t.Errorf("peer server=%v: %d listed", peerServer, len(bots))
		}
		if len(bots) == 1 && (!strings.HasPrefix(bots[0].Reason, "scanner") || bots[0].Source != "203.0.113.9") {
			t.Errorf("detection = %+v", bots[0])
		}
	}
}

// A server whose clients ask over TCP only never reaches botDetector.record, so note has
// to expire old entries itself.
func TestSourceRuleDetectionsExpireWithoutUDP(t *testing.T) {
	d := newBotDetector()
	now := time.Unix(1_800_000_000, 0)
	d.now = func() time.Time { return now }

	d.note("192.0.2.1", "scanner", "scanner: first")
	t.Logf("input: 192.0.2.1 listed at %s", now.UTC())
	now = now.Add(botDetectionTTL + time.Minute)
	d.note("192.0.2.2", "hammer", "hammer: second")
	t.Logf("input: 192.0.2.2 listed at %s", now.UTC())

	got := d.snapshot()
	t.Logf("output: %+v", got)
	if len(got) != 1 || got[0].Source != "192.0.2.2" {
		t.Fatalf("want only 192.0.2.2 listed, got %+v", got)
	}
}
