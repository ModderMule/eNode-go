package ed2k

import (
	"net"
	"testing"
	"time"
)

// spendIPv6Dials sends n distinct public addresses, each a change, from offset on.
func spendIPv6Dials(t *testing.T, c *tcpClient, offset, n int) net.IP {
	t.Helper()
	var a net.IP
	for i := 0; i < n; i++ {
		a = net.ParseIP("2001:db8:9::1").To16()
		a[14], a[15] = byte((offset+i)>>8), byte(offset+i)
		ipv6Update(t, c, a)
	}
	return a
}

// ageSession moves connectedAt back by d, as if the session were d older. Only
// while no dial-back runs.
func ageSession(c *tcpClient, d time.Duration) {
	c.connectedAt = c.connectedAt.Add(-d)
}

func v6DialState(c *tcpClient) (dials uint8, status uint8, probing bool) {
	c.infoMu.RLock()
	defer c.infoMu.RUnlock()
	return c.v6Dials, c.ipv6StatusLocked(), c.v6Probing
}

func waitV6Probe(t *testing.T, c *tcpClient) {
	t.Helper()
	waitFor(t, "the ipv6 dial-back to finish", func() bool {
		c.infoMu.RLock()
		defer c.infoMu.RUnlock()
		return !c.v6Probing
	})
	c.writeMu.Lock()
	c.writeMu.Unlock() //nolint:staticcheck // waits out the verdict's write
}

// One dial comes back every ipv6DialRefill, and a period's remainder is kept.
func TestIPv6DialRefillOnePerPeriod(t *testing.T) {
	r := newIPv6UpdateRig(t, true)
	c, _ := r.login(t)
	spendIPv6Dials(t, c, 1, maxIPv6Dials)
	steps := []struct {
		age  time.Duration
		want uint8
	}{
		{29 * time.Minute, maxIPv6Dials},
		{1 * time.Minute, maxIPv6Dials - 1},
		{45 * time.Minute, maxIPv6Dials - 2},
		{15 * time.Minute, maxIPv6Dials - 3},
	}
	for _, s := range steps {
		ageSession(c, s.age)
		c.infoMu.Lock()
		c.refillV6DialsLocked()
		got := c.v6Dials
		c.infoMu.Unlock()
		t.Logf("input: %d dials spent, %s older; output: dials=%d", maxIPv6Dials, s.age, got)
		if got != s.want {
			t.Fatalf("after %s: dials %d, want %d", s.age, got, s.want)
		}
	}
}

// However long the session idles, the burst stays at maxIPv6Dials.
func TestIPv6DialRefillBurstCapped(t *testing.T) {
	r := newIPv6UpdateRig(t, true)
	c, _ := r.login(t)
	spendIPv6Dials(t, c, 1, maxIPv6Dials)
	ageSession(c, 24*time.Hour)
	before := r.probes.Load()
	spendIPv6Dials(t, c, 100, maxIPv6Dials+2)
	dials, status, _ := v6DialState(c)
	got := r.probes.Load() - before
	t.Logf("input: a day idle, then %d new addresses; output: probes=%d dials=%d status=0x%02x",
		maxIPv6Dials+2, got, dials, status)
	if got != maxIPv6Dials || dials != maxIPv6Dials || status != IPv6StatusHave {
		t.Fatalf("probes %d dials %d status 0x%02x, want %d, %d, held", got, dials, status, maxIPv6Dials, maxIPv6Dials)
	}
}

// An address held at the cap is dialled by the status loop once a dial comes back,
// without the client repeating it, and published when it answers.
func TestIPv6HeldAddressRedialledByStatusLoop(t *testing.T) {
	r := newIPv6UpdateRig(t, true)
	c, conn := r.login(t)
	held := spendIPv6Dials(t, c, 1, maxIPv6Dials+1)
	r.open.Store(true)

	r.rt.statusTick([]*tcpClient{c}, time.Now())
	waitV6Probe(t, c)
	dials, status, _ := v6DialState(c)
	t.Logf("input: %s held at the cap, status visit at once; output: probes=%d status=0x%02x", held, r.probes.Load(), status)
	if int(r.probes.Load()) != maxIPv6Dials || status != IPv6StatusHave {
		t.Fatalf("dialled before a refill: probes %d status 0x%02x", r.probes.Load(), status)
	}

	ageSession(c, ipv6DialRefill)
	r.rt.statusTick([]*tcpClient{c}, time.Now())
	waitV6Probe(t, c)
	dials, status, _ = v6DialState(c)
	t.Logf("input: %s later, status visit; output: probes=%d dials=%d status=0x%02x idents=%v",
		ipv6DialRefill, r.probes.Load(), dials, status, identStatuses(t, conn.written()))
	if int(r.probes.Load()) != maxIPv6Dials+1 || dials != maxIPv6Dials || status != 0x07 {
		t.Fatalf("probes %d dials %d status 0x%02x, want %d, %d, 0x07", r.probes.Load(), dials, status, maxIPv6Dials+1, maxIPv6Dials)
	}

	// Verified now: later visits leave it alone.
	ageSession(c, 2*ipv6DialRefill)
	r.rt.statusTick([]*tcpClient{c}, time.Now())
	waitV6Probe(t, c)
	if int(r.probes.Load()) != maxIPv6Dials+1 {
		t.Fatalf("a verified address was dialled again: probes %d", r.probes.Load())
	}
}

// A client repeating a held address after a refill gets its dial-back at once.
func TestIPv6HeldAddressRepeatAfterRefill(t *testing.T) {
	r := newIPv6UpdateRig(t, true)
	c, _ := r.login(t)
	held := spendIPv6Dials(t, c, 1, maxIPv6Dials+1)
	ipv6Update(t, c, held)
	before := r.probes.Load()
	ageSession(c, ipv6DialRefill)
	r.open.Store(true)
	ipv6Update(t, c, held)
	_, status, _ := v6DialState(c)
	t.Logf("input: held %s repeated at the cap, then after %s; output: probes %d->%d status=0x%02x",
		held, ipv6DialRefill, before, r.probes.Load(), status)
	if before != maxIPv6Dials || r.probes.Load() != maxIPv6Dials+1 || status != 0x07 {
		t.Fatalf("probes %d->%d status 0x%02x, want %d->%d and 0x07", before, r.probes.Load(), status, maxIPv6Dials, maxIPv6Dials+1)
	}
}

// A failed address is not held: the status loop does not dial it again; only the
// client's repeat does (it believes a pinhole opened).
func TestIPv6FailedAddressNotRedialledByStatusLoop(t *testing.T) {
	r := newIPv6UpdateRig(t, true)
	c, _ := r.login(t)
	ipv6Update(t, c, updateAddrA)
	ageSession(c, 3*ipv6DialRefill)
	r.rt.statusTick([]*tcpClient{c}, time.Now())
	waitV6Probe(t, c)
	dials, status, _ := v6DialState(c)
	t.Logf("input: %s failed, status visit later; output: probes=%d dials=%d status=0x%02x", updateAddrA, r.probes.Load(), dials, status)
	if r.probes.Load() != 1 || status != 0x05 || dials != 0 {
		t.Fatalf("probes %d status 0x%02x dials %d, want 1, 0x05, 0", r.probes.Load(), status, dials)
	}
}

// The refill clock moves to a successor; a state without one (an older build)
// starts it at the handover rather than giving every dial back at once.
func TestIPv6DialRefillSurvivesHandoff(t *testing.T) {
	r := newIPv6UpdateRig(t, true)
	c, _ := r.login(t)
	spendIPv6Dials(t, c, 1, maxIPv6Dials)
	ageSession(c, 10*time.Minute)
	c.infoMu.Lock()
	c.refillV6DialsLocked()
	c.infoMu.Unlock()
	st := c.exportState()

	for _, legacy := range []bool{false, true} {
		s := st
		if legacy {
			s.IPv6RefillAt = 0
		}
		n := newTCPClient(r.rt, &mockConn{remote: &net.TCPAddr{IP: net.IPv4(203, 0, 113, 5), Port: 50000}}, false)
		n.applyState(s)
		ageSession(n, 25*time.Minute)
		n.infoMu.Lock()
		n.refillV6DialsLocked()
		dials, at := n.v6Dials, n.v6RefillAt
		n.infoMu.Unlock()
		want := uint8(maxIPv6Dials - 1) // 10 + 25 minutes since the burst
		if legacy {
			want = maxIPv6Dials // 25 minutes since the handover
		}
		t.Logf("input: %d dials spent, state refillAt=%d legacy=%t, 25 min after; output: dials=%d refillAt=%d",
			maxIPv6Dials, s.IPv6RefillAt, legacy, dials, at)
		if dials != want {
			t.Fatalf("legacy=%t: dials %d, want %d", legacy, dials, want)
		}
	}
}
