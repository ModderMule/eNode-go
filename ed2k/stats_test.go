package ed2k

import (
	"testing"
	"time"
)

func TestHolePunchStats(t *testing.T) {
	for _, fresh := range []bool{true, false} {
		r := newPunchRig(t, holePunchFlags, true, true)
		r.rt.natCallback.announceUDPPort(r.b, 7005)
		r.ask(r.a, 5, 7003)
		r.ask(r.a, 5, 7003)
		if fresh {
			r.keepalive(r.b, "127.0.0.1:9005", 1)
		}
		r.fire()
		// The target's NAT gives it a new port before the next copy.
		r.keepalive(r.b, "127.0.0.1:9006", 2)
		for len(r.timers) > 0 {
			r.fire()
		}
		p := r.rt.Stats().Punch
		t.Logf("input: one pair asked twice, keepalive in time=%t, then a port change; output: %+v", fresh, p)
		if p.Requests != 2 || p.Repeats != 1 || p.Pairs != 1 || p.Woken != 1 || p.Resends != 2 || p.Lost != 0 {
			t.Fatalf("fresh=%t: %+v", fresh, p)
		}
		if (p.Fresh == 1) != fresh || (p.TimedOut == 1) == fresh || (p.WakeTime.Total == 1) != fresh {
			t.Fatalf("fresh=%t: wake outcome %+v", fresh, p)
		}
		if p.Moved != 1 {
			t.Fatalf("fresh=%t: moved=%d, want 1", fresh, p.Moved)
		}
		// A only ever announced its port; B did too unless its keepalive came first.
		wantAge := uint64(0)
		if fresh {
			wantAge = 1
		}
		if p.EndpointAge.Counts[0] != wantAge || p.Announced != 2-wantAge {
			t.Fatalf("fresh=%t: age %v announced %d", fresh, p.EndpointAge.Counts, p.Announced)
		}
		if p.Queued.Total != 6 || p.Skew.Total != 3 {
			t.Fatalf("fresh=%t: %d writes, %d gaps, want 6 and 3", fresh, p.Queued.Total, p.Skew.Total)
		}
	}
}

func TestHolePunchStatsPlainAndRefused(t *testing.T) {
	r := newPunchRig(t, holePunchFlags, false, false)
	r.ask(r.a, 99, 7003)
	r.rt.natCallback.announceUDPPort(r.b, 7005)
	r.ask(r.a, 5, 7003)
	r.ask(r.a, 5, 7003)
	r.rt.unregisterSession(r.b.info.Hash, r.b)
	r.rt.LowIDs.Remove(5)
	r.fire()
	p := r.rt.Stats().Punch
	t.Logf("input: an unknown target, one pair asked twice, then the target leaves; output: %+v", p)
	if p.Requests != 3 || p.Pairs != 1 || p.Repeats != 1 || p.Woken != 0 || p.Lost != 1 ||
		p.Refused[HolePunchFailNotConnected] != 1 {
		t.Fatalf("%+v", p)
	}
}

func TestLatencyHist(t *testing.T) {
	var h latencyHist
	for _, d := range []time.Duration{0, time.Millisecond, 2 * time.Millisecond, 10 * time.Second} {
		h.observe(d)
	}
	v := h.view()
	t.Logf("input: 0, 1 ms, 2 ms, 10 s; output: %+v", v)
	if v.Counts[0] != 2 || v.Counts[1] != 1 || v.Counts[len(v.Counts)-1] != 1 || v.Total != 4 || v.Max != 10*time.Second {
		t.Fatalf("%+v", v)
	}
}

func TestStatsHistoryRing(t *testing.T) {
	r := newPunchRig(t, holePunchFlags, true, true)
	start := time.Unix(1_800_000_000, 0)
	for i := range statsHistoryMinutes + 10 {
		r.rt.stats.addSample(StatsSample{At: start.Add(time.Duration(i) * time.Minute), Clients: uint64(i)})
	}
	hour, day := r.rt.StatsHistory(60), r.rt.StatsHistory(statsHistoryMinutes)
	t.Logf("input: %d samples; output: hour %d points %d..%d, day %d points %d..%d", statsHistoryMinutes+10,
		len(hour), hour[0].Clients, hour[59].Clients, len(day), day[0].Clients, day[len(day)-1].Clients)
	if len(hour) != 60 || hour[0].Clients != statsHistoryMinutes-50 || hour[59].Clients != statsHistoryMinutes+9 {
		t.Fatal("the last hour is wrong")
	}
	if len(day) != statsHistoryPoints || !day[len(day)-1].At.Equal(hour[59].At) {
		t.Fatal("the day is not averaged to its points")
	}
	if got := r.rt.StatsHistory(0); len(got) != 0 {
		t.Fatalf("0 minutes gave %d points", len(got))
	}
}

func TestSampleBetweenIsPerMinute(t *testing.T) {
	got := sampleBetween(StatsSample{TCPIn: 100}, StatsSample{TCPIn: 700, Clients: 4}, time.Now(), 2*time.Minute)
	t.Logf("input: 600 bytes in two minutes; output: %d per minute, %d clients", got.TCPIn, got.Clients)
	if got.TCPIn != 300 || got.Clients != 4 {
		t.Fatalf("%+v", got)
	}
}

func TestClosedReasonsDropTheDetail(t *testing.T) {
	var st runtimeStats
	st.ended("read-error: connection reset by 192.0.2.1", true, 90*time.Second)
	st.ended("read-error: EOF", false, time.Second)
	st.ended("login-timeout(30s)", false, time.Second)
	got := st.closeReasons()
	t.Logf("input: two read errors and a login timeout; output: %+v", got)
	if len(got) != 2 || got[0] != (NamedCount{"read-error", 2}) || got[1] != (NamedCount{"login-timeout", 1}) ||
		st.sessionsEnded.Load() != 1 || st.sessionSeconds.Load() != 90 {
		t.Fatalf("%+v", got)
	}
}

// BenchmarkStatsPacket is what the counters add to one search, from every core at once.
func BenchmarkStatsPacket(b *testing.B) {
	var st runtimeStats
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			st.tcpInBytes.Add(60)
			st.tcpOps[OpSearchRequest].Add(1)
			st.tcpSearch.answered(3)
			st.searchTime.observe(2 * time.Millisecond)
			st.tcpOutBytes.Add(600)
			st.tcpOutPackets.Add(1)
		}
	})
}
