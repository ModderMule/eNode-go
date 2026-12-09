// Package ratelimit is a keyed token bucket: one bucket per client IP or account,
// each refilled continuously. Idle buckets are dropped and total buckets are hard-capped
// so a scan or spoofed-IP flood cannot grow the map without bound.
package ratelimit

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// defaultMaxBuckets hard-caps concurrent tracked keys in a single Limiter so an
// IP-spoofing flood within one idle window cannot OOM the process.
const defaultMaxBuckets = 65536

// Limiter allows perMinute events per key, with bursts up to burst (perMinute
// unless set apart with NewBurst).
type Limiter struct {
	now func() time.Time
	// disabled is read without mu, so a limiter that is off costs one load.
	disabled atomic.Bool

	mu        sync.Mutex
	perMinute float64
	burst     float64
	// burstSet keeps burst apart from perMinute across SetRate.
	burstSet    bool
	buckets     map[string]bucket
	peakBuckets int
	maxEntries  int
	lastGC      time.Time
	maxIdle     time.Duration
}

type bucket struct {
	tokens float64
	last   time.Time
}

// New returns a limiter allowing perMinute events per key. perMinute <= 0 returns a
// limiter that allows everything.
func New(perMinute int) *Limiter {
	return NewWithClock(perMinute, time.Now)
}

// NewWithClock is New with an injected clock, for tests.
func NewWithClock(perMinute int, now func() time.Time) *Limiter {
	l := &Limiter{
		perMinute:  float64(perMinute),
		burst:      float64(perMinute),
		now:        now,
		buckets:    map[string]bucket{},
		maxEntries: defaultMaxBuckets,
		maxIdle:    2 * time.Minute,
	}
	l.disabled.Store(perMinute <= 0)
	return l
}

// NewBurst returns a limiter whose buckets hold burst tokens and refill at perMinute.
// burst <= 0 means burst == perMinute; perMinute <= 0 allows everything.
func NewBurst(perMinute, burst int) *Limiter {
	return NewBurstWithClock(perMinute, burst, time.Now)
}

// NewBurstWithClock is NewBurst with an injected clock, for tests.
func NewBurstWithClock(perMinute, burst int, now func() time.Time) *Limiter {
	l := NewWithClock(perMinute, now)
	l.setBurstLocked(burst)
	return l
}

// SetLimits changes both the refill rate and the burst, as NewBurst takes them. A key
// keeps the tokens it has left, capped at the new burst.
func (l *Limiter) SetLimits(perMinute, burst int) {
	if l == nil {
		return
	}
	l.SetRate(perMinute)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.setBurstLocked(burst)
}

// SetRate changes the limit to perMinute events per key; perMinute <= 0 allows
// everything. A key keeps the tokens it has left, capped at the new limit.
func (l *Limiter) SetRate(perMinute int) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.perMinute = float64(perMinute)
	if !l.burstSet {
		l.burst = l.perMinute
	}
	l.disabled.Store(perMinute <= 0)
	if perMinute <= 0 {
		l.buckets = map[string]bucket{}
		l.peakBuckets = 0
	}
}

// Allow takes one token from key's bucket and reports whether there was one.
func (l *Limiter) Allow(key string) bool {
	if l == nil || l.disabled.Load() {
		return true
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.gc(now)
	b, ok := l.buckets[key]
	if !ok {
		if l.maxEntries > 0 && len(l.buckets) >= l.maxEntries {
			l.evictForCapLocked(now)
		}
		b = bucket{tokens: l.burst, last: now}
	}
	b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Minutes()*l.perMinute)
	b.last = now
	if b.tokens < 1 {
		l.buckets[key] = b
		if len(l.buckets) > l.peakBuckets {
			l.peakBuckets = len(l.buckets)
		}
		return false
	}
	b.tokens--
	l.buckets[key] = b
	if len(l.buckets) > l.peakBuckets {
		l.peakBuckets = len(l.buckets)
	}
	return true
}

func (l *Limiter) idleSpan() time.Duration {
	idle := l.maxIdle
	if l.perMinute > 0 {
		// A burst above 2 min of refill takes longer to fill up.
		idle = max(idle, time.Duration(l.burst/l.perMinute*float64(time.Minute)))
	}
	return idle
}

// gc drops buckets idle long enough to be full again; they are indistinguishable
// from a new one. Runs at most once per idle span. Callers hold mu.
func (l *Limiter) gc(now time.Time) {
	idle := l.idleSpan()
	if now.Sub(l.lastGC) < idle {
		return
	}
	l.lastGC = now
	for k, b := range l.buckets {
		if now.Sub(b.last) >= idle {
			delete(l.buckets, k)
		}
	}
	// Rebuild map when it shrank substantially after a spike so Go releases bucket arrays.
	if l.peakBuckets > 4096 && len(l.buckets) < l.peakBuckets/4 {
		compacted := make(map[string]bucket, len(l.buckets))
		for k, b := range l.buckets {
			compacted[k] = b
		}
		l.buckets = compacted
		l.peakBuckets = len(compacted)
	}
}

// evictForCapLocked frees space when buckets hit maxEntries within one idle window.
func (l *Limiter) evictForCapLocked(now time.Time) {
	idle := l.idleSpan()
	for k, b := range l.buckets {
		if now.Sub(b.last) >= idle {
			delete(l.buckets, k)
		}
	}
	if len(l.buckets) < l.maxEntries {
		return
	}
	type entry struct {
		key  string
		last time.Time
	}
	all := make([]entry, 0, len(l.buckets))
	for k, b := range l.buckets {
		all = append(all, entry{key: k, last: b.last})
	}
	slices.SortFunc(all, func(a, b entry) int { return a.last.Compare(b.last) })
	drop := max(1, len(all)/4)
	for _, e := range all[:drop] {
		delete(l.buckets, e.key)
	}
}

// setBurstLocked sets the bucket capacity; burst <= 0 follows perMinute. Callers
// hold mu or own l exclusively.
func (l *Limiter) setBurstLocked(burst int) {
	l.burstSet = burst > 0
	l.burst = l.perMinute
	if l.burstSet {
		l.burst = float64(burst)
	}
	for k, b := range l.buckets {
		if b.tokens > l.burst {
			b.tokens = l.burst
			l.buckets[k] = b
		}
	}
}
