package ed2k

import (
	"fmt"
	"hash/maphash"
	"math"
	"math/bits"
	"net"
	"sync"
	"time"
)

// The rate rules of botdetector.go watch UDP only and miss a slow list walker. These two
// judge which files an address asks sources for, over TCP and UDP together, in an hour
// counted from its first request:
//
//   - a scanner walks a list: thousands of files, nearly all different, each about once;
//   - a hammer asks for the same few files several times a minute, for a long time.
//
// The numbers are ed2k-server's (0.9.84, retuned in 0.9.88) from its live traffic. An
// ordinary eMule asks for 15 files every 5 minutes, about 180 an hour, however long its
// download list. A client with a thousand downloads asks for each again within the half
// hour, and clients that ask for every stalled download once a minute exist, so both
// stay below the rules. Like the rate rules these only observe.

const (
	// botAskWindow is how long one count runs before it starts over.
	botAskWindow = time.Hour
	// botAskEvery is how often a busy source is judged, in requests.
	botAskEvery = 100
	// botDistinctFrom is the request from which different files are counted, so an
	// ordinary source costs a counter only.
	botDistinctFrom = 200
	// botMaxAskSources bounds the tracked addresses, as botMaxSources does.
	botMaxAskSources = 200_000

	scannerMinAsks     = 2000
	scannerMinDistinct = 1000
	scannerMaxRepeats  = 1.3
	scannerMinTime     = 30 * time.Minute

	hammerMinAsks = 3000
	// hammerMinRate is requests per file and minute.
	hammerMinRate = 5.0
	// hammerMinTime is the least time the rate is taken over, so a burst after a
	// reconnect is not read as one.
	hammerMinTime = 10 * time.Minute
)

// askDetector counts source requests per address.
type askDetector struct {
	mu        sync.Mutex
	seed      maphash.Seed
	trackers  map[askSource]*askTracker
	lastPrune time.Time
	now       func() time.Time
}

// askSource is addressKey without the string: an IPv4 address, or an IPv6 /64.
type askSource struct {
	prefix uint64
	v6     bool
}

type askTracker struct {
	start time.Time
	asks  uint32
	// flagged is set once the source was reported in this window.
	flagged bool
	// files estimates the different files asked for since botDistinctFrom.
	files *distinctCounter
}

func newAskDetector() *askDetector {
	return &askDetector{seed: maphash.MakeSeed(), trackers: make(map[askSource]*askTracker), now: time.Now}
}

// record notes that ip asked for the sources of hash. It returns the rule the address
// matches and why, at most once per window, else "".
func (d *askDetector) record(ip net.IP, hash []byte) (rule, reason string) {
	if d == nil || ip == nil {
		return "", ""
	}
	src := askSourceOf(ip)
	now := d.now()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pruneLocked(now)

	t := d.trackers[src]
	if t == nil {
		if len(d.trackers) >= botMaxAskSources {
			return "", ""
		}
		t = &askTracker{start: now}
		d.trackers[src] = t
	} else if now.Sub(t.start) >= botAskWindow {
		*t = askTracker{start: now}
	}
	t.asks++
	if t.asks <= botDistinctFrom || t.flagged {
		return "", ""
	}
	if t.files == nil {
		t.files = &distinctCounter{}
	}
	t.files.add(maphash.Bytes(d.seed, hash))
	if t.asks < scannerMinAsks || t.asks%botAskEvery != 0 {
		return "", ""
	}
	rule, reason = t.judge(now.Sub(t.start))
	t.flagged = rule != ""
	return rule, reason
}

// judge applies the two rules to a source elapsed into its window.
func (t *askTracker) judge(elapsed time.Duration) (rule, reason string) {
	counted := float64(t.asks - botDistinctFrom)
	files := min(max(t.files.estimate(), 1), counted)
	repeats := counted / files
	minutes := elapsed.Minutes()
	if elapsed >= scannerMinTime && files >= scannerMinDistinct && repeats <= scannerMaxRepeats {
		return "scanner", fmt.Sprintf("scanner: %d source requests in %.0f min, about %.0f different files, %.1f per file",
			t.asks, minutes, files, repeats)
	}
	rate := repeats / max(elapsed, hammerMinTime).Minutes()
	if t.asks >= hammerMinAsks && rate >= hammerMinRate {
		return "hammer", fmt.Sprintf("hammer: %d source requests in %.0f min for about %.0f file(s), %.0f per file and minute",
			t.asks, minutes, files, rate)
	}
	return "", ""
}

// pruneLocked drops the counts whose window is over, at most once a minute.
func (d *askDetector) pruneLocked(now time.Time) {
	if now.Sub(d.lastPrune) < time.Minute {
		return
	}
	d.lastPrune = now
	for src, t := range d.trackers {
		if now.Sub(t.start) >= botAskWindow {
			delete(d.trackers, src)
		}
	}
}

func askSourceOf(ip net.IP) askSource {
	var b [8]byte
	v4 := ip.To4()
	if v4 != nil {
		copy(b[4:], v4)
	} else {
		copy(b[:], ip)
	}
	var prefix uint64
	for _, x := range b {
		prefix = prefix<<8 | uint64(x)
	}
	return askSource{prefix: prefix, v6: v4 == nil}
}

// distinctCounter is a HyperLogLog of 256 registers: it estimates how many different
// values it was given to about 6.5 %, in 256 bytes.
type distinctCounter [256]uint8

func (c *distinctCounter) add(h uint64) {
	rank := uint8(bits.LeadingZeros64(h<<8|1<<7) + 1)
	if i := h >> 56; c[i] < rank {
		c[i] = rank
	}
}

func (c *distinctCounter) estimate() float64 {
	const m = float64(len(c))
	sum, empty := 0.0, 0.0
	for _, rank := range c {
		sum += math.Ldexp(1, -int(rank))
		if rank == 0 {
			empty++
		}
	}
	e := 0.7213 / (1 + 1.079/m) * m * m / sum
	if e <= 2.5*m && empty > 0 {
		return m * math.Log(m/empty)
	}
	return e
}
