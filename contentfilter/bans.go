package contentfilter

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"enode/logging"
)

// BanEntry is one active ban for the admin surface. Key is what Unban takes:
// "hash:<32 hex digits>", "ip:<IPv4 address>" or "ip:<IPv6 /64 prefix>".
type BanEntry struct {
	Key   string
	Until time.Time
	// Reason is why the ban was set: the sanction that set it or what the operator
	// gave. Empty for a ban read from a ban file written before reasons were kept.
	Reason string
}

// maxBanReason caps a ban reason, in runes.
const maxBanReason = 200

// banRecord is what the list keeps per key.
type banRecord struct {
	until  time.Time
	reason string
}

// ErrBanKey is returned for a ban key that names neither a user hash nor an address.
var ErrBanKey = errors.New("ban key must be hash:<32 hex digits> or ip:<address>")

// banList is the publisher sanction: user hashes and addresses refused at login until
// their ban runs out. With a path the list is written to that file on every change and
// read back at startup, so a restart does not forgive a publisher; without one it lives
// in memory only.
type banList struct {
	mu      sync.Mutex
	entries map[string]banRecord
	now     func() time.Time

	// saveMu orders the writes of the ban file: the snapshot is taken and written under
	// it, so two changes cannot land on disk in the wrong order.
	saveMu    sync.Mutex
	path      string
	asyncOnce sync.Once
	saveCh    chan struct{}
	asyncWG   sync.WaitGroup
}

func newBanList(path string) *banList {
	return &banList{entries: make(map[string]banRecord), now: time.Now, path: path}
}

func (b *banList) add(userHash []byte, ip net.IP, d time.Duration, reason string) {
	b.addInMemory(userHash, ip, d, reason)
	b.save()
}

func (b *banList) addAsync(userHash []byte, ip net.IP, d time.Duration, reason string) {
	b.addInMemory(userHash, ip, d, reason)
	if b.path == "" {
		return
	}
	b.asyncOnce.Do(func() {
		b.saveCh = make(chan struct{}, 1)
		go func() {
			for range b.saveCh {
				b.save()
				b.asyncWG.Done()
			}
		}()
	})
	b.asyncWG.Add(1)
	select {
	case b.saveCh <- struct{}{}:
	default:
		// A save is already queued and will pick up the latest snapshot.
		b.asyncWG.Done()
	}
}

func (b *banList) flush() {
	b.asyncWG.Wait()
}

func (b *banList) addInMemory(userHash []byte, ip net.IP, d time.Duration, reason string) {
	rec := banRecord{until: b.now().Add(d), reason: cleanReason(reason)}
	b.mu.Lock()
	if k := hashKey(userHash); k != "" {
		b.entries[k] = rec
	}
	if k := ipKey(ip); k != "" {
		b.entries[k] = rec
	}
	b.mu.Unlock()
}

func (b *banList) banned(userHash []byte, ip net.IP) bool {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, k := range [2]string{hashKey(userHash), ipKey(ip)} {
		if k == "" {
			continue
		}
		// An expired entry is treated as absent here and removed by sweep.
		if rec, ok := b.entries[k]; ok && now.Before(rec.until) {
			return true
		}
	}
	return false
}

// list returns the bans still running, soonest to expire first.
func (b *banList) list() []BanEntry {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]BanEntry, 0, len(b.entries))
	for k, rec := range b.entries {
		if now.Before(rec.until) {
			out = append(out, BanEntry{Key: displayKey(k), Until: rec.until, Reason: rec.reason})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Until.Equal(out[j].Until) {
			return out[i].Until.Before(out[j].Until)
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// remove lifts one ban and reports whether it existed.
func (b *banList) remove(key string) bool {
	b.mu.Lock()
	_, ok := b.entries[key]
	delete(b.entries, key)
	b.mu.Unlock()
	if ok {
		b.save()
	}
	return ok
}

// sweep drops expired entries and returns how many remain.
func (b *banList) sweep() int {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, rec := range b.entries {
		if !now.Before(rec.until) {
			delete(b.entries, k)
		}
	}
	return len(b.entries)
}

// load reads the ban file, keeping the bans still running. A missing file is an empty
// list; a line that does not parse is skipped and counted. The reason is optional, so a
// file written before reasons were kept still loads.
func (b *banList) load() error {
	if b.path == "" {
		return nil
	}
	raw, err := os.ReadFile(b.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("ban file: %w", err)
	}
	now := b.now()
	var kept, skipped int
	b.mu.Lock()
	defer b.mu.Unlock()
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, rest, ok := strings.Cut(line, " ")
		expiry, reason, _ := strings.Cut(strings.TrimSpace(rest), " ")
		until, timeErr := time.Parse(time.RFC3339, expiry)
		userHash, ip, keyErr := parseBanKey(key)
		if !ok || timeErr != nil || keyErr != nil {
			skipped++
			continue
		}
		if !now.Before(until) {
			continue
		}
		internal := hashKey(userHash)
		if internal == "" {
			internal = ipKey(ip)
		}
		b.entries[internal] = banRecord{until: until, reason: cleanReason(reason)}
		kept++
	}
	logging.Infof("content filter: ban file %s loaded, %d running ban(s), %d line(s) skipped", b.path, kept, skipped)
	return nil
}

// save writes the running bans to the ban file. A failed write is logged and the bans
// stay in force in memory.
func (b *banList) save() {
	if b.path == "" {
		return
	}
	b.saveMu.Lock()
	defer b.saveMu.Unlock()
	var out bytes.Buffer
	out.WriteString("# eNode bans: <key> <expiry> [reason]. Written by the server; edit only while it is stopped.\n")
	for _, e := range b.list() {
		line := e.Key + " " + e.Until.UTC().Format(time.RFC3339)
		if e.Reason != "" {
			line += " " + e.Reason
		}
		out.WriteString(line + "\n")
	}
	if err := installAtomic(b.path, out.Bytes()); err != nil {
		logging.Errorf("content filter: ban file not written, bans are kept in memory only: %v", err)
	}
}

func hashKey(userHash []byte) string {
	if len(userHash) != HashSize {
		return ""
	}
	return "h" + string(userHash)
}

// ipKey bans an IPv4 address exactly and an IPv6 address by its /64: a v6 host picks
// its own low 64 bits, so banning one address would ban nothing.
func ipKey(ip net.IP) string {
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return "4" + string(v4)
	}
	if v6 := ip.To16(); v6 != nil {
		return "6" + string(v6[:8])
	}
	return ""
}

// cleanReason makes a reason one line of at most maxBanReason runes, which is what the
// ban file can hold.
func cleanReason(reason string) string {
	reason = strings.Join(strings.Fields(reason), " ")
	if r := []rune(reason); len(r) > maxBanReason {
		reason = string(r[:maxBanReason])
	}
	return reason
}

// displayKey renders an internal ban key the way BanEntry.Key documents it.
func displayKey(k string) string {
	switch {
	case strings.HasPrefix(k, "h"):
		return "hash:" + hex.EncodeToString([]byte(k[1:]))
	case strings.HasPrefix(k, "4"):
		return "ip:" + net.IP(k[1:]).String()
	case strings.HasPrefix(k, "6"):
		prefix := make(net.IP, net.IPv6len)
		copy(prefix, k[1:])
		return "ip:" + prefix.String() + "/64"
	}
	return k
}

// parseBanKey turns a BanEntry.Key back into the user hash or address it names.
func parseBanKey(key string) (userHash []byte, ip net.IP, err error) {
	kind, value, ok := strings.Cut(strings.TrimSpace(key), ":")
	if !ok {
		return nil, nil, ErrBanKey
	}
	switch kind {
	case "hash":
		raw, err := hex.DecodeString(value)
		if err != nil || len(raw) != HashSize {
			return nil, nil, ErrBanKey
		}
		return raw, nil, nil
	case "ip":
		ip := net.ParseIP(strings.TrimSuffix(value, "/64"))
		if ip == nil {
			return nil, nil, ErrBanKey
		}
		return nil, ip, nil
	}
	return nil, nil, ErrBanKey
}
