package ed3k

import (
	"net/netip"
	"sync"
	"time"

	"enode/ed3k/ident"
	"enode/ed3k/transport"
	quic "enode/internal/ed3k/iquic"
)

// banTime is how long a node ID over its connection rate is banned (§4.6).
const (
	banTime          = 24 * time.Hour
	maxBudgetTracked = 65536
)

// budget keeps the connection limits of §4.6: new connections per node ID (a
// ban beyond) and per host group (refused, never banned) per minute, and open
// connections per host group, per site and in all. Private addresses in a named
// network are exempt from the address rows.
type budget struct {
	cfg   Budget
	named bool

	mu      sync.Mutex
	open    int
	host    map[netip.Prefix]int
	site    map[netip.Prefix]int
	newHost map[netip.Prefix][]time.Time
	newNode map[ident.NodeID][]time.Time
	banned  map[ident.NodeID]time.Time
}

func newBudget(cfg Budget, named bool) *budget {
	return &budget{cfg: cfg, named: named, host: map[netip.Prefix]int{}, site: map[netip.Prefix]int{},
		newHost: map[netip.Prefix][]time.Time{}, newNode: map[ident.NodeID][]time.Time{}, banned: map[ident.NodeID]time.Time{}}
}

// admit counts a completed handshake and reports whether to close it, with the
// close code. banned is set when this handshake started a ban of id: the
// caller then closes id's open connections too (§4.6).
func (b *budget) admit(id ident.NodeID, a netip.Addr, now time.Time) (code quic.ApplicationErrorCode, refuse, banned bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if until, ok := b.banned[id]; ok {
		if now.Before(until) {
			return transport.CodeDenied, true, false
		}
		delete(b.banned, id)
	}
	exempt := b.named && ident.Private(a)
	host, site := ident.HostKey(a, b.named), ident.SiteKey(a)
	var hostTS []time.Time
	if !exempt {
		hostTS = recent(b.newHost[host], now)
		if len(hostTS) >= b.cfg.NewPerHostMin {
			if len(hostTS) == 0 {
				delete(b.newHost, host)
			} else {
				b.newHost[host] = hostTS
			}
			return transport.CodeBusy, true, false
		}
		if b.host[host] >= b.cfg.PerHost || b.site[site] >= b.cfg.PerSite {
			return transport.CodeBusy, true, false
		}
	}
	nodeTS := recent(b.newNode[id], now)
	if len(nodeTS) >= b.cfg.NewPerNodeIDMin {
		delete(b.newNode, id)
		b.banLocked(id, now.Add(banTime), now)
		return transport.CodeDenied, true, true
	}
	if b.open >= b.cfg.MaxConns {
		return transport.CodeBusy, true, false
	}
	b.recordNodeLocked(id, append(nodeTS, now), now)
	if !exempt {
		b.recordHostLocked(host, append(hostTS, now), now)
	}
	b.open++
	b.host[host]++
	b.site[site]++
	return 0, false, false
}

func (b *budget) banLocked(id ident.NodeID, until, now time.Time) {
	if len(b.banned) >= maxBudgetTracked {
		for k, u := range b.banned {
			if !now.Before(u) {
				delete(b.banned, k)
			}
		}
		if len(b.banned) >= maxBudgetTracked {
			var oldestKey ident.NodeID
			var oldest time.Time
			first := true
			for k, u := range b.banned {
				if first || u.Before(oldest) {
					oldestKey, oldest, first = k, u, false
				}
			}
			if !first {
				delete(b.banned, oldestKey)
			}
		}
	}
	b.banned[id] = until
}

func (b *budget) recordHostLocked(host netip.Prefix, ts []time.Time, now time.Time) {
	if _, exists := b.newHost[host]; !exists && len(b.newHost) >= maxBudgetTracked {
		for k, v := range b.newHost {
			if len(recent(v, now)) == 0 {
				delete(b.newHost, k)
			}
		}
		if len(b.newHost) >= maxBudgetTracked {
			for k := range b.newHost {
				delete(b.newHost, k)
				break
			}
		}
	}
	b.newHost[host] = ts
}

func (b *budget) recordNodeLocked(id ident.NodeID, ts []time.Time, now time.Time) {
	if _, exists := b.newNode[id]; !exists && len(b.newNode) >= maxBudgetTracked {
		for k, v := range b.newNode {
			if len(recent(v, now)) == 0 {
				delete(b.newNode, k)
			}
		}
		if len(b.newNode) >= maxBudgetTracked {
			for k := range b.newNode {
				delete(b.newNode, k)
				break
			}
		}
	}
	b.newNode[id] = ts
}

// leave counts a closed connection.
func (b *budget) leave(a netip.Addr) {
	b.mu.Lock()
	defer b.mu.Unlock()
	host, site := ident.HostKey(a, b.named), ident.SiteKey(a)
	b.open--
	if b.host[host]--; b.host[host] <= 0 {
		delete(b.host, host)
	}
	if b.site[site]--; b.site[site] <= 0 {
		delete(b.site, site)
	}
}

// sweep drops counts older than a minute and bans that ended.
func (b *budget) sweep(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, ts := range b.newHost {
		if ts = recent(ts, now); len(ts) == 0 {
			delete(b.newHost, k)
		} else {
			b.newHost[k] = ts
		}
	}
	for k, ts := range b.newNode {
		if ts = recent(ts, now); len(ts) == 0 {
			delete(b.newNode, k)
		} else {
			b.newNode[k] = ts
		}
	}
	for k, until := range b.banned {
		if !now.Before(until) {
			delete(b.banned, k)
		}
	}
}

// recent keeps the times of the last minute.
func recent(ts []time.Time, now time.Time) []time.Time {
	i := 0
	for i < len(ts) && now.Sub(ts[i]) >= time.Minute {
		i++
	}
	return ts[i:]
}
