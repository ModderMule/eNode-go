package obfs

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"enode/ed3k/ident"
)

// TestAuditRegressionPeersCapAndReleaseAntiAmp pins:
// 1. c.peers is bounded against spoofed UDP floods;
// 2. Validate nils idle handshake maps (flights/msgIDs);
// 3. Release zeroes ps.in/ps.out so unvalidated addresses cannot keep 3x anti-amp credit.
func TestAuditRegressionPeersCapAndReleaseAntiAmp(t *testing.T) {
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var obf ident.ObfID
	obf[0] = 7
	c := NewServer(udp, nil, obf)
	defer c.Close()

	// 1. Validate + Release must zero ps.in and ps.out, and Validate must free flights/msgIDs.
	addr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 4662}
	ap, _ := addrPort(addr)
	now := time.Now()
	c.noteIn(ap, 100_000, now)
	c.Validate(addr)
	c.mu.Lock()
	ps := c.peers[ap]
	if ps == nil {
		c.mu.Unlock()
		t.Fatal("peer missing after Validate")
	}
	if ps.flights != nil || ps.msgIDs != nil {
		c.mu.Unlock()
		t.Fatalf("validated peer retained eager maps: flights=%v msgIDs=%v", ps.flights != nil, ps.msgIDs != nil)
	}
	c.mu.Unlock()

	c.Release(addr)
	c.mu.Lock()
	ps = c.peers[ap]
	inAfter, outAfter := ps.in, ps.out
	c.mu.Unlock()
	if inAfter != 0 || outAfter != 0 {
		t.Fatalf("Release leaked anti-amplification credit: in=%d out=%d (want 0, 0)", inAfter, outAfter)
	}

	// 2. Spoofed peer flood must be capped at <= 65536 peers.
	for i := range 70000 {
		var ip [4]byte
		binary.BigEndian.PutUint32(ip[:], 0x0a000000+uint32(i))
		c.noteIn(netip.AddrPortFrom(netip.AddrFrom4(ip), 40000), 64, now)
	}
	c.mu.Lock()
	nPeers := len(c.peers)
	c.mu.Unlock()
	if nPeers > 65536 {
		t.Fatalf("c.peers grew unbounded to %d entries (want <= 65536)", nPeers)
	}

	// 3. Reassembler O(1) linked list drop/expire and per-source eviction.
	r := newReassembler()
	src := netip.MustParseAddrPort("198.51.100.77:5000")
	t0 := time.Now()
	for id := byte(0); id < 6; id++ {
		r.add(src, []byte{id, 0x02, 'a', 'b'}, t0.Add(time.Duration(id)*time.Millisecond))
	}
	if len(r.msgs) != fragPerSource {
		t.Fatalf("per-source frag cap broken: len=%d want %d", len(r.msgs), fragPerSource)
	}
	r.expire(t0.Add(fragTimeout + time.Second))
	if len(r.msgs) != 0 || r.head != nil || r.tail != nil || len(r.bySrc) != 0 || r.bytes != 0 {
		t.Fatalf("expire left stale reassembler state: msgs=%d bytes=%d bySrc=%d", len(r.msgs), r.bytes, len(r.bySrc))
	}
}
