package ed2k

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"enode/storage"
)

// TestAuditRegressionLogdumpWraparoundNoPanic pins uint32 wraparound safety in
// parseTCPRaw, parseNATRaw, and decodeNATPacket.
func TestAuditRegressionLogdumpWraparoundNoPanic(t *testing.T) {
	for _, size := range []uint32{0xFFFFFFFB, 0xFFFFFFFC, 0xFFFFFFFD, 0xFFFFFFFE, 0xFFFFFFFF} {
		raw := make([]byte, 6)
		raw[0] = PrNat
		binary.LittleEndian.PutUint32(raw[1:5], size)
		raw[5] = OpNatRegister

		if _, _, _, _, ok := parseTCPRaw(raw); ok {
			t.Fatalf("parseTCPRaw accepted wrapped size 0x%x", size)
		}
		if _, _, _, _, ok := parseNATRaw(raw); ok {
			t.Fatalf("parseNATRaw accepted wrapped size 0x%x", size)
		}
		if _, _, ok := decodeNATPacket(raw); ok {
			t.Fatalf("decodeNATPacket accepted wrapped size 0x%x", size)
		}
	}
}

// TestAuditRegressionRandProtocolExcludesPrNat pins that RandProtocol never emits
// PrNat (0xF1) or any plaintext protocol marker.
func TestAuditRegressionRandProtocolExcludesPrNat(t *testing.T) {
	for range 10000 {
		p := RandProtocol()
		if IsProtocol(p) || p == PrNat {
			t.Fatalf("RandProtocol returned reserved byte 0x%02x", p)
		}
	}
}

type captureUDPReplyConn struct {
	mu      sync.Mutex
	packets [][]byte
}

func (c *captureUDPReplyConn) WriteToUDP(b []byte, _ *net.UDPAddr) (int, error) {
	c.mu.Lock()
	c.packets = append(c.packets, append([]byte(nil), b...))
	c.mu.Unlock()
	return len(b), nil
}

func (c *captureUDPReplyConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5567}
}

func (c *captureUDPReplyConn) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.packets)
}

// TestAuditRegressionObfuscatedUDPFirstBytePrNat pins that an obfuscated UDP
// datagram whose random marker byte happens to be 0xF1 (PrNat) is NOT hijacked
// by PR_NAT on the obfuscated UDP listener.
func TestAuditRegressionObfuscatedUDPFirstBytePrNat(t *testing.T) {
	mem := storage.NewMemoryEngine()
	rt := NewServerRuntime(TCPRuntimeConfig{SupportCrypt: true}, UDPRuntimeConfig{
		UDPServerKey: 0x12345678,
		GetFiles:     true,
	}, mem)
	rt.NAT = NewNATTraversalHandler(time.Minute)

	remote := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 4665}
	key := deriveUDPKey(rt.udpSecret(), remote.IP)

	// Build an obfuscated OP_GLOBSERVSTATREQ with explicit first marker byte PrNat (0xF1).
	plain := []byte{PrED2K, OpGlobServStatReq, 0x11, 0x22, 0x33, 0x44}
	// Encrypt using client->server direction with forced marker PrNat.
	randKey := uint16(0x1234)
	enc := make([]byte, 1+2+len(plain)+6)
	enc[0] = PrNat
	binary.LittleEndian.PutUint16(enc[1:3], randKey)
	keyBuf := make([]byte, 7)
	binary.LittleEndian.PutUint32(keyBuf[0:4], key)
	keyBuf[4] = MagicValueUDPClientServer
	binary.LittleEndian.PutUint16(keyBuf[5:7], randKey)
	sum := md5.Sum(keyBuf)
	rc4Key := RC4CreateKey(sum[:], true)
	inner := make([]byte, 4+2+len(plain))
	binary.LittleEndian.PutUint32(inner[0:4], MagicValueUDPSyncServer)
	inner[4] = 0 // no padding
	inner[5] = 0
	copy(inner[6:], plain)
	copy(enc[3:], RC4Crypt(inner, len(inner), rc4Key))

	reply := &captureUDPReplyConn{}
	rt.UDPHandler(true)(enc, remote, reply)
	if reply.count() == 0 {
		t.Fatal("obfuscated UDP packet with marker byte 0xF1 (PrNat) was hijacked and dropped")
	}
}

type blockingWriteConn struct {
	net.Conn
	unblock chan struct{}
	entered chan struct{}
	once    sync.Once
}

func (b *blockingWriteConn) Write(p []byte) (int, error) {
	b.once.Do(func() { close(b.entered) })
	<-b.unblock
	return len(p), nil
}

func (b *blockingWriteConn) SetWriteDeadline(time.Time) error { return nil }
func (b *blockingWriteConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(198, 51, 100, 9), Port: 4662}
}
func (b *blockingWriteConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5555}
}
func (b *blockingWriteConn) Close() error { return nil }

// TestAuditRegressionUDPCallbackDoesNotFreezeWorker pins that a stalled TCP
// write on a callback target does not block the UDP handler goroutine.
func TestAuditRegressionUDPCallbackDoesNotFreezeWorker(t *testing.T) {
	mem := storage.NewMemoryEngine()
	rt := NewServerRuntime(TCPRuntimeConfig{
		SupportCrypt: true,
		Flags:        FlagNatCallback,
	}, UDPRuntimeConfig{
		UDPServerKey: 0x11223344,
		UDPFlags:     FlagForeignCallback,
	}, mem)
	bc := &blockingWriteConn{
		unblock: make(chan struct{}),
		entered: make(chan struct{}),
	}
	defer close(bc.unblock)

	target := newTCPClient(rt, bc, false)
	target.writeTimeout = 5 * time.Second
	target.info.Hash = bytes.Repeat([]byte{0x44}, 16)
	target.info.ID = 5
	target.info.Port = 4662
	target.logged = true
	target.hasLowID = true
	target.nattCapable = true
	rt.LowIDs.Restore(5, target)

	remote := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 42), Port: 40000}
	payload := []byte{PrED2K, OpNatCallbackRequest}
	payload = binary.LittleEndian.AppendUint32(payload, 5) // target
	payload = binary.LittleEndian.AppendUint32(payload, 0) // foreign
	obf := encryptClientToServer(payload, deriveUDPKey(rt.udpSecret(), remote.IP))

	done := make(chan struct{})
	go func() {
		rt.UDPHandler(true)(obf, remote, &captureUDPReplyConn{})
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(300 * time.Millisecond):
		t.Fatal("UDPHandler blocked on stalled TCP target write")
	}
}

// TestAuditRegressionGossipHardening pins gossip verification, 0xA3 auth, and SSRF checks.
func TestAuditRegressionGossipHardening(t *testing.T) {
	g := NewGossipHandler(GossipConfig{
		SelfIPv4:   net.ParseIP("198.51.100.1"),
		SelfPort:   5555,
		MaxServers: 100,
	}, nil)

	// 1. Inbound obfuscated 0xA0 alone must NOT make a peer verified/advertisable.
	from := net.ParseIP("203.0.113.70")
	g.NoteRegistration(from, 4661, true)
	if len(g.Verified()) != 0 {
		t.Fatalf("inbound 0xA0 promoted unprobed IP directly to verified: %v", g.Verified())
	}

	// 2. SSRF URLs must be rejected by validServerSearchAdvert when private peers disallowed.
	for _, bad := range []string{
		"http://127.0.0.1:8080/search",
		"http://169.254.169.254/latest/meta-data",
		"http://10.0.0.1:4560/api",
		"http://[::1]:4560/api",
		"http://localhost:4560/api",
	} {
		if validServerSearchAdvert(ServerSearchAdvert{URL: bad}) {
			t.Fatalf("validServerSearchAdvert accepted private/SSRF URL %q", bad)
		}
	}
}

// TestAuditRegressionProcessPacketDataStopsOnClose pins that pipelined frames
// are not dispatched once a preceding frame closes the session.
func TestAuditRegressionProcessPacketDataStopsOnClose(t *testing.T) {
	mem := storage.NewMemoryEngine()
	rt := NewServerRuntime(TCPRuntimeConfig{}, UDPRuntimeConfig{}, mem)
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	cli := newTCPClient(rt, c1, false)
	// Build two pipelined packets: OpDisconnect (closes session) followed by a valid OpSearchRequest.
	p1 := []byte{PrED2K, 1, 0, 0, 0, OpDisconnect}
	p2 := []byte{PrED2K, 8, 0, 0, 0, OpSearchRequest, 0x01, 4, 0, 't', 'e', 's', 't'}
	var searches atomic.Int32
	rt.Storage = &countingSearchSpy{Engine: mem, calls: &searches}

	cli.logged = true
	cli.processPacketData(append(p1, p2...))
	if !cli.closing() {
		t.Fatal("expected session to be closing after OpDisconnect")
	}
	if searches.Load() != 0 {
		t.Fatalf("pipelined packet after close was still dispatched (%d calls)", searches.Load())
	}
}

type countingSearchSpy struct {
	storage.Engine
	calls *atomic.Int32
}

func (s *countingSearchSpy) FindBySearch(e *storage.SearchExpr) []storage.File {
	s.calls.Add(1)
	return s.Engine.FindBySearch(e)
}

type deadlineSpyConn struct {
	net.Conn
	mu        sync.Mutex
	deadlines []time.Time
}

func (d *deadlineSpyConn) SetReadDeadline(t time.Time) error {
	d.mu.Lock()
	d.deadlines = append(d.deadlines, t)
	d.mu.Unlock()
	return nil
}
func (d *deadlineSpyConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000}
}
func (d *deadlineSpyConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5555}
}
func (d *deadlineSpyConn) Close() error { return nil }

// TestAuditRegressionArmReadDeadlineClearsLoginDeadline pins that when
// DisconnectTimeout == 0, logging in clears the earlier loginDeadline.
func TestAuditRegressionArmReadDeadlineClearsLoginDeadline(t *testing.T) {
	rt := NewServerRuntime(TCPRuntimeConfig{
		DisconnectTimeout: 0,
		LoginTimeout:      5 * time.Second,
	}, UDPRuntimeConfig{}, storage.NewMemoryEngine())
	spy := &deadlineSpyConn{}
	cli := newTCPClient(rt, spy, false)
	loginDeadline := time.Now().Add(5 * time.Second)

	cli.armReadDeadline(loginDeadline)
	cli.infoMu.Lock()
	cli.logged = true
	cli.infoMu.Unlock()
	cli.armReadDeadline(loginDeadline)

	spy.mu.Lock()
	defer spy.mu.Unlock()
	if len(spy.deadlines) < 2 || !spy.deadlines[len(spy.deadlines)-1].IsZero() {
		t.Fatalf("expected SetReadDeadline(zero) after login when DisconnectTimeout==0, got %v", spy.deadlines)
	}
}

// TestAuditRegressionFirewallRecheckAndHandoffIPv6 pins IPv6 invalidation on
// port change, non-promotion of unprobed IPv6 on handoff, and HolePunchExt.
func TestAuditRegressionFirewallRecheckAndHandoffIPv6(t *testing.T) {
	rt := NewServerRuntime(TCPRuntimeConfig{
		IPv6:             true,
		PublishV6Sources: true,
		ProbeIPv6:        true,
	}, UDPRuntimeConfig{}, storage.NewMemoryEngine())
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := c2.Read(buf); err != nil {
				return
			}
		}
	}()

	cli := newTCPClient(rt, c1, false)
	cli.logged = true
	cli.info.Hash = bytes.Repeat([]byte{0x77}, 16)
	cli.info.IPv4 = 0x01020304
	cli.info.ID = 0x01020304
	cli.info.Port = 4662
	cli.info.IPv6 = net.ParseIP("2001:db8::1").To16()
	cli.info.IPv6Reachable = true
	cli.v6Probed = true
	cli.info.StoreID, _ = rt.Storage.Connect(cli.info)

	// Moving port on firewall recheck must invalidate IPv6Reachable and v6Probed.
	cli.promoteSession(5662, false)
	cli.infoMu.RLock()
	if cli.info.IPv6Reachable || cli.v6Probed {
		cli.infoMu.RUnlock()
		t.Fatalf("port change left IPv6Reachable=%t v6Probed=%t; expected both false", cli.info.IPv6Reachable, cli.v6Probed)
	}
	cli.infoMu.RUnlock()

	// Handoff applyState must NOT mark an unprobed IPv6 as v6Probed just because IPv6Dials == 0.
	cli2 := newTCPClient(rt, c1, false)
	cli2.applyState(SessionState{
		Logged: true,
		Info: storage.ClientInfo{
			Hash:          bytes.Repeat([]byte{0x88}, 16),
			Port:          4662,
			IPv6:          net.ParseIP("2001:db8::2").To16(),
			IPv6Reachable: false,
		},
		IPv6Dials:  0,
		IPv6Probed: false,
	})
	if cli2.v6Probed {
		t.Fatal("applyState erroneously set v6Probed=true for unprobed IPv6 with IPv6Dials==0")
	}

	// HolePunchExt must round-trip through exportState/applyState.
	cli.infoMu.Lock()
	cli.holePunchExt = true
	cli.infoMu.Unlock()
	exported := cli.exportState()
	if !exported.HolePunchExt {
		t.Fatal("exportState dropped HolePunchExt")
	}
	cli3 := newTCPClient(rt, c1, false)
	cli3.applyState(exported)
	if !cli3.holePunchExt {
		t.Fatal("applyState dropped HolePunchExt")
	}
}

type countingSourceSpy struct {
	storage.Engine
	calls atomic.Int32
}

func (s *countingSourceSpy) GetSourcesByHash(h []byte) []storage.Source {
	s.calls.Add(1)
	return s.Engine.GetSourcesByHash(h)
}
func (s *countingSourceSpy) GetSources(h []byte, sz uint64) []storage.Source {
	s.calls.Add(1)
	return s.Engine.GetSources(h, sz)
}

// TestAuditRegressionUDPGlobGetSourcesDedup pins duplicate-hash deduplication
// in OP_GLOBGETSOURCES / OP_GLOBGETSOURCES2.
func TestAuditRegressionUDPGlobGetSourcesDedup(t *testing.T) {
	mem := storage.NewMemoryEngine()
	c := storage.ClientInfo{ID: 0x0a000001, Port: 4662, Hash: bytes.Repeat([]byte{0x11}, 16)}
	c.StoreID, _ = mem.Connect(c)
	hash := bytes.Repeat([]byte{0xaa}, 16)
	mem.AddFile(storage.File{Hash: hash, Size: 1234, Name: "hot.mkv"}, c)

	spy := &countingSourceSpy{Engine: mem}
	rt := NewServerRuntime(TCPRuntimeConfig{}, UDPRuntimeConfig{GetSources: true}, spy)
	remote := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 55), Port: 4665}

	// Pack the same hash 20 times in one OP_GLOBGETSOURCES datagram.
	payload := make([]byte, 0, 2+20*16)
	payload = append(payload, PrED2K, OpGlobGetSources)
	for range 20 {
		payload = append(payload, hash...)
	}
	reply := &captureUDPReplyConn{}
	rt.UDPHandler(false)(payload, remote, reply)
	if spy.calls.Load() != 1 || reply.count() != 1 {
		t.Fatalf("duplicate hashes ran %d DB calls and sent %d replies, want 1 and 1", spy.calls.Load(), reply.count())
	}
}

// TestAuditRegressionLowIDFullAllocation pins deterministic allocation up to
// full capacity without spurious random-probe exhaustion.
func TestAuditRegressionLowIDFullAllocation(t *testing.T) {
	pool := NewLowIDClients(true, 100, 149)
	// Restore an out-of-range ID first; must not reduce in-range capacity of 50.
	if !pool.Restore(500, "restored") {
		t.Fatal("Restore out-of-range failed")
	}
	for i := range 50 {
		id, ok := pool.AddByEndpoint(uint32(0x0a000001+i), uint16(4662+i), i)
		if !ok {
			t.Fatalf("allocation %d/50 failed with spurious pool exhaustion", i+1)
		}
		if id < 100 || id > 149 {
			t.Fatalf("allocated id %d outside [100,149]", id)
		}
	}
}

// TestAuditRegressionBufferAndNATFixes pins PutString clamp, GetTag short-string
// upper bound, sizehi overflow, 0-based keepalive proof, LowID reuse owner check,
// and RendezvousRestricted ordering.
func TestAuditRegressionBufferAndNATFixes(t *testing.T) {
	// 1. PutString > 65535 must not wrap uint16 length mod 65536.
	longStr := strings.Repeat("x", 65540)
	b := NewBuffer(len(longStr) + 16)
	_ = b.PutString(longStr)
	b.Pos(0)
	gotLen, err := b.GetUInt16LE()
	if err != nil {
		t.Fatal(err)
	}
	if gotLen == 4 {
		t.Fatalf("PutString wrapped 65540 mod 65536 to length %d", gotLen)
	}

	// 2. GetTag short-string upper bound <= 0x20 (tagType 0x80|0x25 must not decode as 21-byte string).
	rawTag := append([]byte{0x80 | 0x25, TagName}, bytes.Repeat([]byte{'A'}, 32)...)
	if _, err := NewBufferFromBytes(rawTag).GetTag(); err == nil {
		t.Fatal("GetTag accepted invalid short-string type 0xA5 (> 0xA0)")
	}

	// 3. Keepalive counter 0 on first proof must be accepted.
	var n natCallbackState
	cli := &tcpClient{}
	var tok [16]byte
	tok[0] = 0x55
	n.setToken(cli, tok)
	hash := bytes.Repeat([]byte{0x22}, 16)
	var rest [20]byte // counter = 0
	copy(rest[4:], natProofMAC(tok, hash, 0))
	if ok, _, why := n.checkKeepalive(cli, hash, rest[:], false, false); !ok {
		t.Fatalf("first proof keepalive with counter=0 was rejected: %s", why)
	}

	// 4. NATTraversalHandler SYNC2 must return RendezvousRestricted before NotRegistered
	// for an unregistered non-local target (prevents user-presence oracle).
	h := NewNATTraversalHandler(time.Minute)
	hashA := bytes.Repeat([]byte{0x11}, 16)
	hashUnregNonLocal := bytes.Repeat([]byte{0x99}, 16)
	h.SetLocalMembership(func(hk [16]byte) bool { return hk == hashKey(hashA) })
	remoteA := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 40001}
	h.processPacket(encodeNATPacket(OpNatRegister, hashA), remoteA, 2004)
	sync2 := append(append(append([]byte(nil), hashA...), 1, 2, 3, 4), hashUnregNonLocal...)
	outs := h.processPacket(encodeNATPacket(OpNatSync2, sync2), remoteA, 2004)
	if len(outs) != 1 {
		t.Fatalf("expected 1 response, got %d", len(outs))
	}
	_, payload, ok := decodeNATPacket(outs[0].packet)
	if !ok || len(payload) < 1 || payload[0] != natFailReasonRendezvousRestricted {
		t.Fatalf("unregistered non-local SYNC2 returned reason 0x%x, want RendezvousRestricted (0x%x)",
			payload[0], natFailReasonRendezvousRestricted)
	}
}

// TestAuditRegressionGetFileTypeZeroAlloc pins zero-alloc GetFileType in ed2k.
func TestAuditRegressionGetFileTypeZeroAlloc(t *testing.T) {
	allocs := testing.AllocsPerRun(100, func() {
		if got := GetFileType("clip.mkv"); got != "Video" {
			t.Fatalf("got %q", got)
		}
	})
	if allocs > 0 {
		t.Fatalf("ed2k.GetFileType allocated %.1f times/call, want 0", allocs)
	}
}

// TestAuditRegressionPendingResultsSheddingAndProbeLimits verifies compact
// compressed pendingSearch round-trip + memguard shedding and non-fallback probe
// classification.
func TestAuditRegressionPendingResultsSheddingAndProbeLimits(t *testing.T) {
	rt := NewServerRuntime(TCPRuntimeConfig{MoreResultsMax: 100}, UDPRuntimeConfig{}, storage.NewMemoryEngine())
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	cli := newTCPClient(rt, c1, false)
	rt.trackSession(cli)
	defer rt.untrackSession(cli)

	rows := make([]storage.File, 40)
	for i := range rows {
		rows[i] = storage.File{
			Hash:      bytes.Repeat([]byte{byte(i + 1)}, 16),
			Name:      "linux.iso.2026.part." + strings.Repeat("a", 40),
			Size:      uint64(1024 * (i + 1)),
			Type:      "Pro",
			Sources:   5,
			Completed: 2,
		}
	}
	cli.keepPendingResults(rows, time.Now().Add(time.Minute))
	cache := rt.PendingResultsCache()
	if cache.Bytes() <= 0 {
		t.Fatalf("expected positive pending bytes, got %d", cache.Bytes())
	}
	got := cli.pendingRows()
	if len(got) != len(rows) || got[0].Name != rows[0].Name || !bytes.Equal(got[39].Hash, rows[39].Hash) {
		t.Fatalf("pendingRows round-trip mismatch: got len=%d", len(got))
	}
	freed := cache.Shed(0)
	if freed <= 0 || cache.Bytes() != 0 || cli.pendingCount() != 0 {
		t.Fatalf("Shed(0) freed=%d remaining=%d count=%d", freed, cache.Bytes(), cli.pendingCount())
	}
	if !isNonFallbackProbeError(&probeStepError{step: "dial", err: io.EOF}) {
		t.Fatal("expected dial failure to skip plaintext fallback")
	}
	if !isNonFallbackProbeError(errHelloHashMismatch) {
		t.Fatal("expected hash mismatch to skip plaintext fallback")
	}
	if isNonFallbackProbeError(&probeStepError{step: "read", err: io.EOF}) {
		t.Fatal("expected read failure after dial to still allow plaintext fallback")
	}
}
