package ed2k

import (
	"encoding/binary"
	"sort"
	"sync"
	"time"

	"enode/storage"
)

// pendingSearch is the tail of a search kept for OP_QUERY_MORE_RESULT, stored as
// a single zlib-compressed compact binary byte slice so 402 pending rows take
// ~15-25 KB of pointer-free memory (zero GC pointer scanning) instead of 200-400 KB
// of Go structs and strings.
type pendingSearch struct {
	data    []byte
	count   int
	expires time.Time
}

func newPendingSearch(rows []storage.File, expires time.Time) *pendingSearch {
	if len(rows) == 0 {
		return nil
	}
	raw := encodePendingFiles(rows)
	comp, err := compressZlib(raw)
	if err != nil {
		// Fallback to uncompressed with 0-byte marker if zlib somehow fails.
		buf := make([]byte, 1+len(raw))
		buf[0] = 0
		copy(buf[1:], raw)
		return &pendingSearch{data: buf, count: len(rows), expires: expires}
	}
	buf := make([]byte, 1+len(comp))
	buf[0] = 1
	copy(buf[1:], comp)
	return &pendingSearch{data: buf, count: len(rows), expires: expires}
}

func (p *pendingSearch) rows() []storage.File {
	if p == nil || p.count == 0 || len(p.data) == 0 {
		return nil
	}
	raw := p.data[1:]
	if p.data[0] == 1 {
		var err error
		raw, err = InflateZlibPayloadMax(raw, 8<<20)
		if err != nil {
			return nil
		}
	}
	return decodePendingFiles(raw)
}

func (p *pendingSearch) bytes() int64 {
	if p == nil {
		return 0
	}
	return int64(len(p.data)) + 48
}

func appendUvarint(dst []byte, v uint64) []byte {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], v)
	return append(dst, tmp[:n]...)
}

func appendLenBytes(dst, b []byte) []byte {
	dst = appendUvarint(dst, uint64(len(b)))
	return append(dst, b...)
}

func appendLenStr(dst []byte, s string) []byte {
	dst = appendUvarint(dst, uint64(len(s)))
	return append(dst, s...)
}

func encodePendingFiles(rows []storage.File) []byte {
	out := make([]byte, 0, len(rows)*96)
	out = appendUvarint(out, uint64(len(rows)))
	for i := range rows {
		f := &rows[i]
		out = appendLenBytes(out, f.Hash)
		out = appendLenStr(out, f.Name)
		out = appendUvarint(out, f.Size)
		out = appendLenStr(out, f.Type)
		out = appendUvarint(out, uint64(f.Sources))
		out = appendUvarint(out, uint64(f.Completed))
		out = appendLenStr(out, f.Title)
		out = appendLenStr(out, f.Artist)
		out = appendLenStr(out, f.Album)
		out = appendUvarint(out, uint64(f.Runtime))
		out = appendUvarint(out, uint64(f.Bitrate))
		out = appendLenStr(out, f.Codec)
		out = appendUvarint(out, uint64(f.SourceID))
		out = appendUvarint(out, uint64(f.SourcePort))
		if f.Meta == nil {
			out = append(out, 0)
		} else {
			m := f.Meta
			out = append(out, 1, m.Kind, m.Version, m.Network)
			out = appendUvarint(out, uint64(m.FileIndex))
			out = appendLenStr(out, m.FilePath)
			out = appendUvarint(out, m.TotalSize)
			out = appendLenStr(out, m.CatalogID)
			out = appendUvarint(out, uint64(m.Seeders))
			out = appendUvarint(out, uint64(m.Peers))
			out = appendUvarint(out, uint64(m.AgeDays))
			out = appendLenStr(out, m.Indexer)
			out = appendUvarint(out, uint64(m.Flags))
			out = appendLenStr(out, m.Magnet)
		}
	}
	return out
}

func decodePendingFiles(b []byte) []storage.File {
	pos := 0
	readUvarint := func() (uint64, bool) {
		v, n := binary.Uvarint(b[pos:])
		if n <= 0 {
			return 0, false
		}
		pos += n
		return v, true
	}
	readBytes := func() ([]byte, bool) {
		l, ok := readUvarint()
		if !ok || l > uint64(len(b)-pos) {
			return nil, false
		}
		if l == 0 {
			return nil, true
		}
		cp := make([]byte, l)
		copy(cp, b[pos:pos+int(l)])
		pos += int(l)
		return cp, true
	}
	readStr := func() (string, bool) {
		l, ok := readUvarint()
		if !ok || l > uint64(len(b)-pos) {
			return "", false
		}
		s := string(b[pos : pos+int(l)])
		pos += int(l)
		return s, true
	}
	count, ok := readUvarint()
	if !ok || count > storage.MaxSearchResults {
		return nil
	}
	out := make([]storage.File, 0, count)
	for range count {
		var f storage.File
		var v uint64
		if f.Hash, ok = readBytes(); !ok {
			return out
		}
		if f.Name, ok = readStr(); !ok {
			return out
		}
		if f.Size, ok = readUvarint(); !ok {
			return out
		}
		if f.Type, ok = readStr(); !ok {
			return out
		}
		if v, ok = readUvarint(); !ok {
			return out
		}
		f.Sources = uint32(v)
		if v, ok = readUvarint(); !ok {
			return out
		}
		f.Completed = uint32(v)
		if f.Title, ok = readStr(); !ok {
			return out
		}
		if f.Artist, ok = readStr(); !ok {
			return out
		}
		if f.Album, ok = readStr(); !ok {
			return out
		}
		if v, ok = readUvarint(); !ok {
			return out
		}
		f.Runtime = uint32(v)
		if v, ok = readUvarint(); !ok {
			return out
		}
		f.Bitrate = uint32(v)
		if f.Codec, ok = readStr(); !ok {
			return out
		}
		if v, ok = readUvarint(); !ok {
			return out
		}
		f.SourceID = uint32(v)
		if v, ok = readUvarint(); !ok {
			return out
		}
		f.SourcePort = uint16(v)
		if pos >= len(b) {
			return out
		}
		hasMeta := b[pos]
		pos++
		if hasMeta != 0 {
			if pos+3 > len(b) {
				return out
			}
			m := &storage.MetaInfo{
				Kind:    b[pos],
				Version: b[pos+1],
				Network: b[pos+2],
			}
			pos += 3
			if v, ok = readUvarint(); !ok {
				return out
			}
			m.FileIndex = uint32(v)
			if m.FilePath, ok = readStr(); !ok {
				return out
			}
			if m.TotalSize, ok = readUvarint(); !ok {
				return out
			}
			if m.CatalogID, ok = readStr(); !ok {
				return out
			}
			if v, ok = readUvarint(); !ok {
				return out
			}
			m.Seeders = uint32(v)
			if v, ok = readUvarint(); !ok {
				return out
			}
			m.Peers = uint32(v)
			if v, ok = readUvarint(); !ok {
				return out
			}
			m.AgeDays = uint32(v)
			if m.Indexer, ok = readStr(); !ok {
				return out
			}
			if v, ok = readUvarint(); !ok {
				return out
			}
			m.Flags = uint32(v)
			if m.Magnet, ok = readStr(); !ok {
				return out
			}
			f.Meta = m
		}
		out = append(out, f)
	}
	return out
}

// PendingResultsCache returns a memguard.Shedder view over all sessions'
// compressed OP_QUERY_MORE_RESULT buffers so extreme memory pressure sheds them
// instead of running the process out of memory.
func (s *ServerRuntime) PendingResultsCache() *PendingResultsShedder {
	return &PendingResultsShedder{s: s}
}

type PendingResultsShedder struct {
	s *ServerRuntime
}

func (p *PendingResultsShedder) Bytes() int64 {
	if p == nil || p.s == nil {
		return 0
	}
	return max(p.s.pendingBytes.Load(), 0)
}

func (p *PendingResultsShedder) Len() int {
	if p == nil || p.s == nil {
		return 0
	}
	n := 0
	for _, c := range p.s.liveSessions() {
		if c.pendingResults.Load() != nil {
			n++
		}
	}
	return n
}

// Shed drops expired pending search pages and then soonest-expiring pages until
// at most keep (0..1) of current bytes remain, implementing memguard.Shedder.
func (p *PendingResultsShedder) Shed(keep float64) int64 {
	if p == nil || p.s == nil {
		return 0
	}
	if keep < 0 {
		keep = 0
	}
	if keep > 1 {
		keep = 1
	}
	targetBytes := int64(float64(p.Bytes()) * keep)
	now := time.Now()
	sessions := p.s.liveSessions()
	type item struct {
		c   *tcpClient
		ps  *pendingSearch
		sz  int64
		exp time.Time
	}
	var live []item
	var freed int64
	for _, c := range sessions {
		ps := c.pendingResults.Load()
		if ps == nil {
			continue
		}
		if !now.Before(ps.expires) {
			if c.clearPendingIf(ps) {
				freed += ps.bytes()
			}
			continue
		}
		live = append(live, item{c: c, ps: ps, sz: ps.bytes(), exp: ps.expires})
	}
	if p.Bytes() <= targetBytes || len(live) == 0 {
		return freed
	}
	// Evict soonest-expiring pending searches first.
	sort.Slice(live, func(i, j int) bool { return live[i].exp.Before(live[j].exp) })
	for _, it := range live {
		if p.Bytes() <= targetBytes {
			break
		}
		if it.c.clearPendingIf(it.ps) {
			freed += it.sz
		}
	}
	return freed
}

// udpTCPJob is a TCP packet queued from a UDP worker (NAT callback / wake) so a
// stalled TCP peer cannot park a UDP worker. The write itself gets the normal
// tcpWriteTimeout (30 s): a LowID client still draining a large search reply on
// a slow uplink must not be dropped because a callback request arrived.
type udpTCPJob struct {
	client *tcpClient
	packet *Buffer
	// punch times the writes of a hole punch; nil for anything else.
	punch *punchWrites
}

const (
	udpTCPWriteWorkers = 32 // more than before the 30 s timeout: a few stalled peers must not hold every worker
	udpTCPWriteQueue   = 2048
	udpTCPWriteTimeout = tcpWriteTimeout
)

// enqueueUDPTCPWrite dispatches a TCP write from a UDP handler asynchronously.
// Returns false when the queue is saturated or the target is closing/parking.
func (s *ServerRuntime) enqueueUDPTCPWrite(c *tcpClient, packet *Buffer) bool {
	return s.enqueueTCPJob(udpTCPJob{client: c, packet: packet})
}

func (s *ServerRuntime) enqueueTCPJob(job udpTCPJob) bool {
	c, packet := job.client, job.packet
	if c == nil || packet == nil || c.closing() || s.parking.Load() != nil {
		return false
	}
	s.udpTCPOnce.Do(func() {
		s.udpTCPJobs = make(chan udpTCPJob, udpTCPWriteQueue)
		for range udpTCPWriteWorkers {
			go func() {
				for job := range s.udpTCPJobs {
					if !job.client.closing() && s.parking.Load() == nil {
						err := job.client.writePacketBounded(job.packet, udpTCPWriteTimeout)
						if err == nil && job.punch != nil {
							job.punch.written()
						}
					}
					s.udpTCPWG.Done()
				}
			}()
		}
	})
	s.udpTCPWG.Add(1)
	select {
	case s.udpTCPJobs <- job:
		return true
	default:
		s.udpTCPWG.Done()
		return false
	}
}

// drainUDPTCPWrites waits for all queued async UDP-triggered TCP writes to finish.
func (s *ServerRuntime) drainUDPTCPWrites() {
	s.udpTCPWG.Wait()
}

// loginHashGate serializes concurrent logins sharing the exact same 16-byte user
// hash across completeTakeover → Storage.Connect → registerSession, closing the
// TOCTOU race where two parallel logins both passed IsConnected and then the
// first's Disconnect wiped the second's live DB row.
type loginHashGate struct {
	mu    sync.Mutex
	locks map[[16]byte]*loginHashEntry
}

type loginHashEntry struct {
	mu   sync.Mutex
	refs int
}

func (g *loginHashGate) lock(hash []byte) func() {
	if len(hash) != 16 {
		return func() {}
	}
	var key [16]byte
	copy(key[:], hash)
	g.mu.Lock()
	if g.locks == nil {
		g.locks = make(map[[16]byte]*loginHashEntry)
	}
	e := g.locks[key]
	if e == nil {
		e = &loginHashEntry{}
		g.locks[key] = e
	}
	e.refs++
	g.mu.Unlock()

	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		g.mu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(g.locks, key)
		}
		g.mu.Unlock()
	}
}
