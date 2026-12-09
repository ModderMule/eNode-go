package obfs

import (
	"net/netip"
	"time"
)

// Fragment reassembly bounds of Protocol.md §4.4 (all initial values).
const (
	fragPerSource = 4
	fragTimeout   = 3 * time.Second
	fragMaxSize   = 1500
	fragMaxBytes  = 4 << 20
	fragMaxMsgs   = 65536
)

type fragKey struct {
	from netip.AddrPort
	id   byte
}

type fragMsg struct {
	key     fragKey
	total   int
	pieces  [][]byte
	have    int
	size    int
	started time.Time
	prev    *fragMsg
	next    *fragMsg
}

// reassembler keeps incomplete fragment sets in an intrusive O(1) FIFO list.
// It is not safe for concurrent use; Conn holds its lock.
type reassembler struct {
	msgs  map[fragKey]*fragMsg
	head  *fragMsg // oldest
	tail  *fragMsg // newest
	bySrc map[netip.AddrPort][]*fragMsg
	bytes int
}

func newReassembler() *reassembler {
	return &reassembler{msgs: map[fragKey]*fragMsg{}, bySrc: map[netip.AddrPort][]*fragMsg{}}
}

// add takes one FRAGMENT body (msg_id ‖ frag ‖ piece) and returns the whole
// datagram once every piece has arrived.
func (r *reassembler) add(from netip.AddrPort, body []byte, now time.Time) []byte {
	id, frag, piece := body[0], body[1], body[2:]
	idx, total := int(frag>>4), int(frag&0x0f)
	if total < 2 || idx >= total {
		return nil
	}
	k := fragKey{from, id}
	m := r.msgs[k]
	if m != nil && now.Sub(m.started) > fragTimeout {
		r.drop(m)
		m = nil
	}
	if m == nil {
		if len(r.bySrc[from]) >= fragPerSource {
			r.dropOldestOf(from)
		}
		m = &fragMsg{key: k, total: total, pieces: make([][]byte, total), started: now}
		r.msgs[k] = m
		r.appendOrder(m)
		r.bySrc[from] = append(r.bySrc[from], m)
	}
	if total != m.total || m.pieces[idx] != nil {
		return nil
	}
	if m.size+len(piece) > fragMaxSize {
		r.drop(m)
		return nil
	}
	m.pieces[idx] = append([]byte{}, piece...)
	m.have++
	m.size += len(piece)
	r.bytes += len(piece)
	for (r.bytes > fragMaxBytes || len(r.msgs) > fragMaxMsgs) && r.head != nil {
		r.drop(r.head)
	}
	if m.have < m.total || r.msgs[k] != m {
		return nil
	}
	if m.size == 0 {
		// Every piece was empty: there is no datagram to hand on (§4.4).
		r.drop(m)
		return nil
	}
	out := make([]byte, 0, m.size)
	for _, p := range m.pieces {
		out = append(out, p...)
	}
	r.drop(m)
	return out
}

func (r *reassembler) appendOrder(m *fragMsg) {
	m.prev = r.tail
	m.next = nil
	if r.tail != nil {
		r.tail.next = m
	} else {
		r.head = m
	}
	r.tail = m
}

func (r *reassembler) removeOrder(m *fragMsg) {
	if m.prev != nil {
		m.prev.next = m.next
	} else if r.head == m {
		r.head = m.next
	}
	if m.next != nil {
		m.next.prev = m.prev
	} else if r.tail == m {
		r.tail = m.prev
	}
	m.prev, m.next = nil, nil
}

func (r *reassembler) expire(now time.Time) {
	for r.head != nil && now.Sub(r.head.started) > fragTimeout {
		r.drop(r.head)
	}
}

func (r *reassembler) dropOldestOf(from netip.AddrPort) {
	if list := r.bySrc[from]; len(list) > 0 {
		r.drop(list[0])
	}
}

func (r *reassembler) drop(m *fragMsg) {
	if r.msgs[m.key] != m {
		return
	}
	delete(r.msgs, m.key)
	r.bytes -= m.size
	r.removeOrder(m)
	list := r.bySrc[m.key.from]
	for i, x := range list {
		if x == m {
			copy(list[i:], list[i+1:])
			list[len(list)-1] = nil
			list = list[:len(list)-1]
			break
		}
	}
	if len(list) == 0 {
		delete(r.bySrc, m.key.from)
	} else {
		r.bySrc[m.key.from] = list
	}
}
