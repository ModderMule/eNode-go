package quic

import (
	"net"
	"runtime"
	"sync"

	"enode/internal/ed3k/iquic/internal/protocol"
)

type sender interface {
	Send(p *packetBuffer, gsoSize uint16, ecn protocol.ECN)
	SendProbe(*packetBuffer, net.Addr, packetInfo)
	WouldBlock() bool
	Available() <-chan struct{}
	Close()
}

type queueEntry struct {
	buf     *packetBuffer
	gsoSize uint16
	ecn     protocol.ECN
}

const sendQueueCapacity = 8

// sendQueue buffers up to sendQueueCapacity packets per connection and drains
// them in FIFO order on the package-wide txWorkerPool, eliminating one
// goroutine and four channels per active QUIC connection.
type sendQueue struct {
	conn  sendConn
	onErr func(error)

	mu        sync.Mutex
	ring      [sendQueueCapacity]queueEntry
	head      int
	count     int
	scheduled bool
	closed    bool
	err       error
	available chan struct{} // lazily allocated only when WouldBlock hits
	drained   chan struct{} // lazily allocated only when Close waits on a worker

	// Intrusive FIFO queue links owned by sharedTXPool while queued.
	nextQueued *sendQueue
}

var _ sender = &sendQueue{}

func newSendQueue(conn sendConn, onErr func(error)) sender {
	return &sendQueue{
		conn:  conn,
		onErr: onErr,
	}
}

// Send queues a packet for transmission. Guaranteed not to block when the
// caller checks WouldBlock() first.
func (h *sendQueue) Send(p *packetBuffer, gsoSize uint16, ecn protocol.ECN) {
	h.mu.Lock()
	if h.closed || h.err != nil {
		h.mu.Unlock()
		p.Release()
		return
	}
	if h.count == sendQueueCapacity {
		h.mu.Unlock()
		panic("sendQueue.Send would have blocked")
	}
	h.ring[(h.head+h.count)%sendQueueCapacity] = queueEntry{buf: p, gsoSize: gsoSize, ecn: ecn}
	h.count++
	if h.count == sendQueueCapacity && h.available != nil {
		select {
		case <-h.available:
		default:
		}
	}
	needSchedule := !h.scheduled
	if needSchedule {
		h.scheduled = true
	}
	h.mu.Unlock()
	if needSchedule {
		globalTXPool.enqueue(h)
	}
}

func (h *sendQueue) SendProbe(p *packetBuffer, addr net.Addr, info packetInfo) {
	h.conn.WriteTo(p.Data, addr, info)
}

func (h *sendQueue) WouldBlock() bool {
	h.mu.Lock()
	full := h.count == sendQueueCapacity
	h.mu.Unlock()
	return full
}

func (h *sendQueue) Available() <-chan struct{} {
	h.mu.Lock()
	if h.available == nil {
		h.available = make(chan struct{}, 1)
		if h.count < sendQueueCapacity {
			h.available <- struct{}{}
		}
	}
	ch := h.available
	h.mu.Unlock()
	return ch
}

func (h *sendQueue) drain() {
	for {
		h.mu.Lock()
		if h.count == 0 || h.err != nil {
			h.scheduled = false
			drained := h.drained
			h.mu.Unlock()
			if drained != nil {
				close(drained)
			}
			return
		}
		e := h.ring[h.head]
		h.ring[h.head] = queueEntry{}
		h.head = (h.head + 1) % sendQueueCapacity
		h.count--
		avail := h.available
		h.mu.Unlock()

		err := h.conn.Write(e.buf.Data, e.gsoSize, e.ecn)
		e.buf.Release()
		if err != nil && !isSendMsgSizeErr(err) {
			h.mu.Lock()
			h.err = err
			for h.count > 0 {
				rem := h.ring[h.head]
				h.ring[h.head] = queueEntry{}
				h.head = (h.head + 1) % sendQueueCapacity
				h.count--
				rem.buf.Release()
			}
			h.scheduled = false
			drained := h.drained
			onErr := h.onErr
			h.mu.Unlock()
			if drained != nil {
				close(drained)
			}
			if onErr != nil {
				onErr(err)
			}
			return
		}
		if avail != nil {
			select {
			case avail <- struct{}{}:
			default:
			}
		}
	}
}

// Close stops accepting new packets and waits for any queued packets to flush.
func (h *sendQueue) Close() {
	h.mu.Lock()
	h.closed = true
	if !h.scheduled {
		h.mu.Unlock()
		return
	}
	if h.drained == nil {
		h.drained = make(chan struct{})
	}
	ch := h.drained
	h.mu.Unlock()
	<-ch
}

type txWorkerPool struct {
	once sync.Once
	mu   sync.Mutex
	cond *sync.Cond
	head *sendQueue
	tail *sendQueue
}

var globalTXPool txWorkerPool

func (p *txWorkerPool) start() {
	p.once.Do(func() {
		p.cond = sync.NewCond(&p.mu)
		workers := max(4, runtime.GOMAXPROCS(0))
		for range workers {
			go p.worker()
		}
	})
}

func (p *txWorkerPool) enqueue(q *sendQueue) {
	p.start()
	p.mu.Lock()
	q.nextQueued = nil
	if p.tail != nil {
		p.tail.nextQueued = q
	} else {
		p.head = q
	}
	p.tail = q
	p.cond.Signal()
	p.mu.Unlock()
}

func (p *txWorkerPool) worker() {
	for {
		p.mu.Lock()
		for p.head == nil {
			p.cond.Wait()
		}
		q := p.head
		p.head = q.nextQueued
		if p.head == nil {
			p.tail = nil
		}
		q.nextQueued = nil
		p.mu.Unlock()
		q.drain()
	}
}
